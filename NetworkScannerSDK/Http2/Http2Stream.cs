using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Malward.NetworkScanner.AdBlock;

namespace Malward.NetworkScanner.Http2;

internal sealed class Http2Stream : Stream
{
    private enum Phase { Head, Exact, ChunkSize, ChunkData, ChunkEnd, Trailers, UntilClose, Done }

    private const int MaxResponseHead = 256 * 1024;
    private const int CreditStep = Http2Session.StreamWindow / 4;

    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te",
    };

    private readonly Http2Session _session;
    private readonly CancellationTokenSource _abort;
    private readonly Channel<(ReadOnlyMemory<byte> Data, int Credit)> _input =
        Channel.CreateUnbounded<(ReadOnlyMemory<byte>, int)>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
        });

    private ReadOnlyMemory<byte> _segment;
    private int _segmentCredit;
    private int _pendingCredit;
    private volatile bool _inputEnded;
    private bool _chunkedInput;

    private readonly List<byte> _text = new();
    private Phase _phase = Phase.Head;
    private long _remaining;
    private string _method = "GET";
    private bool _headSent;
    private bool _endSent;

    public int Id { get; }
    public long SendWindow { get; set; }
    public CancellationToken Token { get; }
    public bool IsAborted { get; private set; }
    public uint FailureCode { get; set; } = Http2Error.Internal;
    public bool IsRepeatable => _method is "GET" or "HEAD" or "OPTIONS";

    public Http2Stream(Http2Session session, int id, int window, CancellationToken sessionToken)
    {
        _session = session;
        Id = id;
        SendWindow = window;
        _abort = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
        Token = _abort.Token;
    }

    public bool Begin(List<KeyValuePair<string, string>> headers, string host, bool endStream,
                      out bool misdirected)
    {
        misdirected = false;
        string? method = null, path = null, authority = null, hostHeader = null;
        bool hasLength = false;
        var cookies = new StringBuilder();
        var lines = new StringBuilder(1024);

        foreach (var (name, raw) in headers)
        {
            var value = Clean(raw);
            switch (name)
            {
                case ":method": method = value; continue;
                case ":path": path = value; continue;
                case ":authority": authority = value; continue;
                case "host": hostHeader = value; continue;
                case "cookie":
                    if (cookies.Length > 0) cookies.Append("; ");
                    cookies.Append(value);
                    continue;
            }
            if (name.Length == 0 || name[0] == ':' || HopByHop.Contains(name) || !IsToken(name)) continue;
            if (name == "content-length") hasLength = true;
            lines.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        authority ??= hostHeader ?? host;
        if (string.IsNullOrEmpty(method) || string.IsNullOrEmpty(path) || !IsToken(method)
            || method == "CONNECT") return false;

        _method = method;
        misdirected = !HostOnly(authority).Equals(HostOnly(host), StringComparison.OrdinalIgnoreCase);
        _chunkedInput = !endStream && !hasLength;

        if (cookies.Length > 0) lines.Append("cookie: ").Append(cookies).Append("\r\n");
        if (_chunkedInput) lines.Append("Transfer-Encoding: chunked\r\n");

        var head = $"{method} {path.Replace(" ", "%20")} HTTP/1.1\r\nHost: {authority}\r\n{lines}\r\n";
        _input.Writer.TryWrite((Encoding.Latin1.GetBytes(head), 0));
        if (endStream) EndInput();
        return true;
    }

    public void PushBody(ReadOnlyMemory<byte> body, int credit)
    {
        if (_inputEnded) return;
        if (body.Length == 0)
        {
            if (credit > 0) _input.Writer.TryWrite((ReadOnlyMemory<byte>.Empty, credit));
            return;
        }
        if (!_chunkedInput)
        {
            _input.Writer.TryWrite((body.ToArray(), credit));
            return;
        }
        var size = Encoding.ASCII.GetBytes(body.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n");
        var framed = new byte[size.Length + body.Length + 2];
        size.CopyTo(framed, 0);
        body.CopyTo(framed.AsMemory(size.Length));
        framed[^2] = (byte)'\r';
        framed[^1] = (byte)'\n';
        _input.Writer.TryWrite((framed, credit));
    }

    public void EndInput()
    {
        if (_inputEnded) return;
        _inputEnded = true;
        if (_chunkedInput) _input.Writer.TryWrite((Encoding.ASCII.GetBytes("0\r\n\r\n"), 0));
        _input.Writer.TryComplete();
    }

    public void Abort()
    {
        IsAborted = true;
        _input.Writer.TryComplete();
        try { _abort.Cancel(); } catch (ObjectDisposedException) { }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        while (_segment.Length == 0)
        {
            await CreditAsync();
            if (!await _input.Reader.WaitToReadAsync(ct)) return 0;
            if (!_input.Reader.TryRead(out var next)) continue;
            _segment = next.Data;
            _segmentCredit = next.Credit;
        }
        int take = Math.Min(buffer.Length, _segment.Length);
        _segment[..take].CopyTo(buffer);
        _segment = _segment[take..];
        return take;
    }

    private async Task CreditAsync()
    {
        _pendingCredit += _segmentCredit;
        _segmentCredit = 0;
        if (_pendingCredit < CreditStep || _inputEnded) return;
        int credit = _pendingCredit;
        _pendingCredit = 0;
        await _session.WindowUpdateAsync(Id, credit);
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        Token.ThrowIfCancellationRequested();
        while (buffer.Length > 0)
        {
            switch (_phase)
            {
                case Phase.Head:
                    buffer = await TakeHeadAsync(buffer);
                    break;

                case Phase.Exact:
                {
                    int take = (int)Math.Min(_remaining, buffer.Length);
                    _remaining -= take;
                    if (_remaining == 0) _phase = Phase.Done;
                    await SendAsync(buffer[..take], _remaining == 0);
                    buffer = buffer[take..];
                    break;
                }

                case Phase.ChunkSize:
                {
                    if (!TakeLine(ref buffer, out var line)) return;
                    var size = line.Split(';')[0].Trim();
                    if (!long.TryParse(size, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _remaining))
                        throw new IOException("bad chunk size in a reply");
                    _phase = _remaining == 0 ? Phase.Trailers : Phase.ChunkData;
                    break;
                }

                case Phase.ChunkData:
                {
                    int take = (int)Math.Min(_remaining, buffer.Length);
                    _remaining -= take;
                    if (_remaining == 0) _phase = Phase.ChunkEnd;
                    await SendAsync(buffer[..take], false);
                    buffer = buffer[take..];
                    break;
                }

                case Phase.ChunkEnd:
                    if (!TakeLine(ref buffer, out _)) return;
                    _phase = Phase.ChunkSize;
                    break;

                case Phase.Trailers:
                {
                    if (!TakeLine(ref buffer, out var trailer)) return;
                    if (trailer.Length > 0) break;
                    _phase = Phase.Done;
                    await SendAsync(ReadOnlyMemory<byte>.Empty, true);
                    break;
                }

                case Phase.UntilClose:
                    await SendAsync(buffer, false);
                    return;

                default:
                    return;
            }
        }
    }

    private async Task SendAsync(ReadOnlyMemory<byte> data, bool end)
    {
        if (end) _endSent = true;
        await _session.SendDataAsync(this, data, end);
    }

    private bool TakeLine(ref ReadOnlyMemory<byte> buffer, out string line)
    {
        line = "";
        int at = buffer.Span.IndexOf((byte)'\n');
        var part = at < 0 ? buffer : buffer[..at];
        foreach (byte value in part.Span) _text.Add(value);
        if (_text.Count > 8192) throw new IOException("line too long in a reply");
        if (at < 0) { buffer = ReadOnlyMemory<byte>.Empty; return false; }

        buffer = buffer[(at + 1)..];
        line = Encoding.Latin1.GetString(_text.ToArray()).TrimEnd('\r');
        _text.Clear();
        return true;
    }

    private async Task<ReadOnlyMemory<byte>> TakeHeadAsync(ReadOnlyMemory<byte> buffer)
    {
        int used = 0;
        bool complete = false;
        while (used < buffer.Length)
        {
            _text.Add(buffer.Span[used++]);
            int n = _text.Count;
            if (n >= 4 && _text[n - 1] == '\n' && _text[n - 2] == '\r' && _text[n - 3] == '\n'
                && _text[n - 4] == '\r')
            {
                complete = true;
                break;
            }
        }
        if (_text.Count > MaxResponseHead) throw new IOException("reply headers too large");
        var rest = buffer[used..];
        if (!complete) return rest;

        var response = AdHttpMessage.ParseResponse(Encoding.Latin1.GetString(_text.ToArray()));
        _text.Clear();
        if (response == null || response.StatusCode is < 100 or > 999) throw new IOException("unreadable reply");
        if (response.StatusCode == 101) throw new IOException("protocol switch inside HTTP/2");
        if (response.StatusCode < 200) return rest;

        var headers = new List<KeyValuePair<string, string>>(response.Headers.Count);
        foreach (var header in response.Headers)
        {
            var name = header.Key.ToLowerInvariant();
            if (HopByHop.Contains(name) || !IsToken(name)) continue;
            headers.Add(new KeyValuePair<string, string>(name, header.Value));
        }

        long length = response.ContentLength();
        bool empty = response.StatusCode is 204 or 304
                     || _method.Equals("HEAD", StringComparison.OrdinalIgnoreCase)
                     || (!response.IsChunked() && length == 0);

        if (empty) _phase = Phase.Done;
        else if (response.IsChunked()) _phase = Phase.ChunkSize;
        else if (length > 0) { _phase = Phase.Exact; _remaining = length; }
        else _phase = Phase.UntilClose;

        _headSent = true;
        _endSent = empty;
        var block = HpackEncoder.Encode(response.StatusCode, headers, _session.PeerDroppedHeaderTable);
        await _session.SendHeadersAsync(this, block, empty);
        return rest;
    }

    public Task WriteMisdirectedAsync()
        => WriteAsync(Encoding.ASCII.GetBytes(
            "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\n\r\n")).AsTask();

    public async Task FinishAsync()
    {
        if (IsAborted) return;
        if (_endSent)
        {
            if (!_inputEnded) await _session.ResetAsync(Id, Http2Error.None);
            return;
        }
        _endSent = true;
        if (_headSent && _phase == Phase.UntilClose)
            await _session.SendDataAsync(this, ReadOnlyMemory<byte>.Empty, true);
        else
            await _session.ResetAsync(Id, _headSent ? Http2Error.Internal : FailureCode);
    }

    private static string Clean(string value)
        => value.AsSpan().IndexOfAny('\r', '\n', '\0') < 0
            ? value
            : value.Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' ');

    private static bool IsToken(string name)
    {
        foreach (char c in name)
            if (c <= ' ' || c >= 127 || c == ':') return false;
        return name.Length > 0;
    }

    private static string HostOnly(string authority)
    {
        int colon = authority.LastIndexOf(':');
        return colon > 0 && !authority.EndsWith(']') ? authority[..colon] : authority;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _abort.Dispose();
        base.Dispose(disposing);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override int Read(byte[] buffer, int offset, int count)
        => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count)
        => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush() { }
    public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
