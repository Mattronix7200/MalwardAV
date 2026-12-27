using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using Malward.NetworkScanner.AdBlock;

namespace Malward.NetworkScanner.Http2;

internal sealed class Http2Upstream : IDisposable
{
    private readonly HttpMessageInvoker _invoker;
    private readonly string _origin;
    private SslStream? _first;
    private int _answered;
    private int _failed;

    public bool FailedWithoutAnswer => Volatile.Read(ref _failed) != 0 && Volatile.Read(ref _answered) == 0;

    public Http2Upstream(SslStream negotiated, string host, int port)
    {
        _first = negotiated;
        _origin = port == 443 ? "https://" + host : $"https://{host}:{port}";

        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            EnableMultipleHttp2Connections = true,
            InitialHttp2StreamWindowSize = 1024 * 1024,
            MaxResponseHeadersLength = 256,
            ConnectTimeout = TimeSpan.FromSeconds(20),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            ActivityHeadersPropagator = null,
            RequestHeaderEncodingSelector = (_, _) => Encoding.Latin1,
            ResponseHeaderEncodingSelector = (_, _) => Encoding.Latin1,
            ConnectCallback = async (context, ct) =>
            {
                var ready = Interlocked.Exchange(ref _first, null);
                if (ready != null) return ready;

                return new NetworkStream(await UpstreamConnector.ConnectAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, ct),
                                         ownsSocket: true);
            },
        };
        _invoker = new HttpMessageInvoker(handler, disposeHandler: true);
    }

    public Http2Exchange Open(CancellationToken ct) => new(this, ct);

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            var response = await _invoker.SendAsync(request, ct);
            Interlocked.Exchange(ref _answered, 1);
            return response;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Interlocked.Exchange(ref _failed, 1);
            throw;
        }
    }

    public Uri AddressOf(string target)
        => new(_origin + (target.StartsWith('/') ? target : "/" + target),
               new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });

    public void Dispose()
    {
        _invoker.Dispose();
        Interlocked.Exchange(ref _first, null)?.Dispose();
    }
}

internal sealed class Http2Exchange : Stream
{
    private static readonly HashSet<string> NotForwarded = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "TE",
        "Content-Length",
    };

    private readonly Http2Upstream _upstream;
    private readonly CancellationTokenSource _stop;
    private readonly BytePipe _request = new();
    private readonly BytePipe _reply = new();
    private readonly Task _work;

    public Exception? Failure { get; private set; }

    public Http2Exchange(Http2Upstream upstream, CancellationToken ct)
    {
        _upstream = upstream;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _work = Task.Run(RunAsync);
    }

    private async Task RunAsync()
    {
        Exception? failure = null;
        try
        {
            var reader = new AdHttpReader(_request.AsStream());
            var head = await reader.ReadHeadAsync(_stop.Token);
            var parsed = head == null ? null : AdHttpMessage.ParseRequest(head);
            if (parsed != null) await ExchangeAsync(reader, parsed);
        }
        catch (Exception ex) { failure = ex; }
        finally
        {
            Failure = failure;
            _request.Abandon();
            _reply.Complete(failure is null or OperationCanceledException
                ? null
                : new IOException(failure.Message, failure));
        }
    }

    private async Task ExchangeAsync(AdHttpReader reader, AdHttpMessage parsed)
    {
        using var request = new HttpRequestMessage(new HttpMethod(parsed.Method), _upstream.AddressOf(parsed.Target))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };

        long length = parsed.ContentLength();
        if (parsed.IsChunked() || length > 0)
            request.Content = new ForwardedContent(reader, parsed.IsChunked() ? -1 : length, _request);

        request.Headers.Host = parsed.Get("Host");
        foreach (var header in parsed.Headers)
        {
            if (NotForwarded.Contains(header.Key)) continue;
            if (request.Headers.TryAddWithoutValidation(header.Key, header.Value)) continue;
            request.Content ??= new ByteArrayContent(Array.Empty<byte>());
            request.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        using var response = await _upstream.SendAsync(request, _stop.Token);

        bool bodyless = (int)response.StatusCode is 204 or 304
                        || parsed.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        bool sized = false;

        var head = new StringBuilder(1024);
        head.Append("HTTP/1.1 ").Append((int)response.StatusCode).Append(" Reply\r\n");
        foreach (var header in response.Headers.NonValidated)
            foreach (var value in header.Value) Append(header.Key, value);
        foreach (var header in response.Content.Headers.NonValidated)
        {
            if (header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) sized = true;
            foreach (var value in header.Value) Append(header.Key, value);
        }
        bool chunked = !bodyless && !sized;
        if (chunked) head.Append("Transfer-Encoding: chunked\r\n");
        head.Append("\r\n");

        var output = _reply.AsStream();
        await output.WriteAsync(Encoding.Latin1.GetBytes(head.ToString()), _stop.Token);
        if (bodyless) return;

        await using var body = await response.Content.ReadAsStreamAsync(_stop.Token);
        const int Lead = 10;
        var buffer = new byte[Lead + 32 * 1024 + 2];
        while (true)
        {
            int read = await body.ReadAsync(buffer.AsMemory(Lead, 32 * 1024), _stop.Token);
            if (read <= 0) break;
            if (!chunked)
            {
                await output.WriteAsync(buffer.AsMemory(Lead, read), _stop.Token);
                continue;
            }
            var size = Encoding.ASCII.GetBytes(read.ToString("x", CultureInfo.InvariantCulture) + "\r\n");
            int start = Lead - size.Length;
            size.CopyTo(buffer, start);
            buffer[Lead + read] = (byte)'\r';
            buffer[Lead + read + 1] = (byte)'\n';
            await output.WriteAsync(buffer.AsMemory(start, size.Length + read + 2), _stop.Token);
        }
        if (chunked) await output.WriteAsync(Encoding.ASCII.GetBytes("0\r\n\r\n"), _stop.Token);

        void Append(string name, string value)
        {
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Connection", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)) return;
            head.Append(name).Append(": ")
                .Append(value.Replace('\r', ' ').Replace('\n', ' ')).Append("\r\n");
        }
    }

    private sealed class ForwardedContent : HttpContent
    {
        private readonly AdHttpReader _reader;
        private readonly long _length;
        private readonly BytePipe _source;

        public ForwardedContent(AdHttpReader reader, long length, BytePipe source)
        {
            _reader = reader;
            _length = length;
            _source = source;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            => SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context,
                                                             CancellationToken ct)
        {
            try
            {
                if (_length >= 0)
                {
                    if (!await _reader.CopyExactAsync(stream, _length, ct))
                        throw new IOException("the request body ended early");
                }
                else if (!await _reader.CopyDechunkedAsync(stream, ct))
                {
                    throw new IOException("the request body ended early");
                }
            }
            catch
            {
                _source.Abandon();
                throw;
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = Math.Max(0, _length);
            return _length >= 0;
        }
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        => _reply.ReadAsync(buffer, ct);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => _reply.ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        => _request.WriteAsync(buffer, ct);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => _request.WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) 
        => _reply.ReadAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) 
        => _request.WriteAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

    public override async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _request.Complete();
        _reply.Abandon();
        try { await _work; } catch { }
        _stop.Dispose();
        await base.DisposeAsync();
    }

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
