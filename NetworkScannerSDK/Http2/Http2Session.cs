using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;

namespace Malward.NetworkScanner.Http2;

internal static class Http2Error
{
    public const uint None = 0x0;
    public const uint Protocol = 0x1;
    public const uint Internal = 0x2;
    public const uint FlowControl = 0x3;
    public const uint FrameSize = 0x6;
    public const uint RefusedStream = 0x7;
    public const uint Compression = 0x9;
}

internal sealed class Http2ConnectionException : Exception
{
    public uint Code { get; }
    public Http2ConnectionException(uint code, string message) : base(message) => Code = code;
}

internal sealed class Http2Session
{
    private const byte FrameData = 0x0;
    private const byte FrameHeaders = 0x1;
    private const byte FrameReset = 0x3;
    private const byte FrameSettings = 0x4;
    private const byte FramePing = 0x6;
    private const byte FrameGoAway = 0x7;
    private const byte FrameWindowUpdate = 0x8;
    private const byte FrameContinuation = 0x9;

    private const byte FlagEndStream = 0x1;
    private const byte FlagAck = 0x1;
    private const byte FlagEndHeaders = 0x4;
    private const byte FlagPadded = 0x8;
    private const byte FlagPriority = 0x20;

    private const int FrameHeader = 9;
    private const int MaxFrame = 16 * 1024;
    private const int MaxHeaderBlock = 256 * 1024;
    private const int MaxStreams = 128;
    private const int RefuseAbove = MaxStreams * 2;
    private const int DefaultWindow = 65535;
    private const int ConnectionWindow = 16 * 1024 * 1024;
    private const int ConnectionCreditStep = 1024 * 1024;
    public const int StreamWindow = 1024 * 1024;

    private static readonly byte[] Preface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    private readonly Stream _transport;
    private readonly string _host;
    private readonly HpackDecoder _hpack = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<int, Http2Stream> _streams = new();
    private readonly object _flowLock = new();

    private readonly byte[] _input = new byte[64 * 1024];
    private int _inputStart;
    private int _inputEnd;

    private TaskCompletionSource _windowSignal = NewSignal();
    private long _sendWindow = DefaultWindow;
    private int _peerInitialWindow = DefaultWindow;
    private int _uncreditedBytes;
    private int _lastStream;
    private int _goAwaySent;
    private CancellationToken _sessionToken;

    public int Requests { get; private set; }
    public bool PeerDroppedHeaderTable { get; private set; }

    public Http2Session(Stream transport, string host)
    {
        _transport = transport;
        _host = host;
    }

    public async Task RunAsync(Func<Http2Stream, CancellationToken, Task> handler, CancellationToken ct)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _sessionToken = stop.Token;
        var running = new ConcurrentDictionary<int, Task>();

        try
        {
            var preface = await ReadAsync(Preface.Length);
            if (!preface.Span.SequenceEqual(Preface))
                throw new Http2ConnectionException(Http2Error.Protocol, "bad connection preface");

            await SendSettingsAsync();
            await WindowUpdateAsync(0, ConnectionWindow - DefaultWindow);

            while (true)
            {
                var header = await ReadAsync(FrameHeader);
                int length = (header.Span[0] << 16) | (header.Span[1] << 8) | header.Span[2];
                byte type = header.Span[3];
                byte flags = header.Span[4];
                int streamId = (int)(BinaryPrimitives.ReadUInt32BigEndian(header.Span[5..]) & 0x7FFFFFFF);
                if (length > MaxFrame)
                    throw new Http2ConnectionException(Http2Error.FrameSize, $"frame of {length} bytes");

                var payload = await ReadAsync(length);
                switch (type)
                {
                    case FrameData:
                        await OnDataAsync(streamId, flags, payload);
                        break;
                    case FrameHeaders:
                        await OnHeadersAsync(streamId, flags, payload.ToArray(), handler, running);
                        break;
                    case FrameReset:
                        if (_streams.TryGetValue(streamId, out var reset)) reset.Abort();
                        break;
                    case FrameSettings:
                        await OnSettingsAsync(flags, payload);
                        break;
                    case FramePing:
                        if ((flags & FlagAck) == 0)
                            await WriteFrameAsync(FramePing, FlagAck, 0, payload.ToArray());
                        break;
                    case FrameWindowUpdate:
                        OnWindowUpdate(streamId, payload.Span);
                        break;
                    case FrameContinuation:
                        throw new Http2ConnectionException(Http2Error.Protocol, "stray CONTINUATION");
                }
            }
        }
        catch (EndOfStreamException) { }
        catch (HpackException ex)
        {
            Log.Debug("HttpFilter", $"HTTP/2 headers from the client of {_host}: {ex.Message}");
            await GoAwayAsync(Http2Error.Compression);
        }
        catch (Http2ConnectionException ex)
        {
            Log.Debug("HttpFilter", $"HTTP/2 connection for {_host}: {ex.Message}");
            await GoAwayAsync(ex.Code);
        }
        finally
        {
            foreach (var stream in _streams.Values) stream.Abort();
            stop.Cancel();
            try { await Task.WhenAll(running.Values); } catch { }
        }
    }

    private async ValueTask<ReadOnlyMemory<byte>> ReadAsync(int count)
    {
        if (_inputEnd - _inputStart < count)
        {
            if (_inputStart > 0)
            {
                Buffer.BlockCopy(_input, _inputStart, _input, 0, _inputEnd - _inputStart);
                _inputEnd -= _inputStart;
                _inputStart = 0;
            }
            while (_inputEnd < count)
            {
                int read = await _transport.ReadAsync(_input.AsMemory(_inputEnd), _sessionToken);
                if (read <= 0) throw new EndOfStreamException();
                _inputEnd += read;
            }
        }
        var slice = _input.AsMemory(_inputStart, count);
        _inputStart += count;
        return slice;
    }

    private static ReadOnlyMemory<byte> Unpad(byte flags, ReadOnlyMemory<byte> payload)
    {
        if ((flags & FlagPadded) == 0) return payload;
        if (payload.Length == 0 || payload.Span[0] >= payload.Length)
            throw new Http2ConnectionException(Http2Error.Protocol, "bad padding");
        return payload.Slice(1, payload.Length - 1 - payload.Span[0]);
    }

    private async Task OnDataAsync(int streamId, byte flags, ReadOnlyMemory<byte> payload)
    {
        if (streamId == 0 || streamId > _lastStream)
            throw new Http2ConnectionException(Http2Error.Protocol, "DATA on an idle stream");

        _uncreditedBytes += payload.Length;
        if (_uncreditedBytes >= ConnectionCreditStep)
        {
            int credit = _uncreditedBytes;
            _uncreditedBytes = 0;
            await WindowUpdateAsync(0, credit);
        }

        if (!_streams.TryGetValue(streamId, out var stream)) return;
        var body = Unpad(flags, payload);
        stream.PushBody(body, payload.Length);
        if ((flags & FlagEndStream) != 0) stream.EndInput();
    }

    private async Task OnHeadersAsync(int streamId, byte flags, byte[] payload,
                                      Func<Http2Stream, CancellationToken, Task> handler,
                                      ConcurrentDictionary<int, Task> running)
    {
        if (streamId == 0 || (streamId & 1) == 0)
            throw new Http2ConnectionException(Http2Error.Protocol, "HEADERS on a bad stream");

        var fragment = Unpad(flags, payload);
        if ((flags & FlagPriority) != 0)
        {
            if (fragment.Length < 5)
                throw new Http2ConnectionException(Http2Error.FrameSize, "short priority block");
            fragment = fragment[5..];
        }

        if ((flags & FlagEndHeaders) == 0) fragment = await CollectContinuationsAsync(streamId, fragment);

        var headers = _hpack.Decode(fragment.Span);
        bool endStream = (flags & FlagEndStream) != 0;

        if (streamId <= _lastStream)
        {
            if (endStream && _streams.TryGetValue(streamId, out var open)) open.EndInput();
            return;
        }

        _lastStream = streamId;
        if (_streams.Count >= RefuseAbove || Volatile.Read(ref _goAwaySent) != 0)
        {
            await ResetAsync(streamId, Http2Error.RefusedStream);
            return;
        }

        Http2Stream stream;
        lock (_flowLock) stream = new Http2Stream(this, streamId, _peerInitialWindow, _sessionToken);

        if (!stream.Begin(headers, _host, endStream, out bool misdirected))
        {
            await ResetAsync(streamId, Http2Error.Protocol);
            stream.Dispose();
            return;
        }

        Requests++;
        _streams[streamId] = stream;
        lock (_flowLock) stream.SendWindow = _peerInitialWindow;

        var task = Task.Run(() => ServeAsync(stream, misdirected, handler));
        running[streamId] = task;
        _ = task.ContinueWith(_ => running.TryRemove(streamId, out Task? _), TaskScheduler.Default);
    }

    private async Task ServeAsync(Http2Stream stream, bool misdirected,
                                  Func<Http2Stream, CancellationToken, Task> handler)
    {
        try
        {
            if (misdirected) await stream.WriteMisdirectedAsync();
            else await handler(stream, stream.Token);
            await stream.FinishAsync();
        }
        catch (Exception ex)
        {
            if (!stream.IsAborted)
                Log.Debug("HttpFilter", $"HTTP/2 stream {stream.Id} of {_host}: {ex.Message}");
            try { await stream.FinishAsync(); } catch { }
        }
        finally
        {
            _streams.TryRemove(stream.Id, out _);
            stream.Dispose();
        }
    }

    private async Task<ReadOnlyMemory<byte>> CollectContinuationsAsync(int streamId,
                                                                       ReadOnlyMemory<byte> first)
    {
        using var block = new MemoryStream();
        block.Write(first.Span);
        while (true)
        {
            var header = await ReadAsync(FrameHeader);
            int length = (header.Span[0] << 16) | (header.Span[1] << 8) | header.Span[2];
            byte type = header.Span[3];
            byte flags = header.Span[4];
            int id = (int)(BinaryPrimitives.ReadUInt32BigEndian(header.Span[5..]) & 0x7FFFFFFF);
            if (type != FrameContinuation || id != streamId || length > MaxFrame)
                throw new Http2ConnectionException(Http2Error.Protocol, "broken header block");

            var part = await ReadAsync(length);
            block.Write(part.Span);
            if (block.Length > MaxHeaderBlock)
                throw new Http2ConnectionException(Http2Error.Protocol, "header block too large");
            if ((flags & FlagEndHeaders) != 0) return block.ToArray();
        }
    }

    private async Task OnSettingsAsync(byte flags, ReadOnlyMemory<byte> payload)
    {
        if ((flags & FlagAck) != 0) return;
        if (payload.Length % 6 != 0)
            throw new Http2ConnectionException(Http2Error.FrameSize, "bad SETTINGS length");

        for (int i = 0; i < payload.Length; i += 6)
        {
            int id = BinaryPrimitives.ReadUInt16BigEndian(payload.Span[i..]);
            uint value = BinaryPrimitives.ReadUInt32BigEndian(payload.Span[(i + 2)..]);
            if (id == 0x1 && value < HpackDecoder.TableLimit) PeerDroppedHeaderTable = true;
            if (id != 0x4) continue;
            if (value > int.MaxValue)
                throw new Http2ConnectionException(Http2Error.FlowControl, "window too large");
            lock (_flowLock)
            {
                long delta = (long)value - _peerInitialWindow;
                _peerInitialWindow = (int)value;
                foreach (var stream in _streams.Values) stream.SendWindow += delta;
            }
            SignalWindow();
        }
        await WriteFrameAsync(FrameSettings, FlagAck, 0, ReadOnlyMemory<byte>.Empty);
    }

    private void OnWindowUpdate(int streamId, ReadOnlySpan<byte> payload)
    {
        if (payload.Length != 4)
            throw new Http2ConnectionException(Http2Error.FrameSize, "bad WINDOW_UPDATE length");
        long increment = BinaryPrimitives.ReadUInt32BigEndian(payload) & 0x7FFFFFFF;
        lock (_flowLock)
        {
            if (streamId == 0) _sendWindow += increment;
            else if (_streams.TryGetValue(streamId, out var stream)) stream.SendWindow += increment;
        }
        SignalWindow();
    }

    private static TaskCompletionSource NewSignal()
        => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void SignalWindow()
    {
        TaskCompletionSource waiting;
        lock (_flowLock)
        {
            waiting = _windowSignal;
            _windowSignal = NewSignal();
        }
        waiting.TrySetResult();
    }

    private async Task<int> ReserveAsync(Http2Stream stream, int wanted)
    {
        while (true)
        {
            Task changed;
            lock (_flowLock)
            {
                long room = Math.Min(Math.Min(_sendWindow, stream.SendWindow), Math.Min(wanted, MaxFrame));
                if (room > 0)
                {
                    _sendWindow -= room;
                    stream.SendWindow -= room;
                    return (int)room;
                }
                changed = _windowSignal.Task;
            }
            await changed.WaitAsync(stream.Token);
        }
    }

    public async Task SendDataAsync(Http2Stream stream, ReadOnlyMemory<byte> data, bool endStream)
    {
        if (data.Length == 0)
        {
            if (endStream) await WriteFrameAsync(FrameData, FlagEndStream, stream.Id, data);
            return;
        }
        while (data.Length > 0)
        {
            int size = await ReserveAsync(stream, data.Length);
            bool last = endStream && size == data.Length;
            await WriteFrameAsync(FrameData, last ? FlagEndStream : (byte)0, stream.Id, data[..size]);
            data = data[size..];
        }
    }

    public async Task SendHeadersAsync(Http2Stream stream, byte[] block, bool endStream)
    {
        await _writeLock.WaitAsync(_sessionToken);
        try
        {
            int at = 0;
            byte type = FrameHeaders;
            do
            {
                int size = Math.Min(MaxFrame, block.Length - at);
                bool last = at + size == block.Length;
                byte flags = last ? FlagEndHeaders : (byte)0;
                if (type == FrameHeaders && endStream) flags |= FlagEndStream;
                await WriteRawAsync(type, flags, stream.Id, block.AsMemory(at, size));
                at += size;
                type = FrameContinuation;
            }
            while (at < block.Length);
        }
        finally { _writeLock.Release(); }
    }

    public Task ResetAsync(int streamId, uint code)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, code);
        return WriteFrameAsync(FrameReset, 0, streamId, payload);
    }

    public Task WindowUpdateAsync(int streamId, int increment)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, (uint)increment);
        return WriteFrameAsync(FrameWindowUpdate, 0, streamId, payload);
    }

    public async Task GoAwayAsync(uint code)
    {
        if (Interlocked.Exchange(ref _goAwaySent, 1) != 0) return;
        var payload = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(payload, (uint)_lastStream);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), code);
        try { await WriteFrameAsync(FrameGoAway, 0, 0, payload); } catch { }
    }

    private Task SendSettingsAsync()
    {
        var payload = new byte[18];
        WriteSetting(payload.AsSpan(0), 0x3, MaxStreams);
        WriteSetting(payload.AsSpan(6), 0x4, StreamWindow);
        WriteSetting(payload.AsSpan(12), 0x6, MaxHeaderBlock);
        return WriteFrameAsync(FrameSettings, 0, 0, payload);

        static void WriteSetting(Span<byte> target, ushort id, uint value)
        {
            BinaryPrimitives.WriteUInt16BigEndian(target, id);
            BinaryPrimitives.WriteUInt32BigEndian(target[2..], value);
        }
    }

    private async Task WriteFrameAsync(byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload)
    {
        await _writeLock.WaitAsync(_sessionToken);
        try { await WriteRawAsync(type, flags, streamId, payload); }
        finally { _writeLock.Release(); }
    }

    private async Task WriteRawAsync(byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload)
    {
        int total = FrameHeader + payload.Length;
        var frame = ArrayPool<byte>.Shared.Rent(total);
        try
        {
            frame[0] = (byte)(payload.Length >> 16);
            frame[1] = (byte)(payload.Length >> 8);
            frame[2] = (byte)payload.Length;
            frame[3] = type;
            frame[4] = flags;
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(5), (uint)streamId);
            payload.CopyTo(frame.AsMemory(FrameHeader));
            await _transport.WriteAsync(frame.AsMemory(0, total), _sessionToken);
            await _transport.FlushAsync(_sessionToken);
        }
        finally { ArrayPool<byte>.Shared.Return(frame); }
    }
}
