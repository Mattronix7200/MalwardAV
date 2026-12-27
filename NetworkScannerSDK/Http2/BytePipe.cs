using System.Threading.Channels;

namespace Malward.NetworkScanner.Http2;

internal sealed class BytePipe
{
    private readonly Channel<byte[]> _blocks = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(16)
    {
        SingleReader = true,
        SingleWriter = true,
        FullMode = BoundedChannelFullMode.Wait,
    });

    private ReadOnlyMemory<byte> _current;

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        if (data.Length == 0) return;
        try { await _blocks.Writer.WriteAsync(data.ToArray(), ct); }
        catch (ChannelClosedException) { }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> target, CancellationToken ct)
    {
        while (_current.Length == 0)
        {
            if (_blocks.Reader.TryRead(out var next)) { _current = next; break; }
            if (!await _blocks.Reader.WaitToReadAsync(ct)) return 0;
        }
        int take = Math.Min(target.Length, _current.Length);
        _current[..take].CopyTo(target);
        _current = _current[take..];
        return take;
    }

    public void Complete(Exception? failure = null) => _blocks.Writer.TryComplete(failure);

    public void Abandon()
    {
        _blocks.Writer.TryComplete();
        while (_blocks.Reader.TryRead(out _)) { }
    }

    public Stream AsStream() => new PipeStream(this);

    private sealed class PipeStream : Stream
    {
        private readonly BytePipe _pipe;
        public PipeStream(BytePipe pipe) => _pipe = pipe;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
            => _pipe.ReadAsync(buffer, ct);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
            => _pipe.ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
            => _pipe.WriteAsync(buffer, ct);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
            => _pipe.WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
            => _pipe.ReadAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

        public override void Write(byte[] buffer, int offset, int count)
            => _pipe.WriteAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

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
}
