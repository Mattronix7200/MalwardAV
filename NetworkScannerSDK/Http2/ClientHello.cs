using System.Buffers.Binary;

namespace Malward.NetworkScanner.Http2;

internal enum Opening { Closed, Tls, Http, Other }

internal static class ClientHello
{
    private const int RecordHeader = 5;
    private const int MaxRecord = 16 * 1024 + 256;
    private const byte HandshakeRecord = 0x16;
    private const byte HelloMessage = 0x01;
    private const int AlpnExtension = 16;

    public static async Task<(PrefixedStream? Stream, Opening Kind, bool OffersHttp2)> PeekAsync(
        Stream client, CancellationToken ct)
    {
        var buffer = new byte[RecordHeader + MaxRecord];
        int filled = 0;
        int wanted = RecordHeader;

        while (filled < wanted)
        {
            int read = await client.ReadAsync(buffer.AsMemory(filled, buffer.Length - filled), ct);
            if (read <= 0) break;
            filled += read;
            if (filled < RecordHeader) continue;
            if (buffer[0] != HandshakeRecord) break;
            wanted = Math.Min(buffer.Length,
                RecordHeader + BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(3, 2)));
        }

        if (filled == 0) return (null, Opening.Closed, false);
        var seen = buffer.AsMemory(0, filled);
        var kind = buffer[0] == HandshakeRecord ? Opening.Tls
            : char.IsAsciiLetterUpper((char)buffer[0]) ? Opening.Http
            : Opening.Other;
        return (new PrefixedStream(seen, client), kind, OffersHttp2(seen.Span));
    }

    public static bool OffersHttp2(ReadOnlySpan<byte> record)
    {
        try
        {
            if (record.Length < RecordHeader + 4 || record[0] != HandshakeRecord
                || record[RecordHeader] != HelloMessage) return false;

            int at = RecordHeader + 4 + 2 + 32;
            at += 1 + record[at];
            at += 2 + BinaryPrimitives.ReadUInt16BigEndian(record[at..]);
            at += 1 + record[at];

            int end = Math.Min(record.Length, at + 2 + BinaryPrimitives.ReadUInt16BigEndian(record[at..]));
            at += 2;

            while (at + 4 <= end)
            {
                int type = BinaryPrimitives.ReadUInt16BigEndian(record[at..]);
                int size = BinaryPrimitives.ReadUInt16BigEndian(record[(at + 2)..]);
                at += 4;
                if (type == AlpnExtension) return ListsHttp2(record.Slice(at, size));
                at += size;
            }
        }
        catch (ArgumentOutOfRangeException) { }
        catch (IndexOutOfRangeException) { }
        return false;
    }

    private static bool ListsHttp2(ReadOnlySpan<byte> extension)
    {
        int at = 2;
        while (at < extension.Length)
        {
            int size = extension[at++];
            if (size == 2 && extension[at] == (byte)'h' && extension[at + 1] == (byte)'2') return true;
            at += size;
        }
        return false;
    }
}

internal sealed class PrefixedStream : Stream
{
    private ReadOnlyMemory<byte> _prefix;
    private readonly Stream _inner;

    public PrefixedStream(ReadOnlyMemory<byte> prefix, Stream inner)
    {
        _prefix = prefix;
        _inner = inner;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_prefix.Length == 0) return await _inner.ReadAsync(buffer, ct);
        int take = Math.Min(buffer.Length, _prefix.Length);
        _prefix[..take].CopyTo(buffer);
        _prefix = _prefix[take..];
        return take;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_prefix.Length == 0) return _inner.Read(buffer, offset, count);
        int take = Math.Min(count, _prefix.Length);
        _prefix[..take].CopyTo(buffer.AsMemory(offset, count));
        _prefix = _prefix[take..];
        return take;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        => _inner.WriteAsync(buffer, ct);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => _inner.WriteAsync(buffer, offset, count, ct);

    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);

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
