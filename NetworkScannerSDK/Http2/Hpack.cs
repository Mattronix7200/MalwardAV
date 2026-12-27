using System.Text;

namespace Malward.NetworkScanner.Http2;

internal sealed class HpackException : Exception
{
    public HpackException(string message) : base(message) { }
}

internal sealed class HpackDecoder
{
    public const int TableLimit = 4096;
    private const int EntryOverhead = 32;
    private const int MaxListSize = 256 * 1024;

    private readonly List<(string Name, string Value, int Size)> _dynamic = new();
    private int _dynamicSize;
    private int _capacity = TableLimit;

    public List<KeyValuePair<string, string>> Decode(ReadOnlySpan<byte> block)
    {
        var headers = new List<KeyValuePair<string, string>>(24);
        int position = 0;
        int total = 0;

        while (position < block.Length)
        {
            byte first = block[position];
            string name;
            string value;

            if ((first & 0x80) != 0)
            {
                (name, value) = Lookup(ReadInteger(block, ref position, 7));
            }
            else if ((first & 0xE0) == 0x20)
            {
                int size = ReadInteger(block, ref position, 5);
                if (size > TableLimit) throw new HpackException("table size over the limit");
                _capacity = size;
                Evict(0);
                continue;
            }
            else
            {
                bool remember = (first & 0xC0) == 0x40;
                int index = ReadInteger(block, ref position, remember ? 6 : 4);
                name = index == 0 ? ReadString(block, ref position) : Lookup(index).Name;
                value = ReadString(block, ref position);
                if (remember) Remember(name, value);
            }

            total += name.Length + value.Length + EntryOverhead;
            if (total > MaxListSize) throw new HpackException("header list too large");
            headers.Add(new KeyValuePair<string, string>(name, value));
        }
        return headers;
    }

    private (string Name, string Value) Lookup(int index)
    {
        if (index <= 0) throw new HpackException("index zero");
        if (index <= HpackTables.Static.Length) return HpackTables.Static[index - 1];
        int slot = index - HpackTables.Static.Length - 1;
        if (slot >= _dynamic.Count) throw new HpackException("index out of range");
        var entry = _dynamic[slot];
        return (entry.Name, entry.Value);
    }

    private void Remember(string name, string value)
    {
        int size = name.Length + value.Length + EntryOverhead;
        Evict(size);
        if (size > _capacity) return;
        _dynamic.Insert(0, (name, value, size));
        _dynamicSize += size;
    }

    private void Evict(int incoming)
    {
        while (_dynamic.Count > 0 && _dynamicSize + incoming > _capacity)
        {
            _dynamicSize -= _dynamic[^1].Size;
            _dynamic.RemoveAt(_dynamic.Count - 1);
        }
    }

    private static int ReadInteger(ReadOnlySpan<byte> block, ref int position, int prefixBits)
    {
        int mask = (1 << prefixBits) - 1;
        int value = block[position++] & mask;
        if (value < mask) return value;

        int shift = 0;
        while (true)
        {
            if (position >= block.Length) throw new HpackException("truncated integer");
            byte next = block[position++];
            value += (next & 0x7F) << shift;
            if ((next & 0x80) == 0) break;
            shift += 7;
            if (shift > 21) throw new HpackException("integer too large");
        }
        return value;
    }

    private static string ReadString(ReadOnlySpan<byte> block, ref int position)
    {
        if (position >= block.Length) throw new HpackException("truncated string");
        bool huffman = (block[position] & 0x80) != 0;
        int length = ReadInteger(block, ref position, 7);
        if (length > block.Length - position) throw new HpackException("string past the block");

        var raw = block.Slice(position, length);
        position += length;
        if (!huffman) return Encoding.Latin1.GetString(raw);

        var decoded = new List<byte>(length * 2);
        if (!HpackTables.TryDecodeHuffman(raw, decoded)) throw new HpackException("bad Huffman data");
        return Encoding.Latin1.GetString(decoded.ToArray());
    }
}

internal static class HpackEncoder
{
    private static readonly Dictionary<string, int> NameIndex = BuildNameIndex();

    private static Dictionary<string, int> BuildNameIndex()
    {
        var map = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < HpackTables.Static.Length; i++)
            map.TryAdd(HpackTables.Static[i].Name, i + 1);
        return map;
    }

    public static byte[] Encode(int status, IEnumerable<KeyValuePair<string, string>> headers,
                                bool announceEmptyTable)
    {
        using var block = new MemoryStream(512);
        if (announceEmptyTable) block.WriteByte(0x20);
        WriteHeader(block, ":status", status.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var header in headers) WriteHeader(block, header.Key, header.Value);
        return block.ToArray();
    }

    private static void WriteHeader(MemoryStream block, string name, string value)
    {
        if (NameIndex.TryGetValue(name, out int index))
        {
            WriteInteger(block, 0x00, 4, index);
        }
        else
        {
            block.WriteByte(0x00);
            WriteString(block, name);
        }
        WriteString(block, value);
    }

    private static void WriteString(MemoryStream block, string text)
    {
        var bytes = Encoding.Latin1.GetBytes(text);
        WriteInteger(block, 0x00, 7, bytes.Length);
        block.Write(bytes);
    }

    private static void WriteInteger(MemoryStream block, byte pattern, int prefixBits, int value)
    {
        int mask = (1 << prefixBits) - 1;
        if (value < mask)
        {
            block.WriteByte((byte)(pattern | value));
            return;
        }
        block.WriteByte((byte)(pattern | mask));
        value -= mask;
        while (value >= 0x80)
        {
            block.WriteByte((byte)((value & 0x7F) | 0x80));
            value >>= 7;
        }
        block.WriteByte((byte)value);
    }
}
