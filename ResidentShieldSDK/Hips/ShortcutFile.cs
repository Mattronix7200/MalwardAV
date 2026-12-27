using System.Buffers.Binary;
using System.Text;

namespace Malward.ResidentShield.Hips;

internal static class ShortcutFile
{
    private const int HeaderSize = 0x4C;
    private const uint HasTargetList = 0x1, HasExpandableTarget = 0x200;
    private const uint LongNameBlock = 0xBEEF0004;

    public static bool HasExpandablePath(byte[] data) => (Flags(data) & HasExpandableTarget) != 0;

    public static string? Target(byte[] data)
    {
        var (root, names) = Read(data);
        return root != null && names.Count > 0 ? root + "\\" + string.Join('\\', names) : null;
    }

    public static string? FinalName(byte[] data) => Read(data).Names.LastOrDefault();

    private static (string? Root, List<string> Names) Read(byte[] data)
    {
        string? root = null;
        var names = new List<string>();
        if (!IsShortcut(data) || (Flags(data) & HasTargetList) == 0 || data.Length < HeaderSize + 2) return (null, names);
        int position = HeaderSize + 2;
        int end = Math.Min(data.Length, position + BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(HeaderSize)));
        while (position + 3 <= end)
        {
            int size = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(position));
            if (size < 3 || position + size > end) break;
            var item = data.AsSpan(position, size);
            position += size;
            if ((item[2] & 0x70) == 0x20 && size > 5 && item[4] == ':') root = (char)item[3] + ":";
            else if ((item[2] & 0xF0) == 0x30)
            {
                if (Name(item) is not { Length: > 0 } name) return (null, new List<string>());
                names.Add(name);
            }
        }
        return (root, names);
    }

    private static bool IsShortcut(byte[] data)
        => data.Length >= HeaderSize && BinaryPrimitives.ReadUInt32LittleEndian(data) == HeaderSize;

    private static uint Flags(byte[] data) => BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0x14));

    private static string? Name(ReadOnlySpan<byte> item)
    {
        for (int at = 14; at + 8 <= item.Length; at++)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(item[(at + 4)..]) != LongNameBlock) continue;
            int start = at + BinaryPrimitives.ReadUInt16LittleEndian(item[(at + 2)..]) switch
            {
                >= 9 => 46,
                8 => 42,
                7 => 38,
                _ => 20,
            };
            return start < item.Length ? Terminated(Encoding.Unicode.GetString(item[start..])) : null;
        }
        return item.Length > 14 ? Terminated(Encoding.Latin1.GetString(item[14..])) : null;
    }

    private static string Terminated(string text)
    {
        int end = text.IndexOf('\0');
        return end < 0 ? text : text[..end];
    }
}
