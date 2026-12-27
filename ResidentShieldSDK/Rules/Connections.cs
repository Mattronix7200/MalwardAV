using System.Net;
using System.Runtime.InteropServices;

namespace Malward.ResidentShield.Rules;

public static class Connections
{
    private const int Ipv4 = 2, Ipv6 = 23, OwnerPidConnections = 4;

    public static Dictionary<int, string> Outside()
    {
        var found = new Dictionary<int, string>();
        Read(Ipv4, 24, row => (row.ReadInt32(20), new IPAddress(row.ReadBytes(12, 4))), found);
        Read(Ipv6, 56, row => (row.ReadInt32(52), new IPAddress(row.ReadBytes(24, 16))), found);
        return found;
    }

    private readonly record struct Row(IntPtr Address)
    {
        public int ReadInt32(int offset) => Marshal.ReadInt32(Address, offset);

        public byte[] ReadBytes(int offset, int count)
        {
            var bytes = new byte[count];
            Marshal.Copy(Address + offset, bytes, 0, count);
            return bytes;
        }
    }

    private static void Read(int family, int rowSize, Func<Row, (int Pid, IPAddress Remote)> parse, Dictionary<int, string> found)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, OwnerPidConnections, 0);
        for (int attempt = 0; attempt < 4 && size > 0; attempt++)
        {
            size += 4096;
            var table = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(table, ref size, false, family, OwnerPidConnections, 0) != 0) continue;
                int count = Marshal.ReadInt32(table);
                for (int i = 0; i < count; i++)
                {
                    var (pid, remote) = parse(new Row(table + 4 + i * rowSize));
                    if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
                    if (pid > 4 && !IPAddress.IsLoopback(remote)) found.TryAdd(pid, remote.ToString());
                }
                return;
            }
            finally { Marshal.FreeHGlobal(table); }
        }
    }

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, int reserved);
}
