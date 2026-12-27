using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Malward.ResidentShield;

internal static class RawDisk
{
    private static readonly Regex Numbered = new(@"(?:harddisk(\d+)\\dr|physicaldrive(\d+))", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static bool IsInternal(string rawPath)
    {
        var match = Numbered.Match(rawPath);
        if (!match.Success) return true;
        string number = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value;
        return Describe(@"\\.\PhysicalDrive" + number) is not { } disk || !(disk.Removable || IsExternal(disk.Bus));
    }

    private static bool IsExternal(int bus) => bus is BusFirewire or BusUsb or BusSd or BusMmc or BusVirtual or BusFileBacked;

    private static (int Bus, bool Removable)? Describe(string device)
    {
        using var handle = CreateFileW(device, 0, ShareAll, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (handle.IsInvalid) return null;
        var query = new byte[12];
        var answer = new byte[1024];
        if (!DeviceIoControl(handle, QueryProperty, query, query.Length, answer, answer.Length, out int size, IntPtr.Zero) || size < 32) return null;
        return (BitConverter.ToInt32(answer, 28), answer[10] != 0);
    }

    private const int BusFirewire = 4, BusUsb = 7, BusSd = 12, BusMmc = 13, BusVirtual = 14, BusFileBacked = 15;
    private const uint ShareAll = 7, OpenExisting = 3, QueryProperty = 0x2D1400;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize,
                                               byte[] output, int outputSize, out int returned, IntPtr overlapped);
}
