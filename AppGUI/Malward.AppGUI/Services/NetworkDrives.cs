using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace Malward.AppGUI.Services;

public static class NetworkDrives
{
    private const uint DriveNoRoot = 1;
    private const int ResourceTypeDisk = 1;
    private const int ConnectTemporary = 4;

    public static async Task AttachAsync()
    {
        try
        {
            var drives = await new BackupEngineClient().NetworkDrivesAsync().ConfigureAwait(false);
            if (drives == null) return;
            await Task.WhenAll(drives
                .Where(d => GetDriveTypeW(d.Letter + "\\") == DriveNoRoot)
                .Select(d => Task.Run(() => Attach(d.Letter, d.Remote)))).ConfigureAwait(false);
        }
        catch (Exception ex) { CrashLog.Write("network-drives", ex, null); }
    }

    private static void Attach(string letter, string remote)
    {
        var resource = new NetResource { Type = ResourceTypeDisk, LocalName = letter, RemoteName = remote };
        int code = WNetAddConnection2W(resource, null, null, ConnectTemporary);
        if (code != 0) CrashLog.Write("network-drives", null, $"{letter} not attached, error {code}");
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class NetResource
    {
        public int Scope;
        public int Type;
        public int DisplayType;
        public int Usage;
        public string? LocalName;
        public string? RemoteName;
        public string? Comment;
        public string? Provider;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2W(NetResource resource, string? password, string? user, int flags);
}
