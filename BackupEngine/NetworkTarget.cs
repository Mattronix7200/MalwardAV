using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Malward.BackupEngine;

public sealed class BackupTargetException : IOException
{
    public BackupTargetException(string message, Exception inner) : base(message, inner) { }
}

public static class NetworkTarget
{
    public sealed record MappedDrive(string Letter, string Remote);

    public sealed record Check(string Path, bool Network, bool Ok, string Reason, string Detail, long Free);

    public static bool IsNetwork(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal)) return false;
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        if (!HasLetter(path)) return false;
        return GetDriveTypeW(path[..2] + "\\") == DriveRemote;
    }

    public static string Resolve(string path)
    {
        path = Environment.ExpandEnvironmentVariables((path ?? "").Trim().Trim('"')).Replace('/', '\\');
        if (path.Length == 0) return "";

        if (HasLetter(path) && GetDriveTypeW(path[..2] + "\\") is DriveRemote or DriveNoRoot or DriveUnknown)
        {
            var remote = RemoteOf(path[..2]);
            if (remote != null) path = remote.TrimEnd('\\') + "\\" + path[2..].TrimStart('\\');
        }

        bool network = IsNetwork(path);
        bool folder = path.EndsWith('\\') || path.Length == 2 || Path.GetExtension(path).Length == 0;
        if (!folder) folder = Run(path, () => Directory.Exists(path));
        if (!folder) return path;
        if (path.Length == 2) path += "\\";
        return Path.Combine(path, network ? $"malward-{SafeName(Environment.MachineName)}.bkf" : "malward.bkf");
    }

    public static Check Probe(string path)
    {
        string target = "";
        bool network = false;
        try
        {
            target = Resolve(path);
            if (target.Length == 0) return new Check("", false, false, "empty", "", 0);
            network = IsNetwork(target);
            if (!Path.IsPathFullyQualified(target)) return new Check(target, network, false, "not_absolute", "", 0);

            var folder = Path.GetDirectoryName(target);
            if (string.IsNullOrEmpty(folder)) return new Check(target, network, false, "not_absolute", "", 0);

            var probe = Path.Combine(folder, $".malward-{Guid.NewGuid():N}.tmp");
            Run(target, () =>
            {
                Directory.CreateDirectory(folder);
                using var fs = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
                                              FileOptions.DeleteOnClose);
                fs.Write(new byte[4096]);
                fs.Flush(true);
                return true;
            });
            return new Check(target, network, true, "", "", FreeSpace(target));
        }
        catch (Exception ex)
        {
            Log.Warn("Target", $"{target}: {ex.GetType().Name}: {ex.Message}");
            return new Check(target, network, false, ReasonOf(ex, network), ex.Message, 0);
        }
    }

    public static string ReasonOf(Exception ex, bool network)
    {
        int code = (ex is BackupTargetException { InnerException: { } inner } ? inner : ex).HResult & 0xFFFF;
        return code switch
        {
            5 => "denied",
            1326 or 1219 or 1327 or 1330 or 1331 or 1311 or 86 or 2202 => "credentials",
            19 => "read_only",
            39 or 112 => "space",
            2 or 3 or 15 or 21 => network ? "unreachable" : "not_found",
            51 or 52 or 53 or 54 or 55 or 58 or 59 or 64 or 65 or 67 or 121 or 1203 or 1222 or 1231 or 1232 or 2250 => "unreachable",
            _ => ex is UnauthorizedAccessException ? "denied" : "other",
        };
    }

    public static List<MappedDrive> Drives()
    {
        var found = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (char c = 'D'; c <= 'Z'; c++)
        {
            var letter = c + ":";
            if (GetDriveTypeW(letter + "\\") is DriveFixed or DriveRemovable or DriveCdRom or DriveRam) continue;
            var remote = RemoteOf(letter);
            if (remote != null) found[letter] = remote;
        }
        return found.Select(p => new MappedDrive(p.Key, p.Value)).ToList();
    }

    public static long FreeSpace(string path)
    {
        try
        {
            var folder = Path.GetDirectoryName(Path.GetFullPath(path));
            if (string.IsNullOrEmpty(folder)) return -1;
            return Run(path, () => GetDiskFreeSpaceExW(folder + "\\", out long free, out _, out _) ? free : -1L);
        }
        catch { return -1; }
    }

    public static T Run<T>(string path, Func<T> action)
    {
        if (!IsNetwork(path)) return action();
        using var token = UserToken();
        if (token == null) return action();
        try { return WindowsIdentity.RunImpersonated(token, action); }
        catch (Exception first) when (first is UnauthorizedAccessException or IOException)
        {
            try { return action(); }
            catch (Exception second) when (second is UnauthorizedAccessException or IOException)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(first).Throw();
                throw;
            }
        }
    }

    public static T RunAsUser<T>(Func<T> action)
    {
        using var token = UserToken() ?? throw new UnauthorizedAccessException("nobody is signed in, so the file cannot be written on the user's behalf");
        return WindowsIdentity.RunImpersonated(token, action);
    }

    public static void Replace(string source, string target)
    {
        try { File.Replace(source, target, destinationBackupFileName: null, ignoreMetadataErrors: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            if (!File.Exists(source)) throw;
            File.Move(source, target, overwrite: true);
        }
    }

    private static string SafeName(string name)
    {
        var bad = Path.GetInvalidFileNameChars();
        return new string(name.Select(c => bad.Contains(c) ? '-' : c).ToArray());
    }

    private static bool HasLetter(string path) => path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0]);

    private static string? RemoteOf(string letter)
    {
        using var token = UserToken();
        string? remote = null;
        if (token != null)
        {
            try { remote = WindowsIdentity.RunImpersonated(token, () => Connection(letter)); } catch { }
            remote ??= Remembered(token, letter);
        }
        return remote ?? Connection(letter);
    }

    private static string? Connection(string letter)
    {
        int size = 1024;
        var text = new StringBuilder(size);
        int code = WNetGetConnectionW(letter, text, ref size);
        return code is 0 or ErrorConnectionUnavailable && text.Length > 2 ? text.ToString() : null;
    }

    private static string? Remembered(SafeAccessTokenHandle token, string letter)
    {
        try
        {
            using var who = new WindowsIdentity(token.DangerousGetHandle());
            using var key = Registry.Users.OpenSubKey($@"{who.User!.Value}\Network\{letter[0]}");
            return key?.GetValue("RemotePath") as string is { Length: > 2 } remote ? remote : null;
        }
        catch { return null; }
    }

    private static SafeAccessTokenHandle? UserToken()
    {
        try
        {
            using var me = WindowsIdentity.GetCurrent();
            return me.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true ? SessionToken() : ShellToken();
        }
        catch { return null; }
    }

    private static SafeAccessTokenHandle? SessionToken()
    {
        if (WTSQueryUserToken(WTSGetActiveConsoleSessionId(), out var token)) return token;
        foreach (var shell in Process.GetProcessesByName("explorer"))
            using (shell)
            {
                if (WTSQueryUserToken((uint)shell.SessionId, out token)) return token;
            }
        return null;
    }

    private static SafeAccessTokenHandle? ShellToken()
    {
        int session;
        using (var me = Process.GetCurrentProcess()) session = me.SessionId;

        GetWindowThreadProcessId(GetShellWindow(), out uint pid);
        if (pid != 0 && TokenOf(pid) is { } token) return token;

        foreach (var shell in Process.GetProcessesByName("explorer"))
            using (shell)
            {
                if (shell.SessionId == session && TokenOf((uint)shell.Id) is { } other) return other;
            }
        return null;
    }

    private static SafeAccessTokenHandle? TokenOf(uint pid)
    {
        IntPtr process = OpenProcess(ProcessQueryLimited, false, pid);
        if (process == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(process, TokenDuplicate | TokenQuery, out var primary)) return null;
            using (primary)
                return DuplicateTokenEx(primary, TokenQuery | TokenImpersonate, IntPtr.Zero, 2, 2, out var copy) ? copy : null;
        }
        finally { CloseHandle(process); }
    }

    private const uint DriveUnknown = 0, DriveNoRoot = 1, DriveRemovable = 2, DriveFixed = 3, DriveRemote = 4, DriveCdRom = 5, DriveRam = 6;
    private const int ErrorConnectionUnavailable = 1201;
    private const uint ProcessQueryLimited = 0x1000, TokenDuplicate = 0x2, TokenImpersonate = 0x4, TokenQuery = 0x8;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetDiskFreeSpaceExW(string folder, out long available, out long total, out long free);

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetGetConnectionW(string local, StringBuilder remote, ref int size);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle token, uint access, IntPtr attributes, int level, int type, out SafeAccessTokenHandle copy);
}
