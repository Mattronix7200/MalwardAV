using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Malward.ResidentShield.Rules;

internal static class ProgramFacts
{
    private sealed record Labels(string? OriginalFileName, string? Description, string? Product, string? Company);

    private static readonly ConcurrentDictionary<string, Labels> LabelCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, string> HashCache = new(StringComparer.OrdinalIgnoreCase);

    public static string? Read(RuleField field, int pid, string image) => field switch
    {
        RuleField.OriginalFileName => LabelsOf(image).OriginalFileName,
        RuleField.Description => LabelsOf(image).Description,
        RuleField.Product => LabelsOf(image).Product,
        RuleField.Company => LabelsOf(image).Company,
        RuleField.Hashes => HashOf(image),
        RuleField.User => Token(pid).User,
        RuleField.IntegrityLevel => Token(pid).Integrity,
        _ => null,
    };

    private static string? VersionKey(string path)
    {
        try
        {
            var file = new FileInfo(path);
            return file.Exists ? $"{path}|{file.Length}|{file.LastWriteTimeUtc.Ticks}" : null;
        }
        catch { return null; }
    }

    private static Labels LabelsOf(string image)
    {
        var none = new Labels(null, null, null, null);
        if (VersionKey(image) is not { } key) return none;
        if (LabelCache.Count > 4096) LabelCache.Clear();
        return LabelCache.GetOrAdd(key, _ =>
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(image);
                return new Labels(info.OriginalFilename?.Trim(), info.FileDescription?.Trim(), info.ProductName?.Trim(),
                                  info.CompanyName?.Trim());
            }
            catch { return none; }
        });
    }

    private static string? HashOf(string image)
    {
        if (SystemGuard.IsProtectedPath(image) || VersionKey(image) is not { } key) return null;
        if (HashCache.Count > 4096) HashCache.Clear();
        var hash = HashCache.GetOrAdd(key, _ =>
        {
            try { return Malward.Engine.Util.PeImpHash.Compute(image) ?? ""; }
            catch { return ""; }
        });
        return hash.Length == 0 ? null : "IMPHASH=" + hash.ToUpperInvariant();
    }

    private static (string? User, string? Integrity) Token(int pid)
    {
        IntPtr process = OpenProcess(0x1000, false, pid), token = IntPtr.Zero;
        if (process == IntPtr.Zero) return (null, null);
        try
        {
            if (!OpenProcessToken(process, 0x8, out token)) return (null, null);
            using var identity = new WindowsIdentity(token);
            return (UserName(identity.User), IntegrityOf(token));
        }
        catch { return (null, null); }
        finally
        {
            if (token != IntPtr.Zero) CloseHandle(token);
            CloseHandle(process);
        }
    }

    private static string? UserName(SecurityIdentifier? sid) => sid?.Value switch
    {
        null => null,
        "S-1-5-18" => @"NT AUTHORITY\SYSTEM",
        "S-1-5-19" => @"NT AUTHORITY\LOCAL SERVICE",
        "S-1-5-20" => @"NT AUTHORITY\NETWORK SERVICE",
        _ => sid.Translate(typeof(NTAccount)).Value,
    };

    private static string? IntegrityOf(IntPtr token)
    {
        const int integrityClass = 25;
        GetTokenInformation(token, integrityClass, IntPtr.Zero, 0, out int size);
        if (size <= 0) return null;
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(token, integrityClass, buffer, size, out _)) return null;
            var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer));
            return int.Parse(sid.Value[(sid.Value.LastIndexOf('-') + 1)..]) switch
            {
                >= 0x4000 => "System",
                >= 0x3000 => "High",
                >= 0x2000 => "Medium",
                _ => "Low",
            };
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll")] private static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
    [DllImport("advapi32.dll")]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int needed);
}
