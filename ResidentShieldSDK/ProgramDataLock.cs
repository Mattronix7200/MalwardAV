using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Malward.ResidentShield;

internal static class ProgramDataLock
{
    public const string RootSddl =
        "O:SYG:SYD:P(D;;SDDTWDWO;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    public const string DirSddl =
        "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    public const string FileSddl =
        "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
    public const string InboxSddl =
        "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x100002;;;AU)(A;OIIO;0x1301bf;;;AU)";
    public const string SensitiveSddl =
        "O:SYG:SYD:P(D;;SDDTWDWO;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    public const string SensitiveChildDirSddl =
        "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    public const string SensitiveFileSddl =
        "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    public const string InboxName = "inbox";
    public const string SentinelName = "inbox.guard";
    public static readonly string[] SensitiveNames = { "backup", "quarantine", "ca", "shield" };

    private const string SidSystem = "S-1-5-18";
    private const string SidAdmins = "S-1-5-32-544";
    private const string SidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string SidAuthUsers = "S-1-5-11";

    private const int MaxDepth = 64;
    private const int MaxCheckedEntries = 50_000;

    public static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Malward");

    public static string Inbox => Path.Combine(Root, InboxName);

    public static string Sentinel => Path.Combine(Inbox, SentinelName);

    public sealed class Outcome
    {
        public int Locked;
        public int LinksRemoved;
        public int Skipped;
        public int Failed;
        public string? Error;
        public bool Ok => Error == null && Failed == 0;
        public override string ToString()
            => $"{Locked} entries locked, {LinksRemoved} links removed, {Skipped} skipped, {Failed} failed"
               + (Error != null ? $" ({Error})" : "");
    }

    private enum EntryKind { Directory, File, Removed, Skipped, Failed, Missing }

    private sealed record Policy(string DirSddl, string FileSddl, bool RemoveLinks, bool RemoveHardLinks);

    private static readonly Policy Shared = new(DirSddl, FileSddl, true, true);
    private static readonly Policy SensitiveChildren = new(SensitiveChildDirSddl, SensitiveFileSddl, true, false);

    public static bool IsSensitiveName(string name)
        => SensitiveNames.Any(s => string.Equals(s, name, StringComparison.OrdinalIgnoreCase));

    public static Outcome LockProgramData(Action<string> report)
    {
        var o = new Outcome();
        var root = Root;
        try
        {
            Directory.CreateDirectory(root);
            WithRestorePrivileges(() =>
            {
                var kind = LockEntry(root, RootSddl, RootSddl, Shared, o, report, removable: false);
                if (kind != EntryKind.Directory)
                {
                    o.Error = "the program data folder is a link or could not be locked";
                    return;
                }

                foreach (var entry in ListEntries(root, o, report))
                {
                    var name = Path.GetFileName(entry);
                    if (IsSensitiveName(name)) continue;
                    if (string.Equals(name, InboxName, StringComparison.OrdinalIgnoreCase))
                    {
                        LockInboxCore(o, report);
                        continue;
                    }
                    if (LockEntry(entry, DirSddl, FileSddl, Shared, o, report) == EntryKind.Directory)
                        LockChildren(entry, Shared, o, report, 1);
                }

                if (!Directory.Exists(Inbox)) LockInboxCore(o, report);
            });
        }
        catch (Exception ex) { o.Error = ex.Message; }
        return o;
    }

    public static Outcome LockSensitive(string dir, Action<string> report)
    {
        var o = new Outcome();
        try
        {
            WithRestorePrivileges(() =>
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    Directory.CreateDirectory(dir);
                    var kind = LockEntry(dir, SensitiveSddl, SensitiveFileSddl, SensitiveChildren, o, report);
                    if (kind == EntryKind.Directory)
                    {
                        LockChildren(dir, SensitiveChildren, o, report, 1);
                        return;
                    }
                    if (kind != EntryKind.Removed) break;
                }
                o.Error = $"{dir} is a link or could not be locked";
            });
        }
        catch (Exception ex) { o.Error = ex.Message; }
        return o;
    }

    public static Outcome LockInbox(Action<string> report)
    {
        var o = new Outcome();
        try { WithRestorePrivileges(() => LockInboxCore(o, report)); }
        catch (Exception ex) { o.Error = ex.Message; }
        return o;
    }

    private static void LockInboxCore(Outcome o, Action<string> report)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Directory.CreateDirectory(Inbox);
            var kind = LockEntry(Inbox, InboxSddl, FileSddl, Shared, o, report);
            if (kind == EntryKind.Directory)
            {
                EnsureSentinel(o, report);
                return;
            }
            if (kind != EntryKind.Removed) break;
        }
        o.Error ??= "the inbox folder is a link or could not be locked";
    }

    private static void EnsureSentinel(Outcome o, Action<string> report)
    {
        var path = Path.GetFullPath(Sentinel);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var h = CreateFileW(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_SHARE_ALL, IntPtr.Zero, OPEN_ALWAYS,
                                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            if (h.IsInvalid)
            {
                h.Dispose();
                o.Failed++;
                report($"Could not create the inbox sentinel {path} (error {err}).");
                return;
            }

            using (h)
            {
                bool created = err != ERROR_ALREADY_EXISTS;
                if (!GetFileInformationByHandle(h, out var info))
                {
                    o.Failed++;
                    report($"Could not inspect the inbox sentinel {path} (error {Marshal.GetLastWin32Error()}).");
                    return;
                }

                var final = FinalPathOf(h);
                if (final == null || !string.Equals(final, path, StringComparison.OrdinalIgnoreCase))
                {
                    if (created) DeleteByHandle(h);
                    o.Failed++;
                    report($"The inbox sentinel resolved outside the inbox ({final ?? "unknown"}) and was not kept.");
                    return;
                }

                bool isDir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                if (IsNameSurrogate(h, info) || (!isDir && info.NumberOfLinks > 1))
                {
                    if (DeleteByHandle(h))
                    {
                        o.LinksRemoved++;
                        report($"Removed a link that occupied the inbox sentinel name: {path}");
                        continue;
                    }
                    o.Failed++;
                    report($"A link occupies the inbox sentinel name and could not be removed: {path}");
                    return;
                }

                if (!SetSecurity(h, isDir ? DirSddl : FileSddl))
                {
                    o.Failed++;
                    report($"Could not set the permissions of the inbox sentinel {path} (error {Marshal.GetLastWin32Error()}).");
                    return;
                }
                o.Locked++;
                return;
            }
        }
    }

    private static string? FinalPathOf(SafeFileHandle h)
    {
        var buf = new char[1024];
        uint n = GetFinalPathNameByHandleW(h, buf, (uint)buf.Length, 0);
        if (n >= buf.Length)
        {
            buf = new char[n + 1];
            n = GetFinalPathNameByHandleW(h, buf, (uint)buf.Length, 0);
        }
        if (n == 0 || n >= buf.Length) return null;
        var s = new string(buf, 0, (int)n);
        if (s.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) s = @"\\" + s[8..];
        else if (s.StartsWith(@"\\?\", StringComparison.Ordinal)) s = s[4..];
        return s.TrimEnd('\\');
    }

    private static void LockChildren(string dir, Policy policy, Outcome o, Action<string> report, int depth)
    {
        if (depth > MaxDepth) { o.Skipped++; return; }
        foreach (var entry in ListEntries(dir, o, report))
        {
            if (LockEntry(entry, policy.DirSddl, policy.FileSddl, policy, o, report) == EntryKind.Directory)
                LockChildren(entry, policy, o, report, depth + 1);
        }
    }

    private static List<string> ListEntries(string dir, Outcome o, Action<string> report)
    {
        try { return Directory.EnumerateFileSystemEntries(dir).ToList(); }
        catch (Exception ex)
        {
            o.Failed++;
            report($"Could not list {dir}: {ex.Message}");
            return new List<string>();
        }
    }

    private static EntryKind LockEntry(string path, string dirSddl, string fileSddl, Policy policy,
                                       Outcome o, Action<string> report, bool removable = true)
    {
        var handle = OpenEntry(path, withDelete: removable);
        bool canDelete = removable && handle != null;
        if (handle == null) handle = OpenEntry(path, withDelete: false);
        if (handle == null)
        {
            int err = Marshal.GetLastWin32Error();
            if (err is 2 or 3) return EntryKind.Missing;
            o.Failed++;
            report($"Could not open {path} to lock it (error {err}).");
            return EntryKind.Failed;
        }

        using (handle)
        {
            if (!GetFileInformationByHandle(handle, out var info))
            {
                o.Failed++;
                report($"Could not inspect {path} (error {Marshal.GetLastWin32Error()}).");
                return EntryKind.Failed;
            }

            bool isDir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (IsNameSurrogate(handle, info))
                return RemoveOrSkip(handle, path, canDelete && policy.RemoveLinks, "a link", o, report);
            if (!isDir && info.NumberOfLinks > 1)
                return RemoveOrSkip(handle, path, canDelete && policy.RemoveHardLinks, "a hard-linked file", o, report);

            if (!SetSecurity(handle, isDir ? dirSddl : fileSddl))
            {
                o.Failed++;
                report($"Could not set the permissions of {path} (error {Marshal.GetLastWin32Error()}).");
                return EntryKind.Failed;
            }

            if (!GetFileInformationByHandle(handle, out var after) || IsNameSurrogate(handle, after))
                return RemoveOrSkip(handle, path, canDelete && policy.RemoveLinks, "a link", o, report);

            o.Locked++;
            return isDir ? EntryKind.Directory : EntryKind.File;
        }
    }

    private static EntryKind RemoveOrSkip(SafeFileHandle handle, string path, bool remove, string what,
                                          Outcome o, Action<string> report)
    {
        if (remove && DeleteByHandle(handle))
        {
            o.LinksRemoved++;
            report($"Removed {what} from the protected folder without following it: {path}");
            return EntryKind.Removed;
        }
        o.Skipped++;
        report($"Left {what} in place without following it: {path}");
        return EntryKind.Skipped;
    }

    public static bool IsLocked(out string reason, bool dataOnly = false)
    {
        var root = Root;
        reason = "";
        int budget = MaxCheckedEntries;
        if (!Directory.Exists(root)) { reason = "the folder does not exist"; return false; }
        if (!CheckEntry(root, requireProtected: true, ref reason)) return false;

        foreach (var entry in SafeList(root))
        {
            var name = Path.GetFileName(entry);
            if (IsSensitiveName(name)) continue;
            if (string.Equals(name, InboxName, StringComparison.OrdinalIgnoreCase))
            {
                if (!CheckInbox(ref reason)) return false;
                continue;
            }
            if (dataOnly && !string.Equals(name, "data", StringComparison.OrdinalIgnoreCase)) continue;
            if (!CheckTree(entry, ref reason, ref budget, 0)) return false;
        }
        return true;
    }

    public static bool IsInboxLocked(out string reason)
    {
        reason = "";
        return CheckInbox(ref reason);
    }

    private static bool CheckInbox(ref string reason)
    {
        if (!Directory.Exists(Inbox)) { reason = "the inbox folder is missing"; return false; }
        if (!CheckEntry(Inbox, requireProtected: true, ref reason, allowAuthUsersAddFile: true)) return false;
        if (!File.Exists(Sentinel) && !Directory.Exists(Sentinel))
        {
            reason = "the inbox sentinel is missing, so the empty inbox could be turned into a link";
            return false;
        }
        return CheckEntry(Sentinel, requireProtected: true, ref reason);
    }

    private static bool CheckTree(string path, ref string reason, ref int budget, int depth)
    {
        if (--budget < 0 || depth > MaxDepth) return true;
        if (!CheckEntry(path, requireProtected: false, ref reason)) return false;
        bool isDir;
        try { isDir = (File.GetAttributes(path) & FileAttributes.Directory) != 0; }
        catch { return true; }
        if (!isDir) return true;
        foreach (var child in SafeList(path))
            if (!CheckTree(child, ref reason, ref budget, depth + 1)) return false;
        return true;
    }

    private static IEnumerable<string> SafeList(string dir)
    {
        try { return Directory.EnumerateFileSystemEntries(dir).ToList(); }
        catch { return Array.Empty<string>(); }
    }

    private const FileSystemRights WriteMask =
        FileSystemRights.WriteData | FileSystemRights.AppendData
        | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes
        | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    private static bool IsTrusted(string sid)
        => sid is SidSystem or SidAdmins or SidTrustedInstaller;

    private static bool CheckEntry(string path, bool requireProtected, ref string reason,
                                   bool allowAuthUsersAddFile = false)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            bool isDir = (attrs & FileAttributes.Directory) != 0;
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                FileSystemInfo fi = isDir ? new DirectoryInfo(path) : new FileInfo(path);
                if (fi.LinkTarget != null) { reason = $"{path} is a link"; return false; }
            }

            FileSystemSecurity sec = isDir
                ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner)
                : new FileInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);

            var owner = sec.GetOwner(typeof(SecurityIdentifier))?.Value ?? "";
            if (!IsTrusted(owner)) { reason = $"{path} is owned by {owner}"; return false; }
            if (requireProtected && !sec.AreAccessRulesProtected) { reason = $"{path} inherits permissions"; return false; }

            foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                var sid = rule.IdentityReference.Value;
                if (IsTrusted(sid)) continue;
                var rights = rule.FileSystemRights & WriteMask;
                if (rights == 0) continue;
                if (allowAuthUsersAddFile && sid == SidAuthUsers
                    && ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                        || (rights & ~FileSystemRights.WriteData) == 0))
                    continue;
                reason = $"{path} grants write access to {sid}";
                return false;
            }
            return true;
        }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
        catch (Exception ex)
        {
            reason = $"{path}: {ex.Message}";
            return false;
        }
    }

    private const uint DELETE = 0x00010000;
    private const uint READ_CONTROL = 0x00020000;
    private const uint WRITE_DAC = 0x00040000;
    private const uint WRITE_OWNER = 0x00080000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint FILE_READ_ATTRIBUTES = 0x0080;
    private const uint FILE_SHARE_ALL = 0x7;
    private const uint OPEN_EXISTING = 3;
    private const uint OPEN_ALWAYS = 4;
    private const int ERROR_ALREADY_EXISTS = 183;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
    private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
    private const uint NameSurrogateBit = 0x20000000;
    private const int OWNER_SECURITY_INFORMATION = 0x1;
    private const int GROUP_SECURITY_INFORMATION = 0x2;
    private const int DACL_SECURITY_INFORMATION = 0x4;
    private const int PROTECTED_DACL_SECURITY_INFORMATION = unchecked((int)0x80000000);

    private static SafeFileHandle? OpenEntry(string path, bool withDelete)
    {
        uint access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        if (withDelete) access |= DELETE;
        var h = CreateFileW(path, access, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (!h.IsInvalid) return h;
        int err = Marshal.GetLastWin32Error();
        h.Dispose();
        Marshal.SetLastPInvokeError(err);
        return null;
    }

    private static bool IsNameSurrogate(SafeFileHandle h, BY_HANDLE_FILE_INFORMATION info)
    {
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return false;
        if (!GetFileInformationByHandleEx(h, 9, out var tag, 8)) return true;
        return (tag.ReparseTag & NameSurrogateBit) != 0;
    }

    private static bool DeleteByHandle(SafeFileHandle h)
    {
        var mem = Marshal.AllocHGlobal(4);
        try
        {
            Marshal.WriteInt32(mem, 1);
            return SetFileInformationByHandle(h, 4, mem, 1);
        }
        finally { Marshal.FreeHGlobal(mem); }
    }

    private static bool SetSecurity(SafeFileHandle h, string sddl)
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var sd, out _)) return false;
        try
        {
            return SetKernelObjectSecurity(h,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        }
        finally { LocalFree(sd); }
    }

    private static void WithRestorePrivileges(Action body)
    {
        if (!ImpersonateSelf(2)) { body(); return; }
        try
        {
            if (OpenThreadToken(GetCurrentThread(), 0x0020 | 0x0008, true, out var token))
            {
                try
                {
                    foreach (var name in new[] { "SeRestorePrivilege", "SeBackupPrivilege", "SeTakeOwnershipPrivilege" })
                    {
                        if (!LookupPrivilegeValueW(null, name, out var luid)) continue;
                        var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 0x2 };
                        AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                    }
                }
                finally { CloseHandle(token); }
            }
            body();
        }
        finally { RevertToSelf(); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES { public int PrivilegeCount; public LUID Luid; public int Attributes; }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ATTRIBUTE_TAG_INFO { public uint FileAttributes; public uint ReparseTag; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
                                                     uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, [Out] char[] buffer, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int infoClass,
                                                            out FILE_ATTRIBUTE_TAG_INFO info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, IntPtr info, uint size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string sddl, uint revision, out IntPtr sd, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(SafeFileHandle h, int info, IntPtr sd);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr mem);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateSelf(int level);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenThreadToken(IntPtr thread, int access, bool openAsSelf, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out LUID luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state,
                                                     int length, IntPtr previous, IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);
}
