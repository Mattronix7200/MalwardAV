using System.Runtime.InteropServices;

namespace Malward.ResidentShield.Hips;

public static class AccountUndo
{
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserGetInfo(string? servername, string username, int level, out IntPtr bufptr);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo3
    {
        public IntPtr Name;
        public IntPtr Password;
        public uint PasswordAge;
        public uint Priv;
        public IntPtr HomeDir;
        public IntPtr Comment;
        public uint Flags;
        public IntPtr ScriptPath;
        public uint AuthFlags;
        public IntPtr FullName;
        public IntPtr UsrComment;
        public IntPtr Parms;
        public IntPtr Workstations;
        public uint LastLogon;
        public uint LastLogoff;
        public uint AcctExpires;
        public uint MaxStorage;
        public uint UnitsPerWeek;
        public IntPtr LogonHours;
        public uint BadPwCount;
        public uint NumLogons;
        public IntPtr LogonServer;
        public uint CountryCode;
        public uint CodePage;
        public uint UserId;
        public uint PrimaryGroupId;
        public IntPtr Profile;
        public IntPtr HomeDirDrive;
        public uint PasswordExpired;
    }

    public readonly record struct UserFacts(bool Exists, uint Rid, uint PasswordAgeSeconds, uint Logons, uint LastLogon);

    public static UserFacts Facts(string name)
    {
        try
        {
            int rc = NetUserGetInfo(null, name, 3, out var buffer);
            try
            {
                if (rc == 2221) return new UserFacts(false, 0, 0, 0, 0);
                if (rc != 0 || buffer == IntPtr.Zero) return new UserFacts(true, 0, uint.MaxValue, uint.MaxValue, uint.MaxValue);
                var info = Marshal.PtrToStructure<UserInfo3>(buffer);
                return new UserFacts(true, info.UserId, info.PasswordAge, info.NumLogons, info.LastLogon);
            }
            finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        }
        catch { return new UserFacts(true, 0, uint.MaxValue, uint.MaxValue, uint.MaxValue); }
    }

    public static bool LocalUserExists(string name) => Facts(name).Exists;

    public static bool NeverUsed(UserFacts f) => f.Exists && f.Rid >= 1000 && f.Logons == 0 && f.LastLogon == 0;

    public static bool JustCreated(string name, out uint rid)
    {
        var f = Facts(name);
        rid = f.Rid;
        if (!f.Exists) return true;
        return NeverUsed(f) && f.PasswordAgeSeconds <= 600;
    }

    public static string? CreatedUser(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var tokens = Tokenize(commandLine);
        int at = tokens.FindIndex(IsNetBinary);
        if (at < 0) return null;
        var rest = tokens.Skip(at + 1).ToList();
        if (!rest.Any(t => t.Equals("/add", StringComparison.OrdinalIgnoreCase))) return null;
        if (rest.Any(t => t.StartsWith("/do", StringComparison.OrdinalIgnoreCase))) return null;
        var plain = rest.Where(t => !t.StartsWith('/')).ToList();
        if (plain.Count < 2 || !plain[0].Equals("user", StringComparison.OrdinalIgnoreCase)) return null;
        var name = plain[1];
        return SafeName(name) ? name : null;
    }

    public static string DeleteArgs(string user) => "user \"" + user + "\" /delete";

    private static bool IsNetBinary(string token)
    {
        var name = Path.GetFileNameWithoutExtension(token.Trim('"'));
        return name.Equals("net", StringComparison.OrdinalIgnoreCase)
            || name.Equals("net1", StringComparison.OrdinalIgnoreCase);
    }

    private static bool SafeName(string name)
    {
        if (name.Length == 0 || name.Length > 104) return false;
        foreach (var c in name)
            if (char.IsControl(c) || "\"/\\[]:;|=+*?<>@,".IndexOf(c) >= 0) return false;
        return true;
    }

    private static List<string> Tokenize(string commandLine)
    {
        var list = new List<string>();
        var cur = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (var c in commandLine)
        {
            if (c == '"') { quoted = !quoted; continue; }
            if (char.IsWhiteSpace(c) && !quoted)
            {
                if (cur.Length > 0) { list.Add(cur.ToString()); cur.Clear(); }
                continue;
            }
            cur.Append(c);
        }
        if (cur.Length > 0) list.Add(cur.ToString());
        return list;
    }
}
