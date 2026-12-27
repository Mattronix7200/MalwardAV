using Microsoft.Win32;

namespace Malward.ResidentShield.Rules;

internal static class RegistryText
{
    private const string Machine = @"\REGISTRY\MACHINE\";
    private const string Users = @"\REGISTRY\USER\";

    public static string Target(string kernelKey, string? value)
    {
        string key = kernelKey;
        if (key.StartsWith(Machine, StringComparison.OrdinalIgnoreCase)) key = @"HKLM\" + key[Machine.Length..];
        else if (key.StartsWith(Users, StringComparison.OrdinalIgnoreCase)) key = @"HKU\" + key[Users.Length..];

        const string controlSet = @"\ControlSet00";
        int at = key.IndexOf(controlSet, StringComparison.OrdinalIgnoreCase);
        if (at >= 0 && at + controlSet.Length < key.Length)
            key = key[..at] + @"\CurrentControlSet" + key[(at + controlSet.Length + 1)..];
        return value is null ? key : key + "\\" + (value.Length == 0 ? "(Default)" : value);
    }

    public static string? Details(string kernelKey, string? value)
    {
        RegistryKey root;
        string path;
        if (kernelKey.StartsWith(Machine, StringComparison.OrdinalIgnoreCase))
            (root, path) = (Registry.LocalMachine, kernelKey[Machine.Length..]);
        else if (kernelKey.StartsWith(Users, StringComparison.OrdinalIgnoreCase))
            (root, path) = (Registry.Users, kernelKey[Users.Length..]);
        else
            return null;

        using var key = root.OpenSubKey(path);
        return key?.GetValue(value ?? "", null, RegistryValueOptions.DoNotExpandEnvironmentNames) switch
        {
            null => null,
            int number => $"DWORD (0x{number:x8})",
            long number => $"QWORD (0x{number >> 32:x8}-0x{number & 0xffffffff:x8})",
            byte[] => "Binary Data",
            string[] lines => string.Join(" ", lines),
            "" => "(Empty)",
            var other => other.ToString(),
        };
    }
}
