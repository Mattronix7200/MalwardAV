namespace Malward.ResidentShield;

public static class ProgramIdentity
{
    private static readonly string WindowsDir =
        Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    public static bool IsScriptHost(string? image)
        => !string.IsNullOrEmpty(image) && LolBin.IsInterpreter(Path.GetFileName(image));

    public static bool IsPartOfWindows(string? image)
        => !string.IsNullOrEmpty(image) && image.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase);

    public static string? ScriptOf(ProcessInfo? process)
    {
        if (process is null || string.IsNullOrEmpty(process.CommandLine) || !IsScriptHost(process.ImagePath)) return null;
        try
        {
            return LolBin.ExtractTargets(Path.GetFileName(process.ImagePath), process.CommandLine)
                         .FirstOrDefault(target => !SystemGuard.IsTrustedImage(target));
        }
        catch { return null; }
    }

    public static bool RunsInlineCommand(ProcessInfo process)
    {
        if (!IsScriptHost(process.ImagePath)) return false;
        string line = process.CommandLine.Trim();
        int end = line.StartsWith('"') ? line.IndexOf('"', 1) : line.IndexOf(' ');
        return end > 0 && line[(end + 1)..].Trim().Length > 0;
    }

    public static string SubjectOf(ProcessInfo process) => ScriptOf(process) ?? process.ImagePath;

    public static bool HasSignature(ProcessInfo process) => SystemGuard.HasValidSignature(SubjectOf(process));
}
