using Malward.Engine.Util;

namespace Malward.ResidentShield.Hips;

public static class HipsTrust
{
    public static volatile bool TrustSignedInUserArea;

    public static bool IsTrustedProgram(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            if (!File.Exists(path)) return false;
            if (Malward.Engine.Util.SystemFileCheck.HasValidTrustedSignature(path)) return true;
            return Malward.Engine.Util.SystemFileCheck.IsOwnedByTrustedInstaller(path);
        }
        catch { return false; }
    }

    public static bool InUserWritableArea(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var p = path.Replace('/', '\\');
        string[] marks = { @"\users\", @"\appdata\", @"\temp\", @"\programdata\", @"\public\", @"\downloads\" };
        return marks.Any(m => p.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly string[] ProgramFolders = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        }
        .Where(folder => folder.Length > 0).Select(folder => folder.TrimEnd('\\') + "\\").Distinct().ToArray();

    public static bool InProgramFiles(string path)
        => ProgramFolders.Any(folder => path.StartsWith(folder, StringComparison.OrdinalIgnoreCase));

    public static string? SuspectReason(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return Loc.T("nie odnaleziono programu wskazanego przez wpis");
        bool trusted = IsTrustedProgram(path);
        bool userLand = InUserWritableArea(path);
        if (trusted && !userLand) return null;

        if (trusted && TrustSignedInUserArea) return null;
        if (!trusted && userLand) return Loc.F("brak zaufanego podpisu, program w katalogu użytkownika: {0}", path);
        return userLand ? Loc.F("program w katalogu użytkownika: {0}", path) : Loc.F("brak zaufanego podpisu: {0}", path);
    }
}
