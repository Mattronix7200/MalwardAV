using System.IO;
using System.Text;
using Malward.Engine.Util;

namespace Malward.AppGUI.Services;

public static class InboxFile
{
    private const long MaxRequestBytes = 4 * 1024 * 1024;

    public static string? Take(string path, out string? problem)
    {
        problem = null;
        using var file = VerifiedFile.OpenForReadAndDelete(path, out var refusal);
        if (file == null)
        {
            if (refusal == FileRefusal.Missing) return null;
            problem = $"{path}: {VerifiedFile.Describe(refusal)}";
            Discard(path, refusal);
            return null;
        }

        string? text = null;
        if (file.Length > MaxRequestBytes)
            problem = $"{path}: the request is larger than {MaxRequestBytes / (1024 * 1024)} MB";
        else
        {
            using var stream = file.OpenRead();
            using var reader = new StreamReader(stream, new UTF8Encoding(false), true);
            text = reader.ReadToEnd();
        }

        if (!file.Delete())
            problem ??= $"{path}: the request was read but could not be removed";
        return text;
    }

    public static int CountLines(string path)
    {
        try
        {
            using var file = VerifiedFile.OpenForRead(path, out _);
            if (file == null || file.Length > MaxRequestBytes) return 0;
            using var stream = file.OpenRead();
            using var reader = new StreamReader(stream, new UTF8Encoding(false), true);
            int n = 0;
            while (reader.ReadLine() is { } line)
                if (!string.IsNullOrWhiteSpace(line)) n++;
            return n;
        }
        catch { return 0; }
    }

    private static void Discard(string path, FileRefusal refusal)
    {
        try
        {
            if (refusal is FileRefusal.Link or FileRefusal.HardLinked)
                VerifiedFile.RemoveEntry(path, out _);
            else if (refusal == FileRefusal.Redirected)
                Malward.ResidentShield.ProgramDataLock.LockInbox(_ => { });
        }
        catch { }
    }
}
