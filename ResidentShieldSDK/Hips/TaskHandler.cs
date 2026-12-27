using System.Xml.Linq;
using Microsoft.Win32;

namespace Malward.ResidentShield.Hips;

public sealed class TaskHandler
{
    private const long MaxTaskFile = 512 * 1024;
    private static readonly string[] MicrosoftPublishers = { "_cw5n1h2txyewy", "_8wekyb3d8bbwe" };

    private readonly string[] _classes;
    private readonly string? _user;

    private TaskHandler(string[] classes, string? user) => (_classes, _user) = (classes, user);

    public static TaskHandler? Of(string taskFile)
    {
        try
        {
            if (new FileInfo(taskFile) is not { Exists: true, Length: < MaxTaskFile }) return null;
            var task = XDocument.Load(taskFile).Root;
            var actions = task?.Elements().FirstOrDefault(e => e.Name.LocalName == "Actions")?.Elements().ToArray() ?? [];
            if (actions.Any(a => a.Name.LocalName == "Exec")) return null;

            var classes = actions.Where(a => a.Name.LocalName == "ComHandler")
                                 .Select(a => a.Elements().FirstOrDefault(e => e.Name.LocalName == "ClassId")?.Value.Trim() ?? "").ToArray();
            string? user = task!.Descendants().FirstOrDefault(e => e.Name.LocalName == "UserId")?.Value.Trim();
            return new TaskHandler(classes, user is not null && user.StartsWith("S-1-", StringComparison.Ordinal) ? user : null);
        }
        catch { return null; }
    }

    public string? SuspectReason()
    {
        foreach (string id in _classes)
        {
            if (!Guid.TryParse(id, out _)) continue;
            string? personal = _user is null ? null : ServerOf(Registry.Users, $@"{_user}_Classes\CLSID\{id}");
            if (personal is not null)
            {
                if (HipsTrust.SuspectReason(personal) is { } reason) return reason;
                continue;
            }
            if (FromMicrosoftPackage(id)) continue;
            if (ServerOf(Registry.LocalMachine, $@"SOFTWARE\Classes\CLSID\{id}") is { } shared
                && HipsTrust.SuspectReason(shared) is { } why) return why;
        }
        return null;
    }

    private static bool FromMicrosoftPackage(string id)
    {
        using var index = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Classes\PackagedCom\ClassIndex\{id}");
        var packages = index?.GetSubKeyNames() ?? [];
        return packages.Length > 0
            && packages.All(p => MicrosoftPublishers.Any(m => p.EndsWith(m, StringComparison.OrdinalIgnoreCase)));
    }

    private static string? ServerOf(RegistryKey root, string path)
    {
        foreach (string kind in new[] { "InprocServer32", "LocalServer32" })
        {
            using var key = root.OpenSubKey($@"{path}\{kind}");
            if (key?.GetValue(null) is not string { Length: > 0 } command) continue;
            command = Environment.ExpandEnvironmentVariables(command).Trim();
            if (command.StartsWith('"')) command = command[1..].Split('"')[0];
            if (File.Exists(command)) return command;
            int end = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (end > 0) command = command[..(end + 4)];
            return command.Contains('\\') ? command
                 : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), command);
        }
        return null;
    }
}
