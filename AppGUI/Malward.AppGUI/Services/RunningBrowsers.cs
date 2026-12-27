using System.Diagnostics;

namespace Malward.AppGUI.Services;

public static class RunningBrowsers
{
    private static readonly (string Process, string Name)[] Filtered =
    {
        ("chrome", "Google Chrome"), ("msedge", "Microsoft Edge"), ("brave", "Brave"),
        ("firefox", "Mozilla Firefox"), ("opera", "Opera"), ("vivaldi", "Vivaldi"),
    };

    public sealed record Browser(string Name, int Pid, DateTime Started);

    public static List<Browser> Open()
    {
        var found = new List<Browser>();
        foreach (var (process, name) in Filtered)
        {
            foreach (var instance in Process.GetProcessesByName(process))
            {
                using (instance)
                {
                    try
                    {
                        if (instance.MainWindowHandle != IntPtr.Zero && !found.Exists(b => b.Name == name))
                            found.Add(new Browser(name, instance.Id, instance.StartTime));
                    }
                    catch { }
                }
            }
        }
        return found;
    }

    public static bool StillRuns(Browser browser)
    {
        try
        {
            using var process = Process.GetProcessById(browser.Pid);
            return process.StartTime == browser.Started;
        }
        catch { return false; }
    }
}
