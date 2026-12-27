namespace Malward.BackupEngine;

internal static class WatchLease
{
    private const string Name = "Global\\MalwardBackupEngine-FileWatch";

    public static IDisposable? TryTake()
    {
        try
        {
            var handle = new EventWaitHandle(false, EventResetMode.ManualReset, Name, out bool first);
            if (first) return handle;
            handle.Dispose();
            return null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            return null;
        }
    }
}
