using System.Collections.Concurrent;
using Malward.Engine.Util;

namespace Malward.ResidentShield.Rules;

public sealed class SecretsMonitor
{
    public const string Theft = "DataTheft";
    public const string Access = "SecretAccess";

    private const int LateEventsMs = 700;
    private const int ForgetMs = 180_000;

    private sealed class Reader
    {
        public readonly HashSet<string> Files = new(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<int> Hands = new();
        public long Since = Environment.TickCount64;
        public bool Judging;
        public int Told;
    }

    private readonly ProcessTracker _tracker;
    private readonly Func<int, int> _offenderOf;
    private readonly Action<BehaviorAlert, ProcessInfo> _alert;
    private readonly Action<int> _reanalyse;
    private readonly ConcurrentDictionary<(int Pid, long Started), Reader> _readers = new();

    public SecretsMonitor(ProcessTracker tracker, Func<int, int> offenderOf,
                          Action<BehaviorAlert, ProcessInfo> alert, Action<int> reanalyse)
        => (_tracker, _offenderOf, _alert, _reanalyse) = (tracker, offenderOf, alert, reanalyse);

    public void Opened(int pid, string path)
    {
        if (SecretStore.Owner(path) is not { } owner) return;
        if (Culprit(pid) is not { } program) return;
        string subject = ProgramIdentity.SubjectOf(program);
        if (SecretStore.BelongsTo(owner, program.ImagePath) || SystemGuard.IsOwnComponent(program.ImagePath)) return;
        if (Hips.HipsSelfGuard.IsOwnProcessTree(program.Pid)) return;

        if (_readers.Count > 1024) _readers.Clear();
        var reader = _readers.GetOrAdd((program.Pid, program.StartTime.UtcTicks), _ => new Reader());
        lock (reader)
        {
            if (Environment.TickCount64 - reader.Since > ForgetMs)
            {
                reader.Files.Clear();
                reader.Hands.Clear();
                (reader.Since, reader.Told) = (Environment.TickCount64, 0);
            }
            if (!reader.Files.Add(path)) return;
            reader.Hands.Add(pid);
            if (reader.Judging) return;
            reader.Judging = true;
        }

        bool roaming = !SystemGuard.IsProtectedPath(subject) || ProgramIdentity.IsScriptHost(program.ImagePath);
        var held = roaming ? Pause(program.Pid, pid) : [];
        _ = Task.Run(() => JudgeAsync(program, subject, reader, held, roaming));
    }

    private ProcessInfo? Culprit(int pid)
    {
        int offender = _offenderOf(pid);
        if (offender > 0) return _tracker.GetProcess(offender);
        return _tracker.GetProcess(pid) is { } process && ProgramIdentity.RunsInlineCommand(process) ? process : null;
    }

    private static List<int> Pause(params int[] pids)
    {
        var held = new List<int>();
        foreach (int pid in pids.Distinct())
        {
            string image = NativeProcess.GetImagePath(pid);
            if (image.Length == 0 || SystemGuard.IsCriticalProcess(pid, Path.GetFileName(image), image)) continue;
            NativeProcess.Suspend(pid);
            held.Add(pid);
        }
        return held;
    }

    private async Task JudgeAsync(ProcessInfo program, string subject, Reader reader, List<int> held, bool roaming)
    {
        try
        {
            await Task.Delay(LateEventsMs);
            string[] files;
            lock (reader) files = reader.Files.ToArray();
            if (files.Length <= reader.Told) return;
            reader.Told = files.Length;

            string sample = string.Join(", ", files.Take(3));
            Log.Alert("Secrets", $"PID {program.Pid} {program.Name} ({subject}) opened {files.Length} file(s) with saved "
                               + $"passwords, cookies or keys: {sample}");
            string text = Loc.F("Program odczytuje zapisane hasła i dane przeglądarki ({0}): {1}", files.Length, sample);

            if (!roaming)
            {
                _tracker.NoteSignal(program.Pid, new BehaviorSignal(Access, Access, BehaviorSeverity.Medium, text));
                _reanalyse(program.Pid);
                return;
            }
            _alert(new BehaviorAlert(program.Pid, program.Name, BehaviorSeverity.High, files.Length > 1 ? Theft : Access, text), program);
        }
        catch (Exception ex) { Log.Error("Secrets", ex.Message); }
        finally
        {
            foreach (int pid in held) NativeProcess.Resume(pid);
            lock (reader) reader.Judging = false;
        }
    }
}
