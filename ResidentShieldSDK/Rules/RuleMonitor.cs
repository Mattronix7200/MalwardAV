using System.Collections.Concurrent;

namespace Malward.ResidentShield.Rules;

public sealed class RuleMonitor : IDisposable
{
    private const int MaxQueued = 8192;
    private const int ImageWaitMs = 1500;
    private const int RetryMs = 100;
    private const int RepeatMs = 10_000;
    private const int LossReportMs = 60_000;

    private readonly record struct Work(string Kind, int Pid, string Target, string? Value, long Queued);

    private readonly RulePack? _pack;
    private readonly ShieldConfig _config;
    private readonly ProcessTracker _tracker;
    private readonly Func<int, int> _offenderOf;
    private readonly Action<int> _reanalyse;
    private readonly Action<BehaviorAlert, ProcessInfo>? _alert;
    private readonly Action<ProcessInfo>? _programStarted;
    private readonly BlockingCollection<Work> _queue = new(MaxQueued);
    private readonly HashSet<string> _reported = new();
    private readonly HashSet<string> _quietModules = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, (DateTimeOffset Started, bool Watched)> _scope = new();
    private readonly HashSet<(string Kind, int Pid, string Target, string? Value)> _recent = new();
    private long _recentSince;
    private readonly Thread _thread;
    private long _lost, _lossReported;

    public RuleMonitor(RulePack? pack, ShieldConfig config, ProcessTracker tracker, Func<int, int> offenderOf,
                       Action<int> reanalyse, Action<BehaviorAlert, ProcessInfo>? alert,
                       Action<ProcessInfo>? programStarted)
    {
        (_pack, _config, _tracker, _offenderOf) = (pack, config, tracker, offenderOf);
        (_reanalyse, _alert, _programStarted) = (reanalyse, alert, programStarted);
        _thread = new Thread(Run) { Name = "Rules", IsBackground = true, Priority = ThreadPriority.BelowNormal };
        _thread.Start();
    }

    public void ProcessStarted(int pid) => Post("process", pid, "", null);
    public void RegistrySet(int pid, string key, string? value) => Post("reg_set", pid, key, value ?? "");
    public void RegistryCreated(int pid, string key) => Post("reg_add", pid, key, null);
    public void RegistryDeleted(int pid, string key, string? value) => Post("reg_del", pid, key, value);
    public void FileCreated(int pid, string path) => Post("file", pid, path, null);
    public void FileDeleted(int pid, string path) => Post("file_del", pid, path, null);
    public void ModuleLoaded(int pid, string path) => Post("image", pid, path, null);

    private void Post(string kind, int pid, string target, string? value)
    {
        if (pid <= 4 || pid == Environment.ProcessId || _queue.IsAddingCompleted) return;
        if (!_config.BehaviorMonitorEnabled) return;
        if (kind != "process" && (_pack is null || !Interesting(kind, pid, target, value))) return;
        try
        {
            if (_queue.TryAdd(new Work(kind, pid, target, value, Environment.TickCount64))) return;
        }
        catch (InvalidOperationException) { return; }
        long lost = Interlocked.Increment(ref _lost), now = Environment.TickCount64, told = Interlocked.Read(ref _lossReported);
        if ((told == 0 || now - told > LossReportMs) && Interlocked.CompareExchange(ref _lossReported, now, told) == told)
            Log.Warn("Rules", $"Event queue is full, {lost} event(s) so far were not checked against the rules.");
    }

    private bool Interesting(string kind, int pid, string target, string? value)
    {
        if (_scope.TryGetValue(pid, out var scope) && !scope.Watched && _tracker.GetProcess(pid)?.StartTime == scope.Started) return false;
        long now = Environment.TickCount64;
        lock (_recent)
        {
            if (now - _recentSince > RepeatMs || _recent.Count >= MaxQueued)
            {
                _recent.Clear();
                _recentSince = now;
            }
            return _recent.Add((kind, pid, target, value));
        }
    }

    private void Run()
    {
        var waiting = new Queue<Work>();
        while (!_queue.IsCompleted)
        {
            try
            {
                if (_queue.TryTake(out var work, waiting.Count > 0 ? RetryMs : 1000) && !Handle(work)) waiting.Enqueue(work);
                for (int i = waiting.Count; i > 0; i--)
                    if (waiting.Dequeue() is var late && !Handle(late)) waiting.Enqueue(late);
            }
            catch (Exception ex) { Log.Debug("Rules", ex.Message); }
        }
    }

    private static bool Located(ProcessInfo? process) => process is null || process.ImagePath.Contains('\\');

    private bool Handle(Work work)
    {
        var process = _tracker.GetProcess(work.Pid);
        if (process is null) return true;
        var parent = _tracker.GetProcess(process.ParentPid);
        if ((!Located(process) || !Located(parent)) && Environment.TickCount64 - work.Queued < ImageWaitMs) return false;

        if (work.Kind == "process" || !_scope.TryGetValue(work.Pid, out var scope) || scope.Started != process.StartTime)
        {
            bool foreign = !SystemGuard.IsOwnComponent(process.ImagePath) && !Hips.HipsSelfGuard.IsOwnProcessTree(work.Pid)
                        && !_config.IsExcluded(process.ImagePath);
            if (_scope.Count > 8192) _scope.Clear();
            scope = _scope[work.Pid] = (process.StartTime, foreign && HasWatchedOwner(work.Pid));
            if (!foreign) return true;
            if (work.Kind == "process") _programStarted?.Invoke(process);
        }
        if (_pack is null || (work.Kind != "process" && !scope.Watched)) return true;

        string module = process.ImagePath + "|" + work.Target;
        if (work.Kind == "image" && _quietModules.Contains(module)) return true;

        bool matched = false;
        foreach (var rule in _pack.Matching(Describe(work, process, parent)))
        {
            matched = true;
            Report(rule, process, work);
        }
        if (work.Kind == "image" && !matched)
        {
            if (_quietModules.Count > 20_000) _quietModules.Clear();
            _quietModules.Add(module);
        }
        return true;
    }

    private bool HasWatchedOwner(int pid)
        => _offenderOf(pid) is > 0 and var offender && _tracker.GetProcess(offender) is { } owner
        && !SystemGuard.IsOwnComponent(owner.ImagePath) && !_config.IsExcluded(owner.ImagePath)
        && !_config.IsExcluded(ProgramIdentity.SubjectOf(owner)) && !ProgramIdentity.HasSignature(owner);

    private static RuleEvent Describe(Work work, ProcessInfo process, ProcessInfo? parent)
        => new(work.Kind, field => field switch
        {
            RuleField.Image => process.ImagePath,
            RuleField.CommandLine => process.CommandLine,
            RuleField.ParentImage => parent?.ImagePath,
            RuleField.ParentCommandLine => parent?.CommandLine,
            RuleField.TargetObject => RegistryText.Target(work.Target, work.Value),
            RuleField.TargetFilename => work.Target,
            RuleField.ImageLoaded => work.Target,
            RuleField.Details => RegistryText.Details(work.Target, work.Value),
            RuleField.Signed => SystemGuard.HasValidSignature(work.Target) ? "true" : "false",
            RuleField.SignatureStatus => SystemGuard.HasValidSignature(work.Target) ? "Valid" : "Unavailable",
            RuleField.EventType => work.Kind switch
            {
                "reg_set" => "SetValue",
                "reg_add" => "CreateKey",
                _ => work.Value is null ? "DeleteKey" : "DeleteValue",
            },
            _ => ProgramFacts.Read(field, process.Pid, process.ImagePath),
        });

    private void Report(SigmaRule rule, ProcessInfo process, Work work)
    {
        int offender = _offenderOf(process.Pid);
        var owner = offender > 0 ? _tracker.GetProcess(offender) : null;
        var origin = owner ?? process;
        if (_reported.Count > 20_000) _reported.Clear();
        if (!_reported.Add($"{rule.Id}|{origin.Pid}|{origin.StartTime.UtcTicks}")) return;

        string subject = work.Kind == "process" ? process.CommandLine : work.Target;
        if (subject.Length > 220) subject = subject[..220] + "…";
        Log.Info("Rules", $"[{(rule.Critical ? "critical" : "high")}] \"{rule.Title}\" | PID {process.Pid} ({process.Name})"
                        + (owner is null || owner.Pid == process.Pid ? "" : $" started by {owner.Name} (PID {owner.Pid})")
                        + $" | {subject} | Sigma {rule.Id}, author: {rule.Author}");

        string text = Malward.Engine.Util.Loc.F("Reguła Sigma: {0} (autor: {1})", rule.Title, rule.Author);
        if (owner is not null)
        {
            _tracker.NoteSignal(owner.Pid, new BehaviorSignal($"{work.Kind}|{process.Pid}|{work.Queued}", "RuleMatch",
                rule.Critical ? BehaviorSeverity.High : BehaviorSeverity.Medium, text));
            _reanalyse(owner.Pid);
        }
        else if (rule.Critical)
            _alert?.Invoke(new BehaviorAlert(process.Pid, process.Name, BehaviorSeverity.High, "RuleMatch", text, Command: true), process);
    }

    public void Dispose()
    {
        _queue.CompleteAdding();
        if (Thread.CurrentThread != _thread) _thread.Join(3000);
    }
}
