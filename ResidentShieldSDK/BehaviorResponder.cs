using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Malward.ResidentShield.Hips;

namespace Malward.ResidentShield;

public sealed class BehaviorResponder
{
    public enum Reaction { Record, Ask, Stop }

    private const long RecordEveryMs = 600_000;
    private const long AskEveryMs = 120_000;
    private static readonly TimeSpan AnswerTime = TimeSpan.FromMinutes(10);

    private readonly ShieldConfig _config;
    private readonly HipsConfig _hips;
    private readonly ProcessTracker _tracker;
    private readonly IBehaviorReaction _handler;
    private readonly BehaviorReport _report;
    private readonly Func<string, bool> _trusted;
    private readonly CancellationToken _stop;

    private readonly ConcurrentDictionary<(int Pid, long Started), byte> _busy = new();
    private readonly ConcurrentDictionary<(int Pid, long Started), byte> _allowed = new();
    private readonly ConcurrentDictionary<(int Pid, long Started, string Subject), byte> _vouched = new();
    private readonly ConcurrentDictionary<string, long> _told = new(StringComparer.OrdinalIgnoreCase);

    public BehaviorResponder(ShieldConfig config, HipsConfig hips, ProcessTracker tracker, IBehaviorReaction handler,
                             BehaviorReport report, Func<string, bool> trusted, CancellationToken stop)
    {
        (_config, _hips, _tracker, _handler) = (config, hips, tracker, handler);
        (_report, _trusted, _stop) = (report, trusted, stop);
    }

    private bool Strict => _hips.Tier is "high" or "paranoic";

    private static (int, long) KeyOf(ProcessInfo process) => (process.Pid, process.StartTime.UtcTicks);

    public static Reaction Choose(string level, HipsRules.Mode? ruleMode, bool severe, bool knownThreat)
    {
        if (severe) return Reaction.Stop;
        return level switch
        {
            "low" => knownThreat ? Reaction.Ask : Reaction.Record,
            "medium" => Reaction.Ask,
            _ => ruleMode switch
            {
                HipsRules.Mode.Log => Reaction.Record,
                HipsRules.Mode.Ask => Reaction.Ask,
                _ => Reaction.Stop,
            },
        };
    }

    public void Handle(BehaviorAlert alert, ProcessInfo process)
    {
        var program = alert.Origin ?? process;
        string subject = ProgramIdentity.SubjectOf(program);
        bool severe = BehaviorAnalyzer.IsSevere(alert.Category) && !alert.Command;

        if (_hips.IsAppExcepted(subject) || _hips.IsAppExcepted(program.ImagePath))
        {
            Log.Info("Behavior", $"User rule for this application, alert ignored: {alert.Category} "
                               + $"PID {program.Pid} ({subject})");
            return;
        }
        if ((_config.IsExcluded(subject) || _config.IsExcluded(program.ImagePath)) && !(severe && Strict))
        {
            Log.Info("Behavior", $"Excluded by the user, alert ignored: {alert.Category} PID {program.Pid} ({subject})");
            return;
        }
        if (_allowed.ContainsKey(KeyOf(program)) || _busy.ContainsKey(KeyOf(process))) return;

        var rule = _hips.ActiveRule(alert.Category, subject, out bool silenced);
        if (silenced)
        {
            Log.Debug("HIPS", $"Rule turned off or excepted by the user: {alert.Category} for PID {process.Pid}.");
            return;
        }

        Log.Alert("Behavior", $"[{alert.Severity}] {alert.Category} | PID {process.Pid} {process.Name}: {alert.Description}");

        string level = _hips.LevelNow;
        var expected = Choose(level, rule?.Mode, severe, BehaviorAnalyzer.IsConvincing(alert.Category));
        bool held = false;
        if (expected == Reaction.Stop || (expected == Reaction.Ask && BehaviorAnalyzer.IsConvincing(alert.Category)))
        {
            if (_busy.Count > 4096) _busy.Clear();
            if (!_busy.TryAdd(KeyOf(process), 0)) return;
            held = MayHold(alert, process, program, subject, severe) && _handler.Hold(process);
        }

        _ = Task.Run(() => CarryOutAsync(alert, process, program, subject, rule, level, severe, held));
    }

    private bool MayHold(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject, bool severe)
    {
        if (severe) return true;
        if (_hips.IsLearned(subject, alert.Category)) return false;
        return IgnoresTrust(alert)
            || _tracker.GetReputation(program.Pid, subject) is not (ProcRep.Whitelisted or ProcRep.SystemTrusted);
    }

    private static bool IgnoresTrust(BehaviorAlert alert)
        => alert.Category == "UnsignedModuleLoad" || (alert.Command && alert.Origin is null);

    private static bool IsVouchedFor(ProcessInfo program, string subject)
        => ProgramIdentity.HasSignature(program) || !HipsTrust.InUserWritableArea(subject);

    private bool IsTrusted(ProcessInfo program, string subject)
    {
        switch (_tracker.GetReputation(program.Pid, subject))
        {
            case ProcRep.Whitelisted or ProcRep.SystemTrusted: return true;
            case ProcRep.VpsBad: return false;
        }
        var key = (program.Pid, program.StartTime.UtcTicks, subject.ToLowerInvariant());
        if (_vouched.ContainsKey(key) && !File.Exists(subject)) return true;
        try
        {
            if (!_trusted(subject)) return false;
            if (_vouched.Count > 4096) _vouched.Clear();
            _vouched[key] = 0;
            return true;
        }
        catch { return false; }
    }

    private async Task CarryOutAsync(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject,
                                     (HipsRules.Rule Rule, HipsRules.Mode Mode)? rule, string level, bool severe, bool held)
    {
        bool stopped = false;
        List<int> frozen = held ? new List<int> { process.Pid } : new List<int>();
        try
        {
            bool overridesTrust = severe && alert.Category != Rules.SecretsMonitor.Theft && (Strict || !IsVouchedFor(program, subject));
            if (!IgnoresTrust(alert) && !overridesTrust && IsTrusted(program, subject))
            {
                if (First($"trusted|{subject}|{alert.Category}", RecordEveryMs))
                    Log.Info("Behavior", $"{alert.Category} for PID {process.Pid} ({process.Name}): trusted program "
                                       + $"{subject}, no reaction.");
                return;
            }

            bool threat = HipsConfig.IsKnownThreat(subject) || BehaviorAnalyzer.IsConvincing(alert.Category);
            if (!severe && level != "low" && !threat && _hips.IsLearned(subject, alert.Category))
            {
                if (First($"learned|{subject}|{alert.Category}", RecordEveryMs))
                    Log.Info("Behavior", $"Automatic rule (learned) for {subject}: {alert.Category} ignored.");
                return;
            }

            string ruleId = rule?.Rule.Id ?? "*", ruleName = rule?.Rule.Name ?? alert.Category;
            var reaction = Choose(level, rule?.Mode, severe, threat);
            switch (reaction)
            {
                case Reaction.Record:
                    if (level == "low") _hips.Learn(subject, alert.Category);
                    if (!First($"log|{subject}|{alert.Category}", RecordEveryMs)) return;
                    Log.Info("Behavior", $"{alert.Category} for PID {process.Pid} ({process.Name}) recorded, no reaction "
                                       + $"(level: {level}).");
                    _report(ruleId, ruleName, process.Name, subject, alert.Description, "log", null);
                    return;

                case Reaction.Ask when !threat:
                    if (!First($"ask|{subject}|{alert.Category}", AskEveryMs)) return;
                    Log.Alert("Behavior", $"{alert.Category} | PID {process.Pid} ({process.Name}), asking the user "
                                        + $"(level: {level})");
                    _report(ruleId, ruleName, process.Name, subject, alert.Description, "ask", FixFor(alert, program));
                    return;
            }

            var action = _config.BehaviorAction;
            bool wholeProgram = !alert.Command;
            if (action == BehaviorAction.Ask || reaction == Reaction.Ask)
            {
                frozen.AddRange(_handler.HoldFamily(process));
                if (!await _handler.AskToBlockAsync(alert, process, program, subject, AnswerTime, _stop))
                {
                    Allow(program, subject);
                    return;
                }
                action = BehaviorAction.KillRollbackQuarantine;
                wholeProgram = !IgnoresTrust(alert);
            }

            _report(ruleId, ruleName, process.Name, subject, alert.Description, "stop", null);
            stopped = wholeProgram
                ? await _handler.HandleBehaviorAsync(alert, program, action, _stop)
                : _handler.StopCommand(alert, process, program, subject);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log.Error("Shield", $"Alert handling error: {ex.Message}"); }
        finally
        {
            if (!stopped)
            {
                foreach (int pid in frozen) _handler.Release(pid);
                _busy.TryRemove(KeyOf(process), out _);
            }
        }
    }

    private void Allow(ProcessInfo program, string subject)
    {
        if (_allowed.Count > 4096) _allowed.Clear();
        _allowed[KeyOf(program)] = 0;
        bool lasting = Path.IsPathRooted(subject) && !ProgramIdentity.IsPartOfWindows(subject);
        if (lasting) _hips.AddException("*", subject);
        Log.Info("Behavior", $"Allowed by the user: {subject}" + (lasting ? ", exception added." : ", for this run only."));
    }

    private bool First(string what, long everyMs)
    {
        long now = Environment.TickCount64;
        if (_told.TryGetValue(what, out long last) && now - last < everyMs) return false;
        if (_told.Count > 4096) _told.Clear();
        _told[what] = now;
        return true;
    }

    private static JsonObject FixFor(BehaviorAlert alert, ProcessInfo program)
    {
        if (alert.Category == "AccountChange"
            && AccountUndo.CreatedUser(alert.CommandLine ?? program.CommandLine) is { } user
            && AccountUndo.JustCreated(user, out var rid))
            return new JsonObject { ["kind"] = "account", ["user"] = user, ["rid"] = rid };

        return new JsonObject
        {
            ["kind"] = "behavior",
            ["pid"] = program.Pid,
            ["path"] = program.ImagePath,
            ["started"] = program.StartTime.UtcTicks,
            ["category"] = alert.Category,
        };
    }

    public bool BlockOnRequest(JsonObject request)
    {
        try
        {
            int pid = request["pid"]?.GetValue<int>() ?? 0;
            string path = request["path"]?.GetValue<string>() ?? "";
            string category = request["category"]?.GetValue<string>() ?? "Behaviour";
            long started = request["started"]?.GetValue<long>() ?? 0;
            if (pid <= 4 || path.Length == 0 || started <= 0) return false;

            var seen = new DateTimeOffset(started, TimeSpan.Zero);
            var program = _tracker.GetProcess(pid) is { } known && known.StartTime == seen
                ? known
                : new ProcessInfo(pid, 0, Path.GetFileName(path), path, "", seen);
            var alert = new BehaviorAlert(pid, program.Name, BehaviorSeverity.High, category,
                                          "Blocked by the user from the question window");
            var action = _config.BehaviorAction is BehaviorAction.Ask or BehaviorAction.Kill
                ? BehaviorAction.KillRollback : _config.BehaviorAction;
            return _handler.HandleBehaviorAsync(alert, program, action, _stop).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Log.Warn("Behavior", $"Blocking on request failed: {ex.Message}");
            return false;
        }
    }
}
