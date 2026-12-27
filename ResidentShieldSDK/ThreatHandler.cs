using Malward.Engine.Core;
using Malward.Engine.Util;

namespace Malward.ResidentShield;

public sealed class ThreatHandler : IBehaviorReaction
{
    private readonly ShieldConfig   _config;
    private readonly RollbackDb     _rollback;
    private readonly ProcessTracker _tracker;
    private readonly Notifier       _notify;
    private readonly NotifyBus      _bus = new();

    private static readonly string QuarantineDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Malward", "quarantine");

    private ProcessBombGuard? _bombGuard;

    private static readonly AsyncLocal<List<(string Stored, string Original)>?> _quarantineLog = new();

    private static readonly AsyncLocal<List<string>?> _pendingReboot = new();

    public void AttachBombGuard(ProcessBombGuard guard) => _bombGuard = guard;

    public ThreatHandler(ShieldConfig config, RollbackDb rollback,
        ProcessTracker tracker, Notifier notify)
    {
        _config   = config;
        _rollback = rollback;
        _tracker  = tracker;
        _notify   = notify;
    }

    public Func<string, bool>? TrustedProgram { get; set; }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _ignored
        = new(StringComparer.OrdinalIgnoreCase);

    private bool IsTrustedImage(string? image)
    {
        if (string.IsNullOrEmpty(image)) return false;
        try { return SystemGuard.HasValidSignature(image) || TrustedProgram?.Invoke(image) == true; }
        catch { return false; }
    }

    private bool IgnoredByUser(string path)
    {
        try { return _ignored.TryGetValue(path, out var version) && File.GetLastWriteTimeUtc(path) == version; }
        catch { return false; }
    }

    public async Task HandleAsync(ScanResult result, int? pid = null, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(result.ThreatName))
        {
            Log.Debug("Threat", $"Neutralisation skipped — no detection name ({result.Detail ?? "none"}): {result.FilePath}");
            return;
        }

        string threat = result.ThreatName;

        if (IsExcludedFile(result.FilePath))
        {
            Log.Info("Threat", $"Excluded by the user — no action and no alert: {result.FilePath}");
            return;
        }
        if (IgnoredByUser(result.FilePath))
        {
            Log.Debug("Threat", $"The user chose to ignore this file: {result.FilePath}");
            return;
        }

        int effectivePid = pid ?? 0;
        bool behavioral = false;
        if (effectivePid <= 0 && _config.ActiveProcessScan
            && !string.IsNullOrEmpty(result.FilePath))
        {
            foreach (var candidate in _tracker.FindProcessesTouchingFile(result.FilePath))
            {
                if (candidate <= 4 || candidate == Environment.ProcessId || IsCriticalPid(candidate)) continue;
                var img = NativeProcess.GetImagePath(candidate);

                if (SystemGuard.IsUntouchable(img) && !SystemGuard.IsInQuarantine(img)) continue;

                if (_config.IsExcluded(img) || IsTrustedImage(img)) continue;
                effectivePid = candidate;
                behavioral = true;
                break;
            }
        }

        if (behavioral)
        {
            var info = _tracker.GetProcess(effectivePid);
            string name = DetectionNames.ForBehaviour(threat);
            Log.Warn("Behavior", $"Process PID {effectivePid} ({info?.Name}) dropped/modified " +
                                 $"known malware: {result.FilePath} -> {name}");
            _notify.Threat("Suspicious process behaviour",
                info?.ImagePath ?? result.FilePath, name, AlertSeverity.High);

            await NeutralizeAsync(effectivePid, result.FilePath, name, ct, rollbackFiles: true,
                                  source: "Behaviour");
            return;
        }

        if (_config.BehaviorOnly) threat = DetectionNames.ForBehaviour(threat);

        _notify.Threat("Threat detected", result.FilePath, threat,
            result.Verdict == ScanVerdict.Threat ? AlertSeverity.High : AlertSeverity.Medium);
        await NeutralizeAsync(pid, result.FilePath, threat, ct, rollbackFiles: false,
                              source: result.Detail ?? "");
    }

    private bool IsExcludedFile(string? path) => _config.IsExcluded(path);

    public async Task<bool> HandleBehaviorAsync(BehaviorAlert alert, ProcessInfo proc, BehaviorAction action,
        CancellationToken ct = default)
    {
        string name = DetectionNames.ForBehaviour(ThreatId(proc), alert.Category);
        _notify.Threat("Behavioural threat", proc.ImagePath, name, AlertSeverity.High);
        Log.Info("Behavior", $"{name}: action is {action}");

        bool done = await NeutralizeAsync(proc.Pid, proc.ImagePath, name, ct,
                              rollbackFiles: action != BehaviorAction.Kill,
                              source: "Behaviour",
                              quarantineSource: action == BehaviorAction.KillRollbackQuarantine,
                              seenAt: proc.StartTime, behaviour: true);

        TrySubmitBehavioral(proc.ImagePath, name);
        return done;
    }

    public bool Hold(ProcessInfo process)
    {
        if (process.Pid <= 4 || process.Pid == Environment.ProcessId || IsCriticalPid(process.Pid)) return false;
        if (_tracker.IsGone(process.Pid, process.StartTime)) return false;
        NativeProcess.Suspend(process.Pid);
        return true;
    }

    public void Release(int pid) => NativeProcess.Resume(pid);

    public List<int> HoldFamily(ProcessInfo process)
    {
        var family = LiveFamily(process.Pid, process.StartTime);
        foreach (int pid in family) NativeProcess.Suspend(pid);
        return family;
    }

    private List<int> LiveFamily(int pid, DateTimeOffset seenAt)
    {
        var family = Descendants(pid).ToHashSet();
        if (!_tracker.IsGone(pid, seenAt)) family.Add(pid);
        family.RemoveWhere(p => p <= 4 || p == Environment.ProcessId || IsCriticalPid(p));
        return family.ToList();
    }

    private static bool IsOwnProcess(string? image)
        => SystemGuard.IsOwnComponent(image) && !SystemGuard.IsInQuarantine(image);

    private static List<int> Descendants(int pid)
    {
        var all = NativeProcess.GetDescendantsLeafFirst(pid);
        var spared = new HashSet<int>();
        foreach (int child in all.Where(p => IsOwnProcess(NativeProcess.GetImagePath(p))))
        {
            spared.Add(child);
            spared.UnionWith(NativeProcess.GetDescendantsLeafFirst(child));
        }
        all.RemoveAll(spared.Contains);
        return all;
    }

    private HashSet<int> Family(int pid)
    {
        var family = new HashSet<int>(_tracker.GetProcessTree(pid));
        foreach (int child in family.Where(p => IsOwnProcess(_tracker.GetProcess(p)?.ImagePath)).ToList())
        {
            family.Remove(child);
            family.ExceptWith(_tracker.GetProcessTree(child));
        }
        family.UnionWith(Descendants(pid));
        family.Add(pid);
        return family;
    }

    public async Task<bool> AskToBlockAsync(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject,
        TimeSpan answerTime, CancellationToken ct)
    {
        string name = DetectionNames.ForBehaviour(ThreatId(program), alert.Category);
        Log.Alert("Behavior", $"{name}: the program is paused and the user is asked what to do (PID {process.Pid}, {subject})");
        var answer = await Task.Run(() => _bus.AskDecision(subject, name, ct, (int)answerTime.TotalSeconds,
            process: process.ImagePath, source: "Behaviour", behaviour: true, canAllow: true), ct);
        Log.Info("Behavior", $"{name}: {(answer == NotifyBus.Decision.NoAnswer ? "no answer, blocking" : $"answer is {answer}")}");
        return answer != NotifyBus.Decision.Allow;
    }

    public bool StopCommand(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject)
    {
        string name = DetectionNames.ForBehaviour(ThreatId(program), alert.Category);
        var family = LiveFamily(process.Pid, process.StartTime);
        foreach (int pid in family) NativeProcess.Suspend(pid);
        int stopped = family.Count(KillWithRetry);
        _notify.Action(stopped > 0 ? "Command stopped" : "Command had already finished", process.ImagePath,
                       $"{name} | started by {subject}");
        _bus.NotifyAuto(subject, name, stopped > 0 ? "stopped" : "finished", process: process.ImagePath,
                        source: "Behaviour", behaviour: true);
        return true;
    }

    private void TrySubmitBehavioral(string? filePath, string threat)
    {
        try
        {
            if (!_config.CloudEnabled) return;
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return;
            if (SystemGuard.IsUntouchableForRepair(filePath)) return;

            var path = filePath;
            _ = Task.Run(() =>
            {
                try
                {
                    using var sink = new StringWriter();
                    Malward.Engine.EngineHost.RunSubmitDetection(
                        new[] { "submit-detection", path!, "--name", threat }, sink);
                }
                catch (Exception ex) { Log.Debug("Submit", ex.Message); }
            });
        }
        catch {  }
    }

    private string ThreatId(ProcessInfo proc)
    {
        var artefact = ScriptBehindProcess(proc.Pid, proc.ImagePath) ?? proc.ImagePath;
        return SystemGuard.IsUntouchable(artefact) && !string.IsNullOrWhiteSpace(proc.CommandLine)
            ? DetectionNames.ForText(proc.CommandLine)
            : DetectionNames.ForFile(artefact);
    }

    private async Task<bool> NeutralizeAsync(int? pid, string filePath, string threat,
        CancellationToken ct, bool rollbackFiles = false, string source = "",
        bool quarantineSource = true, DateTimeOffset? seenAt = null, bool behaviour = false)
    {
        bool inQuar = SystemGuard.IsInQuarantine(filePath);
        bool fileUntouchable = SystemGuard.IsUntouchableForRepair(filePath) && !inQuar;

        int targetPid = pid ?? FindPidByImage(filePath);
        if (targetPid > 0 && IsCriticalPid(targetPid)) targetPid = 0;
        if (targetPid > 0 && seenAt is { } seen && _tracker.WasReplaced(targetPid, seen)) targetPid = 0;

        string offenderImg = (pid.HasValue && pid.Value > 4 && !IsCriticalPid(pid.Value))
            ? NativeProcess.GetImagePath(pid.Value) : "";
        if (string.IsNullOrEmpty(offenderImg))
        {
            try
            {
                foreach (var cand in _tracker.FindProcessesTouchingFile(filePath))
                {
                    if (cand <= 4 || cand == Environment.ProcessId) continue;
                    var img = NativeProcess.GetImagePath(cand);
                    if (!string.IsNullOrEmpty(img)
                        && !string.Equals(img, filePath, StringComparison.OrdinalIgnoreCase))
                    { offenderImg = img; break; }
                }
            }
            catch { }
        }
        if (string.IsNullOrEmpty(offenderImg) && targetPid > 0)
        {
            try
            {
                foreach (var anc in NativeProcess.GetAncestors(targetPid))
                {
                    if (anc <= 4) continue;
                    var img = NativeProcess.GetImagePath(anc);
                    if (!string.IsNullOrEmpty(img)) { offenderImg = img; break; }
                }
            }
            catch { }
        }
        if (string.IsNullOrEmpty(offenderImg))
            offenderImg = targetPid > 0 ? NativeProcess.GetImagePath(targetPid) : "";

        if (fileUntouchable && targetPid <= 0)
        {
            Log.Warn("Threat", $"Skipped (system/own file — possible false positive): {filePath}");
            return false;
        }

        var malwarePaths = CollectMalwarePaths(filePath, targetPid);

        var killSet = BuildKillSet(targetPid, malwarePaths, filePath, seenAt ?? DateTimeOffset.UtcNow);

        foreach (var p in killSet) NativeProcess.Suspend(p);

        bool delete = !behaviour && _config.RepairMode == RepairMode.Delete;
        if (!behaviour && _config.RepairMode == RepairMode.Ask)
        {
            NotifyBus.Decision answer;
            try
            {
                answer = await Task.Run(() => _bus.AskDecision(filePath, threat, ct, process: offenderImg,
                                                               source: source, behaviour: _config.BehaviorOnly), ct);
            }
            catch (OperationCanceledException)
            {
                foreach (var p in killSet) NativeProcess.Resume(p);
                throw;
            }
            if (answer == NotifyBus.Decision.Ignore)
            {
                foreach (var p in killSet) NativeProcess.Resume(p);
                try { _ignored[filePath] = File.GetLastWriteTimeUtc(filePath); } catch { }
                Log.Info("Threat", $"The user chose to ignore {threat}: {filePath}");
                return false;
            }
            delete = answer == NotifyBus.Decision.Delete;
        }

        if (behaviour)
            foreach (string path in malwarePaths.Append(filePath)) _bombGuard?.NoteStopped(path);

        int killed = 0;
        foreach (var p in killSet) if (KillWithRetry(p)) killed++;

        int persist = 0;
        if (malwarePaths.Count > 0 && (!behaviour || rollbackFiles))
        {
            bool deep = TreeTouchedPersistence(targetPid, killSet);
            var cleaner = new PersistenceCleaner(malwarePaths);
            persist = cleaner.CleanAll(deep);

            if (targetPid > 0)
                persist += cleaner.CleanAttributedRegistry(CollectTreeRegistryChanges(targetPid));
        }

        await Task.Delay(150, ct);

        var quarantined = new List<(string Stored, string Original)>();
        _quarantineLog.Value = quarantined;
        var pending = new List<string>();
        _pendingReboot.Value = pending;
        int handled = 0;

        var unresolved = new List<string>();
        if (!quarantineSource && malwarePaths.Count > 0)
            Log.Info("Threat", $"{threat}: the behavioural setting keeps the source file in place "
                               + $"({malwarePaths.Count} path(s)) — only the processes were stopped.");
        else
            foreach (var mp in malwarePaths)
            {
                if (delete ? DeleteFile(mp) : QuarantineFile(mp, threat)) handled++;
                else if (File.Exists(mp)) unresolved.Add(mp);
            }

        int rolledBack = 0;
        RollbackResult? backupResult = null;
        var restoredPaths = new List<string>();
        if (rollbackFiles && targetPid > 0)
        {
            if (behaviour) await Task.Delay(LateEvents, ct);
            rolledBack = RollbackProcessFileChanges(targetPid, threat, delete);

            if (_config.AutoRestoreRansomware)
                backupResult = await RestoreFromBackupEngineAsync(targetPid, ct, restoredPaths);
        }
        int restoredFromBackup = backupResult?.Restored ?? 0;

        _rollback.AuditNeutralize(targetPid, filePath, killed, handled + rolledBack, persist);

        if (unresolved.Count > 0)
        {
            string list = string.Join(", ", unresolved.Select(Path.GetFileName).Take(5));
            _notify.Threat($"Failed to resolve {unresolved.Count} detected threat(s)",
                           unresolved[0], threat, AlertSeverity.High);
            Log.Error("Threat", $"Failed to resolve {unresolved.Count} detected threat(s): {list}");
        }

        try
        {
            _bombGuard?.MarkThreat(targetPid, filePath, threat);
            foreach (string path in malwarePaths.Append(filePath)) _bombGuard?.NoteStopped(path);
        }
        catch (Exception ex) { Log.Debug("Threat", ex.Message); }

        string outcome = Outcome(delete, handled, pending.Count, unresolved.Count, killed, killSet.Count, behaviour);

        string actionWord = delete ? "Threat deleted" : "Neutralised";
        string rb = rolledBack > 0 ? $", changes reverted: {rolledBack}" : "";

        string pend = pending.Count > 0 ? $", awaiting restart: {pending.Count}" : "";
        _notify.Action(actionWord, filePath,
            $"{threat} — processes: {killed}, files: {handled - pending.Count}, " +
            $"persistence: {persist}{rb}{pend}");

        if (rollbackFiles)
        {
            var title = restoredFromBackup > 0
                ? "Zatrzymano atak ransomware — przywrócono pliki"
                : "Zatrzymano atak behawioralny";
            var body = $"Wykryto i zatrzymano zagrożenie ({threat}) — {Path.GetFileName(filePath)} (PID {targetPid}). " +
                       $"Zakończono procesów: {killed}; pliki (usunięte/kwarantanna): {handled + rolledBack - pending.Count}; " +
                       (pending.Count > 0
                          ? $"do usunięcia po ponownym uruchomieniu: {pending.Count}; "
                          : "") +
                       $"mechanizmy trwałości usunięte: {persist}; " +
                       (restoredFromBackup > 0
                          ? $"przywrócono z kopii: {restoredFromBackup}."
                          : "brak plików do przywrócenia z kopii (lub kopia niedostępna).");
            _notify.Info(
                restoredFromBackup > 0
                    ? "Ransomware attack stopped — files restored"
                    : "Behavioural attack stopped",
                $"Threat detected and stopped ({threat}) — {Path.GetFileName(filePath)} (PID {targetPid}). " +
                $"Processes terminated: {killed}; files (deleted/quarantined): {handled + rolledBack - pending.Count}; " +
                (pending.Count > 0 ? $"awaiting restart: {pending.Count}; " : "") +
                $"persistence mechanisms removed: {persist}; " +
                (restoredFromBackup > 0
                    ? $"restored from backup: {restoredFromBackup}."
                    : "no files to restore from backup (or backup unavailable)."));
            _bus.NotifyRestored(title, body, restoredFromBackup,
                                fromBkf: backupResult?.FromBkf ?? 0,
                                fromVss: backupResult?.FromVss ?? 0,
                                pid: targetPid, threat: threat, paths: restoredPaths,
                                filePath: filePath, quarantined: quarantined, outcome: outcome,
                                process: offenderImg, changesReverted: rolledBack);
        }
        _quarantineLog.Value = null;
        _pendingReboot.Value = null;

        if (!rollbackFiles && (behaviour || _config.RepairMode != RepairMode.Ask))
            _bus.NotifyAuto(filePath, threat, outcome, process: offenderImg, source: source,
                            behaviour: behaviour || _config.BehaviorOnly);
        return true;
    }

    private static string Outcome(bool delete, int handled, int pendingRestart, int unresolved, int killed, int running,
                                  bool behaviour)
    {
        string removal = delete ? "delete" : "quarantine";
        if (handled > 0) return pendingRestart >= handled ? removal + "-reboot" : removal;
        if (unresolved > 0 || killed < running) return "failed";
        if (killed > 0) return "stopped";
        return behaviour ? "finished" : "failed";
    }

    private List<int> BuildKillSet(int targetPid, List<string> malwarePaths, string filePath, DateTimeOffset seenAt)
    {
        var kill = new HashSet<int>();

        if (targetPid > 0)
        {
            if (!_tracker.IsGone(targetPid, seenAt)) kill.Add(targetPid);
            kill.UnionWith(Descendants(targetPid));

            foreach (var anc in NativeProcess.GetAncestors(targetPid))
            {
                var img = NativeProcess.GetImagePath(anc);
                if (IsCriticalPid(anc)) break;
                if (SystemGuard.IsUntouchable(img) && !SystemGuard.IsInQuarantine(img)) break;
                if (IsExcludedFile(img) || IsTrustedImage(img)) break;
                kill.Add(anc);
            }
        }

        var imgPaths = new List<string>(malwarePaths);
        if (!string.IsNullOrEmpty(filePath) && !SystemGuard.IsUntouchableForRepair(filePath)
            && !imgPaths.Contains(filePath, StringComparer.OrdinalIgnoreCase))
            imgPaths.Add(filePath);
        foreach (var p in NativeProcess.FindPidsByImagePaths(imgPaths)) kill.Add(p);

        foreach (var p in NativeProcess.FindPidsUnderDirectory(SystemGuard.QuarantineDir)) kill.Add(p);

        kill.RemoveWhere(p => p == Environment.ProcessId || IsCriticalPid(p));
        return kill.ToList();
    }

    private List<string> CollectMalwarePaths(string filePath, int targetPid)
    {
        var paths = new List<string>();
        if (!string.IsNullOrEmpty(filePath) && !SystemGuard.IsUntouchableForRepair(filePath))
            paths.Add(filePath);

        var script = ScriptBehindProcess(targetPid, filePath);
        if (script != null && !paths.Contains(script, StringComparer.OrdinalIgnoreCase))
        {
            Log.Info("Threat", $"Behavioural alert on {Path.GetFileName(filePath)} — "
                               + $"the artefact is its argument: {script}");
            paths.Add(script);
        }

        return paths;
    }

    private string? ScriptBehindProcess(int pid, string imagePath)
    {
        if (pid <= 4) return null;

        try
        {
            string cmd = _tracker.GetProcess(pid)?.CommandLine ?? "";
            if (string.IsNullOrWhiteSpace(cmd)) return null;

            var target = ShieldService.ScriptTargetFromCommandLine(cmd);
            if (string.IsNullOrEmpty(target)) return null;
            if (string.Equals(target, imagePath, StringComparison.OrdinalIgnoreCase)) return null;
            if (SystemGuard.IsUntouchable(target) || SystemGuard.IsOwnComponent(target)) return null;
            if (SystemGuard.IsInQuarantine(target) || IsExcludedFile(target)) return null;
            return File.Exists(target) ? target : null;
        }
        catch { return null; }
    }

    private static bool AppearedDuringAttack(string path, DateTime cutoffUtc)
    {
        try
        {
            if (File.GetCreationTimeUtc(path) >= cutoffUtc) return true;
            Log.Debug("Rollback", $"{path} existed before the attack started — left in place.");
            return false;
        }
        catch { return false; }
    }

    private static readonly TimeSpan BeforeAttack = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan LateEvents = TimeSpan.FromMilliseconds(1500);

    private int RollbackProcessFileChanges(int targetPid, string threat, bool delete)
    {
        var pids = Family(targetPid);

        var created = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var touchedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset attackStart = DateTimeOffset.UtcNow;

        foreach (var p in pids)
        {
            var started = (_tracker.GetProcess(p)?.StartTime.UtcDateTime ?? DateTime.MinValue.AddDays(1)) - BehaviorAnalyzer.ClockSlack;
            foreach (var ch in _tracker.GetChanges(p))
            {
                if (string.IsNullOrEmpty(ch.Location)) continue;
                if (ch.Kind == ChangeKind.FileCreate && !pids.All(member => _tracker.ChangedByAnother(member, ch.Location))
                    && (!created.TryGetValue(ch.Location, out var earlier) || started < earlier))
                    created[ch.Location] = started;
                if (ch.Kind == ChangeKind.FileCreate || ch.Kind == ChangeKind.FileModify
                    || ch.Kind == ChangeKind.FileDelete)
                {
                    var d = Path.GetDirectoryName(ch.Location);
                    if (!string.IsNullOrEmpty(d)) touchedDirs.Add(d);
                    if (ch.Timestamp < attackStart) attackStart = ch.Timestamp;
                }
            }
        }

        var noteCutoff = (attackStart - BeforeAttack).UtcDateTime;

        int n = 0;
        foreach (var (path, started) in created)
        {
            if (SystemGuard.IsUntouchable(path) || SystemGuard.IsInQuarantine(path)) continue;
            if (IsExcludedFile(path)) continue;
            if (!File.Exists(path)) continue;
            if (!AppearedDuringAttack(path, started > noteCutoff ? started : noteCutoff)) continue;
            if (delete ? DeleteFile(path) : QuarantineFile(path, threat)) n++;
        }
        foreach (var dir in touchedDirs)
        {
            if (SystemGuard.IsUntouchable(dir)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(dir); } catch { continue; }
            foreach (var f in files)
            {
                var fn = Path.GetFileName(f).ToLowerInvariant();
                if (!BehaviorAnalyzer.IsRansomNoteName(fn)) continue;
                if (SystemGuard.IsUntouchable(f) || SystemGuard.IsInQuarantine(f)) continue;
                try { if (File.GetLastWriteTimeUtc(f) < noteCutoff) continue; } catch { continue; }
                if (delete ? DeleteFile(f) : QuarantineFile(f, threat)) n++;
            }
        }

        if (n > 0)
            Log.Info("Rollback", $"Reverted {n} file(s)/note(s) created by PID {targetPid} ({threat})");
        return n;
    }

    private IEnumerable<ProcessChange> CollectTreeRegistryChanges(int targetPid)
    {
        var pids = Family(targetPid);
        var list = new List<ProcessChange>();
        foreach (var p in pids)
            foreach (var ch in _tracker.GetChanges(p))
                if (ch.Kind is ChangeKind.RegSet or ChangeKind.RegCreate or ChangeKind.RegAutostart)
                    list.Add(ch);
        return list;
    }

    private async Task<RollbackResult?> RestoreFromBackupEngineAsync(int targetPid, CancellationToken ct,
        List<string> restoredPathsOut)
    {
        var pids = Family(targetPid);

        var modified = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var intact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset earliestChange = DateTimeOffset.UtcNow;
        foreach (var p in pids)
        {
            foreach (var ch in _tracker.GetChanges(p))
            {
                if (ch.Kind != ChangeKind.FileModify && ch.Kind != ChangeKind.FileDelete) continue;
                if (string.IsNullOrEmpty(ch.Location)) continue;
                if (SystemGuard.IsUntouchable(ch.Location)) continue;
                if (ch.Timestamp < earliestChange) earliestChange = ch.Timestamp;
                if (modified.Contains(ch.Location) || intact.Contains(ch.Location)) continue;
                bool kept = pids.All(member => _tracker.ChangedByAnother(member, ch.Location))
                            || EncryptedDocument.IsReadable(ch.Location, _config.RansomwareDetect.EntropyThreshold);
                (kept ? intact : modified).Add(ch.Location);
            }
        }
        if (intact.Count > 0)
            Log.Info("Backup", $"{intact.Count} document(s) touched by PID {targetPid} are not damaged, their current version stays.");

        if (modified.Count == 0)
        {
            Log.Debug("Backup", $"PID {targetPid}: no files modified in place — skipping BackupEngine");
            return null;
        }

        var bk = FindBkmonitor();
        if (bk == null)
        {
            Log.Warn("Backup", $"bkmonitor.exe not found — {modified.Count} file(s) modified " +
                               $"by PID {targetPid} will remain encrypted");
            return null;
        }

        try
        {
            var since = earliestChange - BeforeAttack;
            var result = await RunBkmonitorRollbackAsync(bk, modified, since.ToUnixTimeSeconds(), ct);
            if (result == null)
            {
                Log.Warn("Backup", $"bkmonitor rollback failed — PID {targetPid}");
                return null;
            }
            Log.Info("Backup",
                $"bkmonitor rollback PID {targetPid}: restored={result.Restored} " +
                $"(from_bkf={result.FromBkf} + from_vss={result.FromVss}), failed={result.Failed}");
            if (result.Restored > 0) restoredPathsOut.AddRange(modified);
            return result;
        }
        catch (Exception ex)
        {
            Log.Warn("Backup", $"bkmonitor rollback threw: {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    private string? FindBkmonitor()
    {
        var cands = new List<string?>();
        var mp = _config.MalscanPath;
        if (!string.IsNullOrEmpty(mp))
        {
            var d = Path.GetDirectoryName(mp);
            if (!string.IsNullOrEmpty(d)) cands.Add(Path.Combine(d, "bkmonitor.exe"));
        }
        cands.Add(Path.Combine(AppContext.BaseDirectory, "bkmonitor.exe"));
        try
        {
            var main = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
            var d = string.IsNullOrEmpty(main) ? null : Path.GetDirectoryName(main);
            if (!string.IsNullOrEmpty(d)) cands.Add(Path.Combine(d, "bkmonitor.exe"));
        }
        catch { }
        foreach (var c in cands)
            if (!string.IsNullOrEmpty(c) && File.Exists(c)) return c;
        return null;
    }

    private async Task<RollbackResult?> RunBkmonitorRollbackAsync(string bkExe, IEnumerable<string> paths,
        long sinceUnix, CancellationToken ct)
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"malward-rollback-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllLinesAsync(tmp, paths, ct);
            var psi = new System.Diagnostics.ProcessStartInfo(bkExe)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding  = System.Text.Encoding.UTF8,
            };
            psi.ArgumentList.Add("rollback");
            psi.ArgumentList.Add("--since");      psi.ArgumentList.Add(sinceUnix.ToString());
            psi.ArgumentList.Add("--paths-file"); psi.ArgumentList.Add(tmp);
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc == null) return null;
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            var stderrTask = proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);
            string stdout = await stdoutTask;
            _ = await stderrTask;
            using var doc = System.Text.Json.JsonDocument.Parse(stdout);
            var root = doc.RootElement;
            if (!root.TryGetProperty("ok", out var okEl) || !okEl.GetBoolean()) return null;
            if (!root.TryGetProperty("result", out var res)) return null;
            return new RollbackResult
            {
                Restored = res.TryGetProperty("restored", out var r) ? r.GetInt32() : 0,
                Failed   = res.TryGetProperty("failed",   out var f) ? f.GetInt32() : 0,
                FromBkf  = res.TryGetProperty("from_bkf", out var b) ? b.GetInt32() : 0,
                FromVss  = res.TryGetProperty("from_vss", out var v) ? v.GetInt32() : 0,
            };
        }
        catch (Exception ex) { Log.Warn("Backup", $"bkmonitor spawn/parse: {ex.Message}"); return null; }
        finally { try { File.Delete(tmp); } catch { } }
    }

    private bool TreeTouchedPersistence(int targetPid, List<int> tree)
    {
        var pids = new List<int>(tree);
        if (targetPid > 0 && !pids.Contains(targetPid)) pids.Add(targetPid);

        foreach (var p in pids)
            foreach (var ch in _tracker.GetChanges(p))
                if (ch.Kind is ChangeKind.ServiceCreate or ChangeKind.ScheduledTask
                            or ChangeKind.RegAutostart)
                    return true;
        return false;
    }

    private static bool IsCriticalPid(int pid)
    {
        if (pid <= 4) return true;
        string img  = NativeProcess.GetImagePath(pid);
        string name = string.IsNullOrEmpty(img) ? "" : Path.GetFileName(img);
        return SystemGuard.IsCriticalProcess(pid, name, img);
    }

    private static bool KillWithRetry(int pid)
    {
        for (int i = 0; i < 3; i++)
        {
            if (NativeProcess.Terminate(pid)) return true;
            try
            {
                using var p = System.Diagnostics.Process.GetProcessById(pid);
                p.Kill();
                return true;
            }
            catch (ArgumentException) { return true; }
            catch { Thread.Sleep(120); }
        }
        Log.Warn("Threat", $"Failed to terminate PID {pid}");
        return false;
    }

    private int FindPidByImage(string filePath)
        => _tracker.AllProcesses.FirstOrDefault(p =>
            string.Equals(p.ImagePath, filePath, StringComparison.OrdinalIgnoreCase))?.Pid ?? 0;

    public static bool QuarantineForHips(string path)
    {
        if (SystemGuard.IsOwnComponent(path)) return false;

        if (SystemGuard.IsProtectedPath(path) && Hips.HipsTrust.IsTrustedProgram(path))
            return false;

        var detection = DetectionNames.ForBehaviour(DetectionNames.ForFile(path),
            SystemGuard.IsProtectedPath(path) ? "SystemFilesInjection" : null);
        return QuarantineFile(path, detection, allowProtectedPath: true);
    }

    private enum RemovalStep { Done, Retry, Refused }

    private static bool QuarantineFile(string path, string detection, bool allowProtectedPath = false)
    {
        if (!allowProtectedPath && SystemGuard.IsUntouchableForRepair(path)) return false;
        if (allowProtectedPath && SystemGuard.IsOwnComponent(path)) return false;
        if (!File.Exists(path)) return false;

        foreach (var p in NativeProcess.FindPidsByImagePaths(new[] { path }))
        {
            NativeProcess.Suspend(p);
            NativeProcess.Terminate(p);
        }

        var step = QuarantineVerified(path, detection, "");
        if (step == RemovalStep.Done) return true;
        if (step == RemovalStep.Refused) return false;

        foreach (var p in NativeProcess.FindPidsByImagePaths(new[] { path }))
        {
            try { NativeProcess.Suspend(p); NativeProcess.Terminate(p); } catch { }
        }
        StopScriptHostsRunning(path);
        step = QuarantineVerified(path, detection, " (after releasing the file)");
        if (step == RemovalStep.Done) return true;
        if (step == RemovalStep.Refused) return false;

        if (DeferredRemoval.Add(path, detection, quarantine: true))
        {
            Log.Warn("Threat", $"File locked — it will be quarantined at the next start: {path}");
            _pendingReboot.Value?.Add(path);
            return true;
        }

        Log.Error("Threat", $"Failed to move to quarantine (file in use or protected): {path}");
        return false;
    }

    private static RemovalStep QuarantineVerified(string path, string detection, string label)
    {
        using var file = VerifiedFile.OpenForRemoval(path, write: false, out var refusal);
        if (file == null) return Unopened(path, refusal, $"Quarantine{label}");

        string dest = Path.Combine(QuarantineDir, $"{Guid.NewGuid()}.quarantine");
        bool copied = false;
        try
        {
            Directory.CreateDirectory(QuarantineDir);
            using (var content = file.OpenRead()) QuarantineCrypto.EncryptStream(content, dest);
            copied = true;

            if (!file.Delete())
            {
                if (!file.ParkForReboot(out _))
                {
                    try { File.Delete(dest); } catch { }
                    Log.Debug("Threat", $"Quarantine{label}: the file could not be removed after copying.");
                    return RemovalStep.Retry;
                }
                Log.Warn("Threat", $"File in use — moved out of its folder, deleted at the next restart: {path}");
                _pendingReboot.Value?.Add(path);
            }

            QuarantineStore.Record(dest, path, detection);
            _quarantineLog.Value?.Add((Path.GetFileName(dest), path));
            Log.Info("Threat", $"Quarantined{label}: {Path.GetFileName(path)}");
            return RemovalStep.Done;
        }
        catch (Exception ex)
        {
            if (copied) { try { File.Delete(dest); } catch { } }
            Log.Debug("Threat", $"Quarantine{label} failed ({ex.GetType().Name}): {ex.Message}");
            return RemovalStep.Retry;
        }
    }

    private static RemovalStep DeleteVerified(string path)
    {
        using var file = VerifiedFile.OpenForRemoval(path, write: false, out var refusal);
        if (file == null) return Unopened(path, refusal, "Delete");

        if (file.Delete() || file.ParkForReboot(out _))
        {
            Log.Info("Threat", $"Deleted: {path}");
            return RemovalStep.Done;
        }
        return RemovalStep.Retry;
    }

    private static RemovalStep Unopened(string path, FileRefusal refusal, string what)
    {
        if (VerifiedFile.IsUnsafe(refusal))
        {
            Log.Alert("Threat", $"{what} refused for {path}: {VerifiedFile.Describe(refusal)}.");
            return RemovalStep.Refused;
        }
        if (refusal == FileRefusal.Missing) return RemovalStep.Refused;
        Log.Debug("Threat", $"{what} could not open {path}: {VerifiedFile.Describe(refusal)}");
        return RemovalStep.Retry;
    }

    private static bool DeleteFile(string path)
    {
        if (SystemGuard.IsUntouchableForRepair(path)) return false;
        if (!File.Exists(path)) return false;
        try
        {
            var step = DeleteVerified(path);
            if (step == RemovalStep.Done) return true;
            if (step == RemovalStep.Retry && DeferredRemoval.Add(path, "", quarantine: false))
            {
                Log.Warn("Threat", $"File locked — it will be deleted at the next start: {path}");
                _pendingReboot.Value?.Add(path);
                return true;
            }
            Log.Error("Threat", $"Could not delete {path}.");
            return false;
        }
        catch (Exception ex) { Log.Error("Threat", $"Delete error {path}: {ex.Message}"); return false; }
    }

    public static void ProcessDeferredRemovals()
    {
        List<DeferredRemoval.Item> items;
        try { items = DeferredRemoval.TakeAll(); }
        catch { return; }

        foreach (var item in items)
        {
            try
            {
                if (!File.Exists(item.Path) || SystemGuard.IsOwnComponent(item.Path)) continue;

                var step = item.Quarantine
                    ? QuarantineVerified(item.Path, item.Detection, " (deferred)")
                    : DeleteVerified(item.Path);
                if (step != RemovalStep.Retry) continue;

                if (item.Attempts + 1 < DeferredRemoval.MaxAttempts)
                    DeferredRemoval.Add(item.Path, item.Detection, item.Quarantine, item.Attempts + 1);
                else
                    Log.Error("Threat", $"Gave up removing {item.Path} after {DeferredRemoval.MaxAttempts} attempts.");
            }
            catch (Exception ex) { Log.Warn("Threat", $"Deferred removal of {item.Path} failed: {ex.Message}"); }
        }
    }

    private static void StopScriptHostsRunning(string path)
    {
        string[] hosts;
        try { hosts = Malward.Engine.Data.SignatureStore.List("interpreter_images"); }
        catch { return; }
        if (hosts.Length == 0) return;

        var name = Path.GetFileName(path);
        if (string.IsNullOrEmpty(name)) return;

        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process");
            using var results = searcher.Get();
            foreach (System.Management.ManagementBaseObject o in results)
            {
                using (o)
                {
                    var procName = o["Name"]?.ToString() ?? "";
                    if (!hosts.Contains(procName, StringComparer.OrdinalIgnoreCase)) continue;

                    var cmd = o["CommandLine"]?.ToString() ?? "";
                    if (cmd.IndexOf(path, StringComparison.OrdinalIgnoreCase) < 0 &&
                        cmd.IndexOf(name, StringComparison.OrdinalIgnoreCase) < 0) continue;

                    int pid;
                    try { pid = Convert.ToInt32(o["ProcessId"]); } catch { continue; }
                    if (pid <= 4 || pid == Environment.ProcessId) continue;

                    var image = o["ExecutablePath"]?.ToString() ?? "";
                    if (SystemGuard.IsCriticalProcess(pid, procName, image)) continue;
                    if (SystemGuard.IsOwnComponent(image)) continue;
                    if (Hips.HipsSelfGuard.IsOwnProcessTree(pid)) continue;

                    Log.Info("Threat", $"Stopping {procName} (PID {pid}) — it is running the detected file {name}.");
                    try { NativeProcess.Suspend(pid); NativeProcess.Terminate(pid); } catch { }
                }
            }
        }
        catch (Exception ex) { Log.Debug("Threat", $"Holder lookup failed: {ex.Message}"); }
    }
}
