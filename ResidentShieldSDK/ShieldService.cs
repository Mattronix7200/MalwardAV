using System.Threading.Channels;

namespace Malward.ResidentShield;

public sealed class ShieldService : IAsyncDisposable
{
    private readonly ShieldConfig   _config;
    private readonly ScanEngine     _scanner;
    private readonly ProcessTracker _tracker;

    private readonly ProcessBombGuard _bombGuard;
    private readonly RollbackDb     _rollback;
    private readonly Notifier       _notify;
    private readonly ThreatHandler  _handler;
    private readonly ScanQueue      _queue;
    private readonly ActivityReporter _activity = new();

    private FileWatcher?        _fileWatcher;
    private UsnJournalMonitor?  _usn;
    private UserFolderWatcher?  _userFolders;
    private EtwMonitor?         _etw;
    private WmiProcessMonitor?  _wmi;
    private HookPipe?           _pipe;
    private RemovableScanWatcher? _removable;
    private Timer?              _bootBackupTimer;
    private Hips.HipsFileWatcher?     _hipsFiles;
    private Hips.HipsRegistryWatcher? _hipsRegistry;
    private Hips.HipsWmiWatcher?      _hipsWmi;
    private Hips.HipsInjectionWatcher? _hipsInjection;
    private Timer?                    _hipsSupervisor;
    private Timer?                    _folderGuard;

    private readonly CancellationTokenSource _cts = new();
    private readonly BehaviorResponder _responder;

    private readonly Channel<ScanEvent> _priority;
    private readonly Channel<ScanEvent> _normal;
    private readonly Task[]             _workers;

    private static readonly HashSet<string> OwnBinaryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "malward.exe", "malscan.exe", "heurscanner.exe", "mwshield.exe",
        "rsmonitor.exe",   
        "residentshield.exe", "shieldhook.dll",
    };

    private static readonly string DotNetTempDir = Path.Combine(Path.GetTempPath(), ".net");

    public ShieldService(ShieldConfig config)
    {
        _config   = config;
        _scanner  = new ScanEngine(config);
        _tracker  = new ProcessTracker();
        _bombGuard = new ProcessBombGuard(_tracker, IsExcludedImage);
        _rollback = new RollbackDb();
        _notify   = new Notifier();
        _handler  = new ThreatHandler(config, _rollback, _tracker, _notify);
        _handler.AttachBombGuard(_bombGuard);
        _handler.TrustedProgram = _scanner.IsBehaviorTrusted;
        _responder = new BehaviorResponder(config, _hips, _tracker, _handler,
            (id, name, process, subject, text, action, fix) => _activity.ReportHips(id, name, process, subject, text, action, fix: fix),
            _scanner.IsBehaviorTrusted, _cts.Token);
        _queue    = new ScanQueue(config.DedupWindowMs);

        _priority = Channel.CreateUnbounded<ScanEvent>(new UnboundedChannelOptions
        {
            SingleWriter = false, SingleReader = false,
        });
        _normal   = Channel.CreateBounded<ScanEvent>(new BoundedChannelOptions(config.QueueCapacity)
        {
            FullMode     = BoundedChannelFullMode.DropOldest,
            SingleWriter = false, SingleReader = false,
        });

        _workers = new Task[Math.Max(1, config.ScanWorkers)];
    }

    public void Start()
    {
        var ct = _cts.Token;

        AutoExcludeSelfDirectory();
        BehaviorTrust.Apply(_hips.Tier, _config.BehaviorTrustSigned);
        Log.Info("Behavior", "Trust: " + BehaviorTrust.Describe(_hips.Tier));
        Hips.HipsConfig.KnownThreat = path => _scanner.QuickVerdict(path).Verdict == ScanVerdict.Threat;
        Hips.HipsRequests.BehaviorBlock = _responder.BlockOnRequest;
        Log.Info("Behavior", $"Behaviour monitor level: {_hips.LevelNow}");
        _activity.Start();

        for (int i = 0; i < _workers.Length; i++)
            _workers[i] = Task.Run(() => ScanWorkerAsync(ct), ct);

        if (_config.FileMonitorEnabled && !_config.BehaviorOnly)
        {
            var usnVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (_config.UsnJournalEnabled)
            {
                try
                {
                    _usn = new UsnJournalMonitor(_config, OnFileEvent);
                    usnVolumes = UsnJournalMonitor.NtfsFixedVolumes();
                    _usn.Start();
                }
                catch (Exception ex)
                {
                    Log.Warn("USN", $"Failed to start — FSW takes over everything: {ex.Message}");
                    _usn = null;
                    usnVolumes.Clear();
                }
            }

            _fileWatcher = new FileWatcher(_config, OnFileEvent, usnVolumes);
            _fileWatcher.Start();

            _userFolders = new UserFolderWatcher(OnFileEvent);
            _userFolders.Start();
        }

        if (_config.ProcessMonitorEnabled)
        {
            _etw = new EtwMonitor(_config, _tracker, _rollback, _responder.Handle,
                                  _config.BehaviorOnly ? OnLaunchOnlyEvent : OnFileEvent, _bombGuard,
                                  _hips.Covers);
            _etw.Start(ct);

            if (!_config.BehaviorOnly)
            {
                _wmi = new WmiProcessMonitor(_config, _tracker, OnFileEvent);
                _wmi.Start();
            }
        }

        if (_config.ProcessMonitorEnabled) _ = Task.Run(() => CheckRunningProgramsAsync(ct), ct);

        if (!_config.BehaviorOnly)
        {
            _pipe = new HookPipe(_scanner, _config, ct);
            _pipe.Start();
        }

        SyncRemovableWatcher();

        if (ModuleBridge.NetworkInstalled) ModuleBridge.WireDangerousConnections(OnDangerousConnection);

        _hipsSupervisor = new Timer(_ => SyncHipsWatchers(), null, TimeSpan.Zero, TimeSpan.FromSeconds(3));

        _folderGuard = new Timer(_ => InstallFolderGuard.VerifyAll(), null,
            TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5));

        if (_config.BootBackup)
            _bootBackupTimer = new Timer(_ => RunBootBackup(), null,
                TimeSpan.FromSeconds(20), TimeSpan.FromHours(24));

        if (_config.AutoScanOnStartup)
            EnqueueSystemScan();

        Log.Info("Shield", _config.BehaviorOnly
            ? "Resident protection active (behaviour only: launched programs are checked against the databases)."
            : $"Resident protection active (file scan trigger: {_config.ScanTrigger}).");
    }

    public async Task StopAsync()
    {
        Log.Info("Shield", "Stopping...");
        _cts.Cancel();
        _priority.Writer.TryComplete();
        _normal.Writer.TryComplete();
        if (ModuleBridge.NetworkInstalled) ModuleBridge.UnwireDangerousConnections();
        _activity.Stop();
        _usn?.Stop();
        _userFolders?.Stop();
        _fileWatcher?.Stop();
        _etw?.Stop();
        _wmi?.Dispose();
        _pipe?.Dispose();
        _removable?.Stop();
        _hipsSupervisor?.Dispose();
        _folderGuard?.Dispose();
        _hipsFiles?.Dispose();
        _hipsRegistry?.Dispose();
        _hipsWmi?.Dispose();
        _hipsInjection?.Dispose();
        _bootBackupTimer?.Dispose();

        try { await Task.WhenAll(_workers).WaitAsync(TimeSpan.FromSeconds(5)); }
        catch {  }

        Log.Info("Shield", "Stopped.");
    }

    public Task<bool> ReconfigureAsync(CancellationToken ct)
    {
        try
        {
            var fresh = ShieldConfig.Load(null);

            bool structuralChange =
                fresh.FileMonitorEnabled != _config.FileMonitorEnabled ||
                fresh.UsnJournalEnabled  != _config.UsnJournalEnabled  ||
                fresh.ActiveProcessScan  != _config.ActiveProcessScan;

            if (structuralChange)
            {
                Log.Info("Shield", "Settings change affects which monitors run — a module rebuild is needed.");
                return Task.FromResult(false);
            }

            bool behaviorOnly = _config.BehaviorOnly;
            if (!string.Equals(fresh.ScanTrigger, _config.ScanTrigger, StringComparison.OrdinalIgnoreCase))
                Log.Info("Shield", $"File scan trigger: {_config.ScanTrigger} -> {fresh.ScanTrigger}");
            _config.CopyFrom(fresh);
            _config.BehaviorOnly = behaviorOnly;
            BehaviorTrust.Apply(_hips.Tier, _config.BehaviorTrustSigned);
            Log.Info("Behavior", "Trust: " + BehaviorTrust.Describe(_hips.Tier));
            _fileWatcher?.ApplySettings();
            SyncRemovableWatcher();
            SyncHipsWatchers();

            Log.Info("Shield", "Settings applied without stopping protection.");
            return Task.FromResult(true);
        }
        catch (Exception ex)
        {
            Log.Warn("Shield", $"Could not apply settings in place ({ex.GetType().Name}: {ex.Message}) — falling back to a module rebuild.");
            return Task.FromResult(false);
        }
    }

    private void SyncRemovableWatcher()
    {
        try
        {
            if (_config.ScanRemovable && !_config.BehaviorOnly && _removable == null)
            {
                _removable = new RemovableScanWatcher(_scanner.MalscanPath);
                _removable.Start();
            }
            else if (!_config.ScanRemovable && _removable != null)
            {
                _removable.Stop();
                _removable = null;
                Log.Info("Removable", "Automatic scanning of attached media disabled — watcher stopped.");
            }
        }
        catch (Exception ex) { Log.Warn("Removable", $"Could not apply the setting: {ex.Message}"); }
    }

    private void SyncHipsWatchers()
    {
        try
        {
            try { Hips.HipsRequests.ProcessPending(); } catch { }

            bool want = _hips.EnabledNow;

            if (want && _hipsFiles == null)
            {
                Hips.HipsFileWatcher.IsMalwareHook = p =>
                {
                    try { return _scanner.QuickVerdict(p).Verdict == ScanVerdict.Threat; }
                    catch { return false; }
                };
                _hipsFiles = new Hips.HipsFileWatcher(_hips, _activity, _notify);
                _hipsFiles.Start();
                _hipsRegistry = new Hips.HipsRegistryWatcher(_hips, _activity, _notify);
                _hipsRegistry.Start();
                _hipsWmi = new Hips.HipsWmiWatcher(_hips, _activity, _notify);
                _hipsWmi.Start();
                _hipsInjection = new Hips.HipsInjectionWatcher(_hips, _activity, _notify);
                _hipsInjection.Start();
            }
            else if (!want && _hipsFiles != null)
            {
                _hipsFiles.Dispose();   _hipsFiles = null;
                _hipsRegistry?.Dispose(); _hipsRegistry = null;
                _hipsWmi?.Dispose();      _hipsWmi = null;
                _hipsInjection?.Dispose(); _hipsInjection = null;
                Log.Info("HIPS", "System component protection disabled — watchers stopped.");
            }
        }
        catch (Exception ex) { Log.Debug("HIPS", ex.Message); }
    }

    private bool IgnoredPath(string path)
    {
        if (OwnBinaryNames.Contains(Path.GetFileName(path)) || SystemGuard.IsOwnComponent(path))
            return true;

        return _config.IsExcluded(path) || IsDotNetRuntimeFile(path);
    }

    private bool TriggerAllows(ScanEventKind kind) => kind switch
    {
        ScanEventKind.FileCreated or ScanEventKind.FileModified => _config.ScanOnWrite,
        ScanEventKind.FileOpened => _config.ScanOnRead,
        _ => true,
    };

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> _openedVersions
        = new(StringComparer.OrdinalIgnoreCase);

    private bool FirstOpenOfVersion(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length == 0) return false;
            if (_openedVersions.Count > 20_000) _openedVersions.Clear();
            return _openedVersions.TryAdd(path + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks, 0);
        }
        catch { return false; }
    }

    private async Task CheckRunningProgramsAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int found = 0;
            foreach (var process in _tracker.AllProcesses.OrderByDescending(p => p.StartTime).ToArray())
            {
                string file = ScriptTargetFromCommandLine(process.CommandLine) is { } script && IsInterpreter(process.ImagePath)
                    ? script : process.ImagePath;
                if (process.Pid <= 4 || !file.Contains('\\') || SystemGuard.IsProtectedPath(file) || SystemGuard.IsOwnComponent(file)) continue;
                if (IsExcludedImage(file) || !seen.Add(file) || !File.Exists(file)) continue;

                if (_scanner.QuickVerdict(file).Verdict == ScanVerdict.Threat)
                {
                    found++;
                    Log.Alert("Shield", $"PID {process.Pid} was already running when protection started and is a known threat: {file}");
                    await LaunchTargetCheckAsync(process.Pid, new ScanEvent(ScanEventKind.LaunchTarget, file, process.Pid,
                                                                            process.Name, DateTimeOffset.UtcNow));
                }
                await Task.Delay(30, ct);
            }
            Log.Info("Shield", $"Programs already running were checked: {seen.Count} file(s), {found} threat(s).");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log.Warn("Shield", $"Checking running programs failed: {ex.Message}"); }
    }

    private void OnLaunchOnlyEvent(ScanEvent ev)
    {
        if (ev.Pid is not int pid || pid <= 0 || IgnoredPath(ev.FilePath)) return;

        if (ev.Kind == ScanEventKind.ProcessStarted)
        {
            if (SystemGuard.IsProtectedPath(ev.FilePath) && !IsInterpreter(ev.FilePath)) return;
            if (!File.Exists(ev.FilePath)) return;
            if (!_procGateSeen.TryAdd(pid + "|" + ev.FilePath, Environment.TickCount64)) return;
            if (_procGateSeen.Count > 512) PruneProcGate();

            StartGate(pid, ev, launchOnly: true);
        }
        else if (ev.Kind == ScanEventKind.LaunchTarget)
        {
            if (CoveredByInterpreterGate(pid, ev.FilePath)) return;
            _ = Task.Run(() => LaunchTargetCheckAsync(pid, ev));
        }
    }

    private bool CoveredByInterpreterGate(int pid, string target)
    {
        try
        {
            var proc = _tracker.GetProcess(pid);
            if (proc == null || !IsInterpreter(proc.ImagePath)) return false;
            var script = ScriptTargetFromCommandLine(proc.CommandLine);
            return script != null && string.Equals(script, target, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private async Task LaunchTargetCheckAsync(int pid, ScanEvent ev)
    {
        try
        {
            if (!File.Exists(ev.FilePath)) return;
            var r = _scanner.QuickVerdict(ev.FilePath);
            if (r.Verdict != ScanVerdict.Threat) return;

            if (_scanner.CloudRescanActive)
            {
                ScanResult? confirmed = null;
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    cts.CancelAfter(TimeSpan.FromSeconds(Math.Max(60, _config.ScanTimeoutSec)));
                    confirmed = await _scanner.ScanAsync(ev.FilePath, cts.Token);
                }
                catch (OperationCanceledException) { }

                if (confirmed?.Verdict == ScanVerdict.Clean)
                {
                    Log.Info("Gate", $"{Path.GetFileName(ev.FilePath)}: database hit not confirmed by the cloud — left alone.");
                    return;
                }
                if (confirmed?.Verdict == ScanVerdict.Threat) r = confirmed;
            }

            Log.Alert("Gate", $"BLOCKED (behaviour-only launch check): {ev.ProcessName} runs {Path.GetFileName(ev.FilePath)} → {r.ThreatName}");
            _activity.ReportScanned(ev.FilePath, "Threat", r.ThreatName, r.CloudChecked, stage: r.Detail);
            await _handler.HandleAsync(r, pid, _cts.Token);
        }
        catch (Exception ex) { Log.Error("Gate", $"launch target {ev.FilePath}: {ex.Message}"); }
    }

    private void OnFileEvent(ScanEvent ev)
    {
        if (IgnoredPath(ev.FilePath))
            return;

        if (_hipsFiles != null && ev.Kind is not (ScanEventKind.ProcessStarted or ScanEventKind.FileOpened))
            _hipsFiles.Inspect(ev.FilePath);

        if (!TriggerAllows(ev.Kind))
            return;

        if (ev.Kind == ScanEventKind.FileOpened && !FirstOpenOfVersion(ev.FilePath))
            return;

        if (ev.Kind == ScanEventKind.ProcessStarted && ev.Pid is int pid && pid > 0
            && (!SystemGuard.IsProtectedPath(ev.FilePath) || IsInterpreter(ev.FilePath))
            && File.Exists(ev.FilePath))
        {
            if (!_procGateSeen.TryAdd(pid + "|" + ev.FilePath, Environment.TickCount64))
                return;
            if (_procGateSeen.Count > 512) PruneProcGate();

            StartGate(pid, ev, launchOnly: false);
            return;
        }

        Enqueue(ev);
    }

    private static HashSet<string>? _interpreterNames;
    private static HashSet<string> InterpreterNames =>
        _interpreterNames ??= new HashSet<string>(
            Malward.Engine.Data.SignatureStore.List("interpreter_images"), StringComparer.OrdinalIgnoreCase);

    private static bool IsInterpreter(string path)
    {
        try { return InterpreterNames.Contains(Path.GetFileName(path)); }
        catch { return false; }
    }

    internal static string? ScriptTargetFromCommandLine(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;

        string[] exts =
        {
            ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
            ".hta", ".jar", ".py", ".scr", ".exe", ".dll", ".com", ".msi", ".lnk", ".sct", ".xsl",
        };
        foreach (var raw in SplitArgs(commandLine).Skip(1))
        {
            var arg = raw.Trim().Trim('"');
            if (arg.Length < 4 || arg.StartsWith('-') || arg.StartsWith('/')) continue;

            int comma = arg.IndexOf(',');
            if (comma > 0 && arg.IndexOf('\\') >= 0) arg = arg[..comma];
            if (!exts.Any(e => arg.EndsWith(e, StringComparison.OrdinalIgnoreCase))) continue;
            try { if (File.Exists(arg)) return Path.GetFullPath(arg); } catch { }
        }
        return null;
    }

    private static IEnumerable<string> SplitArgs(string cmd)
    {
        var sb = new System.Text.StringBuilder();
        bool inQuotes = false;
        foreach (char c in cmd)
        {
            if (c == '"') { inQuotes = !inQuotes; continue; }
            if (c == ' ' && !inQuotes)
            {
                if (sb.Length > 0) { yield return sb.ToString(); sb.Clear(); }
                continue;
            }
            sb.Append(c);
        }
        if (sb.Length > 0) yield return sb.ToString();
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _procGateSeen = new();
    private const long ProcGateWindowMs = 15_000;

    private void PruneProcGate()
    {
        long now = Environment.TickCount64;
        foreach (var kv in _procGateSeen)
            if (now - kv.Value > ProcGateWindowMs) _procGateSeen.TryRemove(kv.Key, out _);
    }

    private void Enqueue(ScanEvent ev)
    {
        if (!_queue.TryEnqueue(ev)) return;
        if (ev.Kind is ScanEventKind.FileModified or ScanEventKind.FileOpened)
            _normal.Writer.TryWrite(ev);
        else
            _priority.Writer.TryWrite(ev);
    }

    private void StartGate(int pid, ScanEvent ev, bool launchOnly)
    {
        bool suspended = ProcessRuns(pid, ev.FilePath);
        if (suspended) NativeProcess.Suspend(pid);
        _ = Task.Run(() => QuickGateAsync(pid, ev, launchOnly, suspended));
    }

    private static bool ProcessRuns(int pid, string image)
    {
        try { return string.Equals(NativeProcess.GetImagePath(pid), image, StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }

    private async Task QuickGateAsync(int pid, ScanEvent ev, bool launchOnly, bool suspended)
    {
        void Release() { if (suspended) NativeProcess.Resume(pid); }
        int? Target() => suspended || ProcessRuns(pid, ev.FilePath) ? pid : null;

        try
        {
            string subject = ev.FilePath;
            if (IsInterpreter(ev.FilePath))
            {
                string cmd = "";
                try { cmd = _tracker.GetProcess(pid)?.CommandLine ?? ""; } catch { }
                var target = ScriptTargetFromCommandLine(cmd);
                if (target != null && !IgnoredPath(target))
                {
                    subject = target;
                    Log.Info("Gate", $"{Path.GetFileName(ev.FilePath)} launches: {target}");
                }
                else
                {
                    Release();
                    return;
                }
            }

            var r = _scanner.QuickVerdict(subject, out var rep);

            try
            {
                var fi = new FileInfo(subject);
                _tracker.SetReputation(pid, new RepRecord(rep, subject,
                    fi.Exists ? fi.Length : 0, fi.Exists ? fi.LastWriteTimeUtc : default));
            }
            catch { }

            if (r.Verdict == ScanVerdict.Threat && _scanner.CloudRescanActive)
            {
                ScanResult? confirmed = null;
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    cts.CancelAfter(TimeSpan.FromSeconds(Math.Max(60, _config.ScanTimeoutSec)));
                    confirmed = await _scanner.ScanAsync(subject, cts.Token);
                }
                catch (OperationCanceledException) { }
                catch (Exception ex) { Log.Error("Gate", $"cloud confirmation of {subject}: {ex.Message}"); }

                if (confirmed?.Verdict == ScanVerdict.Clean)
                {
                    Log.Info("Gate", $"{Path.GetFileName(subject)}: database hit not confirmed by the cloud — launch allowed.");
                    Release();
                    return;
                }
                if (confirmed?.Verdict == ScanVerdict.Threat) r = confirmed;
            }

            if (r.Verdict == ScanVerdict.Threat)
            {
                Log.Alert("Gate", $"BLOCKED before execution: {Path.GetFileName(subject)} → {r.ThreatName}");
                _activity.ReportScanned(subject, "Threat", r.ThreatName, r.CloudChecked, stage: r.Detail);
                await _handler.HandleAsync(r, Target(), _cts.Token);
                return;
            }

            if (!launchOnly && _config.PreLaunchAnalysis && ShouldDeepGate(subject))
            {
                if (_config.Notifications)
                    _notify.Info("Analyzing launched file",
                        $"Scanning: {Path.GetFileName(subject)} — please wait…");

                ScanResult? full = null;
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    cts.CancelAfter(TimeSpan.FromSeconds(Math.Max(2, _config.PreLaunchTimeoutSec)));
                    full = await _scanner.ScanAsync(subject, cts.Token);
                }
                catch (OperationCanceledException) {  }
                catch (Exception ex) { Log.Error("Gate", $"deep {subject}: {ex.Message}"); }

                if (full != null && full.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious)
                {
                    Log.Alert("Gate", $"BLOCKED after full scan: {Path.GetFileName(subject)} → {full.ThreatName}");
                    _activity.ReportScanned(subject, "Threat", full.ThreatName, full.CloudChecked, stage: full.Detail);
                    await _handler.HandleAsync(full, Target(), _cts.Token);
                    return;
                }
                Release();

                if (full == null) Enqueue(ev);
                return;
            }
        }
        catch (Exception ex) { Log.Error("Gate", $"{ev.FilePath}: {ex.Message}"); }

        Release();
        if (!launchOnly) Enqueue(ev);
    }

    private static bool ShouldDeepGate(string path)
    {
        try
        {
            if (SystemGuard.IsProtectedPath(path) || SystemGuard.IsOwnComponent(path)) return false;
            if (SystemGuard.IsTrustedImage(path)) return false;
            if (SystemGuard.HasValidSignature(path)) return false;
            return true;
        }
        catch { return false; }
    }

    private void RunBootBackup()
    {
        if (!ModuleBridge.BackupInstalled)
        {
            Log.Info("Boot", "Boot sector backup skipped - the backup module is not installed.");
            return;
        }

        try
        {
            ModuleBridge.BackupBootSector();
            Log.Info("Boot", "Boot sector backup completed.");
        }
        catch (Exception ex)
        {
            Log.Warn("Boot", $"Boot sector backup failed: {ex.Message}");
        }
    }

    private static bool IsDotNetRuntimeFile(string path)
    {
        if (path.StartsWith(DotNetTempDir, StringComparison.OrdinalIgnoreCase))
            return true;
        var name = Path.GetFileName(path);
        return name.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase);
    }

    private readonly Hips.HipsConfig _hips = new();

    private bool IsExcludedImage(string? imagePath)
    {
        return _config.IsExcluded(imagePath) || _hips.IsAppExcepted(imagePath);
    }

    private void OnDangerousConnection(int pid, string processName, string imagePath,
                                       string remoteIp, int remotePort, string detection)
    {
        if (string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath)) return;
        if (pid <= 4 || pid == Environment.ProcessId) return;
        if (Hips.HipsSelfGuard.IsOwnProcessTree(pid)) return;

        var proc = _tracker.GetProcess(pid) is { } known
                   && string.Equals(known.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase)
            ? known : new ProcessInfo(pid, 0, processName, imagePath, "", DateTimeOffset.UtcNow);
        var alert = new BehaviorAlert(pid, processName, BehaviorSeverity.High, detection,
            $"Connection to a known malicious address {remoteIp}:{remotePort} "
            + "from the malicious-address database");

        _responder.Handle(alert, proc);
    }

    private async Task ScanWorkerAsync(CancellationToken ct)
    {
        var pr = _priority.Reader;
        var nr = _normal.Reader;
        Task<bool>? pWait = null;
        Task<bool>? nWait = null;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (pr.TryRead(out var ev) || nr.TryRead(out ev))
                {
                    await ProcessEventAsync(ev, ct);
                    continue;
                }

                pWait ??= pr.WaitToReadAsync(ct).AsTask();
                nWait ??= nr.WaitToReadAsync(ct).AsTask();

                var done = await Task.WhenAny(pWait, nWait);
                if (done == pWait) pWait = null; else nWait = null;

                if (pr.Completion.IsCompleted && nr.Completion.IsCompleted)
                    break;
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task ProcessEventAsync(ScanEvent ev, CancellationToken ct)
    {
        try
        {
            _activity.SetCurrentFile(ev.FilePath);
            var result = await _scanner.ScanAsync(ev.FilePath, ct);

            _activity.ReportScanned(ev.FilePath, result.Verdict.ToString(), result.ThreatName,
                                    result.CloudChecked,
                                    showInFeed: ev.Kind != ScanEventKind.ProcessStarted,
                                    stage: result.Verdict == ScanVerdict.Threat ? result.Detail : null);

            if (result.Verdict == ScanVerdict.Threat)
                Log.Alert("Scan", $"THREAT {Path.GetFileName(ev.FilePath)} | {result.ThreatName}");
            else
                Log.Debug("Scan", $"{result.Verdict,-9} {Path.GetFileName(ev.FilePath)}");

            if (result.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious)
                _ = Task.Run(() => _handler.HandleAsync(result,
                    ev.Kind == ScanEventKind.FileOpened ? null : ev.Pid, ct), ct);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Log.Error("Worker", $"Scan error {ev.FilePath}: {ex.Message}");
        }
    }

    private void EnqueueSystemScan()
    {
        Task.Run(() =>
        {
            Log.Info("Shield", "Startup auto-scan...");

            var dirs = new[]
            {
                Path.GetTempPath(),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            };

            string[] ext = { ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js" };

            foreach (var dir in dirs)
            {
                if (!Directory.Exists(dir)) continue;
                try
                {
                    foreach (var file in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
                    {
                        if (!ext.Contains(Path.GetExtension(file).ToLowerInvariant())) continue;
                        OnFileEvent(new ScanEvent(ScanEventKind.ManualScan, file, 0, "", DateTimeOffset.UtcNow));
                    }
                }
                catch {  }
            }
        }, _cts.Token);
    }

    private void AutoExcludeSelfDirectory()
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var selfPath = Environment.ProcessPath ?? "";
        if (!string.IsNullOrEmpty(selfPath))
            dirs.Add(Path.GetDirectoryName(selfPath) ?? "");

        if (!string.IsNullOrEmpty(_scanner.MalscanPath))
            dirs.Add(Path.GetDirectoryName(_scanner.MalscanPath) ?? "");

        dirs.Add(DotNetTempDir);

        foreach (var dir in dirs)
        {
            if (string.IsNullOrEmpty(dir)) continue;
            var key = dir.TrimEnd('\\') + "\\";

            if (!_config.ExcludedPaths.Any(p => p.Equals(key, StringComparison.OrdinalIgnoreCase)))
            {
                _config.Exclusions.Add(new ExclusionEntry { Path = key, Scope = "shield" });
                Log.Info("Shield", $"Auto-excluded: {key}");
            }
        }
    }

    public void TriggerSignatureUpdateScan()
    {
        if (!_config.AutoScanOnSigUpdate) return;
        Log.Info("Shield", "Scan after signature update.");
        EnqueueSystemScan();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _usn?.Dispose();
        _userFolders?.Dispose();
        _fileWatcher?.Dispose();
        _scanner.Dispose();
        _rollback.Dispose();
        _cts.Dispose();
    }
}
