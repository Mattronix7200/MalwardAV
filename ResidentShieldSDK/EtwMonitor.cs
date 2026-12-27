using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Malward.ResidentShield.Rules;

namespace Malward.ResidentShield;

public sealed class EtwMonitor : IDisposable
{
    private readonly ShieldConfig                        _config;
    private readonly ProcessTracker                      _tracker;
    private readonly RollbackDb                          _rollback;
    private readonly Action<BehaviorAlert, ProcessInfo>? _alertCallback;

    private readonly Func<string, string?, bool>? _hipsCovers;
    private readonly Action<ScanEvent>?                  _scanCallback;

    private RuleMonitor? _rules;
    private ImplantMonitor? _implants;
    private SecretsMonitor? _secrets;
    private KeyboardMonitor? _keyboard;
    private System.Threading.Timer? _flushTimer;
    private TraceEventSession? _session;
    private Thread?            _thread;
    private CancellationToken  _ct;

    private const string SessionName = "MalwardResidentShield";

    private static string[] AutostartKeys =>
        Malward.Engine.Data.SignatureStore.List("autostart_reg_keys");

    private readonly Dictionary<string, string> _deviceMap = BuildDeviceMap();
    private readonly ConcurrentDictionary<int, ConcurrentDictionary<string, long>> _lastAlerted = new();
    private readonly ConcurrentDictionary<(int Pid, string Category), DateTime> _lastPrecursor = new();

    public EtwMonitor(
        ShieldConfig                        config,
        ProcessTracker                      tracker,
        RollbackDb                          rollback,
        Action<BehaviorAlert, ProcessInfo>? alertCallback = null,
        Action<ScanEvent>?                  scanCallback  = null,
        ProcessBombGuard?                   bombGuard     = null,
        Func<string, string?, bool>?        hipsCovers    = null)
    {
        _bombGuard = bombGuard;
        _hipsCovers = hipsCovers;
        _pendingTimer = new System.Threading.Timer(_ => RunPendingAnalysis(), null,
            System.Threading.Timeout.Infinite, System.Threading.Timeout.Infinite);
        _config        = config;
        _tracker       = tracker;
        _rollback      = rollback;
        _alertCallback = alertCallback;
        _scanCallback  = scanCallback;
    }

    public void Start(CancellationToken ct = default)
    {
        _ct = ct;
        StartRules();

        try { TraceEventSession.GetActiveSession(SessionName)?.Dispose(); } catch { }

        _session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create)
        {
            StopOnDispose = true,
        };

        var keywords =
            KernelTraceEventParser.Keywords.Process   |
            KernelTraceEventParser.Keywords.Registry  |
            KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.FileIOInit;

        bool fileTracking = _config.BehaviorMonitorEnabled && _config.BehaviorFileTrackingEnabled;

        _session.EnableKernelProvider(keywords,
            stackCapture: KernelTraceEventParser.Keywords.None);

        _session.Source.Kernel.ProcessStart += OnProcessStart;
        _session.Source.Kernel.ProcessDCStart += OnProcessRunning;

        _session.Source.Kernel.ImageLoad += OnImageLoad;
        _session.Source.Kernel.ProcessStop  += OnProcessStop;

        _session.Source.Kernel.RegistrySetValue    += OnRegistrySet;
        _session.Source.Kernel.RegistryCreate      += OnRegistryCreate;
        _session.Source.Kernel.RegistryDelete      += OnRegistryDelete;
        _session.Source.Kernel.RegistryDeleteValue += OnRegistryDelete;

        _session.Source.Kernel.FileIOCreate += OnFileCreate;

        if (fileTracking)
        {
            _session.Source.Kernel.FileIOWrite  += OnFileWrite;
            _session.Source.Kernel.FileIODelete += OnFileDelete;
        }

        _thread = new Thread(() =>
        {
            try   { _session.Source.Process(); }
            catch (Exception ex) when (ex is not ThreadInterruptedException)
            { Log.Error("ETW", $"Session error: {ex.Message}"); }
        })
        {
            Name = "ETW-Processing", IsBackground = true,
        };
        _thread.Start();
        _flushTimer = new System.Threading.Timer(_ => { try { _session?.Flush(); } catch { } }, null, FlushEveryMs, FlushEveryMs);

        Log.Info("ETW", "Session started (Process + Registry"
                        + (fileTracking ? " + FileIO)" : ", file tracking OFF)"));

        if (fileTracking)
            _statsTimer = new System.Threading.Timer(_ => LogThroughput(), null,
                                                     TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    private void StartRules()
    {
        if (_alertCallback == null) return;
        var pack = RulePack.Load(out var error);
        if (pack is null) Log.Warn("Rules", $"Sigma rules are not available: {error}");
        else Log.Info("Rules", $"{pack.Rules.Count} Sigma rules loaded (version {pack.Version})"
                             + (pack.Damaged > 0 ? $", {pack.Damaged} could not be read" : ""));
        _implants = new ImplantMonitor(_tracker, ResolveRuleOwner, AnalyzeIfRelevant);
        _rules = new RuleMonitor(pack, _config, _tracker, ResolveRuleOwner, AnalyzeIfRelevant, _alertCallback,
                                 _implants.ProgramStarted);
        _secrets = new SecretsMonitor(_tracker, ResolveOffenderPid, _alertCallback, AnalyzeIfRelevant);
        _keyboard = new KeyboardMonitor(_tracker, WorthFollowing, ResolveOffenderPid, _alertCallback, AnalyzeIfRelevant);
    }

    private const int FlushEveryMs = 100;

    public void Stop()
    {
        _rules?.Dispose();
        _rules = null;
        _implants?.Dispose();
        _implants = null;
        _flushTimer?.Dispose();
        _flushTimer = null;
        _keyboard?.Dispose();
        _keyboard = null;
        _secrets = null;
        try { _statsTimer?.Dispose(); } catch { }
        _statsTimer = null;
        _pendingAnalysis.Clear();
        try { _session?.Dispose(); } catch { }
        _session = null;
    }

    private System.Threading.Timer? _statsTimer;
    private long _fileSeen;
    private long _fileKept;

    private void LogThroughput()
    {
        long seen = System.Threading.Interlocked.Exchange(ref _fileSeen, 0);
        long kept = System.Threading.Interlocked.Exchange(ref _fileKept, 0);
        int lost = 0;
        try { lost = _session?.EventsLost ?? 0; } catch { }
        if (seen == 0 && lost == 0) return;
        long pct = seen == 0 ? 0 : kept * 100 / seen;
        Log.Info("ETW", $"file events/s: {seen / 60} received, {kept / 60} kept ({pct}%); "
                        + $"session lost {lost} events since start");
    }

    private readonly ProcessBombGuard? _bombGuard;

    private void OnProcessStart(ProcessTraceData data)
    {
        if (!_config.ProcessMonitorEnabled) return;

        string image   = ResolveProcessImage(data);
        string cmdLine = data.CommandLine ?? "";
        if (!IsDrivePath(image) && TakeEarlyImage(data.ProcessID, image) is { } early) image = early;
        _tracker.Register(data.ProcessID, data.ParentID, data.ProcessName, image, cmdLine, started: true);
        _lastAlerted.TryRemove(data.ProcessID, out _);
        _worthFollowing.TryRemove(data.ProcessID, out _);

        CheckProcessBomb(data.ProcessID);

        if (IsDrivePath(image))
            EmitProcessStarted(data.ProcessID, image, data.ProcessName);
        else
            RememberPendingImage(data.ProcessID, image, data.ProcessName);

        if (_scanCallback != null)
        {
            foreach (var target in LolBin.ExtractTargets(data.ProcessName, cmdLine))
                _scanCallback(new ScanEvent(ScanEventKind.LaunchTarget,
                    target, data.ProcessID, data.ProcessName, DateTimeOffset.UtcNow));
        }

        CheckCommandLineAbuse(data.ProcessID, CheckSabotageLaunch(data.ProcessID, cmdLine));
        _rules?.ProcessStarted(data.ProcessID);

        AnalyzeIfRelevant(data.ProcessID);
    }

    private void OnProcessRunning(ProcessTraceData data)
    {
        if (!_config.ProcessMonitorEnabled || data.ProcessID <= 4 || _tracker.GetProcess(data.ProcessID) is not null) return;
        string image = NativeProcess.GetImagePath(data.ProcessID);
        if (image.Length == 0) image = ResolveProcessImage(data);
        _tracker.Register(data.ProcessID, data.ParentID, data.ProcessName, image, data.CommandLine ?? "",
                          startedAt: NativeProcess.StartedAt(data.ProcessID));
        if (!SystemGuard.IsProtectedPath(image)) AnalyzeIfRelevant(data.ProcessID);
    }

    private void CheckProcessBomb(int pid)
    {
        if (_bombGuard == null || _alertCallback == null) return;
        try
        {
            var proc = _tracker.GetProcess(pid);
            if (proc == null) return;

            var v = _bombGuard.Inspect(proc);
            if (!v.Block)
            {
                v = _bombGuard.InspectCompiler(proc);
                if (!v.Block) return;
            }

            if (v.KillLineage && _bombGuard.AlreadyReported(proc.ParentPid)) return;

            _alertCallback(new BehaviorAlert(proc.Pid, proc.Name, BehaviorSeverity.High,
                v.Detection ?? "Behaviour.ProcessBomb", v.Reason ?? "Bombardowanie procesami"), proc);
        }
        catch {  }
    }

    private void OnProcessStop(ProcessTraceData data)
    {
        if (!_config.ProcessMonitorEnabled) return;
        _tracker.Unregister(data.ProcessID);

        _worthFollowing.TryRemove(data.ProcessID, out _);
        _lastAlerted.TryRemove(data.ProcessID, out _);
        _lastAnalyzeMs.TryRemove(data.ProcessID, out _);
        _ownOpener.TryRemove(data.ProcessID, out _);
        _rawDiskOpened.TryRemove(data.ProcessID, out _);
        _pendingImage.TryRemove(data.ProcessID, out _);
        _earlyImage.TryRemove(data.ProcessID, out _);
    }

    private readonly record struct PendingImage(string ShortName, string ProcessName, long Tick);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, PendingImage> _pendingImage = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, (string Path, long Tick)> _earlyImage = new();

    private const long ImageMatchWindowMs = 10_000;

    private void EmitProcessStarted(int pid, string image, string? processName)
    {
        if (_scanCallback == null || !File.Exists(image)) return;
        _scanCallback(new ScanEvent(ScanEventKind.ProcessStarted,
            image, pid, processName, DateTimeOffset.UtcNow));
    }

    private void RememberPendingImage(int pid, string shortName, string? processName)
    {
        if (_pendingImage.Count > 256) PruneImageMaps();
        _pendingImage[pid] = new PendingImage(Path.GetFileName(shortName), processName ?? "", Environment.TickCount64);
    }

    private string? TakeEarlyImage(int pid, string shortName)
    {
        if (!_earlyImage.TryRemove(pid, out var e)) return null;
        if (Environment.TickCount64 - e.Tick > ImageMatchWindowMs) return null;
        return ImageNameMatches(e.Path, shortName) ? e.Path : null;
    }

    private static bool ImageNameMatches(string fullPath, string shortName)
    {
        string name = Path.GetFileName(shortName ?? "");
        if (name.Length == 0) return true;
        return Path.GetFileName(fullPath).StartsWith(name, StringComparison.OrdinalIgnoreCase);
    }

    private static bool LooksLikeLibrary(string file)
        => file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".ocx", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".cpl", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".drv", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".mui", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".winmd", StringComparison.OrdinalIgnoreCase);

    private void ResolveImageFromLoad(ImageLoadTraceData data)
    {
        string file = data.FileName ?? "";
        int pid = data.ProcessID;
        if (pid <= 4 || !IsDrivePath(file) || LooksLikeLibrary(file)) return;

        if (_pendingImage.TryRemove(pid, out var pending))
        {
            if (Environment.TickCount64 - pending.Tick > ImageMatchWindowMs
                || !ImageNameMatches(file, pending.ShortName))
                return;
            _tracker.UpdateImagePath(pid, file);
            EmitProcessStarted(pid, file, pending.ProcessName);
            return;
        }

        if (_earlyImage.Count > 256) PruneImageMaps();
        _earlyImage.TryAdd(pid, (file, Environment.TickCount64));
    }

    private void PruneImageMaps()
    {
        long now = Environment.TickCount64;
        foreach (var kv in _pendingImage)
            if (now - kv.Value.Tick > ImageMatchWindowMs) _pendingImage.TryRemove(kv.Key, out _);
        foreach (var kv in _earlyImage)
            if (now - kv.Value.Tick > ImageMatchWindowMs) _earlyImage.TryRemove(kv.Key, out _);
    }

    private void OnRegistrySet(RegistryTraceData data)
    {
        if (!_config.RegistryMonitorEnabled) return;

        string key = data.KeyName ?? "";
        bool autostart = IsAutostartKey(key);

        _tracker.RecordRegistryOp(data.ProcessID,
            autostart ? ChangeKind.RegAutostart : ChangeKind.RegSet,
            key, data.ValueName, autostart);
        NoteRegistryAuthor(key, data.ProcessID);
        _rules?.RegistrySet(data.ProcessID, key, data.ValueName);

        AnalyzeIfRelevant(data.ProcessID);
    }

    private void OnRegistryCreate(RegistryTraceData data)
    {
        if (!_config.RegistryMonitorEnabled) return;

        string key = data.KeyName ?? "";
        _tracker.RecordRegistryOp(data.ProcessID, ChangeKind.RegCreate, key, null, IsAutostartKey(key));
        NoteRegistryAuthor(key, data.ProcessID);
        _rules?.RegistryCreated(data.ProcessID, key);

        string? svc = ExtractServiceName(key);
        if (svc != null)
        {
            _tracker.RecordServiceOp(data.ProcessID, svc);
            AnalyzeIfRelevant(data.ProcessID);
        }
    }

    private void OnRegistryDelete(RegistryTraceData data)
    {
        if (!_config.RegistryMonitorEnabled) return;
        _tracker.RecordRegistryOp(data.ProcessID, ChangeKind.RegDelete,
            data.KeyName ?? "", data.ValueName, false);
        NoteRegistryAuthor(data.KeyName ?? "", data.ProcessID);
        _rules?.RegistryDeleted(data.ProcessID, data.KeyName ?? "",
                                string.IsNullOrEmpty(data.ValueName) ? null : data.ValueName);
    }

    private void NoteRegistryAuthor(string key, int pid)
    {
        if (!RegistryWriters.Matches(key, out var area)) return;
        var image = _tracker.GetProcess(pid)?.ImagePath;
        if (string.IsNullOrEmpty(image))
        {
            try { image = NativeProcess.GetImagePath(pid); } catch { image = null; }
        }
        RegistryWriters.Note(area, pid, image);
    }

    private static bool MayCreateFile(FileIOCreateTraceData data)
    {
        try { return data.CreateDisposition != CreateDisposition.OPEN_EXISTING; }
        catch { return true; }
    }

    private void OnFileCreate(FileIOCreateTraceData data)
    {
        if (!_config.ProcessMonitorEnabled) return;

        string raw = data.FileName ?? "";

        if (DefenseTamper.IsRawDiskPath(raw))
            NoteRawDiskOpened(data.ProcessID, raw);

        string path = ResolveDevicePath(raw);
        if (string.IsNullOrEmpty(path)) return;

        if (_secrets is not null && _config.BehaviorMonitorEnabled && SecretStore.HasSecretName(path))
            _secrets.Opened(data.ProcessID, path);

        bool mayCreate = MayCreateFile(data);
        if (mayCreate)
        {
            _tracker.RecordFileOp(data.ProcessID, ChangeKind.FileCreate, path);
            _rules?.FileCreated(data.ProcessID, path);
        }
        else if (_scanCallback != null && _config.ScanOnRead && !_config.BehaviorOnly
                 && OpenWorthScanning(data.ProcessID, path))
            _scanCallback(new ScanEvent(ScanEventKind.FileOpened, path, data.ProcessID, null, DateTimeOffset.UtcNow));

        if (path.Contains(@"\System32\Tasks\", StringComparison.OrdinalIgnoreCase))
        {
            _tracker.RecordScheduledTask(data.ProcessID, path);
            AnalyzeIfRelevant(data.ProcessID);
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, bool> _ownOpener = new();
    private List<string>? _openExtSource;
    private HashSet<string> _openExts = new(StringComparer.OrdinalIgnoreCase);

    private bool OpenWorthScanning(int pid, string path)
    {
        if (pid <= 4 || pid == Environment.ProcessId) return false;
        if (!OpenExtensionWatched(path)) return false;
        if (SystemGuard.IsProtectedPath(path) || SystemGuard.IsOwnComponent(path)) return false;
        bool own = _ownOpener.GetOrAdd(pid, p =>
        {
            string? img = null;
            try { img = _tracker.GetProcess(p)?.ImagePath ?? NativeProcess.GetImagePath(p); } catch { }
            return !string.IsNullOrEmpty(img) && SystemGuard.IsOwnComponent(img);
        });
        return !own;
    }

    private bool OpenExtensionWatched(string path)
    {
        if (_config.ScanAllExtensions) return true;
        var src = _config.WatchedExtensions;
        if (!ReferenceEquals(src, _openExtSource))
        {
            _openExts = new HashSet<string>(src ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
            _openExtSource = src;
        }
        var ext = Path.GetExtension(path);
        return ext.Length > 0 && _openExts.Contains(ext);
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, bool> _worthFollowing = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, long> _lastAnalyzeMs = new();

    private bool WorthFollowing(int pid)
    {
        if (pid <= 4 || pid == Environment.ProcessId) return false;
        return _worthFollowing.GetOrAdd(pid, p =>
        {
            var process = _tracker.GetProcess(p);
            string? img = process?.ImagePath;
            if (string.IsNullOrEmpty(img))
            {
                try { img = NativeProcess.GetImagePath(p); } catch { }
            }
            if (string.IsNullOrEmpty(img)) return true;
            if (SystemGuard.IsOwnComponent(img)) return false;
            if (ProgramIdentity.ScriptOf(process) is not null) return true;
            if (ProgramIdentity.IsPartOfWindows(img)) return ResolveOffenderPid(p) > 0;
            if (!Hips.HipsTrust.IsTrustedProgram(img)) return true;
            return !Hips.HipsTrust.TrustSignedInUserArea && Hips.HipsTrust.InUserWritableArea(img);
        });
    }

    private void OnFileWrite(FileIOReadWriteTraceData data)
    {
        if (!_rawDiskOpened.IsEmpty && _rawDiskOpened.ContainsKey(data.ProcessID)
            && data.FileName is { Length: > 0 and < 64 } target && DefenseTamper.IsRawDiskPath(target))
        {
            CheckRawDiskWrite(data.ProcessID, target);
            return;
        }
        if (!_config.BehaviorFileTrackingEnabled) return;
        if (!_config.BehaviorMonitorEnabled) return;
        System.Threading.Interlocked.Increment(ref _fileSeen);
        if (!WorthFollowing(data.ProcessID)) return;
        System.Threading.Interlocked.Increment(ref _fileKept);
        string path = ResolveDevicePath(data.FileName ?? "");
        if (string.IsNullOrEmpty(path)) return;
        if (SystemGuard.IsProtectedPath(path)) return;
        _tracker.RecordFileOp(data.ProcessID, ChangeKind.FileModify, path);
        AnalyzeIfRelevant(data.ProcessID);
    }

    private void OnFileDelete(FileIOInfoTraceData data)
    {
        if (!_config.BehaviorFileTrackingEnabled) return;
        if (!_config.BehaviorMonitorEnabled) return;
        System.Threading.Interlocked.Increment(ref _fileSeen);
        if (!WorthFollowing(data.ProcessID)) return;
        System.Threading.Interlocked.Increment(ref _fileKept);
        string path = ResolveDevicePath(data.FileName ?? "");
        if (string.IsNullOrEmpty(path)) return;
        if (SystemGuard.IsProtectedPath(path)) return;

        _tracker.RecordFileOp(data.ProcessID, ChangeKind.FileDelete, path);
        _rules?.FileDeleted(data.ProcessID, path);
    }

    private void AnalyzeIfRelevant(int pid)
    {
        if (_alertCallback == null || !_config.BehaviorMonitorEnabled) return;

        long tick = Environment.TickCount64;
        if (tick - _lastAnalyzeMs.GetOrAdd(pid, 0) < AnalyzeIntervalMs)
        {
            _pendingAnalysis[pid] = 0;
            ArmPendingAnalysis();
            return;
        }
        _lastAnalyzeMs[pid] = tick;
        _pendingAnalysis.TryRemove(pid, out _);
        AnalyzeNow(pid);
    }

    private const int AnalyzeIntervalMs = 500;
    private readonly ConcurrentDictionary<int, byte> _pendingAnalysis = new();
    private readonly System.Threading.Timer _pendingTimer;
    private int _pendingArmed;

    private void ArmPendingAnalysis()
    {
        if (System.Threading.Interlocked.CompareExchange(ref _pendingArmed, 1, 0) != 0) return;
        try { _pendingTimer.Change(AnalyzeIntervalMs + 50, System.Threading.Timeout.Infinite); }
        catch (ObjectDisposedException) { }
    }

    private void RunPendingAnalysis()
    {
        try
        {
            foreach (var pid in _pendingAnalysis.Keys)
            {
                long tick = Environment.TickCount64;
                bool exited = _tracker.HasExited(pid);
                if (!exited && _lastAnalyzeMs.TryGetValue(pid, out var last) && tick - last < AnalyzeIntervalMs) continue;
                if (!_pendingAnalysis.TryRemove(pid, out _)) continue;
                if (!exited) _lastAnalyzeMs[pid] = tick;
                AnalyzeNow(pid);
            }
        }
        catch (Exception ex) { Log.Error("ETW", $"Deferred analysis error: {ex.Message}"); }
        finally
        {
            System.Threading.Interlocked.Exchange(ref _pendingArmed, 0);
            if (!_pendingAnalysis.IsEmpty) ArmPendingAnalysis();
        }
    }

    private void AnalyzeNow(int pid)
    {
        var proc = _tracker.GetProcess(pid);
        if (proc == null) return;
        if (pid == Environment.ProcessId) return;

        var blame = proc;
        bool viaTrustedTool = false;
        if (SystemGuard.IsTrustedImage(proc.ImagePath) && !RunsUntrustedScript(proc))
        {
            int offender = ResolveOffenderPid(pid);
            if (offender <= 0 || offender == pid) return;
            var owner = _tracker.GetProcess(offender);
            if (owner == null) return;
            blame = owner;
            viaTrustedTool = true;
        }

        if (SystemGuard.IsOwnComponent(proc.ImagePath) && !SystemGuard.IsInQuarantine(proc.ImagePath))
            return;
        if (SystemGuard.IsOwnComponent(blame.ImagePath) && !SystemGuard.IsInQuarantine(blame.ImagePath))
            return;

        if (Hips.HipsSelfGuard.IsOwnProcessTree(blame.Pid)) return;

        string subject = ProgramIdentity.SubjectOf(blame);
        var reported = _lastAlerted.GetOrAdd(pid, _ => new ConcurrentDictionary<string, long>());
        long now = Environment.TickCount64;

        var found = BehaviorAnalyzer.Analyze(_tracker, pid, _config, viaTrustedTool)
            .Where(a => !a.Command && (a.Severity == BehaviorSeverity.High || _hipsCovers?.Invoke(a.Category, subject) == true))
            .OrderBy(BehaviorAnalyzer.Urgency);
        foreach (var alert in found)
        {
            long pause = BehaviorAnalyzer.IsSevere(alert.Category) ? SevereRepeatMs : RepeatMs;
            if (reported.TryGetValue(alert.Category, out long last) && now - last < pause) continue;
            reported[alert.Category] = now;

            if (!SurvivesSignature(alert.Category)
                && (ProgramIdentity.HasSignature(blame) || UnpackedBySignedInstaller(blame)))
            {
                Log.Info("Behavior", $"Skipped alert {alert.Category} for PID {blame.Pid} " +
                                     $"({blame.Name}) — the program carries a valid digital signature.");
                continue;
            }

            var worst = !viaTrustedTool ? alert : alert with
            {
                Pid = blame.Pid,
                ProcessName = blame.Name,
                Description = $"{alert.Description} (przez {proc.Name})",
            };
            try { _alertCallback?.Invoke(worst, blame); }
            catch (Exception ex) { Log.Error("ETW", $"Alert callback error: {ex.Message}"); }
            return;
        }
    }

    private const long SevereRepeatMs = 3_000;
    private const long RepeatMs = 60_000;

    private bool UnpackedBySignedInstaller(ProcessInfo proc)
    {
        if (!Hips.HipsTrust.TrustSignedInUserArea) return false;
        if (string.IsNullOrEmpty(proc.ImagePath)) return false;
        if (!proc.ImagePath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) return false;

        int pid = proc.ParentPid;
        for (int i = 0; i < 4 && pid > 4; i++)
        {
            var parent = _tracker.GetProcess(pid);
            if (parent == null) return false;
            if (SystemGuard.HasValidSignature(parent.ImagePath)) return true;
            pid = parent.ParentPid;
        }
        return false;
    }

    private static bool SurvivesSignature(string? category) => category switch
    {
        "LolBinAbuse" or "SuspiciousChain" or "Persistence" or "DefenseImpairment"
            or "ShadowCopyDeletion" or "Ransomware" or "RansomNote" or "EncryptionEntropy"
            or "RansomExtension" or "RawDiskWrite" or "ProcessSpoofing"

            or "LolBinHiddenScript" or "LolBinDownload" or "LolBinRemoteScript" or "LolBinWmic"
            or "AccountChange" or "CriticalProcessKill" or "ExplorerTamper"
            or "CryptoMiner" or "ReconBurst" or "AnonymisedC2"

            or "UnsignedModuleLoad" => true,
        _ => false,
    };

    private readonly Dictionary<string, bool> _moduleTrust = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _moduleReported = new(StringComparer.OrdinalIgnoreCase);

    private void OnImageLoad(ImageLoadTraceData data)
    {
        if (_config.ProcessMonitorEnabled)
        {
            try { ResolveImageFromLoad(data); }
            catch (Exception ex) { Log.Debug("ETW", $"image resolve: {ex.Message}"); }
        }

        if (_alertCallback == null || !_config.BehaviorMonitorEnabled) return;

        try
        {
            var file = data.FileName;
            if (string.IsNullOrEmpty(file)) return;
            if (data.ProcessID <= 4 || data.ProcessID == Environment.ProcessId) return;

            if (!file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                !file.EndsWith(".ocx", StringComparison.OrdinalIgnoreCase)) return;
            _rules?.ModuleLoaded(data.ProcessID, file);

            if (!Hips.HipsTrust.InUserWritableArea(file)) return;
            if (SystemGuard.IsOwnComponent(file)) return;

            var proc = _tracker.GetProcess(data.ProcessID);
            if (proc == null) return;

            if (!SystemGuard.IsTrustedImage(proc.ImagePath)) return;

            if (Hips.HipsTrust.TrustSignedInUserArea && WRozpakowniInstalatora(file)) return;

            if (!ModuleUntrusted(file)) return;
            if (!_moduleReported.Add(proc.ImagePath + "|" + file)) return;

            var alert = new BehaviorAlert(data.ProcessID, proc.Name, BehaviorSeverity.High,
                "UnsignedModuleLoad",
                $"Niepodpisana biblioteka {file} załadowana do zaufanego procesu {proc.Name} " +
                $"({proc.ImagePath}) — podszycie się pod jego reputację (DLL side-loading).");
            _alertCallback(alert, proc);
        }
        catch (Exception ex) { Log.Debug("ETW", $"ImageLoad: {ex.Message}"); }
    }

    private static bool WRozpakowniInstalatora(string dll)
    {
        var dir = Path.GetDirectoryName(dll);
        if (string.IsNullOrEmpty(dir)) return false;
        return dir.Contains(BACKSLASH_TEMP, StringComparison.OrdinalIgnoreCase)
            && dir.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);
    }

    private const string BACKSLASH_TEMP = @"\Temp\";

    private bool ModuleUntrusted(string path)
    {
        string key;
        try { key = path + "|" + File.GetLastWriteTimeUtc(path).Ticks; }
        catch { return false; }
        lock (_moduleTrust)
        {
            if (_moduleTrust.TryGetValue(key, out var cached)) return cached;

            if (_moduleTrust.Count > 4096) _moduleTrust.Clear();
        }

        bool untrusted;
        try { untrusted = !Hips.HipsTrust.IsTrustedProgram(path); }
        catch { untrusted = false; }

        lock (_moduleTrust) _moduleTrust[key] = untrusted;
        return untrusted;
    }

    private bool IsNetHelperOfNet(ProcessInfo proc)
    {
        if (!Path.GetFileNameWithoutExtension(proc.Name).Equals("net1", StringComparison.OrdinalIgnoreCase)) return false;
        if (proc.ParentPid <= 4) return false;
        var parent = _tracker.GetProcess(proc.ParentPid);
        if (parent == null) return false;
        var name = parent.Name.Length > 0 ? parent.Name : Path.GetFileName(parent.ImagePath);
        return Path.GetFileNameWithoutExtension(name).Equals("net", StringComparison.OrdinalIgnoreCase);
    }

    private void CheckCommandLineAbuse(int pid, string? alreadyReported)
    {
        if (_alertCallback == null || !_config.BehaviorMonitorEnabled) return;
        try
        {
            var proc = _tracker.GetProcess(pid);
            if (proc == null || pid == Environment.ProcessId) return;
            if (SystemGuard.IsOwnComponent(proc.ImagePath)) return;

            if (Hips.HipsSelfGuard.IsOwnCommand(proc.CommandLine)) return;
            if (Hips.HipsSelfGuard.IsOwnProcessTree(pid)) return;
            if (IsNetHelperOfNet(proc)) return;

            foreach (var alert in BehaviorAnalyzer.AnalyzeCommandLine(proc))
                if (alert.Category != alreadyReported) ReportCommand(alert, proc);
        }
        catch (Exception ex) { Log.Debug("ETW", ex.Message); }
    }

    private void ReportCommand(BehaviorAlert alert, ProcessInfo proc)
    {
        int starter = StarterOf(proc.Pid);
        if (starter == proc.Pid)
        {
            _alertCallback!(alert, proc);
            return;
        }

        var origin = starter > 0 ? _tracker.GetProcess(starter) : null;
        if (origin is not null && !ProgramIdentity.HasSignature(origin))
        {
            _tracker.NoteSignal(origin.Pid, new BehaviorSignal(BehaviorAnalyzer.CommandSignal + alert.Category, alert.Category,
                BehaviorSeverity.Medium, alert.Description));
            AnalyzeIfRelevant(origin.Pid);
        }
        _alertCallback!(alert with { Command = true, Origin = origin, CommandLine = proc.CommandLine }, proc);
    }

    private int StarterOf(int pid)
    {
        if (IsStarter(_tracker.GetProcess(pid))) return pid;
        foreach (int ancestor in _tracker.GetLineage(pid, NativeProcess.GetParentPid))
        {
            var process = _tracker.GetProcess(ancestor);
            string image = process?.ImagePath ?? NativeProcess.GetImagePath(ancestor);
            if (SystemGuard.IsCriticalProcess(ancestor, Path.GetFileName(image), image)) break;
            if (IsStarter(process)) return ancestor;
        }
        return 0;
    }

    private static bool IsStarter(ProcessInfo? process)
        => process is not null && process.ImagePath.Contains('\\')
           && (ProgramIdentity.ScriptOf(process) is not null
               || (!ProgramIdentity.IsPartOfWindows(process.ImagePath) && !ProgramIdentity.IsScriptHost(process.ImagePath)));

    private string? CheckSabotageLaunch(int pid, string cmdLine)
    {
        if (_alertCallback == null || !_config.BehaviorMonitorEnabled) return null;
        if (!_config.RansomwareDetect.DefenseTamper) return null;

        var hit = DefenseTamper.Match(cmdLine);
        if (hit == null) return null;
        string text = $"{hit.Value.Description}: {Trunc(cmdLine, 160)}";

        int target = ResolveOffenderPid(pid);
        var proc = _tracker.GetProcess(target > 0 ? target : pid);
        if (proc == null) return null;

        if (target > 0)
        {
            RaiseSpecial(target, proc, new BehaviorAlert(target, proc.Name, BehaviorSeverity.High, hit.Value.Category, text));
            return hit.Value.Category;
        }

        if (SystemGuard.IsOwnComponent(proc.ImagePath) || Hips.HipsSelfGuard.IsOwnCommand(proc.CommandLine)
            || Hips.HipsSelfGuard.IsOwnProcessTree(pid)) return null;
        ReportCommand(new BehaviorAlert(pid, proc.Name, BehaviorSeverity.High, hit.Value.Category, text), proc);
        return hit.Value.Category;
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, string> _rawDiskOpened = new();

    private void NoteRawDiskOpened(int pid, string rawPath)
    {
        if (_alertCallback == null || !_config.BehaviorMonitorEnabled || !_config.RansomwareDetect.RawDiskGuard) return;
        if (_rawDiskOpened.Count > 256) _rawDiskOpened.Clear();
        if (_rawDiskOpened.TryAdd(pid, rawPath))
            Log.Debug("Precursor", $"PID {pid} {_tracker.GetProcess(pid)?.Name} opened {rawPath}");
    }

    private void CheckRawDiskWrite(int pid, string rawPath)
    {
        int target = ResolveOffenderPid(pid);
        if (target <= 0 || _tracker.GetProcess(target) is not { } proc) return;
        if (!RawDisk.IsInternal(rawPath))
        {
            if (_rawDiskOpened.TryUpdate(pid, "", rawPath))
                Log.Info("Precursor", $"PID {target} {proc.Name} writes directly to {rawPath}, an external or virtual disk, no reaction.");
            return;
        }
        RaiseSpecial(target, proc, new BehaviorAlert(target, proc.Name, BehaviorSeverity.High, "RawDiskWrite",
            Malward.Engine.Util.Loc.F("Zapis wprost na dysk, z pominięciem systemu plików: {0}", rawPath)));
    }

    private static bool RunsUntrustedScript(ProcessInfo? proc) => ProgramIdentity.ScriptOf(proc) is not null;

    private int ResolveRuleOwner(int pid)
    {
        int owner = ResolveOffenderPid(pid);
        for (int depth = 0; depth < 6 && owner > 0; depth++)
        {
            var program = _tracker.GetProcess(owner);
            if (program is null || RunsUntrustedScript(program)
                || !Malward.Engine.Util.SystemFileCheck.IsSignedByMicrosoft(program.ImagePath)) return owner;
            int above = ResolveOffenderPid(program.ParentPid);
            if (above == owner) return owner;
            owner = above;
        }
        return owner;
    }

    private int ResolveOffenderPid(int pid)
    {
        var self = _tracker.GetProcess(pid);
        var selfImg = self?.ImagePath;
        if (string.IsNullOrEmpty(selfImg)) selfImg = NativeProcess.GetImagePath(pid);
        if (SystemGuard.IsOwnComponent(selfImg) && !SystemGuard.IsInQuarantine(selfImg)) return 0;
        if (!string.IsNullOrEmpty(selfImg) && !SystemGuard.IsTrustedImage(selfImg))
            return pid;
        if (RunsUntrustedScript(self)) return pid;

        foreach (var anc in _tracker.GetLineage(pid, NativeProcess.GetParentPid))
        {
            var img = _tracker.HasExited(anc) ? "" : NativeProcess.GetImagePath(anc);
            if (string.IsNullOrEmpty(img)) img = _tracker.GetProcess(anc)?.ImagePath ?? "";
            string name = string.IsNullOrEmpty(img) ? "" : Path.GetFileName(img);
            if (SystemGuard.IsCriticalProcess(anc, name, img)) break;
            if (!string.IsNullOrEmpty(img) && !SystemGuard.IsTrustedImage(img)) return anc;
            if (RunsUntrustedScript(_tracker.GetProcess(anc))) return anc;
        }
        return 0;
    }

    private void RaiseSpecial(int pid, ProcessInfo proc, BehaviorAlert alert)
    {
        if (SystemGuard.IsOwnComponent(proc.ImagePath) && !SystemGuard.IsInQuarantine(proc.ImagePath))
            return;
        var now = DateTime.UtcNow;
        var key = (pid, alert.Category);
        if (_lastPrecursor.TryGetValue(key, out var last) && (now - last).Duration().TotalSeconds < 3) return;
        if (_lastPrecursor.Count > 512) _lastPrecursor.Clear();
        _lastPrecursor[key] = now;
        Log.Alert("Precursor", $"[{alert.Category}] PID {pid} {proc.Name}: {alert.Description}");
        try { _alertCallback!(alert, proc); }
        catch (Exception ex) { Log.Error("ETW", $"Alert callback error: {ex.Message}"); }
    }

    private static string Trunc(string s, int max)
        => string.IsNullOrEmpty(s) ? "" : (s.Length <= max ? s : s[..max] + "…");

    private static bool IsAutostartKey(string keyName)
        => !string.IsNullOrEmpty(keyName)
        && AutostartKeys.Any(a => keyName.Contains(a, StringComparison.OrdinalIgnoreCase));

    private static string? ExtractServiceName(string keyName)
    {
        if (string.IsNullOrEmpty(keyName)) return null;
        const string marker = @"\Services\";
        int idx = keyName.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return null;

        string rest = keyName[(idx + marker.Length)..];
        if (rest.Length == 0) return null;

        int slash = rest.IndexOf('\\');
        string name = slash < 0 ? rest : rest[..slash];

        return slash < 0 && name.Length > 0 ? name : null;
    }

    private static string? ImageFromCommandLine(string cmdLine, string shortName)
    {
        string s = cmdLine.TrimStart();
        if (s.Length < 4) return null;

        var candidates = new List<string>(4);
        if (s[0] == '"')
        {
            int end = s.IndexOf('"', 1);
            if (end > 1) candidates.Add(s.Substring(1, end - 1));
        }
        else
        {
            int from = 0;
            for (int i = 0; i < 4; i++)
            {
                int sp = s.IndexOf(' ', from);
                candidates.Add(sp < 0 ? s : s.Substring(0, sp));
                if (sp < 0) break;
                from = sp + 1;
            }
        }

        foreach (var c in candidates)
        {
            if (!IsDrivePath(c)) continue;
            foreach (var path in new[] { c, c + ".exe" })
            {
                try
                {
                    if (File.Exists(path) && ImageNameMatches(path, shortName)) return Path.GetFullPath(path);
                }
                catch { }
            }
        }
        return null;
    }

    private static bool IsDrivePath(string path)
        => path.Length > 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/');

    private string ResolveProcessImage(ProcessTraceData data)
    {
        string path = "";
        try { path = ResolveDevicePath(data.KernelImageFileName ?? ""); } catch { }
        if (IsDrivePath(path)) return path;

        try { path = NativeProcess.GetImagePath(data.ProcessID) ?? ""; } catch { path = ""; }
        if (IsDrivePath(path)) return path;
        path = ImageFromCommandLine(data.CommandLine ?? "", data.ImageFileName ?? "") ?? "";
        if (IsDrivePath(path)) return path;

        return ResolveDevicePath(data.ImageFileName ?? "");
    }

    private string ResolveDevicePath(string devicePath)
    {
        if (string.IsNullOrEmpty(devicePath)) return devicePath;
        foreach (var (device, letter) in _deviceMap)
            if (devicePath.StartsWith(device, StringComparison.OrdinalIgnoreCase))
                return letter + devicePath[device.Length..];
        return devicePath;
    }

    private static Dictionary<string, string> BuildDeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                var letter = drive.Name.TrimEnd('\\');
                var sb     = new StringBuilder(512);
                if (QueryDosDevice(letter, sb, sb.Capacity) > 0)
                    map[sb.ToString()] = letter;
            }
            catch { }
        }
        return map;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath, int maxLength);

    public void Dispose()
    {
        Stop();
        _pendingTimer.Dispose();
    }
}
