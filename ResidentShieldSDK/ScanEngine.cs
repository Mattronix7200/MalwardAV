using System.Diagnostics;
using System.Security.Cryptography;

namespace Malward.ResidentShield;

public enum ScanVerdict { Clean, Threat, Suspicious, Unknown, Error }

public sealed record ScanResult(
    string      FilePath,
    ScanVerdict Verdict,
    string?     ThreatName,
    string?     Detail,
    string?     Sha256 = null,
    string?     Md5    = null,
    bool        CloudChecked = false);

internal readonly record struct FileHashes(string Md5, string Sha256);

public sealed class ScanEngine : IDisposable
{
    private readonly ShieldConfig    _config;
    private readonly string          _malscanPath;
    private readonly VpsLookup       _vps;
    private readonly WhitelistLookup _whitelist;
    private readonly Malward.Engine.Util.VulnerableDriverList _byod =
        new(System.IO.Path.Combine(Malward.Engine.Util.Paths.DataDir, "vps-ex04.vdeb"));
    private readonly long            _maxBytes;

    private readonly ScanVerdictCache _verdictCache = new(TimeSpan.FromMinutes(30));

    private Malward.Engine.Core.ScanPipeline? _pipeline;
    private readonly object _pipelineGate = new();
    private int _pipelineFailures;
    private DateTime _pipelineRetryUtc = DateTime.MinValue;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (long Size, DateTime Mtime, FileHashes H)>
        _hashMemo = new(StringComparer.OrdinalIgnoreCase);
    private const int HashMemoMax = 8192;

    private FileHashes HashesCached(string path)
    {
        long size; DateTime mt;
        try { var fi = new FileInfo(path); size = fi.Length; mt = fi.LastWriteTimeUtc; }
        catch { return ComputeHashes(path); }
        if (_hashMemo.TryGetValue(path, out var e) && e.Size == size && e.Mtime == mt)
            return e.H;

        var h = ComputeHashes(path);
        if (_hashMemo.Count > HashMemoMax) _hashMemo.Clear();
        _hashMemo[path] = (size, mt, h);
        return h;
    }

    public string MalscanPath => _malscanPath;

    public ScanEngine(ShieldConfig config)
    {
        _config      = config;
        _malscanPath = FindMalscan(config.MalscanPath);
        Malward.Engine.Vdeb.HashOverlay.Loaded = static text => Log.Info("VPS", text);
        Malward.Engine.Vdeb.HashOverlay.Failed = static text => Log.Error("VPS", text);
        _vps         = new VpsLookup();
        _whitelist   = new WhitelistLookup();
        _maxBytes    = (long)Math.Max(1, config.MaxFileSizeMb) * 1024 * 1024;
        if (_vps.IsAvailable)
            Log.Info("ScanEngine", $"Local VPS database: {_vps.ActivePath}");
        else
            Log.Warn("ScanEngine", "No local VPS database (vps.vdeb) — fast offline " +
                "detection disabled. Run `malscan update` to download it. " +
                "Until then detection depends on the cloud (malscan).");

        if (_whitelist.IsAvailable)
            Log.Info("ScanEngine", $"Whitelist: {_whitelist.ActivePath}");
    }

    private static bool IsCloudClearance(string? detail) =>
        detail != null && detail.StartsWith("VPS→Cloud", StringComparison.Ordinal);

    private bool IsCloudCleared(string sha256) =>
        _verdictCache.TryGet(sha256, out var c, "", "") && c.Verdict == ScanVerdict.Clean && IsCloudClearance(c.Detail);

    public bool CloudRescanActive => _config.CloudEnabled && _config.CloudRescanDetections;

    private string? ByodHit(string md5, string sha256) => _byod.Match(sha256, md5);

    private static string ByodDetection(string byodHash) =>
        Malward.Engine.Core.DetectionNames.Prefix
        + (byodHash.Length >= 8 ? byodHash.Substring(0, 8) : byodHash).ToLowerInvariant();

    private enum TrustReason { None, SystemFile, OwnComponent, Whitelist }

    private TrustReason TrustOf(string filePath, string md5, string sha256)
    {
        if (ByodHit(md5, sha256) != null) return TrustReason.None;
        if (Malward.Engine.Util.SystemFileCheck.IsGenuineSystemFile(filePath)) return TrustReason.SystemFile;
        if (SystemGuard.IsOwnComponent(filePath)) return TrustReason.OwnComponent;
        if (_whitelist.IsWhitelisted(md5, sha256)) return TrustReason.Whitelist;
        return TrustReason.None;
    }

    private bool IsTrusted(string filePath, string md5, string sha256)
        => TrustOf(filePath, md5, sha256) != TrustReason.None;

    public bool IsBehaviorTrusted(string filePath)
    {
        try
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;
            if (SystemGuard.IsOwnComponent(filePath)) return true;
            var h = HashesCached(filePath);
            if (ByodHit(h.Md5, h.Sha256) != null) return false;
            if (SystemGuard.IsProtectedPath(filePath)) return true;
            if (_vps.Lookup(h.Md5, h.Sha256) != null) return false;
            if (_whitelist.IsWhitelisted(h.Md5, h.Sha256)) return true;
            // Podpis sprawdzany na koncu, po BYOVD i po bazie VPS, zeby zaden z tych
            // werdyktow nie dal sie nim przebic. Wlaczany tylko na profilu niskim i
            // domyslnym - patrz BehaviorTrust.Apply.
            if (BehaviorTrust.TrustValidSignature && BehaviorTrust.HasTrustedPublisher(filePath))
                return true;
            return false;
        }
        catch { return false; }
    }

    public async Task<ScanResult> ScanAsync(string filePath, CancellationToken ct = default)
    {
        if (!File.Exists(filePath))
            return new ScanResult(filePath, ScanVerdict.Unknown, null, "plik nie istnieje");

        try
        {
            long size = new FileInfo(filePath).Length;
            if (size > _maxBytes)
                return new ScanResult(filePath, ScanVerdict.Unknown, null,
                    $"plik > {_config.MaxFileSizeMb} MB — pominięto");
        }
        catch {  }

        if (!await WaitFileReadyAsync(filePath, ct))
            return new ScanResult(filePath, ScanVerdict.Error, null, "plik zablokowany");

        FileHashes hashes;
        try { hashes = HashesCached(filePath); }
        catch { return new ScanResult(filePath, ScanVerdict.Error, null, "błąd odczytu pliku"); }
        string sha256 = hashes.Sha256;
        string md5    = hashes.Md5;

        if (ByodHit(md5, sha256) is { } byodHash)
        {
            var byodName = ByodDetection(byodHash);
            Log.Alert("BYOD", $"Vulnerable driver {Path.GetFileName(filePath)} -> {byodName}");
            return new ScanResult(filePath, ScanVerdict.Threat, byodName,
                "VulnerableDriver", sha256, md5);
        }

        var detection = _vps.Lookup(md5, sha256);
        bool whitelistConflict = false;
        if (detection != null)
        {
            var trust = TrustOf(filePath, md5, sha256);
            bool cloudReady = CloudRescanActive && Pipeline() != null;
            if (trust == TrustReason.Whitelist && cloudReady)
            {
                whitelistConflict = true;
                Log.Warn("VPS", $"{Path.GetFileName(filePath)} is listed as {detection} and is also on the whitelist — the cloud engines decide.");
            }
            else if (trust != TrustReason.None)
            {
                Log.Info("VPS", $"VPS hit ignored ({trust}): " + Path.GetFileName(filePath));
                return new ScanResult(filePath, ScanVerdict.Clean, null, "whitelisted", sha256, md5);
            }
            else if (!cloudReady)
            {
                Log.Alert("VPS", $"HIT {Path.GetFileName(filePath)} → {detection}");
                return new ScanResult(filePath, ScanVerdict.Threat, detection, "VPS local", sha256, md5);
            }
            if (!whitelistConflict) Log.Info("VPS", $"HIT {Path.GetFileName(filePath)} → {detection}; confirming with the cloud before acting.");
        }

        if (detection == null && string.IsNullOrEmpty(_malscanPath) && Pipeline() == null)
            return new ScanResult(filePath, ScanVerdict.Unknown, null, "silnik skanowania niedostępny", sha256, md5);

        if ((detection == null || IsCloudCleared(sha256)) && _verdictCache.TryGet(sha256, out var hit, filePath, md5))
        {
            Log.Debug("Cache", $"Verdict from cache ({hit.Verdict}): {Path.GetFileName(filePath)}");
            return hit;
        }

        if (HasMarkOfTheWeb(filePath))
            Log.Debug("Reputation", $"File downloaded from the internet (MOTW): {Path.GetFileName(filePath)}");

        ScanResult result;
        try { result = await ScanInProcessAsync(filePath, sha256, ct); }
        catch (Exception ex) when (detection != null && ex is not OperationCanceledException)
        {
            result = new ScanResult(filePath, ScanVerdict.Error, null, ex.Message, sha256, md5);
        }

        if (detection != null)
        {
            if (whitelistConflict && result.Verdict != ScanVerdict.Threat)
            {
                Log.Info("VPS", $"{Path.GetFileName(filePath)}: the cloud engines did not confirm {detection} ({result.Detail}) — the whitelist entry stands.");
                var clean = new ScanResult(filePath, ScanVerdict.Clean, null, "whitelisted", sha256, md5);
                if (result.Verdict == ScanVerdict.Clean) _verdictCache.Set(sha256, clean);
                return clean;
            }
            if (result.Verdict == ScanVerdict.Clean)
            {
                Log.Info("VPS", $"{Path.GetFileName(filePath)}: the cloud did not confirm {detection} ({result.Detail}) — treated as clean.");
                _verdictCache.Set(sha256, result);
                return result with { Md5 = md5 };
            }
            if (result.Verdict != ScanVerdict.Threat)
                result = new ScanResult(filePath, ScanVerdict.Threat, detection, "VPS local", sha256, md5);
            Log.Alert("VPS", $"HIT {Path.GetFileName(filePath)} → {result.ThreatName} ({result.Detail})");
            _verdictCache.Set(sha256, result);
            return result with { Md5 = md5 };
        }

        if (result.Verdict == ScanVerdict.Threat && !_whitelist.IsAvailable)
        {
            Log.Warn("ScanEngine", $"{Path.GetFileName(filePath)} was flagged as "
                                 + $"{result.ThreatName} but the whitelist database is not on disk yet "
                                 + "— holding the verdict instead of acting on it, because the one "
                                 + "database that could clear this file is missing.");
            return new ScanResult(filePath, ScanVerdict.Unknown, null,
                                  "deferred: no whitelist yet", sha256, md5);
        }

        _verdictCache.Set(sha256, result);

        return result with { Md5 = md5 };
    }

    public ScanResult QuickVerdict(string filePath) => QuickVerdict(filePath, out _);

    public ScanResult QuickVerdict(string filePath, out ProcRep rep)
    {
        rep = ProcRep.Unknown;
        try
        {
            if (!File.Exists(filePath))
                return new ScanResult(filePath, ScanVerdict.Unknown, null, "brak pliku");

            if (SystemGuard.IsProtectedPath(filePath) || SystemGuard.IsOwnComponent(filePath))
                rep = ProcRep.SystemTrusted;

            long size = new FileInfo(filePath).Length;
            if (size <= 0 || size > _maxBytes)
                return new ScanResult(filePath, ScanVerdict.Unknown, null, "rozmiar");

            var hashes = HashesCached(filePath);
            var det = _vps.Lookup(hashes.Md5, hashes.Sha256);
            if (det != null && _verdictCache.TryGet(hashes.Sha256, out var cached, filePath, hashes.Md5)
                && cached.Verdict == ScanVerdict.Clean && IsCloudClearance(cached.Detail))
                det = null;
            if (det != null)
            {
                rep = ProcRep.VpsBad;
                if (!IsTrusted(filePath, hashes.Md5, hashes.Sha256))
                    return new ScanResult(filePath, ScanVerdict.Threat, det, "VPS local (gate)", hashes.Sha256, hashes.Md5);

                rep = ProcRep.Whitelisted;
            }
            else if (rep != ProcRep.SystemTrusted)
            {
                if (_whitelist.IsWhitelisted(hashes.Md5, hashes.Sha256))
                    rep = ProcRep.Whitelisted;
                else if (SystemGuard.HasValidSignature(filePath))
                    rep = ProcRep.Whitelisted;
            }
            return new ScanResult(filePath, ScanVerdict.Unknown, null, "vps miss", hashes.Sha256, hashes.Md5);
        }
        catch
        {
            rep = ProcRep.Unknown;
            return new ScanResult(filePath, ScanVerdict.Unknown, null, "quick error");
        }
    }

    private Malward.Engine.Config.Settings? _pipelineSettings;

    private Malward.Engine.Core.ScanPipeline? Pipeline()
    {
        if (_pipeline != null) return _pipeline;
        lock (_pipelineGate)
        {
            if (_pipeline != null) return _pipeline;
            if (DateTime.UtcNow < _pipelineRetryUtc) return null;
            try
            {
                var settings = Malward.Engine.Config.Settings.Load();

                if (!_config.CloudEnabled) settings.CloudScanEnabled = false;
                settings.RealtimeCloudRescan = _config.CloudEnabled && _config.CloudRescanDetections;
                _pipelineSettings = settings;
                _pipeline = new Malward.Engine.Core.ScanPipeline(settings);
                if (_pipelineFailures > 0)
                    Log.Info("ScanEngine", $"In-process engine rebuilt after {_pipelineFailures} failed attempts.");
                else
                    Log.Info("ScanEngine", "Scan engine is running inside the resident process (no separate malscan.exe processes).");
                _pipelineFailures = 0;
                return _pipeline;
            }
            catch (Exception ex)
            {
                _pipelineFailures++;
                var wait = TimeSpan.FromSeconds(Math.Min(60, 5 * _pipelineFailures));
                _pipelineRetryUtc = DateTime.UtcNow + wait;
                Log.Alert("ScanEngine", $"In-process engine is NOT working (attempt {_pipelineFailures}): {ex.Message}. " +
                                        $"Temporarily falling back to malscan.exe, retrying in {wait.TotalSeconds:F0} s.");
                return null;
            }
        }
    }

    public int PipelineFailureCount { get { lock (_pipelineGate) return _pipelineFailures; } }

    private async Task<ScanResult> ScanInProcessAsync(string filePath, string sha256, CancellationToken ct)
    {
        var pipe = Pipeline();
        if (pipe == null) return await ScanViaMalscanAsync(filePath, sha256, ct);

        try
        {
            if (_pipelineSettings != null)
                _pipelineSettings.RealtimeCloudRescan = _config.CloudEnabled && _config.CloudRescanDetections;
            int seconds = Math.Clamp(_config.ScanTimeoutSec, 10, 600);
            if (_config.CloudEnabled && _config.CloudRescanDetections) seconds = Math.Max(seconds, 180);
            var limit = TimeSpan.FromSeconds(seconds);
            var r = await Task.Run(() => pipe.ScanRealtime(filePath), ct).WaitAsync(limit, ct);
            bool cloudChecked = _config.CloudEnabled;

            switch (r.Verdict)
            {
                case Malward.Engine.Core.Verdict.Malware:
                    return new ScanResult(filePath, ScanVerdict.Threat, r.Detection ?? "Unknown",
                                          r.Source, sha256, CloudChecked: cloudChecked);
                case Malward.Engine.Core.Verdict.Clean:
                    return new ScanResult(filePath, ScanVerdict.Clean, null, r.Source, sha256, CloudChecked: cloudChecked);
                case Malward.Engine.Core.Verdict.Skipped:
                {
                    bool encrypted = (r.Source ?? "").Contains("encrypted", StringComparison.OrdinalIgnoreCase);

                    return new ScanResult(filePath,
                        encrypted ? ScanVerdict.Error : ScanVerdict.Unknown, null,
                        encrypted ? "archiwum chronione hasłem — przeskanuj ręcznie w Malward aby podać hasło"
                                  : "pominięty plik",
                        sha256, CloudChecked: cloudChecked);
                }
                default:
                    return new ScanResult(filePath, ScanVerdict.Unknown, null, r.Error ?? "brak werdyktu",
                                          sha256, CloudChecked: cloudChecked);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (TimeoutException)
        {
            return new ScanResult(filePath, ScanVerdict.Error, null, "timeout", sha256);
        }
        catch (Exception ex)
        {
            Log.Warn("ScanEngine", $"In-process scan failed ({ex.Message}) — retrying via malscan.exe.");
            return await ScanViaMalscanAsync(filePath, sha256, ct);
        }
    }

    private async Task<ScanResult> ScanViaMalscanAsync(string filePath, string sha256, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo(_malscanPath, $"scan \"{filePath}\" -silent --realtime")
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
                CreateNoWindow         = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding  = System.Text.Encoding.UTF8,
            };
            psi.Environment["MALWARD_MACHINE_OUTPUT"] = "1";

            if (!_config.CloudEnabled)
                psi.Environment["MALWARD_NO_CLOUD"] = "1";

            using var proc = new Process { StartInfo = psi, EnableRaisingEvents = false };
            proc.Start();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));

            string? detectionName = null;
            string? detectionStage = null;
            bool    hasSkip       = false;
            string? skipCategory  = null;

            while (true)
            {
                string? line;
                try { line = await proc.StandardOutput.ReadLineAsync(timeoutCts.Token); }
                catch (OperationCanceledException) { break; }
                if (line == null) break;

                if (line.StartsWith("DETECTION\t", StringComparison.Ordinal))
                {
                    detectionName = ExtractField(line, "det=");
                    if (string.IsNullOrEmpty(detectionName)) detectionName = "Unknown";
                    detectionStage = ExtractField(line, "source=");
                }
                else if (line.StartsWith("SKIP\t", StringComparison.Ordinal))
                {
                    hasSkip = true;

                    var cat = ExtractField(line, "category=");
                    if (!string.IsNullOrEmpty(cat)) skipCategory = cat;
                }
            }

            try { await proc.WaitForExitAsync(timeoutCts.Token); }
            catch (OperationCanceledException)
            {
                try { proc.Kill(); } catch { }
                return new ScanResult(filePath, ScanVerdict.Error, null, "timeout", sha256);
            }

            bool cloudChecked = _config.CloudEnabled;

            if (detectionName != null)
                return new ScanResult(filePath, ScanVerdict.Threat, detectionName, detectionStage,
                                      sha256, CloudChecked: cloudChecked);
            if (proc.ExitCode == 0)
                return new ScanResult(filePath, ScanVerdict.Clean, null, null, sha256, CloudChecked: cloudChecked);
            if (hasSkip)
            {
                bool encrypted = string.Equals(skipCategory, "encrypted", StringComparison.OrdinalIgnoreCase);

                return new ScanResult(filePath,
                    encrypted ? ScanVerdict.Error : ScanVerdict.Unknown, null,
                    encrypted ? "archiwum chronione hasłem — przeskanuj ręcznie w Malward aby podać hasło"
                              : "pominięty plik",
                    sha256, CloudChecked: cloudChecked);
            }

            return new ScanResult(filePath, ScanVerdict.Unknown, null,
                $"malscan exit {proc.ExitCode}", sha256, CloudChecked: cloudChecked);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return new ScanResult(filePath, ScanVerdict.Error, null, ex.Message, sha256);
        }
    }

    private static async Task<bool> WaitFileReadyAsync(string path, CancellationToken ct)
    {
        long lastLength = -1;
        DateTime lastWrite = default;
        for (int i = 0; i < 12; i++)
        {
            try
            {
                using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read,
                                              FileShare.ReadWrite | FileShare.Delete);
                long length = RandomAccess.GetLength(h);
                DateTime written = File.GetLastWriteTimeUtc(h);
                if (length > 0 && DateTime.UtcNow - written > TimeSpan.FromSeconds(2)) return true;
                if (length == lastLength && written == lastWrite && (length > 0 || i >= 2)) return true;
                lastLength = length;
                lastWrite = written;
            }
            catch (FileNotFoundException) { return true; }
            catch (DirectoryNotFoundException) { return true; }
            catch (UnauthorizedAccessException) { return true; }
            catch (IOException) { }
            try { await Task.Delay(150, ct); } catch { return false; }
        }
        return true;
    }

    private static bool HasMarkOfTheWeb(string path)
    {
        try { return File.Exists(path + ":Zone.Identifier:$DATA"); }
        catch { return false; }
    }

    private static string? ExtractField(string line, string key)
    {
        int idx = line.IndexOf(key, StringComparison.Ordinal);
        if (idx < 0) return null;
        int start = idx + key.Length;
        int end   = line.IndexOf('\t', start);
        return end < 0 ? line[start..] : line[start..end];
    }

    internal static bool IsTrustedScannerHint(string hint)
    {
        if (string.IsNullOrWhiteSpace(hint)) return false;
        try
        {
            var full = Path.GetFullPath(hint);
            var appDir = Path.GetFullPath(Path.GetDirectoryName(
                Environment.ProcessPath ?? AppContext.BaseDirectory) ?? "").TrimEnd(Path.DirectorySeparatorChar);
            if (appDir.Length < 4) return false;
            if (!string.Equals(Path.GetDirectoryName(full)?.TrimEnd(Path.DirectorySeparatorChar), appDir,
                               StringComparison.OrdinalIgnoreCase))
                return false;
            if (!File.Exists(full)) return false;
            return (File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0;
        }
        catch { return false; }
    }

    private static string? AcceptedHint(string hint)
    {
        if (string.IsNullOrWhiteSpace(hint)) return null;
        if (IsTrustedScannerHint(hint)) return Path.GetFullPath(hint);
        Log.Alert("ScanEngine", $"Ignoring malscan_path from the settings — it is outside the program folder: {hint}");
        return null;
    }

    internal static string LocateMalscan(string hint)
    {
        if (AcceptedHint(hint) is { } accepted) return accepted;

        var appDir = Path.GetDirectoryName(
            Environment.ProcessPath ?? AppContext.BaseDirectory) ?? "";

        string[] candidates =
        [
            Path.Combine(appDir, "malscan.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Malward", "malscan.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                "Malward", "malscan.exe"),
        ];

        return Array.Find(candidates, File.Exists) ?? "";
    }

    private static string FindMalscan(string hint)
    {
        if (AcceptedHint(hint) is { } accepted) return accepted;

        var appDir = Path.GetDirectoryName(
            Environment.ProcessPath ?? AppContext.BaseDirectory) ?? "";

        string[] candidates =
        [
            Path.Combine(appDir, "malscan.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Malward", "malscan.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                "Malward", "malscan.exe"),
        ];

        var found = Array.Find(candidates, File.Exists) ?? "";
        Log.Info("ScanEngine", string.IsNullOrEmpty(found)
            ? "WARNING: malscan.exe not found — cloud/heuristics disabled"
            : $"malscan.exe: {found}");
        return found;
    }

    private static FileHashes ComputeHashes(string path)
    {
        const int CHUNK = 1 << 20;
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, CHUNK, FileOptions.SequentialScan);
        using var md5 = MD5.Create();
        using var sha = SHA256.Create();
        var buf = new byte[CHUNK];
        int n;
        while ((n = fs.Read(buf, 0, CHUNK)) > 0)
        {
            md5.TransformBlock(buf, 0, n, null, 0);
            sha.TransformBlock(buf, 0, n, null, 0);
        }
        md5.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return new FileHashes(
            Convert.ToHexString(md5.Hash!).ToLowerInvariant(),
            Convert.ToHexString(sha.Hash!).ToLowerInvariant());
    }

    public void Dispose()
    {
        try { _pipeline?.Dispose(); } catch { }
        _pipeline = null;
        _vps.Dispose();
        _whitelist.Dispose();
    }
}
