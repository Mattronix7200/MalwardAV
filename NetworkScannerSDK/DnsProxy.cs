using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Malward.NetworkScanner;

public sealed class DnsProxy : IDisposable
{
    public const int DefaultPort = 53;
    public const int FallbackPort = 5353;

    private readonly NetworkConfig _config;
    private readonly UrlBlocklist _blocklist;
    private readonly ServerClient _server;
    private readonly ActivityReporter _activity;
    private BlockPageServer? _blockPage;
    private readonly LolBinNetworkTracker _lolBin;

    private readonly BotIpBlocklist _botIps;

    private readonly UrlBlocklist? _urlCache;

    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Thread? _loop;
    private int _activePort;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Verdict, DateTime ExpireUtc)>
        _verdictCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan VerdictCacheTtl = TimeSpan.FromMinutes(5);

    private const int VerdictCacheCap = 5000;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<Task<string>>>
        _inflight = new(StringComparer.OrdinalIgnoreCase);

    public int ActivePort => _activePort;
    public bool IsRunning => _udp != null;

    public DnsProxy(NetworkConfig config, UrlBlocklist blocklist, ServerClient server,
                    ActivityReporter activity, BlockPageServer? blockPage = null,
                    BotIpBlocklist? botIps = null, UrlBlocklist? urlCache = null)
    {
        _urlCache = urlCache;
        _config   = config;
        _blocklist = blocklist;
        _server   = server;
        _activity = activity;
        _blockPage = blockPage;
        _lolBin   = new LolBinNetworkTracker(activity);
        _botIps   = botIps ?? new BotIpBlocklist(System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Malward", "data", "vps-ex01.vdeb"));
    }

    public void Start()
    {
        Stop();
        _udp = TryBind(DefaultPort) ?? TryBind(FallbackPort);
        if (_udp == null)
        {
            Log.Error("DNS",
                $"Failed to open DNS port ({DefaultPort} or {FallbackPort}). " +
                "Check whether the Windows \"DNS Client\" service (Dnscache) is blocking the port, " +
                "or whether another DNS resolver is already listening. Network shield is NOT active.");
            return;
        }

        _cts = new CancellationTokenSource();
        _loop = new Thread(() => ReceiveLoop(_cts.Token))
        {
            IsBackground = true, Name = "DNS-Recv",
        };
        _loop.Start();
        FlushSystemDnsCache("proxy start");
        Log.Info("DNS", $"DNS proxy active on 127.0.0.1:{_activePort}, upstream={_config.UpstreamDns}");
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _udp?.Close(); _udp?.Dispose(); } catch { }
        FlushSystemDnsCache("proxy stop");
        _udp = null;
        try { _loop?.Join(2000); } catch { }
        _loop = null;
        _cts?.Dispose();
        _cts = null;
    }

    private const int UdpConnectionReset = -1744830452;

    internal static void IgnoreConnectionReset(Socket socket)
    {
        if (!OperatingSystem.IsWindows()) return;
        try { socket.IOControl((IOControlCode)UdpConnectionReset, new byte[4], null); }
        catch (Exception ex) { Log.Debug("DNS", $"SIO_UDP_CONNRESET: {ex.Message}"); }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCache();

    private static void FlushSystemDnsCache(string when)
    {
        try
        {
            uint rc = DnsFlushResolverCache();
            Log.Info("DNS", $"system resolver cache flushed ({when}), result={rc}");
        }
        catch (Exception ex) { Log.Debug("DNS", $"resolver cache flush failed: {ex.Message}"); }
    }

    private UdpClient? TryBind(int port)
    {
        try
        {
            var ep = new IPEndPoint(IPAddress.Loopback, port);
            var u = new UdpClient(ep);
            IgnoreConnectionReset(u.Client);
            _activePort = port;
            return u;
        }
        catch (SocketException ex)
        {
            Log.Warn("DNS", $"Bind 127.0.0.1:{port} failed: {ex.SocketErrorCode} ({ex.Message})");
            return null;
        }
        catch (Exception ex)
        {
            Log.Warn("DNS", $"Bind 127.0.0.1:{port} failed: {ex.Message}");
            return null;
        }
    }

    private async void ReceiveLoop(CancellationToken ct)
    {
        var udp = _udp!;
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult req;
            try
            {
                req = await udp.ReceiveAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                Log.Warn("DNS", $"recv error: {ex.Message}");
                continue;
            }

            _ = Task.Run(() => HandleAsync(udp, req, ct));
        }
    }

    private async Task HandleAsync(UdpClient udp, UdpReceiveResult req, CancellationToken ct)
    {
        try
        {
            _activity.ReportQuery();

            string? domain = ParseQName(req.Buffer);
            if (string.IsNullOrEmpty(domain))
            {
                var nx = BuildNxDomain(req.Buffer);
                if (nx != null) await udp.SendAsync(nx, nx.Length, req.RemoteEndPoint);
                return;
            }

            if (_config.IsExcluded(domain))
            {
                await ForwardAsync(udp, req, domain, null, ct, checkBotIps: false);
                return;
            }

            if (_config.BlockDoh && DohGuard.IsDohEndpoint(domain))
            {
                string? who = null;
                try { who = ProcessResolver.ResolveUdpProcess(req.RemoteEndPoint.Port); } catch { }
                Log.Info("DNS", $"encrypted DNS resolver refused: {domain} ({who ?? "?"})");
                var refused = BuildNxDomain(req.Buffer);
                if (refused != null) await udp.SendAsync(refused, refused.Length, req.RemoteEndPoint);
                return;
            }

            string? proc = null;
            try { proc = ProcessResolver.ResolveUdpProcess(req.RemoteEndPoint.Port); }
            catch { }

            try { _lolBin.TryReportLolBinQuery(proc, domain); } catch { }

            if (_adBlock != null && _adBlock.IsBlockedDomainForDns(domain, out var adList))
            {
                string adDet = AdDetectionName(adList);
                _activity.ReportBlock(domain, detection: adDet, source: "adblock", process: proc,
                                      list: adList);
                _blockPage?.NoteBlocked(domain, adDet, "adblock");
                Log.Debug("DNS", $"ad list match: {domain} <- list '{adList}'  proc={proc ?? "?"}");
                var adResp = BuildBlockResponse(req.Buffer);
                if (adResp != null) await udp.SendAsync(adResp, adResp.Length, req.RemoteEndPoint);
                return;
            }

            bool cloudMode = string.Equals(_config.Mode, "local+cloud", StringComparison.OrdinalIgnoreCase);

            bool cloudOnly = _config.IsCloudUrlOnly;

            if (!cloudOnly && _blocklist.IsBlocked(domain, out string? matched))
            {
                string det = BuildDetectionName(domain);
                _activity.ReportBlock(domain, detection: det, source: "local", process: proc);
                _blockPage?.NoteBlocked(domain, det, "local");

                Log.Info("DNS", $"local match: {domain} ← entry '{matched}'  proc={proc ?? "?"}");
                Log.Alert("DNS", $"BLOCK [local] {domain} ({proc ?? "?"})");
                var resp = BuildBlockResponse(req.Buffer);
                if (resp != null) await udp.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                return;
            }

            if (_urlCache != null && _urlCache.IsLoaded && _urlCache.IsBlocked(domain, out string? cached))
            {
                string det = BuildDetectionName(domain);
                _activity.ReportBlock(domain, detection: det, source: "cloud", process: proc);
                _blockPage?.NoteBlocked(domain, det, "cloud");
                Log.Info("DNS", $"cached server verdict: {domain} ← entry '{cached}'  proc={proc ?? "?"}");
                Log.Alert("DNS", $"BLOCK [cloud-cache] {domain} ({proc ?? "?"})");
                var cachedResp = BuildBlockResponse(req.Buffer);
                if (cachedResp != null) await udp.SendAsync(cachedResp, cachedResp.Length, req.RemoteEndPoint);
                return;
            }

            if (cloudMode)
            {
                string verdict = await GetCloudVerdictCachedAsync(domain, DeepScanWait, ct);
                if (string.Equals(verdict, "malware", StringComparison.OrdinalIgnoreCase))
                {
                    string det = BuildDetectionName(domain);
                    _activity.ReportBlock(domain, detection: det, source: "cloud", process: proc);
                    _blockPage?.NoteBlocked(domain, det, "cloud");
                    Log.Alert("DNS", $"BLOCK [cloud] {domain} ({proc ?? "?"})");
                    var resp = BuildBlockResponse(req.Buffer);
                    if (resp != null) await udp.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                    return;
                }

                if (cloudOnly && verdict == VerdictUnavailable && FallbackDatabaseReady()
                                                              && _blocklist.IsBlocked(domain, out string? fallback))
                {
                    string det = BuildDetectionName(domain);
                    _activity.ReportBlock(domain, detection: det, source: "local", process: proc);
                    _blockPage?.NoteBlocked(domain, det, "local");
                    Log.Info("DNS", $"cloud unavailable, local fallback match: {domain} ← entry '{fallback}'  proc={proc ?? "?"}");
                    Log.Alert("DNS", $"BLOCK [local-fallback] {domain} ({proc ?? "?"})");
                    var resp = BuildBlockResponse(req.Buffer);
                    if (resp != null) await udp.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                    return;
                }
            }

            await ForwardAsync(udp, req, domain, proc, ct);
        }
        catch (Exception ex)
        {
            Log.Warn("DNS", $"handler error: {ex.Message}");
        }
    }

    private const string VerdictUnavailable = "unavailable";
    private static readonly TimeSpan UnavailableTtl = TimeSpan.FromSeconds(30);

    private int _fallbackLoadLogged;

    private bool FallbackDatabaseReady()
    {
        bool ready = _blocklist.EnsureLoadedInBackground();
        if (!ready)
        {
            if (Interlocked.CompareExchange(ref _fallbackLoadLogged, 1, 0) == 0)
                Log.Info("DNS", "Cloud URL lookup unavailable — loading the local URL database in the background; queries are forwarded upstream until it is ready.");
        }
        else if (Interlocked.CompareExchange(ref _fallbackLoadLogged, 0, 1) == 1)
        {
            Log.Info("DNS", "Local URL database ready — cloud-only fallback is now serving lookups.");
        }
        return ready;
    }


    private static readonly string[] InfrastructureSuffixes =
    {
        "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com",
        "msedge.net", "office.com", "office.net", "live.com", "bing.com", "azureedge.net",
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com",
        "ytimg.com", "doubleclick.net", "cloudflare.com", "cloudflare.net", "cloudflare-dns.com",
        "akamai.net", "akamaiedge.net", "akamaized.net", "akadns.net", "edgesuite.net",
        "fbcdn.net", "facebook.com", "instagram.com", "apple.com", "icloud.com", "mzstatic.com",
        "mozilla.org", "mozilla.net", "mozilla.com", "digicert.com", "verisign.com", "sectigo.com",
        "letsencrypt.org", "globalsign.com", "entrust.net", "pki.goog", "amazonaws.com",
        "cloudfront.net", "nvidia.com", "steampowered.com", "steamcontent.com", "steamstatic.com",
        "in-addr.arpa", "ip6.arpa", "localhost", "local", "lan", "home", "internal",
    };

    private static bool IsInfrastructure(string domain)
    {
        foreach (var suffix in InfrastructureSuffixes)
            if (domain.Equals(suffix, StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static readonly TimeSpan DeepScanWait = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan DeepScanRemember = TimeSpan.FromMinutes(30);


    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime>
        _deepScanned = new(StringComparer.OrdinalIgnoreCase);

    private int _deepScanTokens;
    private long _deepScanWindow;



    private long _deepScanHourWindow;
    private int _deepScanHourTokens;

    private bool TakeDeepScanToken()
    {
        long minute = DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute;
        if (Interlocked.Exchange(ref _deepScanWindow, minute) != minute)
            Interlocked.Exchange(ref _deepScanTokens, 0);

        long hour = DateTime.UtcNow.Ticks / TimeSpan.TicksPerHour;
        if (Interlocked.Exchange(ref _deepScanHourWindow, hour) != hour)
            Interlocked.Exchange(ref _deepScanHourTokens, 0);

        int perMinute = Math.Max(1, _config.DeepScanPerMinute);
        int perHour = Math.Max(perMinute, _config.DeepScanPerHour);

        if (Interlocked.Increment(ref _deepScanHourTokens) > perHour) return false;
        return Interlocked.Increment(ref _deepScanTokens) <= perMinute;
    }

    private bool ShouldDeepScan(string key)
    {
        if (IsInfrastructure(key) || _adBlock?.IsBlockedDomainForDns(key, out _) == true) return false;

        var now = DateTime.UtcNow;
        if (_deepScanned.TryGetValue(key, out var when) && now - when < DeepScanRemember) return false;
        if (_deepScanned.Count > VerdictCacheCap)
            foreach (var kv in _deepScanned)
                if (now - kv.Value > DeepScanRemember) _deepScanned.TryRemove(kv);

        _deepScanned[key] = now;
        return TakeDeepScanToken();
    }

    private async Task<bool> DeepScanAsync(string domain, string key)
    {
        try
        {
            var r = await _server.UrlScanAsync("http://" + domain, CancellationToken.None);
            if (r == null) return false;
            if (!string.Equals(r.Verdict, "malware", StringComparison.OrdinalIgnoreCase)) return false;

            _verdictCache[key] = ("malware", DateTime.UtcNow.Add(VerdictCacheTtl));
            Log.Alert("DNS", $"cloud scan: {domain} is DANGEROUS "
                             + $"(source={r.Source ?? "-"}, vendor={r.Vendor ?? "-"})");
            return true;
        }
        catch (Exception ex)
        {
            _deepScanned.TryRemove(key, out _);
            Log.Debug("DNS", $"cloud /url/scan {domain} failed: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    private static readonly TimeSpan HttpVerdictWait = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan PageVerdictWait = TimeSpan.FromSeconds(1);

    private AdBlock.AdBlockService? _adBlock;

    public void AttachAdBlock(AdBlock.AdBlockService? adBlock) => _adBlock = adBlock;

    private static string AdDetectionName(string list)
    {
        var l = (list ?? "").ToLowerInvariant();
        if (l.Contains("phish")) return "Phishing.List";
        if (l.Contains("malware") || l.Contains("badware") || l.Contains("urlhaus")
            || l.Contains("botnet") || l.Contains("ransom")) return "Malware.List";
        if (l.Contains("scam") || l.Contains("fraud") || l.Contains("fake")) return "Scam.List";
        if (l.Contains("track") || l.Contains("privacy") || l.Contains("spy")
            || l.Contains("telemetr")) return "Tracking.Blocked";
        if (l.Contains("coin") || l.Contains("crypto") || l.Contains("mining")) return "CoinMiner.List";
        return "Ads.Blocked";
    }

    public async Task<(bool Blocked, string? Detection, string? Source)> PageVerdictAsync(string host, CancellationToken ct)
    {
        string domain = HostPart(host);
        if (domain.Length == 0 || _config.IsExcluded(domain)) return (false, null, null);
        return await ScanFoundThreatAsync(domain, PageVerdictWait, ct)
            ? (true, BuildDetectionName(domain), "cloud")
            : (false, null, null);
    }

    public Task<(bool Blocked, string? Detection, string? Source)> VerdictForHttpAsync(
        string host, CancellationToken ct) => VerdictForHttpAsync(host, null, false, ct);

    public Task<(bool Blocked, string? Detection, string? Source)> VerdictForHttpAsync(
        string host, bool inspected, CancellationToken ct)
        => VerdictForHttpAsync(host, null, inspected, ct);

    public bool HasPathRules(string host)
    {
        try
        {
            var domain = HostPart(host);
            if (domain.Length == 0 || _config.IsExcluded(domain)) return false;
            if (!_config.IsCloudUrlOnly && _blocklist.HasPathRules(domain)) return true;
            return _urlCache is { IsLoaded: true } && _urlCache.HasPathRules(domain);
        }
        catch { return false; }
    }

    private static string HostPart(string host)
    {
        string domain = host ?? "";
        int colon = domain.LastIndexOf(':');
        if (colon > 0 && !domain.Contains(']')) domain = domain[..colon];
        return domain.Trim().TrimEnd('.').ToLowerInvariant();
    }

    public (bool Blocked, string? Detection, string? Source) PathVerdict(string host, string? path)
    {
        if (path == null) return (false, null, null);

        string domain = HostPart(host);
        if (domain.Length == 0) return (false, null, null);

        try
        {
            if (_config.IsExcluded(domain)) return (false, null, null);

            if (!_config.IsCloudUrlOnly && _blocklist.IsBlockedUrl(domain, path, out var hit))
            {
                Log.Info("HttpFilter", $"address record match: {hit}");
                return (true, BuildDetectionName(hit ?? domain), "local");
            }

            if (_urlCache is { IsLoaded: true }
                && _urlCache.IsBlockedUrl(domain, path, out var cachedHit))
            {
                Log.Info("HttpFilter", $"address record match: {cachedHit}");
                return (true, BuildDetectionName(cachedHit ?? domain), "cloud");
            }
        }
        catch (Exception ex)
        {
            Log.Debug("HttpFilter", $"address verdict for {domain}: {ex.GetType().Name}: {ex.Message}");
        }
        return (false, null, null);
    }

    public async Task<(bool Blocked, string? Detection, string? Source)> VerdictForHttpAsync(
        string host, string? path, bool inspected, CancellationToken ct)
    {
        string domain = HostPart(host);
        if (domain.Length == 0) return (false, null, null);

        try
        {
            if (_config.IsExcluded(domain)) return (false, null, null);

            if (!_config.IsCloudUrlOnly && _blocklist.IsBlocked(domain, out _))
                return (true, BuildDetectionName(domain), "local");

            if (_urlCache is { IsLoaded: true } && _urlCache.IsBlocked(domain, out _))
                return (true, BuildDetectionName(domain), "cloud");

            if (path != null)
            {
                if (!_config.IsCloudUrlOnly && _blocklist.IsBlockedUrl(domain, path, out var hit))
                {
                    Log.Info("HttpFilter", $"address record match: {hit}");
                    return (true, BuildDetectionName(hit ?? domain), "local");
                }

                if (_urlCache is { IsLoaded: true }
                    && _urlCache.IsBlockedUrl(domain, path, out var cachedHit))
                {
                    Log.Info("HttpFilter", $"address record match: {cachedHit}");
                    return (true, BuildDetectionName(cachedHit ?? domain), "cloud");
                }
            }

            string verdict = await GetCloudVerdictCachedAsync(
                domain, inspected ? TimeSpan.Zero : HttpVerdictWait, ct);
            if (string.Equals(verdict, "malware", StringComparison.OrdinalIgnoreCase))
                return (true, BuildDetectionName(domain), "cloud");

            if (verdict == VerdictUnavailable && FallbackDatabaseReady()
                                              && _blocklist.IsBlocked(domain, out _))
                return (true, BuildDetectionName(domain), "local");
        }
        catch (Exception ex)
        {
            Log.Debug("HttpFilter", $"verdict for {domain}: {ex.GetType().Name}: {ex.Message}");
        }
        return (false, null, null);
    }

    private static readonly TimeSpan LookupWait = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan LookupLimit = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan CloudRest = TimeSpan.FromSeconds(20);
    private const int FailuresBeforeRest = 3;

    private int _cloudFailures;
    private long _cloudRestUntil;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Task<bool>>
        _scansRunning = new(StringComparer.OrdinalIgnoreCase);

    private async Task<string> GetCloudVerdictCachedAsync(string domain, TimeSpan deepWait, CancellationToken ct)
    {
        var key = domain.ToLowerInvariant();

        if (!_verdictCache.TryGetValue(key, out var hit) || DateTime.UtcNow >= hit.ExpireUtc)
        {
            if (Environment.TickCount64 < Interlocked.Read(ref _cloudRestUntil)) return VerdictUnavailable;

            var lookup = _inflight.GetOrAdd(key, k => new Lazy<Task<string>>(() => LookupAsync(domain, k))).Value;
            string verdict;
            try { verdict = await lookup.WaitAsync(LookupWait, ct); }
            catch (TimeoutException) { return VerdictUnavailable; }
            if (verdict != "unknown") return verdict;
            return await ScanFoundThreatAsync(key, deepWait, ct) ? "malware" : "unknown";
        }
        if (hit.Verdict != "unknown" || deepWait != HttpVerdictWait) return hit.Verdict;
        return await ScanFoundThreatAsync(key, deepWait, ct) ? "malware" : "unknown";
    }

    private async Task<bool> ScanFoundThreatAsync(string key, TimeSpan wait, CancellationToken ct)
    {
        if (_verdictCache.TryGetValue(key, out var hit) && hit.Verdict == "malware" && DateTime.UtcNow < hit.ExpireUtc) return true;
        if (!_scansRunning.TryGetValue(key, out var scan)) return false;
        if (wait > TimeSpan.Zero) await Task.WhenAny(scan, Task.Delay(wait, ct));
        return scan.IsCompletedSuccessfully && scan.Result;
    }

    private async Task<string> LookupAsync(string domain, string key)
    {
        string verdict = VerdictUnavailable;
        try
        {
            using var limit = new CancellationTokenSource(LookupLimit);
            var r = await _server.UrlLookupAsync("http://" + domain, limit.Token);
            if (r != null) verdict = r.Verdict?.ToLowerInvariant() ?? "unknown";
            Log.Debug("DNS", $"cloud /url {domain}: verdict={verdict} source={r?.Source ?? "-"}");
        }
        catch (Exception ex)
        {
            Log.Debug("DNS", $"cloud /url {domain} EXCEPTION: {ex.GetType().Name}: {ex.Message}");
        }

        NoteCloudAnswer(verdict != VerdictUnavailable);
        _verdictCache[key] = (verdict, DateTime.UtcNow.Add(verdict == VerdictUnavailable ? UnavailableTtl : VerdictCacheTtl));
        if (_verdictCache.Count > VerdictCacheCap) PruneVerdictCache();

        if (verdict == "unknown" && ShouldDeepScan(key))
        {
            var scan = DeepScanAsync(domain, key);
            _scansRunning[key] = scan;
            _ = scan.ContinueWith(_ => _scansRunning.TryRemove(key, out Task<bool>? _), TaskScheduler.Default);
        }

        _inflight.TryRemove(key, out _);
        return verdict;
    }

    private void NoteCloudAnswer(bool answered)
    {
        if (answered) { Interlocked.Exchange(ref _cloudFailures, 0); return; }
        if (Interlocked.Increment(ref _cloudFailures) < FailuresBeforeRest) return;
        Interlocked.Exchange(ref _cloudFailures, FailuresBeforeRest - 1);
        long now = Environment.TickCount64;
        if (Interlocked.Exchange(ref _cloudRestUntil, now + (long)CloudRest.TotalMilliseconds) < now)
            Log.Info("DNS", $"The server does not answer address lookups — asking the local database only for {CloudRest.TotalSeconds:F0} s.");
    }

    private void PruneVerdictCache()
    {
        var now = DateTime.UtcNow;
        foreach (var kv in _verdictCache)
            if (now > kv.Value.ExpireUtc)
                _verdictCache.TryRemove(kv);
        int over = _verdictCache.Count - VerdictCacheCap;
        if (over <= 0) return;

        var snapshot = System.Linq.Enumerable.ToArray(_verdictCache);
        Array.Sort(snapshot, (a, b) => a.Value.ExpireUtc.CompareTo(b.Value.ExpireUtc));
        for (int i = 0; i < over && i < snapshot.Length; i++)
            _verdictCache.TryRemove(snapshot[i]);
    }

    internal static string BuildDetectionName(string domain)
    {
        if (string.IsNullOrEmpty(domain)) return "MaliciousURL@000000000000";
        try
        {
            using var sha = System.Security.Cryptography.SHA1.Create();
            var bytes = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(domain.ToLowerInvariant()));
            var sb = new System.Text.StringBuilder(12);
            for (int i = 0; i < 6; i++) sb.Append(bytes[i].ToString("x2"));
            return "MaliciousURL@" + sb.ToString();
        }
        catch { return "MaliciousURL@unknown00000"; }
    }

    private async Task ForwardAsync(UdpClient server, UdpReceiveResult req,
                                    string? domain, string? proc, CancellationToken ct,
                                    bool checkBotIps = true)
    {
        try
        {
            var upstream = _config.UpstreamDns;
            if (string.IsNullOrWhiteSpace(upstream)) upstream = "1.1.1.1";

            using var client = new UdpClient();
            IgnoreConnectionReset(client.Client);
            client.Client.ReceiveTimeout = 2000;
            await client.SendAsync(req.Buffer, req.Buffer.Length, upstream, 53);

            var recvTask = client.ReceiveAsync();
            using var to = CancellationTokenSource.CreateLinkedTokenSource(ct);
            to.CancelAfter(TimeSpan.FromSeconds(2));

            var done = await Task.WhenAny(recvTask, Task.Delay(2000, to.Token));
            if (done == recvTask)
            {
                var resp = recvTask.Result;

                if (checkBotIps && _config.CnameCheck && FindBlockedAlias(domain, resp.Buffer) is { } alias)
                {
                    _activity.ReportBlock(domain!, detection: alias.Detection, source: alias.Source,
                                          process: proc, list: alias.List);
                    _blockPage?.NoteBlocked(domain!, alias.Detection, alias.Source);
                    Log.Info("DNS", $"{domain} is an alias of the blocked {alias.Target} ({alias.Detection}, {proc ?? "?"})");
                    var refused = BuildBlockResponse(req.Buffer);
                    if (refused != null) await server.SendAsync(refused, refused.Length, req.RemoteEndPoint);
                    return;
                }

                if (checkBotIps && !_botIps.IsEmpty)
                {
                    foreach (var ip in ExtractARecords(resp.Buffer))
                    {
                        if (!_botIps.Contains(ip)) continue;

                        string dom = domain ?? ip;

                        string det = BuildDetectionName(dom);
                        try { _activity.ReportBlock(dom, detection: det, source: "local", process: proc); } catch { }
                        try { _blockPage?.NoteBlocked(dom, det, "local"); } catch { }
                        Log.Alert("DNS", $"BLOCK [malicious-url→C2ip] {dom} → {ip} ({proc ?? "?"})");
                        var block = BuildBlockResponse(req.Buffer);
                        if (block != null) await server.SendAsync(block, block.Length, req.RemoteEndPoint);
                        return;
                    }
                }

                await server.SendAsync(resp.Buffer, resp.Buffer.Length, req.RemoteEndPoint);
            }
        }
        catch {  }
    }

    private (string Target, string Detection, string Source, string? List)? FindBlockedAlias(string? domain, byte[] answer)
    {
        if (domain == null || _adBlock?.IsAllowedDomain(domain) == true) return null;
        foreach (var target in ExtractAliases(answer))
        {
            if (_config.IsExcluded(target)) continue;
            if (!_config.IsCloudUrlOnly && _blocklist.IsBlocked(target, out _))
                return (target, BuildDetectionName(target), "local", null);
            if (_urlCache is { IsLoaded: true } && _urlCache.IsBlocked(target, out _))
                return (target, BuildDetectionName(target), "cloud", null);
            if (_adBlock != null && _adBlock.IsBlockedDomainForDns(target, out var list))
                return (target, AdDetectionName(list), "adblock", list);
        }
        return null;
    }

    public async Task<IPAddress[]> ResolveUnfilteredAsync(string host, CancellationToken ct)
    {
        var name = new System.Globalization.IdnMapping().GetAscii(host);
        var query = new List<byte>(name.Length + 18);
        ushort id = (ushort)Random.Shared.Next(1, ushort.MaxValue);
        query.AddRange(new byte[] { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (var label in name.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            query.Add((byte)label.Length);
            query.AddRange(Encoding.ASCII.GetBytes(label));
        }
        query.AddRange(new byte[] { 0, 0, 1, 0, 1 });

        using var client = new UdpClient();
        IgnoreConnectionReset(client.Client);
        var server = string.IsNullOrWhiteSpace(_config.UpstreamDns) ? "1.1.1.1" : _config.UpstreamDns;
        client.Connect(server, 53);
        await client.SendAsync(query.ToArray(), ct);
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
        patience.CancelAfter(TimeSpan.FromSeconds(3));
        while (true)
        {
            var answer = (await client.ReceiveAsync(patience.Token)).Buffer;
            if (answer.Length < 12 || answer[0] != query[0] || answer[1] != query[1]) continue;
            var addresses = ExtractARecords(answer).Select(IPAddress.Parse).ToArray();
            return addresses.Length > 0 ? addresses : throw new SocketException((int)SocketError.HostNotFound);
        }
    }

    private static IEnumerable<string> ExtractARecords(byte[] answer)
        => Answers(answer).Where(r => r.Type == 1 && r.Length == 4)
                          .Select(r => new IPAddress(answer.AsSpan(r.At, 4)).ToString());

    private static IEnumerable<string> ExtractAliases(byte[] answer)
        => Answers(answer).Where(r => r.Type == 5).Select(r => ReadName(answer, r.At)).Where(n => n.Length > 0);

    private static List<(int Type, int At, int Length)> Answers(byte[] answer)
    {
        var records = new List<(int, int, int)>();
        if (answer.Length < 12) return records;
        int questions = (answer[4] << 8) | answer[5];
        int count = (answer[6] << 8) | answer[7];
        int at = 12;
        for (int q = 0; q < questions; q++) at = SkipName(answer, at) + 4;
        for (int a = 0; a < count; a++)
        {
            at = SkipName(answer, at);
            if (at + 10 > answer.Length) break;
            int type = (answer[at] << 8) | answer[at + 1];
            int length = (answer[at + 8] << 8) | answer[at + 9];
            at += 10;
            if (at + length > answer.Length) break;
            records.Add((type, at, length));
            at += length;
        }
        return records;
    }

    private static string ReadName(byte[] buffer, int at)
    {
        var name = new StringBuilder(64);
        for (int steps = 0; steps < 128 && at < buffer.Length; steps++)
        {
            int length = buffer[at];
            if (length == 0) return name.ToString().ToLowerInvariant();
            if ((length & 0xC0) == 0xC0)
            {
                if (at + 1 >= buffer.Length) return "";
                at = ((length & 0x3F) << 8) | buffer[at + 1];
                continue;
            }
            if (at + 1 + length > buffer.Length) return "";
            if (name.Length > 0) name.Append('.');
            name.Append(Encoding.ASCII.GetString(buffer, at + 1, length));
            at += 1 + length;
        }
        return "";
    }

    private static int SkipName(byte[] buf, int pos)
    {
        while (pos < buf.Length)
        {
            int len = buf[pos];
            if (len == 0) { pos++; break; }
            if ((len & 0xC0) == 0xC0) { pos += 2; break; }
            pos += 1 + len;
        }
        return pos;
    }

    private static string? ParseQName(byte[] buf)
    {
        try
        {
            if (buf.Length < 13) return null;
            int pos = 12;
            var sb = new StringBuilder(64);
            int safety = 0;
            while (pos < buf.Length && safety++ < 64)
            {
                int len = buf[pos];
                if (len == 0) break;
                if ((len & 0xC0) == 0xC0)
                {
                    break;
                }
                pos++;
                if (pos + len > buf.Length) return null;
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(buf, pos, len));
                pos += len;
                if (sb.Length > 253) return null;
            }
            return sb.Length == 0 ? null : sb.ToString().ToLowerInvariant();
        }
        catch { return null; }
    }

    private static byte[]? BuildBlockResponse(byte[] query)
    {
        try
        {
            if (query.Length < 12) return null;

            int p = 12, safety = 0;
            while (p < query.Length && query[p] != 0 && safety++ < 64)
            {
                int len = query[p];
                if ((len & 0xC0) == 0xC0) { p += 2; goto AfterQName; }
                p += 1 + len;
            }
            p += 1;
        AfterQName:
            if (p + 4 > query.Length) return BuildNxDomain(query);
            int qtype = (query[p] << 8) | query[p + 1];
            int qend = p + 4;

            if (qtype != 1 && qtype != 28) return BuildNxDomain(query);

            int rdataLen = qtype == 1 ? 4 : 16;
            int respLen = qend + 2  + 2  + 2  + 4  + 2  + rdataLen;
            var resp = new byte[respLen];
            Buffer.BlockCopy(query, 0, resp, 0, qend);

            byte rd = (byte)(query[2] & 0x01);
            resp[2] = (byte)(0x80 | rd);
            resp[3] = 0x80;
            resp[6] = 0; resp[7] = 1;
            resp[8] = resp[9] = resp[10] = resp[11] = 0;

            int o = qend;

            resp[o++] = 0xC0; resp[o++] = 0x0C;

            resp[o++] = (byte)(qtype >> 8); resp[o++] = (byte)(qtype & 0xFF);

            resp[o++] = 0x00; resp[o++] = 0x01;

            resp[o++] = 0; resp[o++] = 0; resp[o++] = 0; resp[o++] = 60;

            resp[o++] = (byte)(rdataLen >> 8); resp[o++] = (byte)(rdataLen & 0xFF);

            if (qtype == 1)
            {
                resp[o++] = 127; resp[o++] = 0; resp[o++] = 0; resp[o++] = 1;
            }
            else
            {
                for (int i = 0; i < 15; i++) resp[o++] = 0;
                resp[o++] = 1;
            }
            return resp;
        }
        catch { return null; }
    }

    private static byte[]? BuildNxDomain(byte[] query)
    {
        try
        {
            if (query.Length < 12) return null;

            int qend = 12;
            int safety = 0;
            while (qend < query.Length && query[qend] != 0 && safety++ < 64)
            {
                int len = query[qend];
                if ((len & 0xC0) == 0xC0) { qend += 2; goto AfterQName; }
                qend += 1 + len;
            }
            qend += 1;
        AfterQName:

            qend += 4;
            if (qend > query.Length) qend = query.Length;

            var resp = new byte[qend];
            Buffer.BlockCopy(query, 0, resp, 0, qend);

            byte rd = (byte)(query[2] & 0x01);
            resp[2] = (byte)(0x80 | rd);
            resp[3] = 0x83;

            resp[6] = resp[7] = resp[8] = resp[9] = resp[10] = resp[11] = 0;
            return resp;
        }
        catch { return null; }
    }

    public void Dispose() => Stop();
}
