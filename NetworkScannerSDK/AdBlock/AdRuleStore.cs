using System.Collections.Concurrent;
using System.IO.MemoryMappedFiles;
using System.Text;
namespace Malward.NetworkScanner.AdBlock;

public sealed class AdRuleStats
{
    public long BlockDomains;
    public long BlockDomainsDns;
    public long BlockDomainsHttp;
    public long AllowDomains;
    public long NetworkRules;
    public long CosmeticGeneric;
    public long CosmeticSpecific;
    public long Scriptlets;
    public long HideExceptions;
    public long ScriptletSkipped;


    public long CosmeticExceptions;
    public long ReplaceRules;
    public long StealthExceptions;
    public long Procedural;
    public long Badfiltered;
    public long ParamRules;
    public long DbBytes;
}

public sealed class AdRuleStore : IDisposable
{
    private readonly string _dir;

    private AdMmap? _block, _allow, _netIdx, _netDat, _cosIdx, _cosDat, _scrIdx, _scrDat, _hideIdx, _hideDat, _blockDns, _blockHttp;
    private AdMmap? _stealthIdx, _stealthDat;
    private AdMmap? _permIdx, _permDat;
    private AdMmap? _procIdx, _procDat;
    private AdMmap? _paramIdx, _paramDat;
    private AdMmap? _blockSrc, _blockDnsSrc, _blockHttpSrc;
    private string[] _listNames = Array.Empty<string>();
    private string _genericCss = "";
    private List<NetRule> _netNoToken = new();
    private List<AdReplaceRule> _replace = new();
    private List<AdParamRule> _paramOther = new();

    private readonly record struct NetRule(AdFilterRule Rule, string List);

    private readonly ConcurrentDictionary<ulong, NetRule[]> _buckets = new();
    private readonly ConcurrentDictionary<ulong, AdParamRule[]> _paramBuckets = new();
    private int _cachedRules;

    private const int CachedRulesCap = 8000;

    public AdRuleStats Stats { get; private set; } = new();
    public bool IsLoaded { get; private set; }

    private const int IdxRec = 20;

    public AdRuleStore(string dir) => _dir = dir;

    private string P(string name) => Path.Combine(_dir, name);

    public void Load()
    {
        Dispose();
        _block = AdMmap.OpenOrNull(P("block.bin"));
        _blockDns = AdMmap.OpenOrNull(P("blockdns.bin"));
        _blockHttp = AdMmap.OpenOrNull(P("blockhttp.bin"));
        _stealthIdx = AdMmap.OpenOrNull(P("stealth.idx"));
        _stealthDat = AdMmap.OpenOrNull(P("stealth.dat"));
        _permIdx = AdMmap.OpenOrNull(P("perm.idx"));
        _permDat = AdMmap.OpenOrNull(P("perm.dat"));
        _procIdx = AdMmap.OpenOrNull(P("proc.idx"));
        _procDat = AdMmap.OpenOrNull(P("proc.dat"));
        _paramIdx = AdMmap.OpenOrNull(P("param.idx"));
        _paramDat = AdMmap.OpenOrNull(P("param.dat"));
        _blockSrc = AdMmap.OpenOrNull(P("blocksrc.bin"));
        _blockDnsSrc = AdMmap.OpenOrNull(P("blockdnssrc.bin"));
        _blockHttpSrc = AdMmap.OpenOrNull(P("blockhttpsrc.bin"));
        try { _listNames = File.Exists(P("lists.txt")) ? File.ReadAllLines(P("lists.txt")) : Array.Empty<string>(); }
        catch { _listNames = Array.Empty<string>(); }
        _allow = AdMmap.OpenOrNull(P("allow.bin"));
        _netIdx = AdMmap.OpenOrNull(P("net.idx"));
        _netDat = AdMmap.OpenOrNull(P("net.dat"));
        _cosIdx = AdMmap.OpenOrNull(P("cos.idx"));
        _cosDat = AdMmap.OpenOrNull(P("cos.dat"));
        _scrIdx = AdMmap.OpenOrNull(P("scr.idx"));
        _scrDat = AdMmap.OpenOrNull(P("scr.dat"));
        _hideIdx = AdMmap.OpenOrNull(P("hide.idx"));
        _hideDat = AdMmap.OpenOrNull(P("hide.dat"));
        _genericCss = File.Exists(P("generic.css")) ? File.ReadAllText(P("generic.css")) : "";
        _netNoToken = LoadNoToken();
        _replace = LoadReplace();
        _paramOther = File.Exists(P("param.txt")) ? ParseParamRules(File.ReadLines(P("param.txt"))) : new List<AdParamRule>();
        _buckets.Clear();
        _paramBuckets.Clear();
        Stats = ReadMeta();
        IsLoaded = _block != null || _netIdx != null || _blockDns != null
                   || _cosIdx != null || _scrIdx != null || _procIdx != null
                   || _genericCss.Length > 0 || _netNoToken.Count > 0
                   || _paramIdx != null || _paramOther.Count > 0;
    }

    private List<NetRule> LoadNoToken()
        => File.Exists(P("netnotoken.txt")) ? ParseRules(File.ReadLines(P("netnotoken.txt"))) : new List<NetRule>();

    private List<NetRule> ParseRules(IEnumerable<string> lines)
    {
        var rules = new List<NetRule>();
        foreach (var line in lines)
        {
            var (text, list) = SplitSourcePrefix(line);
            var rule = AdFilterRule.Parse(text);
            if (rule != null) rules.Add(new NetRule(rule, list));
        }
        return rules;
    }

    public bool IsBlockedDomain(string host, bool dnsLayer = true)
        => IsBlockedDomain(host, dnsLayer, out _);

    public bool IsBlockedDomain(string host, bool dnsLayer, bool withStubHosts, out string listName)
        => IsBlockedDomainCore(host, dnsLayer, withStubHosts, out listName);

    public bool IsAllowedDomain(string host)
    {
        if (_allow == null) return false;
        host = AdRuleHash.NormalizeHost(host);
        foreach (var suf in AdRuleHash.Suffixes(host))
            if (SortedContains(_allow, AdRuleHash.Fnv1a(suf))) return true;
        return false;
    }

    public bool IsBlockedDomain(string host, bool dnsLayer, out string listName)
        => IsBlockedDomainCore(host, dnsLayer, withStubHosts: !dnsLayer, out listName);

    private bool IsBlockedDomainCore(string host, bool dnsLayer, bool withStubHosts, out string listName)
    {
        listName = "";
        host = AdRuleHash.NormalizeHost(host);
        bool blocked = false;
        foreach (var suf in AdRuleHash.Suffixes(host))
        {
            ulong h = AdRuleHash.Fnv1a(suf);
            if (_allow != null && SortedContains(_allow, h)) { listName = ""; return false; }
            if (!blocked && _block != null)
            {
                int i = SortedIndexOf(_block, h);
                if (i >= 0) { blocked = true; listName = HashSourceList(_blockSrc, i); }
            }
            if (!blocked && dnsLayer && _blockDns != null)
            {
                int i = SortedIndexOf(_blockDns, h);
                if (i >= 0) { blocked = true; listName = HashSourceList(_blockDnsSrc, i); }
            }
            if (!blocked && withStubHosts && _blockHttp != null)
            {
                int i = SortedIndexOf(_blockHttp, h);
                if (i >= 0) { blocked = true; listName = HashSourceList(_blockHttpSrc, i); }
            }
        }
        return blocked;
    }

    private string HashSourceList(AdMmap? src, int index)
    {
        if (src == null || index < 0) return "";
        long off = (long)index * sizeof(ushort);
        if (off + sizeof(ushort) > src.Length) return "";
        return ListNameAt(src.ReadUInt16(off));
    }

    public AdMatch? Match(AdRequest request)
    {
        NetRule? block = null, important = null, exception = null, redirectOnly = null;
        foreach (var candidate in Candidates(request))
        {
            var rule = candidate.Rule;
            if (rule.IsException)
            {
                if (rule.RedirectOnly || (exception is { } known && (known.Rule.Important || !rule.Important))) continue;
                if (rule.Matches(request)) exception = candidate;
            }
            else if (rule.RedirectOnly)
            {
                if (redirectOnly == null && rule.Matches(request)) redirectOnly = candidate;
            }
            else if (rule.Important)
            {
                if (important == null && rule.Matches(request)) important = candidate;
            }
            else if (block == null || (block.Value.Rule.Redirect == null && rule.Redirect != null))
            {
                if (rule.Matches(request)) block = candidate;
            }
        }

        if (exception is { Rule.Important: true }) return null;
        if (important == null && (exception != null || IsPageExempt(request))) return null;

        var chosen = important ?? block;
        if (chosen is not { Rule.Redirect: not null } && important == null
            && BlockedDomainRule(request.Host, out var domainList) is { } domain)
            return new AdMatch("||" + domain + "^", redirectOnly?.Rule.Redirect, domainList);

        return chosen is { } hit
            ? new AdMatch(hit.Rule.Raw, hit.Rule.Redirect ?? redirectOnly?.Rule.Redirect, hit.List)
            : null;
    }

    private bool IsPageExempt(AdRequest request)
        => request.PageHost.Length > 0 && GetHideFlags(request.PageHost).IndexOfAny(new[] { 'd', 'u' }) >= 0;

    private IEnumerable<NetRule> Candidates(AdRequest request)
    {
        foreach (var key in AdPattern.KeysOf(request.LowerUrl))
            foreach (var rule in Bucket(AdRuleHash.Fnv1a(key))) yield return rule;
        foreach (var rule in _netNoToken) yield return rule;
    }

    private NetRule[] Bucket(ulong key)
    {
        if (_buckets.TryGetValue(key, out var known)) return known;
        if (_netIdx == null || _netDat == null || !IdxFind(_netIdx, key, out long off, out int len))
            return Array.Empty<NetRule>();

        var rules = ParseRules(ReadLines(_netDat, off, len)).ToArray();
        if (Interlocked.Add(ref _cachedRules, rules.Length) > CachedRulesCap)
        {
            _buckets.Clear();
            Interlocked.Exchange(ref _cachedRules, rules.Length);
        }
        _buckets[key] = rules;
        return rules;
    }

    private string? BlockedDomainRule(string host, out string listName)
    {
        listName = "";
        string? blocked = null;
        foreach (var suf in AdRuleHash.Suffixes(host))
        {
            ulong h = AdRuleHash.Fnv1a(suf);
            if (_allow != null && SortedContains(_allow, h)) { listName = ""; return null; }

            if (blocked == null && _block != null)
            {
                int i = SortedIndexOf(_block, h);
                if (i >= 0) { blocked = suf; listName = HashSourceList(_blockSrc, i); }
            }
            if (blocked == null && _blockHttp != null)
            {
                int i = SortedIndexOf(_blockHttp, h);
                if (i >= 0) { blocked = suf; listName = HashSourceList(_blockHttpSrc, i); }
            }
        }
        return blocked;
    }

    public string GetHideFlags(string host)
    {
        if (_hideIdx == null || _hideDat == null) return "";
        host = AdRuleHash.NormalizeHost(host);
        var sb = new StringBuilder(3);
        foreach (var suf in AdRuleHash.Scopes(host))
            if (IdxFind(_hideIdx, AdRuleHash.Fnv1a(suf), out long off, out int len))
                foreach (var f in ReadLines(_hideDat, off, len))
                {
                    if (f.Length == 0) continue;
                    bool alreadyAdded = false;
                    for (int k = 0; k < sb.Length; k++) if (sb[k] == f[0]) { alreadyAdded = true; break; }
                    if (!alreadyAdded) sb.Append(f[0]);
                }
        return sb.ToString();
    }

    public (bool Generic, string Specific) GetHidingCss(string host)
    {
        host = AdRuleHash.NormalizeHost(host);
        var flags = GetHideFlags(host);
        if (flags.IndexOfAny(new[] { 'd', 'e' }) >= 0) return (false, "");
        var specific = flags.Contains('s')
            ? ""
            : BuildSpecificCss(CollectRespectingExclusions(_cosIdx, _cosDat, host));
        return (_genericCss.Length > 0 && !flags.Contains('g'), specific);
    }

    public bool HasOwnGenericCss(string host)
        => ExcludedSelectors(host).Any(s => _genericCss.Contains(s, StringComparison.Ordinal));

    public string GenericCssFor(string host)
    {
        var excluded = ExcludedSelectors(host);
        if (excluded.Count == 0 || !File.Exists(P("generic.txt"))) return _genericCss;
        return AdRuleCompiler.BuildCss(File.ReadLines(P("generic.txt")).Where(s => !excluded.Contains(s)).ToList());
    }

    private HashSet<string> ExcludedSelectors(string host)
    {
        var excluded = new HashSet<string>(StringComparer.Ordinal);
        if (_cosIdx == null || _cosDat == null) return excluded;
        foreach (var scope in AdRuleHash.Scopes(AdRuleHash.NormalizeHost(host)))
            if (IdxFind(_cosIdx, AdRuleHash.Fnv1a(scope), out long off, out int len))
                foreach (var line in ReadLines(_cosDat, off, len))
                    if (line[0] == AdRuleCompiler.ExcludeMark) excluded.Add(line[1..]);
        return excluded;
    }

    public string GenericCss => _genericCss;

    private List<string> CollectRespectingExclusions(AdMmap? idx, AdMmap? dat, string host)
    {
        var result = new List<string>();
        if (idx == null || dat == null) return result;
        HashSet<string>? excluded = null;
        foreach (var suf in AdRuleHash.Scopes(host))
        {
            if (!IdxFind(idx, AdRuleHash.Fnv1a(suf), out long off, out int len)) continue;
            foreach (var line in ReadLines(dat, off, len))
            {
                if (line.Length > 0 && line[0] == AdRuleCompiler.ExcludeMark)
                    (excluded ??= new()).Add(line[1..]);
                else
                    result.Add(line);
            }
        }
        if (excluded != null) result.RemoveAll(excluded.Contains);
        return result;
    }

    public HashSet<string> GetPermissionExemptions(string host)
    {
        var res = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_permIdx == null || _permDat == null) return res;
        foreach (var suf in AdRuleHash.Scopes(AdRuleHash.NormalizeHost(host)))
            if (IdxFind(_permIdx, AdRuleHash.Fnv1a(suf), out long off, out int len))
                foreach (var line in ReadLines(_permDat, off, len)) res.Add(line.Trim());
        return res;
    }

    public HashSet<string> GetStealthExemptions(string host)
    {
        var res = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_stealthIdx == null || _stealthDat == null) return res;
        foreach (var suf in AdRuleHash.Scopes(AdRuleHash.NormalizeHost(host)))
        {
            if (!IdxFind(_stealthIdx, AdRuleHash.Fnv1a(suf), out long off, out int len)) continue;
            foreach (var line in ReadLines(_stealthDat, off, len))
                foreach (var part in line.Split(',', StringSplitOptions.RemoveEmptyEntries))
                    res.Add(part.Trim());
        }
        return res;
    }

    public List<string> GetProceduralSelectors(string host)
    {
        var res = new List<string>();
        if (_procIdx == null || _procDat == null) return res;
        var flags = GetHideFlags(host);
        if (flags.IndexOfAny(new[] { 'd', 'e', 's' }) >= 0) return res;
        foreach (var s in CollectRespectingExclusions(_procIdx, _procDat, AdRuleHash.NormalizeHost(host)))
            if (!res.Contains(s)) res.Add(s);
        return res;
    }

    private static string BuildSpecificCss(List<string> entries)
    {
        var selectors = new List<string>();
        var cached = new List<string>();
        foreach (var w in entries)
        {
            if (w.Length > 1 && w[0] == AdRuleCompiler.StyleMark) cached.Add(w[1..]);
            else if (AdRuleCompiler.IsSafeSelector(w)) selectors.Add(w);
        }
        var sb = new StringBuilder();
        if (selectors.Count > 0) sb.Append(AdRuleCompiler.BuildCss(selectors));
        foreach (var g in cached) { if (sb.Length > 0) sb.Append('\n'); sb.Append(g); }
        return sb.ToString();
    }

    public List<string> GetScriptlets(string host)
    {
        if (_scrIdx == null || _scrDat == null) return new List<string>();
        var res = new List<string>();
        if (GetHideFlags(host).IndexOfAny(new[] { 'd', 'j' }) >= 0) return res;
        foreach (var s in CollectRespectingExclusions(_scrIdx, _scrDat, AdRuleHash.NormalizeHost(host)))
            if (!res.Contains(s)) res.Add(s);
        return res;
    }

    private List<AdReplaceRule> LoadReplace()
    {
        var res = new List<AdReplaceRule>();
        try
        {
            var f = P("replace.txt");
            if (!File.Exists(f)) return res;
            foreach (var line in File.ReadLines(f))
            {
                var r = AdReplaceRule.Parse(line);
                if (r != null) res.Add(r);
            }
        }
        catch (Exception ex) { Log.Warn("AdBlock", "Loading $replace rules: " + ex.Message); }
        return res;
    }

    public List<AdReplaceRule> GetReplaceRules(AdRequest request)
    {
        var res = new List<AdReplaceRule>();
        if (_replace.Count == 0) return res;
        bool excluded = false;
        if (IsPageExempt(request)) return res;
        foreach (var r in _replace)
        {
            if (!r.Matcher.Matches(request)) continue;
            if (r.IsException) { excluded = true; break; }
            res.Add(r);
        }
        return excluded ? new List<AdReplaceRule>() : res;
    }

    private List<AdParamRule> ParseParamRules(IEnumerable<string> lines)
    {
        var rules = new List<AdParamRule>();
        foreach (var line in lines)
            if (AdParamRule.Parse(SplitSourcePrefix(line).rule) is { } rule) rules.Add(rule);
        return rules;
    }

    private AdParamRule[] ParamRulesNamed(string name)
    {
        if (_paramIdx == null || _paramDat == null || name.Length == 0) return Array.Empty<AdParamRule>();
        ulong key = AdRuleHash.Fnv1a(name);
        if (_paramBuckets.TryGetValue(key, out var known)) return known;
        if (!IdxFind(_paramIdx, key, out long off, out int len)) return Array.Empty<AdParamRule>();
        return _paramBuckets[key] = ParseParamRules(ReadLines(_paramDat, off, len)).ToArray();
    }

    public AdCleanedAddress? CleanAddress(AdRequest request, string target)
    {
        int mark = target.IndexOf('?');
        if (mark < 0 || mark == target.Length - 1 || IsPageExempt(request)) return null;
        int end = target.IndexOf('#', mark);
        if (end < 0) end = target.Length;

        var others = _paramOther.FindAll(rule => rule.Matches(request));
        if (others.Exists(rule => rule.IsException && rule.CoversEverything)) return null;

        var kept = new List<string>();
        var removed = new List<string>();
        foreach (var pair in target[(mark + 1)..end].Split('&'))
        {
            int eq = pair.IndexOf('=');
            var name = eq < 0 ? pair : pair[..eq];
            if (pair.Length > 0 && IsTracking(request, others, name, pair)) removed.Add(name);
            else kept.Add(pair);
        }
        if (removed.Count == 0) return null;

        var query = kept.TrueForAll(pair => pair.Length == 0) ? "" : "?" + string.Join('&', kept);
        return new AdCleanedAddress(target[..mark] + query + target[end..], removed);
    }

    private bool IsTracking(AdRequest request, List<AdParamRule> others, string name, string pair)
    {
        bool cleanable = request.Method is null or "GET" or "HEAD";
        bool tracking = AdPrivacy.IsTrackingParam(name);
        foreach (var rule in ParamRulesNamed(name))
        {
            if (!rule.Covers(name, pair) || !rule.Matches(request)) continue;
            if (rule.IsException) return false;
            tracking |= cleanable;
        }
        if (others.Count == 0) return tracking;

        var decoded = pair.Length == name.Length ? pair + "=" : name + "=" + Uri.UnescapeDataString(pair[(name.Length + 1)..]);
        foreach (var rule in others)
        {
            if (!rule.Covers(name, decoded)) continue;
            if (rule.IsException) return false;
            tracking |= cleanable;
        }
        return tracking;
    }

    public string ListNameAt(int nr) =>
        nr >= 0 && nr < _listNames.Length ? _listNames[nr] : "";

    private (string rule, string list) SplitSourcePrefix(string textLine)
    {
        int i = textLine.IndexOf(AdRuleCompiler.SourceSep);
        if (i <= 0) return (textLine, "");
        return int.TryParse(textLine[..i], out var nr)
            ? (textLine[(i + 1)..], ListNameAt(nr))
            : (textLine[(i + 1)..], "");
    }

    private static int SortedIndexOf(AdMmap m, ulong key)
    {
        long lo = 0, hi = m.Length / 8 - 1;
        while (lo <= hi)
        {
            long mid = (lo + hi) >> 1;
            ulong v = m.ReadUInt64(mid * 8);
            if (v == key) return (int)mid;
            if (v < key) lo = mid + 1; else hi = mid - 1;
        }
        return -1;
    }

    private static bool SortedContains(AdMmap m, ulong key)
    {
        long lo = 0, hi = m.Length / 8 - 1;
        while (lo <= hi)
        {
            long mid = (lo + hi) >> 1;
            ulong v = m.ReadUInt64(mid * 8);
            if (v == key) return true;
            if (v < key) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }

    private static bool IdxFind(AdMmap idx, ulong key, out long offset, out int length)
    {
        offset = 0; length = 0;
        long lo = 0, hi = idx.Length / IdxRec - 1;
        while (lo <= hi)
        {
            long mid = (lo + hi) >> 1;
            ulong v = idx.ReadUInt64(mid * IdxRec);
            if (v == key)
            {
                offset = idx.ReadInt64(mid * IdxRec + 8);
                length = idx.ReadInt32(mid * IdxRec + 16);
                return true;
            }
            if (v < key) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }

    private static IEnumerable<string> ReadLines(AdMmap dat, long offset, int length)
    {
        var bytes = dat.ReadBytes(offset, length);
        int start = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == (byte)'\n')
            {
                if (i > start) yield return Encoding.UTF8.GetString(bytes, start, i - start);
                start = i + 1;
            }
        }
        if (start < bytes.Length) yield return Encoding.UTF8.GetString(bytes, start, bytes.Length - start);
    }

    public static int StoredFormatVersion(string dir)
    {
        try
        {
            var f = Path.Combine(dir, "dbver.txt");
            return File.Exists(f) && int.TryParse(File.ReadAllText(f).Trim(), out var v) ? v : 0;
        }
        catch { return 0; }
    }

    public static AdRuleStats ReadStatsOnly(string dir)
    {
        var probe = new AdRuleStore(dir);
        return probe.ReadMeta();
    }

    private AdRuleStats ReadMeta()
    {
        try
        {
            var f = P("meta.txt");
            if (!File.Exists(f)) return new AdRuleStats();
            var s = new AdRuleStats();
            foreach (var line in File.ReadLines(f))
            {
                var kv = line.Split('=', 2);
                if (kv.Length != 2 || !long.TryParse(kv[1], out var v)) continue;
                switch (kv[0])
                {
                    case "block": s.BlockDomains = v; break;
                    case "blockdns": s.BlockDomainsDns = v; break;
                    case "allow": s.AllowDomains = v; break;
                    case "net": s.NetworkRules = v; break;
                    case "cosG": s.CosmeticGeneric = v; break;
                    case "cosS": s.CosmeticSpecific = v; break;
                    case "scr": s.Scriptlets = v; break;
                    case "hide": s.HideExceptions = v; break;
                    case "replace": s.ReplaceRules = v; break;
                    case "stealth": s.StealthExceptions = v; break;
                    case "proc": s.Procedural = v; break;
                    case "badfilter": s.Badfiltered = v; break;
                    case "param": s.ParamRules = v; break;
                    case "skip": s.ScriptletSkipped = v; break;
                }
            }
            s.DbBytes = DirSize();
            return s;
        }
        catch { return new AdRuleStats(); }
    }

    private long DirSize()
    {
        long total = 0;
        foreach (var f in new[] { "block.bin", "blockdns.bin", "blockhttp.bin", "allow.bin", "net.idx", "net.dat", "cos.idx", "cos.dat", "scr.idx", "scr.dat", "hide.idx", "hide.dat", "generic.css", "generic.txt", "netnotoken.txt", "param.idx", "param.dat", "param.txt" })
            if (File.Exists(P(f))) total += new FileInfo(P(f)).Length;
        return total;
    }

    public void Dispose()
    {
        _block?.Dispose(); _blockDns?.Dispose(); _blockHttp?.Dispose(); _allow?.Dispose();
        _stealthIdx?.Dispose(); _stealthDat?.Dispose(); _stealthIdx = null; _stealthDat = null;
        _permIdx?.Dispose(); _permDat?.Dispose(); _permIdx = null; _permDat = null;
        _procIdx?.Dispose(); _procDat?.Dispose(); _procIdx = null; _procDat = null;
        _paramIdx?.Dispose(); _paramDat?.Dispose(); _paramIdx = null; _paramDat = null;
        _blockSrc?.Dispose(); _blockDnsSrc?.Dispose(); _blockHttpSrc?.Dispose();
        _blockSrc = null; _blockDnsSrc = null; _blockHttpSrc = null;
        _netIdx?.Dispose(); _netDat?.Dispose();
        _cosIdx?.Dispose(); _cosDat?.Dispose();
        _scrIdx?.Dispose(); _scrDat?.Dispose();
        _hideIdx?.Dispose(); _hideDat?.Dispose();
        _blockHttp = null;
        _block = _blockDns = _allow = _netIdx = _netDat = _cosIdx = _cosDat = _scrIdx = _scrDat = _hideIdx = _hideDat = null;
        IsLoaded = false;
    }
}

public sealed class AdMmap : IDisposable
{
    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _acc;
    public long Length { get; }

    private AdMmap(string path, long length)
    {
        Length = length;
        _mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, 0, MemoryMappedFileAccess.Read);
        _acc = _mmf.CreateViewAccessor(0, length, MemoryMappedFileAccess.Read);
    }

    public static AdMmap? OpenOrNull(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            long len = new FileInfo(path).Length;
            return len == 0 ? null : new AdMmap(path, len);
        }
        catch { return null; }
    }

    public ulong ReadUInt64(long pos) => _acc.ReadUInt64(pos);
    public long ReadInt64(long pos) => _acc.ReadInt64(pos);
    public int ReadInt32(long pos) => _acc.ReadInt32(pos);
    public ushort ReadUInt16(long pos) => _acc.ReadUInt16(pos);
    public byte[] ReadBytes(long pos, int len) { var b = new byte[len]; _acc.ReadArray(pos, b, 0, len); return b; }

    public void Dispose() { _acc.Dispose(); _mmf.Dispose(); }
}
