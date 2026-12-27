namespace Malward.NetworkScanner.AdBlock;

public sealed class AdFilterRule
{
    public bool IsException { get; private init; }
    public bool Important { get; private set; }
    public bool RedirectOnly { get; private set; }
    public string? Redirect { get; private set; }
    public string Raw { get; private init; } = "";
    public string Key => _pattern.Key;
    public bool AppliesToPages { get; set; }
    public bool HasTypes => _types != AdResourceType.All;

    private AdPattern _pattern = null!;
    private AdResourceType _types = AdResourceType.All;
    private AdResourceType _excludedTypes = AdResourceType.None;
    private bool _popup;
    private bool _matchCase;
    private bool _strictParty;
    private int _thirdParty;
    private AdHostSet? _pagesInclude, _pagesExclude, _hostsInclude, _hostsExclude, _denyAllow;
    private AdHostSet? _programsInclude, _programsExclude, _methodsInclude, _methodsExclude;

    private static readonly HashSet<string> OptionNames = new(StringComparer.Ordinal)
    {
        "script", "image", "stylesheet", "css", "xmlhttprequest", "xhr", "font", "media", "websocket",
        "subdocument", "frame", "document", "doc", "ping", "beacon", "other", "object", "object-subrequest",
        "third-party", "3p", "first-party", "1p", "strict3p", "strict1p", "strict-third-party",
        "strict-first-party", "important", "popup", "popunder", "all", "match-case", "cname", "badfilter",
        "domain", "from", "to", "denyallow", "app", "method", "redirect", "redirect-rule", "rewrite",
        "empty", "mp4", "elemhide", "ehide", "generichide", "ghide", "specifichide", "shide", "genericblock",
        "urlblock", "jsinject", "content", "extension", "stealth", "csp", "permissions", "removeparam",
        "queryprune", "removeheader", "replace", "header", "hls", "jsonprune", "xmlprune", "urltransform",
        "uritransform", "urlskip", "cookie", "network", "ipaddress", "inline-script", "inline-font", "webrtc",
        "reason", "client", "ctag", "dnstype", "dnsrewrite", "denyallow", "trusted-replace", "referrerpolicy",
        "background", "requestheader", "responseheader", "_",
    };

    public static AdFilterRule? Parse(string line)
    {
        try
        {
            var raw = line.Trim();
            bool exception = raw.StartsWith("@@", StringComparison.Ordinal);
            var (pattern, options) = Split(exception ? raw[2..] : raw);
            if (pattern.Length == 0)
            {
                if (options.Length == 0) return null;
                pattern = "*";
            }

            var rule = new AdFilterRule { IsException = exception, Raw = raw };
            if (!rule.ApplyOptions(options)) return null;
            rule._pattern = new AdPattern(pattern, rule._matchCase);
            return rule;
        }
        catch (ArgumentException) { return null; }
    }

    public static (string Pattern, string[] Options) Split(string rule)
    {
        int at = OptionsAt(rule);
        return at < 0
            ? (rule, Array.Empty<string>())
            : (rule[..at], rule[(at + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    private static int OptionsAt(string rule)
    {
        for (int at = rule.LastIndexOf('$'); at >= 0; at = at == 0 ? -1 : rule.LastIndexOf('$', at - 1))
        {
            int end = rule.IndexOfAny(new[] { ',', '=' }, at + 1);
            var name = rule[(at + 1)..(end < 0 ? rule.Length : end)].Trim().TrimStart('~');
            if (OptionNames.Contains(name)) return at;
        }
        return -1;
    }

    public static string? BadfilterTarget(string line)
    {
        var raw = line.Trim();
        var (pattern, options) = Split(raw);
        if (!options.Contains("badfilter")) return null;
        var kept = options.Where(o => o != "badfilter").ToArray();
        return kept.Length == 0 ? pattern : pattern + "$" + string.Join(",", kept);
    }

    private bool ApplyOptions(string[] options)
    {
        bool unusableType = false;
        foreach (var option in options)
        {
            bool not = option.StartsWith('~');
            var name = not ? option[1..] : option;
            var value = "";
            int eq = name.IndexOf('=');
            if (eq >= 0) { value = name[(eq + 1)..].Trim(); name = name[..eq]; }

            var type = TypeOf(name);
            if (type != AdResourceType.None)
            {
                if (not) _excludedTypes |= type;
                else _types = _types == AdResourceType.All ? type : _types | type;
                continue;
            }

            switch (name)
            {
                case "third-party":
                case "3p": _thirdParty = not ? -1 : 1; break;
                case "first-party":
                case "1p": _thirdParty = not ? 1 : -1; break;
                case "strict-third-party":
                case "strict3p": _thirdParty = 1; _strictParty = true; break;
                case "strict-first-party":
                case "strict1p": _thirdParty = -1; _strictParty = true; break;
                case "important": Important = true; break;
                case "match-case": _matchCase = true; break;
                case "popup":
                case "popunder": _popup = !not; break;
                case "all": AppliesToPages = _popup = true; break;

                case "inline-script":
                case "inline-font":
                case "webrtc": unusableType |= !not; break;

                case "cname":
                case "reason":
                case "_": break;

                case "domain":
                case "from":
                    if (!AdHostSet.Parse(value, ref _pagesInclude, ref _pagesExclude)) return false;
                    break;
                case "to":
                    if (!AdHostSet.Parse(value, ref _hostsInclude, ref _hostsExclude)) return false;
                    break;
                case "denyallow":
                    AdHostSet? unused = null;
                    if (!AdHostSet.Parse(value, ref _denyAllow, ref unused) || unused != null) return false;
                    break;
                case "app":
                    if (!AdHostSet.Parse(value, ref _programsInclude, ref _programsExclude)) return false;
                    break;
                case "method":
                    if (!AdHostSet.Parse(value, ref _methodsInclude, ref _methodsExclude)) return false;
                    break;

                case "empty": Redirect = "nooptext"; break;
                case "mp4":
                    Redirect = "noopmp4-1s";
                    _types = _types == AdResourceType.All ? AdResourceType.Media : _types | AdResourceType.Media;
                    break;
                case "redirect":
                case "rewrite":
                case "redirect-rule":
                    int priority = value.LastIndexOf(':');
                    if (priority > 0 && int.TryParse(value[(priority + 1)..], out _)) value = value[..priority];
                    if (value.Length > 0) Redirect = value;
                    RedirectOnly |= name == "redirect-rule";
                    break;

                default: return false;
            }
        }

        if (_types == AdResourceType.All)
        {
            if (unusableType) return false;
            if (_popup && !AppliesToPages) _types = AdResourceType.None;
            AppliesToPages |= IsException;
        }
        else AppliesToPages |= (_types & AdResourceType.Document) != 0;
        return true;
    }

    private static AdResourceType TypeOf(string name) => name switch
    {
        "script" => AdResourceType.Script,
        "image" or "background" => AdResourceType.Image,
        "stylesheet" or "css" => AdResourceType.Stylesheet,
        "xmlhttprequest" or "xhr" => AdResourceType.XmlHttpRequest,
        "font" => AdResourceType.Font,
        "media" => AdResourceType.Media,
        "websocket" => AdResourceType.WebSocket,
        "subdocument" or "frame" => AdResourceType.Subdocument,
        "document" or "doc" => AdResourceType.Document,
        "ping" or "beacon" => AdResourceType.Ping,
        "object" or "object-subrequest" => AdResourceType.Object,
        "other" => AdResourceType.Other,
        _ => AdResourceType.None,
    };

    public bool Matches(AdRequest request)
    {
        if ((_excludedTypes & request.Type) != 0) return false;
        if (request.IsPage)
        {
            if (!AppliesToPages && !(_popup && request.OpensFromAnotherSite)) return false;
        }
        else if ((_types & request.Type) == 0) return false;

        if (_thirdParty != 0 && request.IsThirdParty(_strictParty) != (_thirdParty > 0)) return false;
        if (!Allows(_hostsInclude, _hostsExclude, request.Host)) return false;
        if (_denyAllow != null && _denyAllow.Contains(request.Host)) return false;
        if (!Allows(_pagesInclude, _pagesExclude, request.PageHost)) return false;
        if (!Allows(_programsInclude, _programsExclude, request.Program ?? "")) return false;
        if (!Allows(_methodsInclude, _methodsExclude, request.Method ?? "GET")) return false;

        return _pattern.Matches(request.Url, request.LowerUrl);
    }

    private static bool Allows(AdHostSet? include, AdHostSet? exclude, string value)
        => (exclude == null || !exclude.Contains(value)) && (include == null || include.Contains(value));
}
