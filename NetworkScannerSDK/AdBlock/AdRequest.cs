namespace Malward.NetworkScanner.AdBlock;

public sealed class AdRequest
{
    public AdRequest(string url, string host, string? docHost, AdResourceType type)
    {
        Url = url;
        LowerUrl = url.ToLowerInvariant();
        Host = AdRuleHash.NormalizeHost(host);
        DocHost = string.IsNullOrEmpty(docHost) ? null : AdRuleHash.NormalizeHost(docHost);
        Type = type;
    }

    public string Url { get; }
    public string LowerUrl { get; }
    public string Host { get; }
    public string? DocHost { get; }
    public AdResourceType Type { get; }
    public bool? CrossSite { get; init; }
    public string? Method { get; init; }
    public string? Program { get; init; }

    public bool IsPage => Type == AdResourceType.Document;
    public string PageHost => DocHost ?? (CrossSite == true ? "" : Host);

    public bool IsThirdParty(bool strict)
    {
        if (DocHost == null) return CrossSite == true;
        return strict
            ? !string.Equals(Host, DocHost, StringComparison.OrdinalIgnoreCase)
            : !AdRuleHash.SameSite(Host, DocHost);
    }

    public bool OpensFromAnotherSite =>
        IsPage && DocHost != null && IsThirdParty(strict: false) && !AdPrivacy.IsSearchEngine(DocHost);
}

public sealed record AdMatch(string Rule, string? Redirect, string List);
