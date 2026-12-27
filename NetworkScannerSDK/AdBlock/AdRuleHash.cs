namespace Malward.NetworkScanner.AdBlock;

public static class AdRuleHash
{
    private static readonly HashSet<string> CountrySecondLevels = new(StringComparer.OrdinalIgnoreCase)
        { "com", "co", "net", "org", "gov", "gob", "gub", "edu", "ac", "mil" };

    private static readonly HashSet<string> JapaneseSecondLevels = new(StringComparer.OrdinalIgnoreCase)
        { "ne", "or", "go", "ad", "gr", "lg", "ed" };

    public static string NormalizeHost(string host)
    {
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        int slash = host.IndexOf('/');
        if (slash >= 0) host = host[..slash];
        int colon = host.IndexOf(':');
        if (colon >= 0) host = host[..colon];
        return host;
    }

    public static ulong Fnv1a(string s)
    {
        const ulong offset = 14695981039346656037UL;
        const ulong prime = 1099511628211UL;
        ulong h = offset;
        foreach (char c in s)
        {
            h ^= (byte)c;
            h *= prime;
        }
        return h;
    }

    public static IEnumerable<string> Suffixes(string host)
    {
        var cur = host;
        while (true)
        {
            yield return cur;
            int dot = cur.IndexOf('.');
            if (dot < 0) yield break;
            cur = cur[(dot + 1)..];
        }
    }

    public static IEnumerable<string> Scopes(string host)
    {
        foreach (var suffix in Suffixes(host)) yield return suffix;
        int ending = PublicSuffixLength(host);
        if (ending == 0) yield break;
        foreach (var name in Suffixes(host[..^(ending + 1)])) yield return name + ".*";
    }

    public static bool SameSite(string a, string b)
        => string.Equals(RegistrableDomain(a), RegistrableDomain(b), StringComparison.OrdinalIgnoreCase);

    public static string RegistrableDomain(string host)
    {
        int ending = PublicSuffixLength(host);
        if (ending == 0) return host;
        int dot = host.LastIndexOf('.', host.Length - ending - 2);
        return host[(dot + 1)..];
    }

    private static int PublicSuffixLength(string host)
    {
        int last = host.LastIndexOf('.');
        if (last <= 0 || last == host.Length - 1 || char.IsDigit(host[^1])) return 0;
        int single = host.Length - last - 1;
        if (single != 2) return single;

        int second = host.LastIndexOf('.', last - 1);
        if (second <= 0) return single;
        var label = host[(second + 1)..last];
        bool paired = CountrySecondLevels.Contains(label)
                      || (host.EndsWith(".jp", StringComparison.OrdinalIgnoreCase) && JapaneseSecondLevels.Contains(label));
        return paired ? host.Length - second - 1 : single;
    }
}
