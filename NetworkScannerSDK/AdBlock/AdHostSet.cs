namespace Malward.NetworkScanner.AdBlock;

public sealed class AdHostSet
{
    private readonly HashSet<string> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private bool _anyEnding;

    public void Add(string host)
    {
        _hosts.Add(host);
        _anyEnding |= host.EndsWith(".*", StringComparison.Ordinal);
    }

    public bool Contains(string host)
    {
        foreach (var scope in _anyEnding ? AdRuleHash.Scopes(host) : AdRuleHash.Suffixes(host))
            if (_hosts.Contains(scope)) return true;
        return false;
    }

    public static bool Parse(string value, ref AdHostSet? include, ref AdHostSet? exclude)
    {
        foreach (var raw in value.Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            var host = raw.Trim().ToLowerInvariant();
            bool not = host.StartsWith('~');
            if (not) host = host[1..];
            var name = host.EndsWith(".*", StringComparison.Ordinal) ? host[..^2] : host;
            if (name.Length == 0 || name.IndexOfAny(new[] { '*', '/', '[' }) >= 0) return false;
            if (not) (exclude ??= new()).Add(host);
            else (include ??= new()).Add(host);
        }
        return true;
    }
}
