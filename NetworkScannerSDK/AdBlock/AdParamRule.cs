using System.Text.RegularExpressions;

namespace Malward.NetworkScanner.AdBlock;

public sealed record AdCleanedAddress(string Target, List<string> Removed);

public sealed class AdParamRule
{
    private static readonly string[] OptionNames = { "removeparam", "queryprune" };
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(50);

    private AdFilterRule _matcher = null!;
    private Regex? _regex;
    private string _name = "";
    private bool _inverted;

    public bool IsException => _matcher.IsException;
    public bool CoversEverything => _regex == null && _name.Length == 0;
    public string Key => _regex == null && !_inverted ? _name : "";

    public static bool Mentions(string line) => FindOption(line, out _) >= 0;

    public static AdParamRule? Parse(string line)
    {
        line = line.Trim();
        int at = FindOption(line, out int end);
        if (at < 0) return null;

        var rule = new AdParamRule();
        if (end < line.Length && line[end] == '=')
        {
            int from = end + 1;
            rule._inverted = from < line.Length && line[from] == '~';
            if (rule._inverted) from++;
            end = EndOfValue(line, from);
            if (end < 0 || !rule.TakeValue(line[from..end])) return null;
        }

        var before = line[..(at - 1)];
        var after = line[end..];
        var text = line[at - 1] != '$' ? before + after
            : after.Length > 0 ? before + "$" + after[1..] : before;
        bool exception = text.StartsWith("@@", StringComparison.Ordinal);
        var pattern = exception ? text[2..] : text;
        if (pattern.Length == 0) pattern = "*";

        var matcher = AdFilterRule.Parse(exception ? "@@" + pattern : pattern);
        if (matcher == null) return null;
        if (!matcher.HasTypes) matcher.AppliesToPages = true;
        rule._matcher = matcher;
        return rule;
    }

    private bool TakeValue(string value)
    {
        if (value.Length == 0) return !_inverted;
        if (value[0] != '/') { _name = value; return true; }

        int close = value.LastIndexOf('/');
        if (close <= 1) return false;
        var options = RegexOptions.CultureInvariant;
        if (value.AsSpan(close).Contains('i')) options |= RegexOptions.IgnoreCase;
        try { _regex = new Regex(value[1..close].Replace("\\,", ","), options, RegexTimeout); }
        catch (ArgumentException) { return false; }
        return true;
    }

    private static int FindOption(string line, out int end)
    {
        end = 0;
        foreach (var name in OptionNames)
            for (int at = line.IndexOf(name, StringComparison.Ordinal); at > 0;
                 at = line.IndexOf(name, at + 1, StringComparison.Ordinal))
            {
                end = at + name.Length;
                if (line[at - 1] is '$' or ',' && (end == line.Length || line[end] is '=' or ',')) return at;
            }
        return -1;
    }

    private static int EndOfValue(string line, int from)
    {
        if (from >= line.Length || line[from] != '/')
        {
            int comma = line.IndexOf(',', from);
            return comma < 0 ? line.Length : comma;
        }
        for (int i = from + 1; i < line.Length; i++)
        {
            if (line[i] == '\\') { i++; continue; }
            if (line[i] != '/') continue;
            int end = i + 1;
            while (end < line.Length && char.IsAsciiLetterLower(line[end])) end++;
            if (end == line.Length || line[end] == ',') return end;
        }
        return -1;
    }

    public bool Matches(AdRequest request) => _matcher.Matches(request);

    public bool Covers(string name, string pair)
    {
        if (CoversEverything) return true;
        if (_regex == null) return (name == _name) != _inverted;
        try { return _regex.IsMatch(pair) != _inverted; }
        catch (RegexMatchTimeoutException) { return false; }
    }
}
