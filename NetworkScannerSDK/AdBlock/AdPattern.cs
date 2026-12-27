using System.Text.RegularExpressions;

namespace Malward.NetworkScanner.AdBlock;

public sealed class AdPattern
{
    private const int KeyEdge = 4;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly HashSet<string> CommonWords = new(StringComparer.Ordinal)
        { "http", "https", "www", "com", "net", "org" };

    private readonly Regex? _regex;
    private readonly string[] _parts = Array.Empty<string>();
    private readonly bool _atHost;
    private readonly bool _atStart;
    private readonly bool _atEnd;
    private readonly bool _matchCase;

    public string Key { get; } = "";

    public AdPattern(string pattern, bool matchCase)
    {
        _matchCase = matchCase;
        if (pattern.Length > 2 && pattern[0] == '/' && pattern[^1] == '/')
        {
            var options = RegexOptions.CultureInvariant | (matchCase ? RegexOptions.None : RegexOptions.IgnoreCase);
            _regex = new Regex(pattern[1..^1], options, RegexTimeout);
            return;
        }

        var text = matchCase ? pattern : pattern.ToLowerInvariant();
        if (text.StartsWith("||", StringComparison.Ordinal)) { _atHost = true; text = text[2..]; }
        else if (text.StartsWith('|')) { _atStart = true; text = text[1..]; }
        if (text.EndsWith('|')) { _atEnd = true; text = text[..^1]; }

        _parts = text.Split('*');
        Key = ChooseKey();
    }

    public static IEnumerable<string> KeysOf(string lowerUrl)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var word in Words(lowerUrl))
        {
            if (seen.Add(word)) yield return word;
            if (word.Length < KeyEdge) continue;
            var opening = word[..KeyEdge] + ">";
            var closing = "<" + word[^KeyEdge..];
            if (seen.Add(opening)) yield return opening;
            if (seen.Add(closing)) yield return closing;
        }
    }

    private static IEnumerable<string> Words(string text)
    {
        int i = 0;
        while (i < text.Length)
        {
            if (!char.IsLetterOrDigit(text[i])) { i++; continue; }
            int from = i;
            while (i < text.Length && char.IsLetterOrDigit(text[i])) i++;
            if (i - from >= 3) yield return text[from..i];
        }
    }

    private string ChooseKey()
    {
        string exact = "", common = "", edge = "";
        for (int p = 0; p < _parts.Length; p++)
        {
            var part = _parts[p].ToLowerInvariant();
            int i = 0;
            while (i < part.Length)
            {
                if (!char.IsLetterOrDigit(part[i])) { i++; continue; }
                int from = i;
                while (i < part.Length && char.IsLetterOrDigit(part[i])) i++;

                bool closedLeft = from > 0 || (p == 0 && (_atHost || _atStart));
                bool closedRight = i < part.Length || (p == _parts.Length - 1 && _atEnd);
                var word = part[from..i];
                if (closedLeft && closedRight)
                {
                    if (word.Length < 3) continue;
                    if (CommonWords.Contains(word)) common = word;
                    else if (word.Length > exact.Length) exact = word;
                }
                else if (word.Length >= KeyEdge && edge.Length == 0)
                {
                    if (closedLeft) edge = word[..KeyEdge] + ">";
                    else if (closedRight) edge = "<" + word[^KeyEdge..];
                }
            }
        }
        return exact.Length > 0 ? exact : edge.Length > 0 ? edge : common;
    }

    public bool Matches(string url, string lowerUrl)
    {
        if (_regex != null)
        {
            try { return _regex.IsMatch(url); }
            catch (RegexMatchTimeoutException) { return false; }
        }

        var text = _matchCase ? url : lowerUrl;
        if (_atStart) return MatchesFrom(text, 0);
        if (!_atHost) return MatchesAnywhere(text);

        int at = text.IndexOf("://", StringComparison.Ordinal);
        if (at < 0) return false;
        at += 3;
        while (true)
        {
            if (MatchesFrom(text, at)) return true;
            while (at < text.Length && text[at] is not ('.' or '/' or '?' or '#')) at++;
            if (at >= text.Length || text[at] != '.') return false;
            at++;
        }
    }

    private bool MatchesFrom(string text, int at)
    {
        int end = EndOfMatch(text, at, _parts[0]);
        if (end < 0) return false;
        if (_parts.Length == 1) return !_atEnd || end == text.Length;
        return RestMatches(text, end);
    }

    private bool MatchesAnywhere(string text)
    {
        if (_parts.Length == 1 && _atEnd) return EndsWithPart(text, 0, _parts[0]);
        int end = Find(text, 0, _parts[0]);
        return end >= 0 && (_parts.Length == 1 || RestMatches(text, end));
    }

    private bool RestMatches(string text, int at)
    {
        for (int p = 1; p < _parts.Length; p++)
        {
            if (p == _parts.Length - 1 && _atEnd) return EndsWithPart(text, at, _parts[p]);
            at = Find(text, at, _parts[p]);
            if (at < 0) return false;
        }
        return true;
    }

    private static bool EndsWithPart(string text, int from, string part)
    {
        for (int at = Math.Max(from, text.Length - part.Length); at <= text.Length; at++)
            if (EndOfMatch(text, at, part) == text.Length) return true;
        return false;
    }

    private static int Find(string text, int from, string part)
    {
        if (part.Length == 0) return from;
        int literal = part.IndexOf('^');
        if (literal < 0)
        {
            int at = text.IndexOf(part, from, StringComparison.Ordinal);
            return at < 0 ? -1 : at + part.Length;
        }

        var head = part.AsSpan(0, literal);
        for (int at = from; at <= text.Length; at++)
        {
            if (literal > 0)
            {
                int found = text.AsSpan(at).IndexOf(head, StringComparison.Ordinal);
                if (found < 0) return -1;
                at += found;
            }
            int end = EndOfMatch(text, at, part);
            if (end >= 0) return end;
        }
        return -1;
    }

    private static int EndOfMatch(string text, int at, string part)
    {
        foreach (char c in part)
        {
            if (at >= text.Length)
            {
                if (c == '^') continue;
                return -1;
            }
            if (c == '^' ? !IsSeparator(text[at]) : text[at] != c) return -1;
            at++;
        }
        return at;
    }

    private static bool IsSeparator(char c) => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '%' or '-');
}
