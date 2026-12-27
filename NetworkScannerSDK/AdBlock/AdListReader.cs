namespace Malward.NetworkScanner.AdBlock;

public static class AdListReader
{
    private const int MaxParts = 64;
    private const string IncludeDirective = "!#include";

    public static IEnumerable<string> Lines(string path, Uri? address)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (address != null) seen.Add(address.AbsoluteUri);
        return Expand(File.ReadLines(path), address, seen);
    }

    public static IEnumerable<string> Lines(string content)
        => Expand(content.Split('\n').Select(line => line.TrimEnd('\r')), null, new HashSet<string>());

    public static List<Uri> Parts(string path, Uri address)
    {
        var parts = new List<Uri>();
        foreach (var line in Active(File.ReadLines(path)))
            if (PartNamedBy(line, address) is { } part && !parts.Contains(part)) parts.Add(part);
        return parts;
    }

    public static string FileOf(Uri part) => part.IsFile ? part.LocalPath : AdListStore.CacheFileFor(part.AbsoluteUri);

    public static bool TryTakePart(ISet<string> seen, Uri part) => seen.Count < MaxParts && seen.Add(part.AbsoluteUri);

    private static IEnumerable<string> Expand(IEnumerable<string> lines, Uri? address, HashSet<string> seen)
    {
        foreach (var line in Active(lines))
        {
            if (!IsDirective(line)) { yield return line; continue; }
            if (PartNamedBy(line, address) is not { } part || !TryTakePart(seen, part)) continue;
            var file = FileOf(part);
            if (!File.Exists(file)) continue;
            foreach (var inner in Expand(File.ReadLines(file), part, seen)) yield return inner;
        }
    }

    private static IEnumerable<string> Active(IEnumerable<string> lines)
    {
        var open = new Stack<bool?>();
        int closed = 0;
        foreach (var line in lines)
        {
            if (IsDirective(line))
            {
                var word = line.AsSpan().TrimEnd();
                if (word.StartsWith("!#if", StringComparison.Ordinal))
                {
                    var holds = AdListCondition.Evaluate(line[4..]);
                    open.Push(holds);
                    if (holds == false) closed++;
                    continue;
                }
                if (word.SequenceEqual("!#else"))
                {
                    if (!open.TryPop(out var holds)) continue;
                    if (holds == false) closed--;
                    open.Push(!holds);
                    if (holds == true) closed++;
                    continue;
                }
                if (word.SequenceEqual("!#endif"))
                {
                    if (open.TryPop(out var holds) && holds == false) closed--;
                    continue;
                }
            }
            if (closed == 0) yield return line;
        }
    }

    private static bool IsDirective(string line)
        => line.Length > 2 && line[0] == '!' && line[1] == '#' && char.IsAsciiLetter(line[2]);

    private static Uri? PartNamedBy(string line, Uri? list)
    {
        if (list == null || !line.StartsWith(IncludeDirective, StringComparison.Ordinal)) return null;
        var name = line[IncludeDirective.Length..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (name == null || !Uri.TryCreate(list, name, out var part)) return null;

        var folder = list.AbsolutePath[..(list.AbsolutePath.LastIndexOf('/') + 1)];
        return part.Scheme == list.Scheme && part.Authority == list.Authority && part != list
               && part.AbsolutePath.StartsWith(folder, StringComparison.Ordinal)
            ? part : null;
    }
}
