namespace Malward.NetworkScanner;

public sealed class ProgramFilter
{
    public const string AllExcept = "all_except";
    public const string OnlyListed = "only_listed";

    private readonly HashSet<string> _entries;
    private readonly bool _onlyListed;

    public ProgramFilter(string? mode, IEnumerable<string>? entries)
    {
        _onlyListed = string.Equals(mode, OnlyListed, StringComparison.OrdinalIgnoreCase);
        _entries = new HashSet<string>(
            (entries ?? Array.Empty<string>()).Select(e => (e ?? "").Trim().Trim('"')).Where(e => e.Length > 0),
            StringComparer.OrdinalIgnoreCase);
    }

    public bool Filters(string? programPath)
    {
        bool listed = programPath != null
                      && (_entries.Contains(programPath) || _entries.Contains(Path.GetFileName(programPath)));
        return listed == _onlyListed;
    }

    public override string ToString()
        => $"{(_onlyListed ? "only the listed programs" : "every program except the listed ones")}, {_entries.Count} on the list";
}
