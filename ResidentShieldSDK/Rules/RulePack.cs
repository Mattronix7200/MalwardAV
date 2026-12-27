using System.Text.Json;
using Malward.Engine.Data;

namespace Malward.ResidentShield.Rules;

public sealed class SigmaRule
{
    private readonly RuleNode _when;

    internal SigmaRule(JsonElement rule)
    {
        Id = rule.GetProperty("id").GetString()!;
        Title = rule.GetProperty("title").GetString()!;
        Author = rule.GetProperty("author").GetString() ?? "";
        Critical = rule.GetProperty("level").GetString() == "c";
        Event = rule.GetProperty("event").GetString()!;
        _when = RuleNode.Read(rule.GetProperty("when"));
    }

    public string Id { get; }
    public string Title { get; }
    public string Author { get; }
    public bool Critical { get; }
    public string Event { get; }

    public bool Matches(RuleEvent e) => _when.Matches(e);
}

public sealed class RulePack
{
    public const string FileName = "sigma.vdeb";

    private readonly Dictionary<string, SigmaRule[]> _byEvent;

    private RulePack(string version, List<SigmaRule> rules, int damaged)
    {
        Version = version;
        Rules = rules;
        Damaged = damaged;
        SigmaRule[] Of(params string[] events) => rules.Where(r => events.Contains(r.Event)).ToArray();
        _byEvent = new Dictionary<string, SigmaRule[]>
        {
            ["process"] = Of("process"),
            ["reg_set"] = Of("reg_set", "reg"),
            ["reg_add"] = Of("reg_add", "reg"),
            ["reg_del"] = Of("reg_del", "reg"),
            ["file"] = Of("file"),
            ["file_del"] = Of("file_del"),
            ["image"] = Of("image"),
        };
    }

    public string Version { get; }
    public IReadOnlyList<SigmaRule> Rules { get; }
    public int Damaged { get; }

    public static RulePack? Load(out string? error)
    {
        var json = SignatureStore.ReadPack(FileName, out error);
        if (json is null) return null;
        try { return Parse(json); }
        catch (Exception ex)
        {
            error = $"{FileName}: {ex.Message}";
            return null;
        }
    }

    public static RulePack Parse(string json)
    {
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 256 });
        var rules = new List<SigmaRule>();
        int damaged = 0;
        foreach (var item in document.RootElement.GetProperty("rules").EnumerateArray())
        {
            try { rules.Add(new SigmaRule(item)); }
            catch { damaged++; }
        }
        return new RulePack(document.RootElement.GetProperty("version").GetString() ?? "", rules, damaged);
    }

    public IEnumerable<SigmaRule> Matching(RuleEvent e)
        => _byEvent.TryGetValue(e.Kind, out var rules) ? rules.Where(r => r.Matches(e)) : Array.Empty<SigmaRule>();
}
