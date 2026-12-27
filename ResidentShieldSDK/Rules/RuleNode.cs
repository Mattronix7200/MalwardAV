using System.Text.Json;
using System.Text.RegularExpressions;

namespace Malward.ResidentShield.Rules;

internal abstract class RuleNode
{
    private static readonly TimeSpan RegexBudget = TimeSpan.FromMilliseconds(100);

    public abstract bool Matches(RuleEvent e);
    public abstract int Cost { get; }

    public static RuleNode Read(JsonElement node)
    {
        string kind = node[0].GetString() ?? "";
        switch (kind)
        {
            case "&":
            case "|":
                var parts = node.EnumerateArray().Skip(1).Select(Read).OrderBy(n => n.Cost).ToArray();
                return kind == "&" ? new AllOf(parts) : new AnyOf(parts);
            case "!":
                return new NoneOf(Read(node[1]));
            case "f":
                var field = Enum.Parse<RuleField>(node[1].GetString()!);
                var values = node.EnumerateArray().Skip(3).Select(v => v.GetString() ?? "").ToArray();
                return node[2].GetString() switch
                {
                    "c" => new Text(field, values, static (text, value) => text.Contains(value, StringComparison.Ordinal)),
                    "s" => new Text(field, values, static (text, value) => text.StartsWith(value, StringComparison.Ordinal)),
                    "e" => new Text(field, values, static (text, value) => text.EndsWith(value, StringComparison.Ordinal)),
                    "q" => values is [""] ? new Missing(field) : new Text(field, values, static (text, value) => text == value),
                    "n" => new Missing(field),
                    "x" => new NoneOf(new Missing(field)),
                    "w" => new Pattern(field, values[0], lower: true),
                    "r" => new Pattern(field, values[0], lower: false),
                    var other => throw new FormatException($"unknown operator {other}"),
                };
            default:
                throw new FormatException($"unknown node {kind}");
        }
    }

    private static int CostOf(RuleField field) => field switch
    {
        <= RuleField.EventType => 1,
        <= RuleField.Details => 20,
        _ => 100,
    };

    private sealed class AllOf(RuleNode[] parts) : RuleNode
    {
        public override int Cost { get; } = parts.Max(p => p.Cost);
        public override bool Matches(RuleEvent e)
        {
            foreach (var part in parts) if (!part.Matches(e)) return false;
            return true;
        }
    }

    private sealed class AnyOf(RuleNode[] parts) : RuleNode
    {
        public override int Cost { get; } = parts.Max(p => p.Cost);
        public override bool Matches(RuleEvent e)
        {
            foreach (var part in parts) if (part.Matches(e)) return true;
            return false;
        }
    }

    private sealed class NoneOf(RuleNode part) : RuleNode
    {
        public override int Cost => part.Cost;
        public override bool Matches(RuleEvent e) => !part.Matches(e);
    }

    private sealed class Missing(RuleField field) : RuleNode
    {
        public override int Cost => CostOf(field);
        public override bool Matches(RuleEvent e) => e.Raw(field) is null;
    }

    private sealed class Text(RuleField field, string[] values, Func<string, string, bool> compare) : RuleNode
    {
        public override int Cost => CostOf(field);
        public override bool Matches(RuleEvent e)
        {
            if (e.Lower(field) is not { } text) return false;
            foreach (var value in values) if (compare(text, value)) return true;
            return false;
        }
    }

    private sealed class Pattern(RuleField field, string expression, bool lower) : RuleNode
    {
        private readonly Regex _regex = new(expression, RegexOptions.CultureInvariant, RegexBudget);
        public override int Cost => CostOf(field) + 5;
        public override bool Matches(RuleEvent e)
        {
            var text = lower ? e.Lower(field) : e.Raw(field);
            if (text is null) return false;
            try { return _regex.IsMatch(text); }
            catch (RegexMatchTimeoutException) { return false; }
        }
    }
}
