using System.Text.Json.Nodes;

namespace Malward.AppGUI;

internal static class ProtectionProfile
{
    public static readonly string[] Names = { "low", "medium", "high", "paranoic" };

    public static List<string> DecidedKeys(IReadOnlyList<JsonObject> profiles, string section)
    {
        var parts = profiles.Select(p => p[section] as JsonObject).ToList();
        if (parts.Count == 0 || parts.Any(p => p is null)) return new List<string>();
        return parts[0]!.Select(kv => kv.Key)
            .Where(key => parts.All(p => p!.ContainsKey(key))
                          && parts.Any(p => !JsonNode.DeepEquals(p![key], parts[0]![key])))
            .ToList();
    }

    public static JsonObject Merge(JsonObject current, JsonObject chosen, IEnumerable<string> keys)
    {
        var merged = (JsonObject)current.DeepClone();
        foreach (var key in keys) merged[key] = chosen[key]?.DeepClone();
        return merged;
    }
}
