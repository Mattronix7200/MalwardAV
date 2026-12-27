using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Malward.ResidentShield;

public static class ScanRequestPolicy
{
    private static readonly Regex IdPattern =
        new("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant);

    private static readonly Regex PlanNamePattern =
        new("^scan-plan-[0-9a-f]{32}\\.json$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    public const int MaxTargets = 256;

    public static bool IsValidId(string? id) => id != null && IdPattern.IsMatch(id);

    public static string? AcceptedProfile(string? profile)
    {
        if (string.IsNullOrWhiteSpace(profile)) return null;
        var p = profile.Trim().ToLowerInvariant();
        return p is "quick" or "full" ? p : null;
    }

    public static int ClampParallelism(int requested)
        => Math.Clamp(requested, 0, Math.Max(1, Environment.ProcessorCount));

    public static bool TryNormalizeTarget(string? raw, out string normalized, out string reason)
    {
        normalized = "";
        var t = (raw ?? "").Trim().Trim('"');
        if (t.Length == 0) { reason = "empty path"; return false; }

        if (t.StartsWith(@"\\", StringComparison.Ordinal) || t.StartsWith("//", StringComparison.Ordinal))
        {
            reason = "network and device paths are not scanned by the service";
            return false;
        }
        if (t.Length < 3 || !char.IsAsciiLetter(t[0]) || t[1] != ':' || (t[2] != '\\' && t[2] != '/'))
        {
            reason = "not a fully qualified local path";
            return false;
        }
        if (t.IndexOf(':', 2) >= 0 || t.IndexOfAny(new[] { '*', '?', '<', '>', '|', '\0' }) >= 0)
        {
            reason = "the path contains a stream name or wildcard";
            return false;
        }

        string full;
        try { full = Path.GetFullPath(t); }
        catch { reason = "invalid path"; return false; }

        try
        {
            var type = new DriveInfo(full[..3]).DriveType;
            if (type is DriveType.Network or DriveType.NoRootDirectory)
            {
                reason = "the drive is a network drive or does not exist";
                return false;
            }
        }
        catch { reason = "the drive cannot be inspected"; return false; }

        var link = FirstLinkOnPath(full);
        if (link != null)
        {
            reason = $"the path leads through a link ({link})";
            return false;
        }

        normalized = full;
        reason = "";
        return true;
    }

    public static string? FirstLinkOnPath(string full)
    {
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root)) return null;
        var current = root;
        foreach (var part in full[root.Length..].Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            FileAttributes attrs;
            try { attrs = File.GetAttributes(current); }
            catch { return null; }
            if ((attrs & FileAttributes.ReparsePoint) == 0) continue;

            try
            {
                FileSystemInfo info = (attrs & FileAttributes.Directory) != 0
                    ? new DirectoryInfo(current)
                    : new FileInfo(current);
                if (info.LinkTarget != null) return current;
            }
            catch { return current; }
        }
        return null;
    }

    public static string? AcceptedPlanPath(string? plan, string dataDir)
    {
        if (string.IsNullOrWhiteSpace(plan)) return null;
        try
        {
            var full = Path.GetFullPath(plan);
            var dir = Path.GetDirectoryName(full) ?? "";
            if (!string.Equals(dir.TrimEnd('\\'), Path.GetFullPath(dataDir).TrimEnd('\\'),
                               StringComparison.OrdinalIgnoreCase))
                return null;
            if (!PlanNamePattern.IsMatch(Path.GetFileName(full))) return null;
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0) return null;
            return full;
        }
        catch { return null; }
    }

    public static JsonObject? SanitizePlan(string json, Action<string> reject)
    {
        if (JsonNode.Parse(json) is not JsonObject src) return null;

        var name = src["name"]?.GetValue<string>() ?? "custom";
        var clean = new JsonObject { ["name"] = name.ToLowerInvariant() is "quick" or "full" ? name : "custom" };
        foreach (var flag in new[] { "memory", "tasks", "registry", "drivers", "rootkit" })
        {
            if (src[flag] is JsonValue v && v.TryGetValue<bool>(out var b)) clean[flag] = b;
        }

        var folders = new JsonArray();
        if (src["folders"] is JsonArray arr)
        {
            foreach (var n in arr)
            {
                string? raw = null;
                JsonArray? exts = null;
                if (n is JsonObject f)
                {
                    raw = f["path"]?.GetValue<string>();
                    exts = f["ext"] as JsonArray;
                }
                else if (n is JsonValue s && s.TryGetValue<string>(out var str)) raw = str;

                if (!TryNormalizeTarget(raw, out var path, out var why))
                {
                    reject($"{raw}: {why}");
                    continue;
                }

                var extOut = new JsonArray();
                if (exts != null)
                    foreach (var e in exts)
                    {
                        if (e is JsonValue ev && ev.TryGetValue<string>(out var x)
                            && x.Length is > 0 and <= 16 && x.All(c => char.IsAsciiLetterOrDigit(c) || c == '.'))
                            extOut.Add(x);
                    }
                folders.Add(new JsonObject { ["path"] = path, ["ext"] = extOut });
                if (folders.Count >= MaxTargets) break;
            }
        }
        clean["folders"] = folders;
        return clean;
    }

    public static List<string> FolderPaths(JsonObject plan)
    {
        var list = new List<string>();
        if (plan["folders"] is JsonArray arr)
            foreach (var n in arr)
                if (n is JsonObject f && f["path"]?.GetValue<string>() is { Length: > 0 } p) list.Add(p);
        return list;
    }
}
