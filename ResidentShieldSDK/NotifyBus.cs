using System.Text.Json;

namespace Malward.ResidentShield;

public sealed class NotifyBus
{
    private static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Malward", "data");
    private static readonly string EventsPath   = Path.Combine(DataDir, "shield-events.jsonl");
    private static readonly string DecisionsDir = Path.Combine(DataDir, "decisions");

    private readonly object _lock = new();

    public enum Decision { Quarantine, Delete, Ignore, Block, Allow, NoAnswer }

    public static void ClearStale()
    {
        try { if (File.Exists(EventsPath)) File.Delete(EventsPath); } catch { }
        try
        {
            if (Directory.Exists(DecisionsDir))
                foreach (var f in Directory.GetFiles(DecisionsDir, "*.json"))
                    try { File.Delete(f); } catch { }
        }
        catch { }
    }

    public void NotifyAuto(string file, string detection, string actionDone, string process = "",
                           string source = "", bool behaviour = false)
    {
        Append(new
        {
            id = Guid.NewGuid().ToString("N"),
            mode = "auto",
            behaviour,
            file,
            name = Path.GetFileName(file),
            detection,
            source,
            process,
            action = actionDone,
            ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        });
    }

    public void NotifyRestored(string title, string body, int restoredCount,
                                int fromBkf, int fromVss, int pid, string threat,
                                IEnumerable<string>? paths = null, string? filePath = null,
                                IEnumerable<(string Stored, string Original)>? quarantined = null,
                                string outcome = "quarantine", string process = "", int changesReverted = 0)
    {
        Append(new
        {
            quarantined = (quarantined ?? Array.Empty<(string, string)>()).Take(64)
                .Select(q => new { stored = q.Stored, original = q.Original }).ToArray(),
            action = outcome,
            process,
            changes_reverted = changesReverted,

            file_path = filePath ?? "",
            id = Guid.NewGuid().ToString("N"),
            mode = "restored",
            title,
            body,
            restored = restoredCount,
            from_bkf = fromBkf,
            from_vss = fromVss,
            pid,
            detection = threat,

            paths = (paths ?? Array.Empty<string>()).Take(40).ToArray(),
            ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        });
    }

    public Decision AskDecision(string file, string detection, CancellationToken ct,
        int timeoutSec = 120, string process = "", string source = "", bool behaviour = false,
        bool canAllow = false)
    {
        string id = Guid.NewGuid().ToString("N");
        Append(new
        {
            id,
            mode = "ask",
            behaviour,
            allow = canAllow,
            file,
            name = Path.GetFileName(file),
            detection,
            source,
            process,
            ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        });

        var decisionPath = Path.Combine(DecisionsDir, id + ".json");
        long deadline = Environment.TickCount64 + timeoutSec * 1000L;

        while (Environment.TickCount64 < deadline)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (File.Exists(decisionPath))
                {
                    var raw = File.ReadAllText(decisionPath);
                    try { File.Delete(decisionPath); } catch { }
                    using var doc = JsonDocument.Parse(raw);
                    var act = doc.RootElement.TryGetProperty("action", out var a)
                        ? a.GetString() : null;
                    return act?.ToLowerInvariant() switch
                    {
                        "delete" => Decision.Delete,
                        "ignore" => Decision.Ignore,
                        "block"  => Decision.Block,
                        "allow"  => Decision.Allow,
                        _        => Decision.Quarantine,
                    };
                }
            }
            catch { }
            Thread.Sleep(400);
        }

        return Decision.NoAnswer;
    }

    private void Append(object ev)
    {
        try
        {
            lock (_lock)
            {
                Directory.CreateDirectory(DataDir);
                File.AppendAllText(EventsPath, JsonSerializer.Serialize(ev) + Environment.NewLine);
            }
        }
        catch {  }
    }
}
