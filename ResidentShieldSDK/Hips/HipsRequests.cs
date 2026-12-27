using System.Text.Json.Nodes;
using Malward.Engine.Util;

namespace Malward.ResidentShield.Hips;

public static class HipsRequests
{
    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Malward", "data");

    private static string RequestPath => Path.Combine(Dir, "hips-undo-request.json");
    private static string ResultPath  => Path.Combine(Dir, "hips-undo-result.json");

    public static Func<JsonObject, bool>? BehaviorBlock;

    private static readonly object _issuedLock = new();
    private static readonly Dictionary<string, (JsonObject Payload, DateTime At)> _issued = new(StringComparer.Ordinal);
    private const int IssuedCap = 2000;

    public static JsonObject Issue(JsonObject payload)
    {
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        var stored = (JsonObject)payload.DeepClone();
        stored.Remove("token");
        lock (_issuedLock)
        {
            var cutoff = DateTime.UtcNow.AddDays(-2);
            foreach (var stale in _issued.Where(kv => kv.Value.At < cutoff).Select(kv => kv.Key).ToList())
                _issued.Remove(stale);
            while (_issued.Count >= IssuedCap)
                _issued.Remove(_issued.MinBy(kv => kv.Value.At).Key);
            _issued[token] = (stored, DateTime.UtcNow);
        }
        var published = (JsonObject)stored.DeepClone();
        published["token"] = token;
        return published;
    }

    private static JsonObject? Redeem(string? token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        lock (_issuedLock)
            return _issued.TryGetValue(token, out var e) ? (JsonObject)e.Payload.DeepClone() : null;
    }

    public static void Request(JsonObject undoRecord)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(RequestPath, JsonText.Indented(undoRecord));
        }
        catch { }
    }

    public static bool ProcessPending()
    {
        JsonObject? req;
        try
        {
            if (!File.Exists(RequestPath)) return false;
            req = JsonNode.Parse(File.ReadAllText(RequestPath)) as JsonObject;

            try { File.Delete(RequestPath); } catch { }
        }
        catch { return false; }

        if (req == null) return false;

        bool ok = false;
        string message;
        var requestedAction = req["action"]?.GetValue<string>();
        var issued = Redeem(req["token"]?.GetValue<string>());
        if (issued == null)
        {
            Log.Warn("HIPS", "Repair request rejected: it does not match any event this service reported "
                           + "(forged request or the service restarted since).");
            WriteResult(false, Loc.T("To zdarzenie jest nieaktualne — usługa została uruchomiona ponownie. Uruchom skanowanie, aby naprawić zmianę."));
            return true;
        }
        issued["action"] = requestedAction;
        req = issued;
        try
        {
            var kind   = req["kind"]?.GetValue<string>() ?? "";
            var doFix  = string.Equals(req["action"]?.GetValue<string>(), "fix", StringComparison.OrdinalIgnoreCase);

            if (doFix && string.Equals(kind, "behavior", StringComparison.OrdinalIgnoreCase))
            {
                var path = req["path"]?.GetValue<string>() ?? "";
                ok = BehaviorBlock != null && BehaviorBlock(req);
                message = ok
                    ? Loc.F("Zablokowano i cofnięto zmiany: {0}", Path.GetFileName(path))
                    : Loc.T("Nie udało się zablokować procesu — mógł się już zakończyć.");
            }
            else if (doFix && string.Equals(kind, "account", StringComparison.OrdinalIgnoreCase))
            {
                var user = req["user"]?.GetValue<string>() ?? "";
                var rid = req["rid"]?.GetValue<uint>() ?? 0;
                ok = user.Length > 0 && DeleteCreatedUser(user, rid);
                message = ok
                    ? Loc.F("Usunięto konto utworzone bez zgody: {0}", user)
                    : Loc.T("Nie udało się usunąć konta — szczegóły w dzienniku usługi.");
            }
            else if (doFix && string.Equals(kind, "file", StringComparison.OrdinalIgnoreCase))
            {
                var rule = req["rule"]?.GetValue<string>() ?? "";
                var path = req["path"]?.GetValue<string>() ?? "";
                if (rule.Length == 0 || path.Length == 0)
                {
                    message = Loc.T("Żądanie niekompletne.");
                }
                else
                {
                    ok = HipsFileWatcher.Revert(rule, path);
                    message = ok
                        ? $"Naprawiono: {path}"
                        : Loc.T("Nie udało się wykonać naprawy — szczegóły w dzienniku usługi.");
                }
            }
            else if (!string.Equals(kind, "registry", StringComparison.OrdinalIgnoreCase))
            {
                message = kind switch
                {
                    "file" => Loc.T("Plik przywrócisz z zakładki Kwarantanna."),
                    "wmi"  => Loc.T("Usuniętej subskrypcji WMI nie da się odtworzyć."),
                    _      => Loc.T("Nieznany rodzaj cofnięcia."),
                };
            }
            else
            {
                var loc   = req["loc"]?.GetValue<string>();
                var op    = req["op"]?.GetValue<string>();
                var value = req["value"]?.GetValue<string>();
                var vkind = req["vkind"]?.GetValue<string>();
                if (string.IsNullOrEmpty(loc) || string.IsNullOrEmpty(op))
                {
                    message = Loc.T("Żądanie niekompletne.");
                }
                else
                {
                    ok = HipsRegistryWatcher.ApplyUndo(loc, op, value, vkind);
                    var what = req["where"]?.GetValue<string>() ?? loc;
                    message = ok
                        ? (doFix ? Loc.F("Naprawiono: {0}", what) : Loc.F("Przywrócono stan sprzed naprawy: {0}", what))
                        : (doFix ? Loc.T("Nie udało się wykonać naprawy — szczegóły w dzienniku usługi.")
                                 : Loc.T("Nie udało się cofnąć naprawy — szczegóły w dzienniku usługi."));
                }
            }
        }
        catch (Exception ex) { message = Loc.F("Błąd: {0}", ex.Message); }

        WriteResult(ok, message);

        var verb = string.Equals(req["action"]?.GetValue<string>(), "fix", StringComparison.OrdinalIgnoreCase)
            ? "Repair request" : "Repair rollback request";
        Log.Info("HIPS", $"{verb} ({req["kind"]?.GetValue<string>()}): {(ok ? "done" : "rejected")}");
        return true;
    }

    private static void WriteResult(bool ok, string message)
    {
        try
        {
            File.WriteAllText(ResultPath, JsonText.Indented(new JsonObject
            {
                ["ts"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["ok"] = ok,
                ["message"] = message,
            }));
        }
        catch { }
    }

    private static bool DeleteCreatedUser(string user, uint expectedRid)
    {
        var facts = AccountUndo.Facts(user);
        if (!facts.Exists) return true;
        if (!AccountUndo.NeverUsed(facts) || (expectedRid != 0 && facts.Rid != expectedRid))
        {
            Log.Warn("HIPS", $"Not deleting the account {user}: it has been used or is not the account "
                           + $"that was reported (RID {facts.Rid}, logons {facts.Logons}).");
            return false;
        }
        try
        {
            HipsSelfGuard.AnnounceCommand(AccountUndo.DeleteArgs(user), TimeSpan.FromMinutes(1));
            var psi = new System.Diagnostics.ProcessStartInfo(
                Path.Combine(Environment.SystemDirectory, "net.exe"), AccountUndo.DeleteArgs(user))
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = System.Diagnostics.Process.Start(psi);
            if (p == null) return false;
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            if (!p.WaitForExit(20_000)) { try { p.Kill(); } catch { } return false; }
            bool gone = !AccountUndo.LocalUserExists(user);
            if (gone) Log.Alert("HIPS", $"Deleted the account {user} created without consent (user's request).");
            else Log.Warn("HIPS", $"Failed to delete the account {user}: net.exe exit code {p.ExitCode}.");
            return gone;
        }
        catch (Exception ex)
        {
            Log.Warn("HIPS", $"Failed to delete the account {user}: {ex.Message}");
            return false;
        }
    }
}
