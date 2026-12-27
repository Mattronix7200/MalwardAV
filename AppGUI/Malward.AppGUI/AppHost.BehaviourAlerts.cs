using System.IO;
using System.Text.Json.Nodes;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public partial class AppHost
{
    private sealed record BehaviourCase(string File, string Detection, string Process, BehaviorOutcome Outcome,
                                        IReadOnlyList<string> QuarantineIds, int RestoredFiles = 0, string? AskId = null,
                                        bool CanAllow = false);

    private static bool FromBehaviourShield(ResidentIpc.ShieldEvent e)
        => e.Behaviour || e.Source.StartsWith("Behaviour", StringComparison.OrdinalIgnoreCase);

    private static BehaviorOutcome OutcomeOf(string? action) => (action ?? "").ToLowerInvariant() switch
    {
        "quarantine" => BehaviorOutcome.Quarantined,
        "delete" => BehaviorOutcome.Deleted,
        "quarantine-reboot" or "delete-reboot" => BehaviorOutcome.PendingRestart,
        "failed" => BehaviorOutcome.Failed,
        "finished" => BehaviorOutcome.Finished,
        _ => BehaviorOutcome.Stopped,
    };

    private void ShowRestoredFilesPopup(IReadOnlyList<ResidentIpc.RestoredEvent> batch)
    {
        if (WebMode)
        {
            foreach (var r in batch)
                EventCentre.Report("behavior", r.Title, r.Detection, null, r.FilePath, r.Body);
            PostToJs("events.changed", new { pending = EventCentre.PendingCount() });
            return;
        }

        var cases = batch.Select(r => new BehaviourCase(
            r.FilePath ?? "", r.Detection,
            string.IsNullOrWhiteSpace(r.Process) ? r.FilePath ?? "" : r.Process,
            OutcomeOf(r.Action), BehaviourQuarantineIds(r), r.Restored)).ToList();

        bool decide = BehaviourUserDecides();
        foreach (var c in cases) ReportBehaviourToCentre(c, decide);
        ShowBehaviourCases(cases);
    }

    private bool BehaviourUserDecides()
    {
        try
        {
            var settings = _residentSettings?.Read();
            return settings?["behavior_user_decides"]?.GetValue<bool>() == true;
        }
        catch { return false; }
    }

    private void ShowBehaviourEvents(IEnumerable<ResidentIpc.ShieldEvent> events)
        => ShowBehaviourCases(events.Select(e => new BehaviourCase(
            e.File, e.Detection, string.IsNullOrWhiteSpace(e.Process) ? e.File : e.Process,
            e.Mode != "ask" ? OutcomeOf(e.Action) : e.Allow ? BehaviorOutcome.Paused : BehaviorOutcome.Undecided,
            Array.Empty<string>(), AskId: e.Mode == "ask" ? e.Id : null, CanAllow: e.Allow)).ToList());

    private static string AllowText(string file)
        => IsSystemTool(file) ? "Zezwól tym razem" : "Zezwól i dodaj wyjątek";

    private void ShowBehaviourCases(List<BehaviourCase> cases)
    {
        if (cases.Count == 0) return;

        void Build()
        {
            try
            {
                bool decide = BehaviourUserDecides();
                bool sound = _residentSettings?.Read()?["notification_sound"]?.GetValue<bool>() ?? true;

                var entries = cases.Select(c => new BehaviorAlertForm.Entry(
                    BehaviourProcessText(c.Process), c.File, c.Detection, c.Outcome,
                    c.RestoredFiles, BehaviourChoices(c, decide))).ToList();
                if (BehaviorAlertForm.TryAppend(entries)) return;

                new BehaviorAlertForm(ResolveDark(_guiSettings?.Read()?.Theme ?? "auto"), entries,
                    AssetBytes("logo.png") ?? AssetBytes("ic-logo.png"),
                    sound && _assets != null && _assets.TryGet("notify01.wav", out var wav) ? wav : null,
                    () => OpenHipsEvents()).Show();
            }
            catch (Exception ex) { CrashLog.Write("behaviour-alert", ex); }
        }
        if (Ui.HasAccess) Build();
        else Ui.Post(Build);
    }

    private static string BehaviourProcessText(string path)
        => string.IsNullOrWhiteSpace(path) ? "" : Path.GetFileName(path) is { Length: > 0 } name ? name : path;

    private List<BehaviorAlertForm.Choice>? BehaviourChoices(BehaviourCase c, bool decide)
    {
        if (c is { AskId: { } paused, CanAllow: true })
            return new()
            {
                new(Loc.T("Zablokuj i cofnij zmiany"), () => _residentIpc?.WriteDecision(paused, "block"), Primary: true),
                new(Loc.T(AllowText(c.File)), () => _residentIpc?.WriteDecision(paused, "allow")),
            };
        if (c.AskId is { } id)
            return new()
            {
                new(Loc.T("Kwarantanna"), () => _residentIpc?.WriteDecision(id, "quarantine"), Primary: true),
                new(Loc.T("Usuń"), () => _residentIpc?.WriteDecision(id, "delete")),
            };
        if (!decide || c.QuarantineIds.Count == 0) return null;
        return new()
        {
            new(Loc.T("Przywróć plik"), () => RestoreBehavioural(c, exclude: false)),
            new(Loc.T("Przywróć i nie blokuj ponownie"), () => RestoreBehavioural(c, exclude: true)),
        };
    }

    private void ReportBehaviourToCentre(BehaviourCase c, bool decide)
    {
        try
        {
            string title = Loc.T("Zatrzymano atak behawioralny");
            if (!decide || c.QuarantineIds.Count == 0)
            {
                EventCentre.Report("behavior", title, c.Detection, c.Process, c.File, null);
                return;
            }
            EventCentre.Ask("behavior", title, c.Detection, c.Process, c.File, null,
                new List<EventCentre.Choice>
                {
                    new("keep", "Zostaw w kwarantannie", Primary: true),
                    new("restore", "Przywróć plik"),
                    new("trust", "Przywróć i nie blokuj ponownie"),
                },
                new Dictionary<string, Action>
                {
                    ["keep"] = () => { },
                    ["restore"] = () => RestoreBehavioural(c, exclude: false),
                    ["trust"] = () => RestoreBehavioural(c, exclude: true),
                });
        }
        catch (Exception ex) { CrashLog.Write("event-centre", ex, "behavioural detection"); }
    }

    private List<string> BehaviourQuarantineIds(ResidentIpc.RestoredEvent r)
    {
        var ids = new List<string>();
        if (r.Action.StartsWith("delete", StringComparison.OrdinalIgnoreCase)) return ids;
        if (r.Quarantined is { Count: > 0 })
        {
            foreach (var q in r.Quarantined) ids.Add(ResidentQuarantineStore.IdPrefix + q.Stored);
            return ids;
        }
        if (!r.Action.StartsWith("quarantine", StringComparison.OrdinalIgnoreCase)) return ids;
        try
        {
            var since = DateTimeOffset.FromUnixTimeMilliseconds(r.Ts > 0 ? r.Ts : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()).AddMinutes(-3);
            foreach (var it in _residentQuarantine?.Read() ?? new List<QuarantineItem>())
            {
                bool samePath = !string.IsNullOrEmpty(r.FilePath) && string.Equals(it.Path, r.FilePath, StringComparison.OrdinalIgnoreCase);
                bool sameDet = !string.IsNullOrEmpty(r.Detection) && string.Equals(it.Detection, r.Detection, StringComparison.OrdinalIgnoreCase)
                               && DateTimeOffset.TryParse(it.Time, out var t) && t >= since;
                if (samePath || sameDet) ids.Add(it.Id);
            }
        }
        catch { }
        return ids;
    }

    private void RestoreBehavioural(BehaviourCase c, bool exclude)
    {
        _ = Task.Run(() =>
        {
            int ok = 0, total = 0;
            foreach (var id in c.QuarantineIds)
            {
                total++;
                try { if (_residentQuarantine?.Restore(id, null) == true) ok++; } catch { }
            }

            string? excluded = null;
            if (exclude && !string.IsNullOrWhiteSpace(c.File))
            {
                try
                {
                    var cur = _residentSettings?.Read();
                    var arr = (cur?["exclusions"] as JsonArray)?.DeepClone() as JsonArray ?? new JsonArray();
                    bool present = arr.Any(n => string.Equals(n?["path"]?.GetValue<string>(), c.File, StringComparison.OrdinalIgnoreCase));
                    if (!present)
                    {
                        arr.Add(new JsonObject { ["path"] = c.File, ["scope"] = "shield" });
                        SyncExclusionsToShield(arr);
                    }
                    excluded = c.File;
                }
                catch (Exception ex) { CrashLog.Write("behaviour-exclude", ex); }
            }

            Ui.Post((() =>
            {
                string msg = total == 0 ? Loc.T("Nie ma czego przywracać (pliki zostały usunięte, nie przeniesione do kwarantanny).")
                           : ok == total ? Loc.F("Pliki przywrócone z kwarantanny: {0}.", ok)
                           : Loc.F("Pliki przywrócone z kwarantanny: {0} z {1}. Reszta została w kwarantannie.", ok, total);
                if (excluded != null) msg += " " + Loc.F("Dodano wyjątek osłony: {0}", excluded);
                PostToJs("toast", new { level = ok == total ? "ok" : "warn", msg });
                PostToJs("engine.log", new { level = "info", msg });
            }));
        });
    }
}
