using System;
using System.Linq;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public partial class AppHost
{
    private void StartHipsAlerts()
    {
        try
        {
            _hipsAlerts = new HipsAlertWatcher(
                show: a =>
                {
                    if (Ui.HasAccess) ShowHipsAlert(a);
                    else Ui.Post((() => ShowHipsAlert(a)));
                },
                enabled: HipsNotificationsOn);
        }
        catch (Exception ex)
        {
            CrashLog.Write("HIPS", ex, "starting system-component protection notifications");
        }
    }

    private bool HipsNotificationsOn()
    {
        try
        {
            var s = _residentSettings?.Read();
            if (s?["notifications"] is JsonNode n) return n.GetValue<bool>();
        }
        catch { }
        return true;
    }

    private bool ReportHipsToCentre(HipsAlertWatcher.Alert a, bool canFix)
    {
        try
        {
            var wording = AlertWording.ForRule(a.Rule, a.RuleName);
            string detekcja = wording.Title;

            if (a.Blocked)
            {
                EventCentre.Report("hips", wording.AboutProgram ? Loc.T("Zatrzymano podejrzany program") : Loc.T("Zablokowano zmianę w systemie"),
                                   detekcja, a.Process, a.Where, a.Detail);
                return WebMode;
            }

            var akcje = new List<EventCentre.Choice>();
            var odpowiedzi = new Dictionary<string, Action>();
            if (canFix)
            {
                akcje.Add(new EventCentre.Choice("fix", wording.AboutProgram ? "Zablokuj program" : "Cofnij zmianę", Primary: true));
                odpowiedzi["fix"] = () => ApplyHipsFix(a);
            }
            akcje.Add(new EventCentre.Choice("allow", "Zezwól i dodaj wyjątek"));
            odpowiedzi["allow"] = () => AllowHips(a);

            var wpis = EventCentre.Ask("hips", wording.AboutProgram ? Loc.T("Wykryto podejrzany program") : Loc.T("Wykryto zmianę w systemie"),
                                       detekcja, a.Process, a.Where, a.Detail, akcje, odpowiedzi);
            return ReportByBalloon(wpis);
        }
        catch (Exception ex) { CrashLog.Write("HIPS", ex, "adding the event to the event centre"); }
        return false;
    }

    private void ShowBrowserRestart(bool shieldOn, List<RunningBrowsers.Browser> browsers)
    {
        try
        {
            if (WebMode)
            {
                _tray?.NotifyBalloon(Loc.T("Uruchom przeglądarkę ponownie"),
                    Loc.F("Zamknij wszystkie okna i otwórz ponownie: {0}.", string.Join(", ", browsers.Select(b => b.Name))));
                return;
            }
            BrowserRestartForm.ShowFor(ResolveDark(_guiSettings?.Read()?.Theme ?? "auto"),
                AssetBytes("logo.png") ?? AssetBytes("ic-logo.png"), browsers, shieldOn);
        }
        catch (Exception ex) { CrashLog.Write("browser-restart", ex); }
    }

    private void ShowHipsAlert(HipsAlertWatcher.Alert a)
    {
        try
        {
            bool dark = ResolveDark(_guiSettings?.Read()?.Theme ?? "auto");
            var logo  = AssetBytes("logo.png") ?? AssetBytes("ic-logo.png");

            bool canFix = !a.Blocked && a.Fix != null;

            if (ReportHipsToCentre(a, canFix)) return;

            Action? onFix = canFix ? () => ApplyHipsFix(a) : null;
            Action? onAllow = a.Blocked ? null : () => AllowHips(a);

            var info = new HipsAlertForm.Info(a.Rule, a.RuleName, a.Detail, a.Where, a.Process, a.Kind, a.Blocked);
            if (HipsAlertForm.TryAppend(info, onFix, onAllow)) return;

            new HipsAlertForm(dark, info, logo,
                onFix, onAllow, () => OpenHipsEvents()).Show();
        }
        catch (Exception ex)
        {
            CrashLog.Write("HIPS", ex, "system-component protection event window");
        }
    }

    private void ApplyHipsFix(HipsAlertWatcher.Alert a)
    {
        var payload = a.Fix?.DeepClone() as JsonObject;
        if (payload == null) return;

        payload["action"] = "fix";

        _ = Task.Run(async () =>
        {
            var (ok, message) = await SendHipsRequestAsync(payload);
            Ui.Post((() =>
                PostToJs("toast", new { level = ok ? "ok" : "warn", msg = message })));
        });
    }

    private void AllowHips(HipsAlertWatcher.Alert a)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(a.Where) || string.IsNullOrWhiteSpace(a.Rule))
            {
                PostToJs("toast", new { level = "warn", msg = Loc.T("Nie ma czego dodać do wyjątków — zdarzenie nie wskazuje obiektu.") });
                return;
            }

            if (a.Kind.Length == 0 && IsSystemTool(a.Where))
            {
                PostToJs("toast", new { level = "ok", msg = Loc.T("Zezwolono jednorazowo — narzędzi systemowych nie dodaje się do wyjątków.") });
                return;
            }

            string path = Path.Combine(_appDataDir, "data", "hips-rules.json");
            JsonObject root;
            try
            {
                root = (File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject : null)
                       ?? new JsonObject();
            }
            catch { root = new JsonObject(); }

            if (root["exceptions"] is not JsonObject ex) { ex = new JsonObject(); root["exceptions"] = ex; }
            if (ex[a.Rule] is not JsonArray arr) { arr = new JsonArray(); ex[a.Rule] = arr; }

            foreach (var item in arr)
                if (string.Equals(item?.GetValue<string>(), a.Where, StringComparison.OrdinalIgnoreCase))
                {
                    _hipsAlerts?.Mute(a.Rule, a.Where);
                    return;
                }

            arr.Add(a.Where);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, root.ToJsonString());

            _hipsAlerts?.Mute(a.Rule, a.Where);
            PostToJs("toast", new { level = "ok", msg = Loc.F("Dodano do wyjątków: {0}", a.Where) });
        }
        catch (Exception exx)
        {
            PostToJs("toast", new { level = "warn", msg = Loc.F("Nie udało się dodać wyjątku: {0}", exx.Message) });
        }
    }

    private async Task<(bool ok, string message)> SendHipsRequestAsync(JsonObject payload)
    {
        try
        {
            string dir = Path.Combine(_appDataDir, "data");
            Directory.CreateDirectory(dir);
            string resultPath = Path.Combine(dir, "hips-undo-result.json");
            try { File.Delete(resultPath); } catch { }
            File.WriteAllText(Path.Combine(dir, "hips-undo-request.json"), payload.ToJsonString());

            int attempts = payload["kind"]?.GetValue<string>() == "behavior" ? 240 : 40;
            for (int i = 0; i < attempts && !File.Exists(resultPath); i++)
                await Task.Delay(250);

            if (!File.Exists(resultPath))
                return (false, "Usługa ochrony rezydentnej nie odpowiedziała. Sprawdź, czy jest uruchomiona.");

            var node = JsonNode.Parse(File.ReadAllText(resultPath));
            return (node?["ok"]?.GetValue<bool>() ?? false,
                    node?["message"]?.GetValue<string>() ?? "");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    private static bool IsSystemTool(string image)
    {
        if (string.IsNullOrWhiteSpace(image)) return true;
        if (!Path.IsPathRooted(image)) return true;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return !string.IsNullOrEmpty(windows)
            && image.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    }

    private void OpenHipsEvents()
    {
        try
        {
            Shell.Reveal();
            PostToJs("hips.show", new { cat = "events" });
        }
        catch { }
    }
}
