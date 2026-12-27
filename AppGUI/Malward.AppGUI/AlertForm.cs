using System.Drawing;
using System.IO;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class AlertForm : PopupCard
{
    private static readonly Color Red = Color.FromArgb(0xD9, 0x34, 0x34);
    private static readonly Color Green = Color.FromArgb(0x2F, 0xA0, 0x55);
    private static readonly Color Blue = Color.FromArgb(0x1E, 0x7A, 0xCC);

    public sealed record Item(string Id, string Name, string File, string Detection,
        string Process = "", string Action = "", string Source = "")
    {
        public string Key => (File + "|" + Detection).ToLowerInvariant();
    }

    private readonly bool _ask;
    private readonly ResidentIpc _ipc;
    private readonly byte[]? _sound;
    private readonly List<Item> _items = new();
    private readonly Label _subtitle, _detection, _origin, _path, _file, _process;
    private readonly Pager _pager;
    private readonly CheckBox? _applyToAll;
    private readonly int _singleHeight, _pagedHeight;
    private int _index;

    public Action? OnQuickScan;
    public Action? OnOpenQuarantine;

    public override PopupPriority Priority => _ask ? PopupPriority.Decision : PopupPriority.Information;

    protected override string Summary => _ask ? Loc.T("Zagrożenie wykryte!") : Loc.T("Zablokowano zagrożenie!");

    public AlertForm(string mode, IEnumerable<Item> items, bool dark, ResidentIpc ipc, AssetPack? assets, bool sound = true)
        : base(dark, Asset(assets, "assets/logo.png") ?? Asset(assets, "assets/ic-logo.png"))
    {
        _ask = mode == "ask";
        _ipc = ipc;
        _sound = sound ? Asset(assets, "notify01.wav") : null;
        _items.AddRange(items);

        var content = Content();
        int y = 14;
        const int originWidth = 168;
        _detection = Row(content, Loc.T("Detekcja:"), ref y, Red, 28, reserve: originWidth);
        _origin = TextLine("", new Rectangle(Pad + InnerWidth - originWidth, 14, originWidth, 20), Theme.Muted, 8f, align: ContentAlignment.TopRight);
        content.Controls.Add(_origin);
        _path = Row(content, Loc.T("Ścieżka:"), ref y, step: 28);
        _file = Row(content, Loc.T("Plik:"), ref y, step: 28);
        _process = Row(content, Loc.T("Proces:"), ref y, step: 28);
        y += 4;

        int half = (InnerWidth - 8) / 2;
        if (_ask)
        {
            content.Controls.Add(TextLine(Loc.T("Co chciałbyś zrobić? Pamiętaj — czas reakcji ma znaczenie."), new Rectangle(Pad, y, InnerWidth, 18), Theme.Muted));
            y += 24;
            content.Controls.Add(ActionButton(Loc.T("Kwarantanna"), new Rectangle(Pad, y, half, 34), () => Decide("quarantine"), Blue, keepOpen: true));
            content.Controls.Add(ActionButton(Loc.T("Usuń"), new Rectangle(Pad + half + 8, y, half, 34), () => Decide("delete"), keepOpen: true));
            y += 42;
            _applyToAll = new CheckBox
            {
                Text = Loc.T("Zastosuj tę akcję dla pozostałych detekcji"), Checked = true, ForeColor = Theme.Muted,
                Bounds = new Rectangle(Pad, y, InnerWidth - 168, 24), Font = new Font("Segoe UI", 8f), AutoEllipsis = true,
            };
            content.Controls.Add(_applyToAll);
        }
        else
        {
            content.Controls.Add(IconButton(Loc.T("Skanuj komputer"), Asset(assets, "assets/search.png") ?? Asset(assets, "assets/ic-scan.png"),
                                            new Rectangle(Pad, y, half, 34), () => OnQuickScan?.Invoke()));
            content.Controls.Add(IconButton(Loc.T("Otwórz kwarantannę"), Asset(assets, "assets/chest.png"),
                                            new Rectangle(Pad + half + 8, y, half, 34), () => OnOpenQuarantine?.Invoke()));
            y += 44;
        }
        _pager = new Pager(this, content, y, step => { _index += step; ShowItem(); });

        var header = Header(_ask ? Red : Green, Glyph(96, _ask ? PaintCross : PaintCheck), Summary,
                            Loc.T("Znaleźliśmy szkodliwy plik na Twoim komputerze."));
        _subtitle = header.Subtitle!;
        _pagedHeight = y + 24 + 12;
        _singleHeight = _ask ? _pagedHeight : y + 4;
        Compose(content, _singleHeight, header.Panel);

        ShowItem();
        if (!_ask) DismissAfter(12000);
        PlaySound(_sound);
    }

    private static byte[]? Asset(AssetPack? assets, string key)
        => assets != null && assets.TryGet(key, out var bytes) ? bytes : null;

    private Button IconButton(string text, byte[]? icon, Rectangle bounds, Action onClick)
    {
        var button = ActionButton(text, bounds, onClick);
        if (ReadImage(icon, 15) is { } image)
        {
            button.Image = image;
            button.ImageAlign = ContentAlignment.MiddleLeft;
            button.Padding = new Padding(8, 0, 0, 0);
        }
        return button;
    }

    private static void PaintCheck(Graphics g)
    {
        using var pen = new Pen(Color.White, 8f);
        g.DrawEllipse(pen, 6, 6, 84, 84);
        g.DrawLines(pen, new[] { new Point(28, 49), new Point(43, 64), new Point(69, 34) });
    }

    private static void PaintCross(Graphics g)
    {
        using var pen = new Pen(Color.White, 8f);
        g.DrawEllipse(pen, 6, 6, 84, 84);
        g.DrawLine(pen, 32, 32, 64, 64);
        g.DrawLine(pen, 64, 32, 32, 64);
    }

    public void AppendItems(IEnumerable<Item> items)
    {
        foreach (var item in items)
            if (!_items.Exists(i => i.Id == item.Id || i.Key == item.Key)) _items.Add(item);
        ShowItem();
        PlaySound(_sound);
        if (!_ask) DismissAfter(12000);
    }

    private void ShowItem()
    {
        if (_items.Count == 0) return;
        _index = Math.Clamp(_index, 0, _items.Count - 1);
        var item = _items[_index];

        var (folder, name) = Split(item.File);
        _detection.Text = item.Detection;
        _origin.Text = Loc.F("[ Detekcja: {0} ]", DetectionSource(item.Detection, item.Source));
        _path.Text = folder.Length > 0 ? folder : item.File;
        _file.Text = folder.Length > 0 ? name : "—";
        var (processFolder, processName) = Split(item.Process);
        _process.Text = item.Process.Length == 0 ? "—" : processFolder.Length > 0 ? $"{processName} ({processFolder})" : processName;

        if (!_ask) _subtitle.Text = Outcome(item);
        _pager.Show(_index, _items.Count);
        SetContentHeight(_items.Count > 1 ? _pagedHeight : _singleHeight);
    }

    private static (string Folder, string Name) Split(string path)
    {
        try { return (Path.GetDirectoryName(path) ?? "", Path.GetFileName(path)); }
        catch { return ("", path); }
    }

    private string Outcome(Item item)
    {
        if (_items.Count > 1)
            return Loc.F("Automatyczna osłona zablokowała {0} szkodliwych elementów.", _items.Count);

        return item.Action.ToLowerInvariant() switch
        {
            "delete" => Loc.T("Szkodliwy plik został usunięty."),
            "quarantine" => Loc.T("Szkodliwy plik został przeniesiony do kwarantanny."),
            "quarantine-reboot" => Loc.T("Kopia trafiła do kwarantanny, ale plik jest zablokowany — "
                                       + "zniknie po ponownym uruchomieniu komputera."),
            "delete-reboot" => Loc.T("Plik jest zablokowany — zostanie usunięty po ponownym "
                                   + "uruchomieniu komputera."),
            "failed" => Loc.T("Nie udało się usunąć pliku — uruchom pełne skanowanie komputera."),
            _ => Loc.T("Zagrożenie zostało zablokowane przez automatyczną osłonę."),
        };
    }

    private void Decide(string action)
    {
        if (_applyToAll?.Checked == true)
        {
            foreach (var item in _items) _ipc.WriteDecision(item.Id, action);
            _items.Clear();
        }
        else if (_items.Count > 0)
        {
            var item = _items[Math.Clamp(_index, 0, _items.Count - 1)];
            _ipc.WriteDecision(item.Id, action);
            _items.Remove(item);
        }
        if (_items.Count == 0) DismissCard(); else ShowItem();
    }

    private static readonly (string Token, string Label)[] StageLabels =
    {
        ("vulnerabledriver", "Baza podatnych sterowników"),
        ("cloud", "Skaner w chmurze"),
        ("vps", "Baza wirusów"),
        ("heur", "Heurystyka"),
        ("yara", "Heurystyka"),
        ("behaviour", "Analiza behawioralna"),
        ("behavior", "Analiza behawioralna"),
        ("masquerade", "Analiza nazwy pliku"),
        ("shortcut", "Analiza nazwy pliku"),
        ("name", "Analiza nazwy pliku"),
        ("script", "Analiza skryptu"),
        ("archive", "Zawartość archiwum"),
        ("cert", "Blacklista certyfikatów"),
    };

    private static readonly (string Token, string Label)[] NameLabels =
    {
        ("behavior", "Analiza behawioralna"),
        ("behaviour", "Analiza behawioralna"),
        ("ransom", "Analiza behawioralna"),
        ("cloud", "Skaner w chmurze"),
        ("heur", "Heurystyka"),
        ("basf", "Blacklista certyfikatów"),
        ("cert", "Blacklista certyfikatów"),
    };

    private static string DetectionSource(string detection, string source)
        => Loc.T(Match(StageLabels, source) ?? Match(NameLabels, detection) ?? "Baza wirusów");

    private static string? Match((string Token, string Label)[] labels, string text)
    {
        foreach (var (token, label) in labels)
            if (text.Contains(token, StringComparison.OrdinalIgnoreCase)) return label;
        return null;
    }
}
