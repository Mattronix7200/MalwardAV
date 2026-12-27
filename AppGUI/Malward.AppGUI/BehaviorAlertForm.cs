using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public enum BehaviorOutcome
{
    Quarantined,
    Deleted,
    Stopped,
    PendingRestart,
    Failed,
    Undecided,
    Paused,
    Finished,
}

public sealed class BehaviorAlertForm : PopupCard
{
    private static readonly Color Red = Color.FromArgb(0xE0, 0x1E, 0x26);

    public sealed record Choice(string Text, Action Run, bool Primary = false);

    public sealed record Entry(string Process, string File, string Threat, BehaviorOutcome Outcome,
                               int RestoredFiles = 0, IReadOnlyList<Choice>? Choices = null)
    {
        public int Repeats { get; set; }

        public string Key => string.Join("\n", Process, File, Threat);
    }

    private readonly List<Entry> _entries;
    private readonly byte[]? _sound;
    private readonly Label _title;
    private readonly MarkupText _message;
    private readonly Label _process, _file, _threat;
    private readonly Button _first, _second;
    private readonly Pager _pager;
    private readonly bool _canChoose;
    private int _index;

    private static BehaviorAlertForm? _live;

    private static bool Waits(Entry entry) => entry.Outcome is BehaviorOutcome.Undecided or BehaviorOutcome.Paused;

    public static bool TryAppend(IEnumerable<Entry> entries)
    {
        if (_live is not { IsDisposed: false, Disposing: false } form) return false;
        var fresh = entries.ToList();
        if (!form._canChoose && fresh.Exists(e => e.Choices is { Count: > 0 })) return false;
        form.Append(fresh);
        return true;
    }

    public override PopupPriority Priority =>
        _entries.Exists(Waits) ? PopupPriority.Decision : PopupPriority.Information;

    protected override string Summary => Loc.T("Wykryto działanie szkodliwego oprogramowania w tle!");

    public BehaviorAlertForm(bool dark, IEnumerable<Entry> entries, byte[]? logo, byte[]? sound, Action onDetails) : base(dark, logo)
    {
        _entries = entries.ToList();
        _sound = sound;

        var header = Header(Red, Glyph(120, PaintVirus), Summary);
        header.Panel.Height = 92;
        foreach (Control c in header.Panel.Controls)
        {
            if (c is PictureBox) c.Bounds = new Rectangle(Pad, 16, 60, 60);
            else c.Bounds = new Rectangle(Pad + 78, 0, CardWidth - Pad - 90, 92);
        }
        _title = header.Title;

        var content = Content();
        _message = new MarkupText(9f) { Bounds = new Rectangle(Pad + 2, 14, InnerWidth - 2, 92), ForeColor = Theme.Text, BackColor = Theme.Background };
        content.Controls.Add(_message);

        var box = new Panel { BackColor = Theme.Surface, BorderStyle = BorderStyle.FixedSingle, Bounds = new Rectangle(Pad, 112, InnerWidth, 88) };
        Label Field(string name, int row, Color color)
        {
            int top = 10 + row * 24;
            box.Controls.Add(TextLine(name, new Rectangle(14, top, 80, 18), Theme.Muted, 9f));
            var value = TextLine("", new Rectangle(96, top, InnerWidth - 112, 18), color, 9f, FontStyle.Bold);
            box.Controls.Add(value);
            return value;
        }
        _process = Field(Loc.T("Program:"), 0, Theme.Text);
        _file = Field(Loc.T("Folder:"), 1, Theme.Text);
        _threat = Field(Loc.T("Zagrożenie:"), 2, Red);
        content.Controls.Add(box);

        int y = 212, half = (InnerWidth - 8) / 2;
        _first = ActionButton("", new Rectangle(Pad, y, half, 34), () => Choose(0), keepOpen: true);
        _second = ActionButton("", new Rectangle(Pad + half + 8, y, half, 34), () => Choose(1), keepOpen: true);
        _canChoose = _entries.Exists(e => e.Choices is { Count: > 0 });
        if (_canChoose)
        {
            content.Controls.Add(_first);
            content.Controls.Add(_second);
            y += 44;
        }

        var details = new LinkLabel
        {
            Text = Loc.T("Szczegóły zdarzenia"), LinkColor = Theme.Muted, ActiveLinkColor = Theme.Text,
            Font = new Font("Segoe UI", 8.5f), Bounds = new Rectangle(Pad, y + 4, 200, 18), LinkBehavior = LinkBehavior.HoverUnderline,
        };
        details.LinkClicked += (_, _) => { onDetails(); DismissCard(); };
        content.Controls.Add(details);
        _pager = new Pager(this, content, y, step => { _index += step; ShowEntry(); });

        Compose(content, y + 24 + 12, header.Panel);
        TurnToQuestion();
        ShowEntry();
        if (!_canChoose) DismissAfter(45000);
        PlaySound(_sound);
        _live = this;
    }

    private void TurnToQuestion()
    {
        if (_index < _entries.Count && Waits(_entries[_index])) return;
        int question = _entries.FindIndex(Waits);
        if (question >= 0) _index = question;
    }

    private void Append(IEnumerable<Entry> entries)
    {
        var shown = _entries.ElementAtOrDefault(_index);
        foreach (var entry in entries)
        {
            if (!Waits(entry)) _entries.RemoveAll(e => Waits(e) && e.File == entry.File && e.Threat == entry.Threat);
            var known = _entries.Find(e => e.Key == entry.Key && Waits(e) == Waits(entry));
            if (known != null) known.Repeats++;
            else _entries.Add(entry);
        }
        if (shown != null) _index = Math.Max(0, _entries.IndexOf(shown));
        TurnToQuestion();
        ShowEntry();
        PlaySound(_sound);
    }

    private void Choose(int which)
    {
        if (_entries.Count == 0) { DismissCard(); return; }
        var entry = _entries[Math.Clamp(_index, 0, _entries.Count - 1)];
        _entries.Remove(entry);
        if (entry.Choices is { } choices && which < choices.Count) choices[which].Run();
        if (_entries.Count == 0) { DismissCard(); return; }
        TurnToQuestion();
        ShowEntry();
    }

    private void ShowEntry()
    {
        if (_entries.Count == 0) return;
        _index = Math.Clamp(_index, 0, _entries.Count - 1);
        var e = _entries[_index];

        _title.Text = e.Repeats > 0 ? $"{Summary}  (×{e.Repeats + 1})" : Summary;
        _message.Markup = Describe(e);
        _process.Text = OrDash(e.Process);
        _file.Text = OrDash(AlertWording.Shorten(System.IO.Path.GetDirectoryName(e.File) ?? "", 52));
        _threat.Text = OrDash(e.Threat);

        ShowChoice(_first, e, 0);
        ShowChoice(_second, e, 1);
        _pager.Show(_index, _entries.Count);
    }

    private static void ShowChoice(Button button, Entry entry, int which)
    {
        var choice = entry.Choices is { } all && which < all.Count ? all[which] : null;
        button.Visible = choice != null;
        button.Text = choice?.Text ?? "";
    }

    private static string Describe(Entry e)
    {
        var wording = AlertWording.ForDetection(e.Threat);
        string seen = $"**{Loc.T(wording.Title)}.** {Loc.T(wording.Text)}";
        string done = e.Outcome switch
        {
            BehaviorOutcome.Quarantined => Loc.T("Zatrzymaliśmy go i **przenieśliśmy jego plik do kwarantanny.** Nie musisz nic robić."),
            BehaviorOutcome.Deleted => Loc.T("Zatrzymaliśmy go i **usunęliśmy jego plik.** Nie musisz nic robić."),
            BehaviorOutcome.PendingRestart => Loc.T("Program został zatrzymany, ale jego plik jest zablokowany. **Zniknie po ponownym uruchomieniu komputera.**"),
            BehaviorOutcome.Failed => Loc.T("Nie udało się usunąć pliku tego programu. **Uruchom pełne skanowanie komputera.**"),
            BehaviorOutcome.Undecided => Loc.T("Program został wstrzymany. **Wybierz, co zrobić z jego plikiem.**"),
            BehaviorOutcome.Paused => Loc.T("Program został wstrzymany. **Zablokuj go albo zezwól mu na działanie.** Bez odpowiedzi w ciągu 10 minut zostanie zablokowany."),
            BehaviorOutcome.Finished => Loc.T("Program zakończył pracę, zanim został zatrzymany. **Uruchom pełne skanowanie komputera.**"),
            _ => Loc.T("**Zatrzymaliśmy ten program.** Nie musisz nic robić."),
        };
        string restored = e.RestoredFiles > 0 ? " " + Loc.F("Pliki przywrócone z kopii zapasowej: {0}.", e.RestoredFiles) : "";
        return seen + " " + done + restored;
    }

    private static string OrDash(string value) => string.IsNullOrWhiteSpace(value) ? "—" : value;

    private static void PaintVirus(Graphics g)
    {
        using var white = new SolidBrush(Color.White);
        using var pen = new Pen(Color.White, 6f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        const float centre = 60f, body = 33f;
        for (int i = 0; i < 10; i++)
        {
            double angle = i * Math.PI / 5 + 0.2;
            float reach = i % 2 == 0 ? 52f : 46f;
            float x = centre + (float)Math.Cos(angle) * reach, y = centre + (float)Math.Sin(angle) * reach;
            g.DrawLine(pen, centre, centre, x, y);
            float knob = i % 2 == 0 ? 6.5f : 5f;
            g.FillEllipse(white, x - knob, y - knob, 2 * knob, 2 * knob);
        }
        g.FillEllipse(white, centre - body, centre - body, 2 * body, 2 * body);

        using var red = new SolidBrush(Red);
        foreach (var (x, y, r) in new[] { (48f, 47f, 7f), (70f, 54f, 5f), (53f, 69f, 5.5f), (71f, 73f, 4f), (61f, 40f, 3f) })
            g.FillEllipse(red, x - r, y - r, 2 * r, 2 * r);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        if (ReferenceEquals(_live, this)) _live = null;
        base.OnFormClosed(e);
    }
}
