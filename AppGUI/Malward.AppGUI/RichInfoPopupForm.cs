using System.Drawing;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class RichInfoPopupForm : PopupCard
{
    public enum BodyMode
    {
        KeyValue,
        Text,
    }

    public sealed record Entry(string Title, string Detection, string? Path, string? File, string? Process,
                               IReadOnlyList<string>? Items = null, string? Body = null)
    {
        public int Repeats { get; set; }

        public string Key => string.Join("\n", Title, Detection, Path, File);
    }

    public sealed class Group
    {
        public required string Kind { get; init; }
        public required Color HeaderColor { get; init; }
        public byte[]? IconPng { get; init; }
        public bool SystemProtection { get; init; }
        public byte[]? LogoPng { get; init; }
        public required string ButtonText { get; init; }
        public Action? OnButton { get; init; }
        public BodyMode Mode { get; init; } = BodyMode.KeyValue;
        public string DetectionLabel { get; init; } = Loc.T("Detekcja");
        public string FileLabel { get; init; } = Loc.T("Plik");
        public List<Entry> Entries { get; } = new();
    }

    private const int BodyHeight = 116;
    private const int SingleHeight = 12 + BodyHeight + 34 + 16;
    private const int PagedHeight = SingleHeight + 30;

    private readonly Group _group;
    private readonly Label _title;
    private readonly Pager _pager;
    private readonly Label? _detection, _path, _file, _process, _text;
    private readonly ListBox? _list;
    private int _index;

    private static readonly List<RichInfoPopupForm> Open = new();

    public static bool TryAppend(string kind, Entry entry)
        => Open.Find(f => !f.IsDisposed && f._group.Kind == kind)?.Append(entry) ?? false;

    protected override string Summary => _title.Text;

    public RichInfoPopupForm(bool dark, Group group, int autoDismissSec = 0) : base(dark, group.LogoPng)
    {
        _group = group;
        var content = Content();

        if (group.Mode == BodyMode.KeyValue)
        {
            int row = 14;
            _detection = Row(content, group.DetectionLabel, ref row, Color.FromArgb(0xC0, 0x2A, 0x2A));
            _path = Row(content, Loc.T("Ścieżka"), ref row);
            _file = Row(content, group.FileLabel, ref row);
            _process = Row(content, Loc.T("Proces"), ref row);
        }
        else
        {
            _text = TextLine("", new Rectangle(Pad, 12, InnerWidth, 38), Theme.Muted, 9f);
            _list = new ListBox
            {
                Bounds = new Rectangle(Pad, 54, InnerWidth, 64), BackColor = Theme.Surface, ForeColor = Theme.Text,
                BorderStyle = BorderStyle.FixedSingle, Font = new Font("Segoe UI", 8.5f), IntegralHeight = false,
                SelectionMode = SelectionMode.None, HorizontalScrollbar = true,
            };
            content.Controls.Add(_text);
            content.Controls.Add(_list);
        }

        int y = 12 + BodyHeight;
        content.Controls.Add(ActionButton(group.ButtonText, new Rectangle(Pad, y, InnerWidth, 34), () => _group.OnButton?.Invoke()));
        y += 34 + 10;
        _pager = new Pager(this, content, y, step => { _index += step; ShowEntry(); });

        var header = Header(group.HeaderColor,
            group.SystemProtection ? SystemProtectionIcon(group.HeaderColor) : ReadImage(group.IconPng), "");
        _title = header.Title;
        Compose(content, SingleHeight, header.Panel);

        ShowEntry();
        if (autoDismissSec > 0) DismissAfter(autoDismissSec * 1000);
        Open.Add(this);
    }

    private bool Append(Entry entry)
    {
        var known = _group.Entries.Find(e => e.Key == entry.Key);
        if (known != null) known.Repeats++;
        else _group.Entries.Add(entry);
        ShowEntry();
        return true;
    }

    private void ShowEntry()
    {
        if (_group.Entries.Count == 0) return;
        _index = Math.Clamp(_index, 0, _group.Entries.Count - 1);
        var e = _group.Entries[_index];

        _title.Text = e.Repeats > 0 ? $"{Loc.T(e.Title)}  (×{e.Repeats + 1})" : Loc.T(e.Title);
        if (_group.Mode == BodyMode.KeyValue)
        {
            _detection!.Text = OrDash(e.Detection);
            _path!.Text = OrDash(string.IsNullOrWhiteSpace(e.Path) ? e.File : e.Path);
            _file!.Text = OrDash(e.File);
            _process!.Text = OrDash(e.Process);
        }
        else
        {
            _text!.Text = Loc.T(e.Body ?? "");
            _list!.Items.Clear();
            foreach (var item in e.Items ?? Array.Empty<string>()) _list.Items.Add(item);
            _list.Visible = _list.Items.Count > 0;
        }
        _pager.Show(_index, _group.Entries.Count);
        SetContentHeight(_group.Entries.Count > 1 ? PagedHeight : SingleHeight);
    }

    private static string OrDash(string? value) => string.IsNullOrWhiteSpace(value) ? "—" : value;

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        Open.Remove(this);
        base.OnFormClosed(e);
    }
}
