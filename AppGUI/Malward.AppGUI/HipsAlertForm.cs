using System.Drawing;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class HipsAlertForm : PopupCard
{
    private static readonly Color Red = Color.FromArgb(0xC0, 0x2A, 0x2A);
    private static readonly Color Amber = Color.FromArgb(0xB5, 0x7A, 0x1B);
    private static readonly Color Green = Color.FromArgb(0x2F, 0x7A, 0x3A);

    public sealed record Info(string Rule, string RuleName, string Detail, string Where, string Process, string Kind, bool Blocked);

    private sealed record Item(Info Info, Action? OnFix, Action? OnAllow);

    private readonly bool _decide;
    private readonly List<Item> _items = new();
    private readonly HeaderParts _header;
    private readonly Label _what, _meaning, _kind, _name, _folder;
    private readonly Button? _undo;
    private readonly Pager _pager;
    private int _index;

    private static readonly List<HipsAlertForm> Open = new();

    public static bool TryAppend(Info info, Action? onFix, Action? onAllow)
        => Open.Find(f => !f.IsDisposed && !f.Disposing && f._decide == (onFix != null || onAllow != null))
               ?.Enqueue(info, onFix, onAllow) ?? false;

    public override PopupPriority Priority => _decide ? PopupPriority.Decision : PopupPriority.Information;

    protected override string Summary => _header.Title.Text;

    public HipsAlertForm(bool dark, Info info, byte[]? logoIcon,
                         Action? onFix, Action? onAllow, Action? onDetails) : base(dark, logoIcon)
    {
        _decide = onFix != null || onAllow != null;
        _items.Add(new Item(info, onFix, onAllow));

        var content = Content();
        _what = TextLine("", new Rectangle(Pad, 14, InnerWidth, 22), Theme.Text, 11f, FontStyle.Bold);
        _meaning = TextLine("", new Rectangle(Pad, 40, InnerWidth, 54), Theme.Text, 9.5f);
        content.Controls.Add(_what);
        content.Controls.Add(_meaning);

        var box = new Panel { BackColor = Theme.Surface, Bounds = new Rectangle(Pad, 100, InnerWidth, 62) };
        _kind = TextLine("", new Rectangle(12, 8, InnerWidth - 24, 15), Theme.Muted, 8f);
        _name = TextLine("", new Rectangle(12, 22, InnerWidth - 24, 18), Theme.Text, 9.5f, FontStyle.Bold);
        _folder = TextLine("", new Rectangle(12, 41, InnerWidth - 24, 15), Theme.Muted, 8f);
        box.Controls.AddRange(new Control[] { _kind, _name, _folder });
        content.Controls.Add(box);

        const int buttonsTop = 174, detailsTop = buttonsTop + 34 + 10, half = (InnerWidth - 8) / 2;
        var details = new LinkLabel
        {
            Text = Loc.T("Szczegóły zdarzenia"), LinkColor = Theme.Muted, ActiveLinkColor = Theme.Text,
            Font = new Font("Segoe UI", 8.5f), Bounds = new Rectangle(Pad, detailsTop + 4, 200, 18), LinkBehavior = LinkBehavior.HoverUnderline,
        };
        details.LinkClicked += (_, _) => onDetails?.Invoke();
        content.Controls.Add(details);
        _pager = new Pager(this, content, detailsTop, step => { _index += step; ShowItem(); });

        if (_decide)
        {
            _undo = ActionButton(Loc.T("Cofnij zmianę"), new Rectangle(Pad, buttonsTop, half, 34), () => Answer(i => i.OnFix), Green, keepOpen: true);
            content.Controls.Add(_undo);
            content.Controls.Add(ActionButton(Loc.T("Zezwól"), new Rectangle(Pad + half + 8, buttonsTop, half, 34), () => Answer(i => i.OnAllow), keepOpen: true));
        }
        else
        {
            content.Controls.Add(ActionButton("OK", new Rectangle(Pad, buttonsTop, InnerWidth, 34), () => { }, Color.FromArgb(0x1E, 0x7A, 0xCC)));
        }

        var headerColor = info.Blocked ? Red : Amber;
        _header = Header(headerColor, SystemProtectionIcon(headerColor), "", "");
        Compose(content, detailsTop + 24 + 12, _header.Panel);
        ShowItem();
        Open.Add(this);
        if (!_decide) DismissAfter(18000);
    }

    private bool Enqueue(Info info, Action? onFix, Action? onAllow)
    {
        if (!_items.Exists(i => i.Info == info)) _items.Add(new Item(info, onFix, onAllow));
        ShowItem();
        return true;
    }

    private void Answer(Func<Item, Action?> pick)
    {
        if (_items.Count > 0)
        {
            var item = _items[Math.Clamp(_index, 0, _items.Count - 1)];
            _items.Remove(item);
            pick(item)?.Invoke();
        }
        if (_items.Count == 0) DismissCard(); else ShowItem();
    }

    private void ShowItem()
    {
        if (_items.Count == 0) return;
        _index = Math.Clamp(_index, 0, _items.Count - 1);
        var info = _items[_index].Info;

        var wording = AlertWording.ForRule(info.Rule, info.RuleName);
        var (kind, name, folder) = AlertWording.Subject(info.Where, info.Detail);
        _header.Title.Text = (info.Blocked, wording.AboutProgram) switch
        {
            (true, true) => Loc.T("Zatrzymano podejrzany program"),
            (true, false) => Loc.T("Zablokowano zmianę w systemie"),
            (false, true) => Loc.T("Wykryto podejrzany program"),
            _ => Loc.T("Wykryto zmianę w systemie"),
        };
        _header.Subtitle!.Text = wording.AboutProgram ? Loc.T("Ochrona behawioralna") : Loc.T("Ochrona składników systemu");
        _what.Text = Loc.T(wording.Title);
        _meaning.Text = Loc.T(wording.Text) + " " + (info.Blocked ? Loc.T("Zmiana została cofnięta, nie musisz nic robić.")
                      : wording.AboutProgram ? Loc.T("Jeśli go nie znasz, zablokuj go.") : Loc.T("Jeśli to nie Ty, cofnij zmianę."));
        _kind.Text = Loc.T(kind);
        _name.Text = name.Length > 0 ? name : Loc.T("Nieznany program");
        _folder.Text = AlertWording.Shorten(folder, 74);
        if (_undo != null) _undo.Text = wording.AboutProgram ? Loc.T("Zablokuj program") : Loc.T("Cofnij zmianę");
        _pager.Show(_index, _items.Count);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        Open.Remove(this);
        base.OnFormClosed(e);
    }
}
