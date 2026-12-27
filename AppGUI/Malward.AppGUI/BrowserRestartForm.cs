using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class BrowserRestartForm : PopupCard
{
    private static readonly Color Blue = Color.FromArgb(0x2C, 0x7B, 0xD6);
    private static BrowserRestartForm? _live;

    private readonly List<RunningBrowsers.Browser> _browsers;
    private readonly Label _title, _text, _names;
    private readonly System.Windows.Forms.Timer _watch;

    protected override string Summary => _title.Text;

    public static void ShowFor(bool dark, byte[]? logo, List<RunningBrowsers.Browser> browsers, bool shieldOn)
    {
        _live?.DismissCard();
        new BrowserRestartForm(dark, logo, browsers, shieldOn).Show();
    }

    private BrowserRestartForm(bool dark, byte[]? logo, List<RunningBrowsers.Browser> browsers, bool shieldOn) : base(dark, logo)
    {
        _browsers = browsers;
        var header = Header(Blue, Glyph(120, PaintArrow), Loc.T("Uruchom przeglądarkę ponownie"));
        _title = header.Title;

        var content = Content();
        _text = TextLine(shieldOn
                ? Loc.T("Osłona sieciowa została włączona, gdy przeglądarka już działała. Zamknij wszystkie jej okna i otwórz ją ponownie, aby strony były chronione i bez reklam.")
                : Loc.T("Osłona sieciowa została wyłączona, gdy przeglądarka już działała. Zamknij wszystkie jej okna i otwórz ją ponownie, aby strony otwierały się poprawnie."),
            new Rectangle(Pad, 14, InnerWidth, 58), Theme.Text, 9.5f);
        var box = new Panel { BackColor = Theme.Surface, Bounds = new Rectangle(Pad, 78, InnerWidth, 46) };
        box.Controls.Add(TextLine(Loc.T("Otwarte teraz"), new Rectangle(12, 6, InnerWidth - 24, 15), Theme.Muted, 8f));
        _names = TextLine("", new Rectangle(12, 21, InnerWidth - 24, 18), Theme.Text, 9.5f, FontStyle.Bold);
        box.Controls.Add(_names);
        content.Controls.Add(_text);
        content.Controls.Add(box);
        content.Controls.Add(ActionButton("OK", new Rectangle(Pad, 136, InnerWidth, 34), () => { }, Blue));

        Compose(content, 136 + 34 + 16, header.Panel);
        ShowNames();
        _watch = new System.Windows.Forms.Timer { Interval = 1500 };
        _watch.Tick += (_, _) => ShowNames();
        _watch.Start();
        _live = this;
    }

    private static void PaintArrow(Graphics g)
    {
        using var pen = new Pen(Color.White, 12) { StartCap = LineCap.Round };
        g.DrawArc(pen, 22, 22, 76, 76, -20, -290);
        using var white = new SolidBrush(Color.White);
        g.FillPolygon(white, new PointF[] { new(74, 48), new(112, 48), new(104, 12) });
    }

    private void ShowNames()
    {
        _browsers.RemoveAll(b => !RunningBrowsers.StillRuns(b));
        if (_browsers.Count == 0) { DismissCard(); return; }
        _names.Text = string.Join(", ", _browsers.Select(b => b.Name));
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _watch.Dispose();
        if (ReferenceEquals(_live, this)) _live = null;
        base.OnFormClosed(e);
    }
}
