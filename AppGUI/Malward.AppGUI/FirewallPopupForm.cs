using System.Drawing;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class FirewallPopupForm : PopupCard
{
    private static readonly Color Blue = Color.FromArgb(0x5B, 0x7E, 0xA8);
    private static readonly Color Green = Color.FromArgb(0x2F, 0x7A, 0x3A);
    private static readonly Color Red = Color.FromArgb(0xB0, 0x2A, 0x2A);
    private static readonly Color Link = Color.FromArgb(0x1E, 0x7A, 0xCC);

    private static readonly int[] PauseMinutes = { 15, 60, 480, 1440 };

    public sealed record Info(string AppName, string AppPath, string Direction, string Protocol,
        string RemoteAddress, string RemotePort, string Pid, string Publisher);

    private readonly string _appName;

    public override PopupPriority Priority => PopupPriority.Decision;

    protected override string Summary => Loc.T("Alert zapory sieciowej") + " — " + _appName;

    public FirewallPopupForm(bool dark, Info info,
        byte[]? firewallIcon, byte[]? hideIcon, byte[]? logoIcon, Icon? appIcon,
        Action<int> onAllowTemp, Action onAllowPerm, Action onIgnore, Action onBlock, Action onWildcard,
        Action<bool> setTrustPublisher) : base(dark, logoIcon)
    {
        _appName = info.AppName;
        var content = Content();
        content.Controls.Add(TextLine(
            Loc.T("Zapora sieciowa programu Malward wykryła żądanie aplikacji lub usługi systemowej " +
                  "z zapytaniem o dostęp do sieci. Przejrzyj poniższe informacje, a następnie dokonaj wyboru."),
            new Rectangle(Pad, 12, InnerWidth, 50), Theme.Muted, 9f));

        content.Controls.Add(Details(info, appIcon, onWildcard));

        int y = 70 + 118 + 10;
        var trust = new CheckBox
        {
            Bounds = new Rectangle(Pad, y, InnerWidth, 22), ForeColor = Theme.Text, AutoEllipsis = true,
            Text = string.IsNullOrEmpty(info.Publisher) ? Loc.T("Zaufaj wydawcy") : Loc.F("Zaufaj wydawcy: {0}", info.Publisher),
        };
        trust.CheckedChanged += (_, _) => setTrustPublisher(trust.Checked);
        content.Controls.Add(trust);
        y += 30;

        int half = (InnerWidth - 8) / 2;
        var duration = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 8.5f),
            BackColor = Theme.Background, ForeColor = Theme.Text, Bounds = new Rectangle(Pad + 104, y + 3, half - 104, 24),
        };
        duration.Items.AddRange(new object[] { Loc.T("15 minut"), Loc.T("1 godzina"), Loc.T("8 godzin"), Loc.T("1 dzień") });
        duration.SelectedIndex = 0;
        content.Controls.Add(ActionButton(Loc.T("⏱ Zezwól"), new Rectangle(Pad, y, 100, 30),
                                          () => onAllowTemp(PauseMinutes[Math.Max(0, duration.SelectedIndex)])));
        content.Controls.Add(duration);

        var ignore = ActionButton(Loc.T("Ignoruj (5 min)"), new Rectangle(Pad + half + 8, y, half, 30), onIgnore);
        if (ReadImage(hideIcon, 15) is { } hide)
        {
            ignore.Image = hide;
            ignore.ImageAlign = ContentAlignment.MiddleLeft;
            ignore.Padding = new Padding(8, 0, 0, 0);
        }
        content.Controls.Add(ignore);
        y += 38;

        content.Controls.Add(ActionButton(Loc.T("✓ Zezwól"), new Rectangle(Pad, y, half, 34), onAllowPerm, Green));
        content.Controls.Add(ActionButton(Loc.T("⊘ Zablokuj"), new Rectangle(Pad + half + 8, y, half, 34), onBlock, Red));

        Compose(content, y + 34 + 16, Header(Blue, ReadImage(firewallIcon), Loc.T("Alert zapory sieciowej")).Panel);
    }

    private Panel Details(Info info, Icon? appIcon, Action onWildcard)
    {
        var box = new Panel { BackColor = Theme.Surface, BorderStyle = BorderStyle.FixedSingle, Bounds = new Rectangle(Pad, 70, InnerWidth, 118) };
        if (appIcon != null)
            box.Controls.Add(new PictureBox { Image = appIcon.ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Bounds = new Rectangle(12, 12, 40, 40) });
        box.Controls.Add(TextLine(Loc.T("Aplikacja"), new Rectangle(4, 54, 56, 16), Theme.Muted, 8f, align: ContentAlignment.MiddleCenter));

        int width = InnerWidth - 76;
        const int linkWidth = 146;
        box.Controls.Add(TextLine(info.AppName, new Rectangle(66, 8, width - linkWidth, 18), Theme.Text, 9.5f, FontStyle.Bold));
        box.Controls.Add(TextLine(info.AppPath, new Rectangle(66, 27, width, 16), Theme.Muted, 8f));

        var wildcard = new LinkLabel
        {
            Text = Loc.T("Utwórz regułę wildcard"), Font = new Font("Segoe UI", 8f), LinkColor = Link, ActiveLinkColor = Link,
            Bounds = new Rectangle(66 + width - linkWidth, 9, linkWidth, 16), TextAlign = ContentAlignment.TopRight,
        };
        wildcard.LinkClicked += (_, _) => { onWildcard(); DismissCard(); };
        box.Controls.Add(wildcard);

        void Field(string name, string value, int column, int row)
        {
            int columnWidth = width / 2, x = 66 + column * columnWidth, top = 48 + row * 33;
            box.Controls.Add(TextLine(name, new Rectangle(x, top, columnWidth - 6, 15), Theme.Muted, 8f));
            box.Controls.Add(TextLine(value, new Rectangle(x, top + 14, columnWidth - 6, 17), Theme.Text, 9f, FontStyle.Bold));
        }
        Field(Loc.T("Kierunek"), info.Direction == "IN" ? Loc.T("Przychodzące (IN)") : Loc.T("Wychodzące (OUT)"), 0, 0);
        Field(Loc.T("Protokół"), info.Protocol, 1, 0);
        Field(Loc.T("Zdalny adres"), $"{info.RemoteAddress}:{info.RemotePort}", 0, 1);
        Field(Loc.T("PID"), info.Pid, 1, 1);
        return box;
    }
}
