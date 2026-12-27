using System.Drawing;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public sealed class FirewallAlertForm : PopupCard
{
    private static readonly Color Red = Color.FromArgb(0xC0, 0x2A, 0x2A);

    public sealed record Info(string AppName, string AppPath, string IpPort, string Reason, bool HarmfulProgram = false);

    protected override string Summary => Loc.T("Alert zapory sieciowej");

    public FirewallAlertForm(bool dark, Info info, byte[]? firewallIcon, byte[]? logoIcon, Icon? appIcon)
        : base(dark, logoIcon)
    {
        var content = Content();
        content.Controls.Add(TextLine(
            info.HarmfulProgram
                ? Loc.T("Zapora Malward zablokowała połączenie, ponieważ program, który próbował je nawiązać, " +
                        "jest rozpoznany jako szkodliwy. Poniżej znajdziesz dodatkowe informacje.")
                : Loc.T("Zapora Malward przerwała natychmiastowo połączenie z niebezpiecznym adresem IP " +
                        "z bazy zagrożeń, dzięki czemu jesteś bezpieczny przed atakami. Poniżej znajdziesz " +
                        "dodatkowe informacje."),
            new Rectangle(Pad, 12, InnerWidth, 52), Theme.Muted, 9f));

        var box = new Panel { BackColor = Theme.Surface, BorderStyle = BorderStyle.FixedSingle, Bounds = new Rectangle(Pad, 72, InnerWidth, 116) };
        if (appIcon != null)
            box.Controls.Add(new PictureBox { Image = appIcon.ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Bounds = new Rectangle(12, 12, 40, 40) });
        box.Controls.Add(TextLine(Loc.T("Aplikacja"), new Rectangle(4, 54, 56, 16), Theme.Muted, 8f, align: ContentAlignment.MiddleCenter));

        int width = InnerWidth - 76;
        box.Controls.Add(TextLine(info.AppName, new Rectangle(66, 10, width, 18), Theme.Text, 9.5f, FontStyle.Bold));
        box.Controls.Add(TextLine(info.AppPath, new Rectangle(66, 28, width, 16), Theme.Muted, 8f));
        box.Controls.Add(TextLine(Loc.T("Adres IP / Usługa URL:"), new Rectangle(66, 50, width, 15), Theme.Muted, 8f));
        box.Controls.Add(TextLine(info.IpPort, new Rectangle(66, 65, width, 18), Theme.Text, 9.5f, FontStyle.Bold));
        box.Controls.Add(TextLine(Loc.T("Powód blokady:"), new Rectangle(66, 90, 92, 16), Theme.Muted, 8f));
        box.Controls.Add(TextLine(info.Reason, new Rectangle(158, 90, width - 92, 16), Color.FromArgb(0xD0, 0x3A, 0x3A), 8.5f, FontStyle.Bold));
        content.Controls.Add(box);

        content.Controls.Add(ActionButton("✓  " + Loc.T("Rozumiem"), new Rectangle(Pad, 200, InnerWidth, 36), () => { }));

        Compose(content, 200 + 36 + 16, Header(Red, ReadImage(firewallIcon), Loc.T("Alert zapory sieciowej")).Panel);
    }
}
