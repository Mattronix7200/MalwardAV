using System.Drawing;
using System.Windows.Forms;

namespace Malward.AppGUI;

public sealed class ActionPopupForm : PopupCard
{
    private static readonly Color Accent = Color.FromArgb(0x1E, 0x7A, 0xCC);

    private readonly string _title;

    protected override string Summary => _title;

    public ActionPopupForm(bool dark, string title, string message, string primaryText, Action primary,
        string? secondaryText = null, Action? secondary = null, int autoDismissSec = 0,
        byte[]? iconPng = null, byte[]? logoPng = null) : base(dark, logoPng)
    {
        _title = title;
        var content = Content();

        int left = Pad;
        if (ReadImage(iconPng) is { } icon)
        {
            content.Controls.Add(new PictureBox
            {
                Image = icon, SizeMode = PictureBoxSizeMode.Zoom, Bounds = new Rectangle(Pad, 16, 40, 40),
                BackColor = Accent, Padding = new Padding(7),
            });
            left += 54;
        }

        int width = CardWidth - Pad - left;
        int titleHeight = Measure(title, 11f, FontStyle.Bold, width);
        content.Controls.Add(TextLine(title, new Rectangle(left, 14, width, titleHeight), Theme.Text, 11f, FontStyle.Bold));
        int y = 14 + titleHeight + 6;

        int messageHeight = Measure(message, 9f, FontStyle.Regular, width);
        content.Controls.Add(TextLine(message, new Rectangle(left, y, width, messageHeight), Theme.Muted, 9f));
        y = Math.Max(y + messageHeight, 60) + 16;

        int half = (InnerWidth - 8) / 2;
        if (secondaryText != null && secondary != null)
            content.Controls.Add(ActionButton(secondaryText, new Rectangle(Pad, y, half, 34), secondary));
        content.Controls.Add(ActionButton(primaryText, new Rectangle(Pad + half + 8, y, half, 34), primary, Accent));

        Compose(content, y + 34 + 16);
        if (autoDismissSec > 0) DismissAfter(autoDismissSec * 1000);
    }

    private static int Measure(string text, float size, FontStyle style, int width)
    {
        using var font = new Font("Segoe UI", size, style);
        using var g = Graphics.FromHwnd(IntPtr.Zero);
        int height = TextRenderer.MeasureText(text, font, new Size(width - 6, 0), TextFormatFlags.WordBreak).Height;
        return (int)Math.Ceiling(height * 96f / g.DpiX) + 4;
    }
}
