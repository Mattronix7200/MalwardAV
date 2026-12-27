using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Media;
using System.Windows.Forms;
using Malward.AppGUI.Services;

namespace Malward.AppGUI;

public readonly record struct PopupTheme(Color Background, Color Text, Color Muted, Color Surface, Color Border)
{
    public static PopupTheme For(bool dark) => dark
        ? new(Color.FromArgb(0x16, 0x1B, 0x22), Color.FromArgb(0xE9, 0xEC, 0xF0), Color.FromArgb(0x9C, 0xA3, 0xAF),
              Color.FromArgb(0x1C, 0x23, 0x2C), Color.FromArgb(0x2B, 0x33, 0x3E))
        : new(Color.White, Color.FromArgb(0x0E, 0x11, 0x16), Color.FromArgb(0x55, 0x5C, 0x66),
              Color.FromArgb(0xF4, 0xF6, 0xF8), Color.FromArgb(0xC2, 0xC9, 0xD1));
}

public abstract class PopupCard : Form
{
    public const int CardWidth = 480;
    public const int Pad = 20;
    public const int InnerWidth = CardWidth - 2 * Pad;
    public const int TitleHeight = 32;

    protected readonly PopupTheme Theme;
    protected readonly bool Dark;

    private readonly Panel _titleBar;
    private readonly Label _titleText;
    private readonly Label _titleCount;
    private System.Windows.Forms.Timer? _dismissTimer;
    private int _dismissMs;
    private int _place;
    private Panel? _content;
    private int _headersHeight;

    protected PopupCard(bool dark, byte[]? logo)
    {
        Dark = dark;
        Theme = PopupTheme.For(dark);

        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        BackColor = Theme.Background;
        Font = new Font("Segoe UI", 9f);
        DoubleBuffered = true;
        ResizeRedraw = true;
        Width = CardWidth;
        Padding = new Padding(1);

        _titleBar = new Panel { Dock = DockStyle.Top, Height = TitleHeight, BackColor = Theme.Surface };

        var close = new Button
        {
            Text = "✕", Dock = DockStyle.Right, Width = 40, FlatStyle = FlatStyle.Flat,
            ForeColor = Theme.Text, BackColor = Theme.Surface, TabStop = false,
            AccessibleName = Loc.T("Zamknij"),
        };
        close.FlatAppearance.BorderSize = 0;
        close.Click += (_, _) => DismissCard();

        _titleCount = new Label
        {
            Dock = DockStyle.Right, Width = 70, TextAlign = ContentAlignment.MiddleRight,
            ForeColor = Theme.Muted, BackColor = Theme.Surface, Font = new Font("Segoe UI", 8.5f), Visible = false,
        };

        int textLeft = 12;
        if (ReadImage(logo) is { } image)
        {
            int height = 18;
            int width = Math.Min(130, Math.Max(18, (int)Math.Round(image.Width * (height / (double)image.Height))));
            var picture = new PictureBox
            {
                Image = image, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Theme.Surface,
                Location = new Point(12, (TitleHeight - height) / 2), Size = new Size(width, height),
            };
            picture.Click += (_, _) => PopupDeck.BringToFront(this);
            _titleBar.Controls.Add(picture);
            textLeft += width + 8;
        }

        _titleText = new Label
        {
            Text = Loc.T("Community Edition"), ForeColor = Theme.Muted, BackColor = Theme.Surface,
            AutoSize = false, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft,
            Location = new Point(textLeft, 0), Size = new Size(CardWidth - textLeft - 114, TitleHeight),
            Font = new Font("Segoe UI", 8.5f),
        };
        _titleText.Click += (_, _) => PopupDeck.BringToFront(this);
        _titleBar.Click += (_, _) => PopupDeck.BringToFront(this);

        _titleBar.Controls.Add(_titleText);
        _titleBar.Controls.Add(_titleCount);
        _titleBar.Controls.Add(close);
    }

    public int CardHeight { get; private set; } = 200;

    public virtual PopupPriority Priority => PopupPriority.Information;

    protected abstract string Summary { get; }

    protected override bool ShowWithoutActivation => true;

    protected void Compose(Panel content, int contentHeight, params Panel[] headers)
    {
        content.Dock = DockStyle.Fill;
        Controls.Add(content);
        for (int i = headers.Length - 1; i >= 0; i--)
        {
            headers[i].Dock = DockStyle.Top;
            Controls.Add(headers[i]);
        }
        Controls.Add(_titleBar);
        _content = content;
        _headersHeight = headers.Sum(h => h.Height);
        SetContentHeight(contentHeight);
        Height = CardHeight;
    }

    protected void SetContentHeight(int contentHeight)
    {
        int height = (int)Math.Round((TitleHeight + _headersHeight + contentHeight + 2) * DeckScale);
        if (height == CardHeight) return;
        CardHeight = height;
        if (_place == 0) PopupDeck.Arrange();
    }

    internal void PlaceInDeck(int place, int count)
    {
        _place = place;
        bool front = place == 0;
        _titleText.Text = front ? Loc.T("Community Edition") : Summary;
        _titleText.ForeColor = front ? Theme.Muted : Theme.Text;
        Cursor = front ? Cursors.Default : Cursors.Hand;
        if (_content != null) _content.Visible = front;
        _titleCount.Visible = front && count > 1;
        _titleCount.Text = count > 1 ? Loc.F("{0} z {1}", 1, count) : "";
        if (front) StartDismissTimer(); else StopDismissTimer();
    }

    protected void DismissAfter(int milliseconds)
    {
        _dismissMs = milliseconds;
        StartDismissTimer();
    }

    private void StartDismissTimer()
    {
        StopDismissTimer();
        if (_dismissMs <= 0 || _place != 0) return;
        _dismissTimer = new System.Windows.Forms.Timer { Interval = _dismissMs };
        _dismissTimer.Tick += (_, _) => DismissCard();
        _dismissTimer.Start();
    }

    private void StopDismissTimer()
    {
        _dismissTimer?.Dispose();
        _dismissTimer = null;
    }

    protected void DismissCard()
    {
        StopDismissTimer();
        try { Close(); } catch { }
    }

    internal float DeckScale { get; private set; } = 1f;

    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        DeckScale = DeviceDpi / 96f;
        if (DeckScale > 1.01f)
        {
            Scale(new SizeF(DeckScale, DeckScale));
            CardHeight = (int)Math.Round(CardHeight * DeckScale);
        }
        PopupDeck.Add(this);
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        PopupDeck.Arrange();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        StopDismissTimer();
        PopupDeck.Remove(this);
        base.OnFormClosed(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(Theme.Border);
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }

    protected sealed record HeaderParts(Panel Panel, Label Title, Label? Subtitle);

    protected HeaderParts Header(Color color, Image? icon, string title, string? subtitle = null)
    {
        int height = subtitle == null ? 72 : 86;
        var panel = new Panel { Height = height, Width = CardWidth, BackColor = color };
        int left = Pad;
        if (icon != null)
        {
            panel.Controls.Add(new PictureBox
            {
                Image = icon, SizeMode = PictureBoxSizeMode.Zoom, BackColor = color,
                Location = new Point(Pad, (height - 40) / 2), Size = new Size(40, 40),
            });
            left = Pad + 54;
        }
        var titleLabel = new Label
        {
            Text = title, ForeColor = Color.White, BackColor = color, AutoSize = false, AutoEllipsis = true,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft,
            Location = new Point(left, subtitle == null ? 0 : 10),
            Size = new Size(CardWidth - left - 12, subtitle == null ? height : 30),
        };
        panel.Controls.Add(titleLabel);
        if (subtitle == null) return new HeaderParts(panel, titleLabel, null);

        var subtitleLabel = new Label
        {
            Text = subtitle, ForeColor = Color.FromArgb(0xF6, 0xF6, 0xF6), BackColor = color, AutoSize = false,
            Font = new Font("Segoe UI", 8.5f),
            Location = new Point(left + 2, 42), Size = new Size(CardWidth - left - 14, 36),
        };
        panel.Controls.Add(subtitleLabel);
        return new HeaderParts(panel, titleLabel, subtitleLabel);
    }

    protected Label TextLine(string text, Rectangle bounds, Color color, float size = 8.5f,
                             FontStyle style = FontStyle.Regular, ContentAlignment align = ContentAlignment.TopLeft)
        => new()
        {
            Text = text, Bounds = bounds, ForeColor = color, AutoSize = false, AutoEllipsis = true,
            Font = new Font("Segoe UI", size, style), TextAlign = align, UseMnemonic = false,
        };

    protected Label Row(Panel parent, string name, ref int y, Color? color = null, int step = 26, int reserve = 0)
    {
        parent.Controls.Add(TextLine(name, new Rectangle(Pad, y, 72, 20), Theme.Muted));
        var value = TextLine("", new Rectangle(Pad + 72, y, InnerWidth - 72 - reserve, 20), color ?? Theme.Text, style: FontStyle.Bold);
        parent.Controls.Add(value);
        y += step;
        return value;
    }

    protected Panel Content() => new() { BackColor = Theme.Background };

    protected Button ActionButton(string text, Rectangle bounds, Action onClick, Color? fill = null, bool keepOpen = false)
    {
        var button = new Button
        {
            Text = text, Bounds = bounds, FlatStyle = FlatStyle.Flat, TabStop = false, Cursor = Cursors.Hand,
            Font = new Font("Segoe UI", 9f, fill != null ? FontStyle.Bold : FontStyle.Regular),
            ForeColor = fill != null ? Color.White : Theme.Text, BackColor = fill ?? Theme.Surface,
        };
        button.FlatAppearance.BorderColor = fill ?? Theme.Border;
        button.Click += (_, _) =>
        {
            try { onClick(); } catch (Exception ex) { CrashLog.Write("popup", ex, text); }
            if (!keepOpen) DismissCard();
        };
        return button;
    }

    protected static void PlaySound(byte[]? wav)
    {
        if (wav == null) return;
        try { new SoundPlayer(new MemoryStream(wav)).Play(); } catch { }
    }

    protected static Image? ReadImage(byte[]? bytes)
    {
        if (bytes == null || bytes.Length == 0) return null;
        try { return Image.FromStream(new MemoryStream(bytes)); }
        catch { return null; }
    }

    protected static Image? ReadImage(byte[]? bytes, int size)
    {
        using var source = ReadImage(bytes);
        if (source == null) return null;
        var scaled = new Bitmap(size, size);
        using var g = Graphics.FromImage(scaled);
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.DrawImage(source, 0, 0, size, size);
        return scaled;
    }

    protected static Image Glyph(int size, Action<Graphics> draw)
    {
        var image = new Bitmap(size, size);
        using var g = Graphics.FromImage(image);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        draw(g);
        return image;
    }

    protected static Image SystemProtectionIcon(Color header) => Glyph(120, g =>
    {
        using var white = new SolidBrush(Color.White);
        using var plus = new SolidBrush(header);
        g.FillEllipse(white, 2, 2, 116, 116);
        g.FillRectangle(plus, 51, 28, 18, 64);
        g.FillRectangle(plus, 28, 51, 64, 18);
    });

    protected sealed class Pager
    {
        private readonly Button _previous, _next;
        private readonly Label _position;

        public Pager(PopupCard card, Panel parent, int y, Action<int> move)
        {
            const int arrow = 28, middle = 90, gap = 8;
            int x = Pad + InnerWidth - (2 * arrow + middle + 2 * gap);
            _previous = card.ActionButton("‹", new Rectangle(x, y, arrow, 24), () => move(-1), keepOpen: true);
            _next = card.ActionButton("›", new Rectangle(x + arrow + middle + 2 * gap, y, arrow, 24), () => move(1), keepOpen: true);
            _position = new Label
            {
                ForeColor = card.Theme.Muted, BackColor = card.Theme.Background, AutoSize = false,
                TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 8.5f),
                Bounds = new Rectangle(x + arrow + gap, y, middle, 24),
            };
            parent.Controls.AddRange(new Control[] { _previous, _position, _next });
        }

        public void Show(int index, int count)
        {
            bool many = count > 1;
            _previous.Visible = _next.Visible = _position.Visible = many;
            _previous.Enabled = index > 0;
            _next.Enabled = index < count - 1;
            _position.Text = many ? Loc.F("{0} z {1}", index + 1, count) : "";
        }
    }
}
