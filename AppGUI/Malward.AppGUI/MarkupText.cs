using System.Drawing;
using System.Windows.Forms;

namespace Malward.AppGUI;

public sealed class MarkupText : Control
{
    private readonly record struct Word(string Text, bool Bold, PointF Place);

    private readonly Font _bold;
    private string _markup = "";
    private List<Word>? _words;

    public MarkupText(float size)
    {
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint
                 | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        Font = new Font("Segoe UI", size);
        _bold = new Font(Font, FontStyle.Bold);
        TabStop = false;
    }

    public string Markup
    {
        get => _markup;
        set
        {
            _markup = value ?? "";
            AccessibleName = _markup.Replace("**", "");
            _words = null;
            Invalidate();
        }
    }

    protected override void OnSizeChanged(EventArgs e)
    {
        _words = null;
        base.OnSizeChanged(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        _words ??= Arrange(e.Graphics);
        using var brush = new SolidBrush(ForeColor);
        foreach (var word in _words)
            e.Graphics.DrawString(word.Text, word.Bold ? _bold : Font, brush, word.Place, Format);
    }

    private static readonly StringFormat Format = new(StringFormat.GenericTypographic)
    {
        FormatFlags = StringFormatFlags.NoWrap | StringFormatFlags.NoClip | StringFormatFlags.MeasureTrailingSpaces,
    };

    private List<Word> Arrange(Graphics g)
    {
        var words = new List<Word>();
        float Width(string text, bool bold) => g.MeasureString(text, bold ? _bold : Font, PointF.Empty, Format).Width;

        float space = Width("x x", false) - 2 * Width("x", false);
        float line = (float)Math.Ceiling(Font.GetHeight(g)) + 3;
        float x = 0, y = 0;
        bool boldNow = false;
        bool glued = true;

        foreach (var segment in _markup.Split("**"))
        {
            bool first = true;
            foreach (var text in segment.Split(' '))
            {
                if (!first) glued = false;
                first = false;
                if (text.Length == 0) continue;
                float width = Width(text, boldNow);
                float start = glued ? x : x + space;
                if (!glued && start + width > ClientSize.Width) { start = 0; y += line; }
                words.Add(new Word(text, boldNow, new PointF(start, y)));
                x = start + width;
                glued = true;
            }
            boldNow = !boldNow;
        }
        return words;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _bold.Dispose();
        base.Dispose(disposing);
    }
}
