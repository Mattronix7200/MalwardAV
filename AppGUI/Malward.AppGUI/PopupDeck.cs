using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Malward.AppGUI;

public enum PopupPriority
{
    Progress,
    Information,
    Decision,
}

public static class PopupDeck
{
    private const int ScreenMargin = 12;
    private const int TopPeek = 26;
    private const int BottomPeek = 7;
    private const int MaxVisibleBehind = 3;

    private static readonly List<PopupCard> Cards = new();
    private static bool _arranging;

    public static int Count => Cards.Count;

    public static void Add(PopupCard card)
    {
        if (Cards.Contains(card)) return;
        int index = 0;
        while (index < Cards.Count && Cards[index].Priority >= card.Priority) index++;
        Cards.Insert(index, card);
        Arrange();
    }

    public static void Remove(PopupCard card)
    {
        if (Cards.Remove(card)) Arrange();
    }

    public static void BringToFront(PopupCard card)
    {
        int index = Cards.IndexOf(card);
        if (index <= 0) return;
        Cards.RemoveAt(index);
        Cards.Insert(0, card);
        Arrange();
    }

    public static void Arrange()
    {
        if (_arranging) return;
        _arranging = true;
        try
        {
            Cards.RemoveAll(c => c.IsDisposed || c.Disposing);
            if (Cards.Count == 0) return;

            var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1080);
            var front = Cards[0];
            var layout = Layout(area, front.CardHeight, Cards.Count, front.DeckScale);

            IntPtr after = TopMostHandle;
            for (int i = 0; i < Cards.Count; i++)
            {
                var card = Cards[i];
                card.PlaceInDeck(i, Cards.Count);
                var b = layout[i];
                if (card.IsHandleCreated)
                {
                    SetWindowPos(card.Handle, after, b.X, b.Y, b.Width, b.Height, NoActivate | NoOwnerOrder);
                    after = card.Handle;
                }
                else
                {
                    card.Bounds = b;
                }
            }
        }
        finally { _arranging = false; }
    }

    public static Rectangle[] Layout(Rectangle area, int frontHeight, int count, float scale = 1f)
    {
        int Scaled(int pixels) => (int)Math.Round(pixels * scale);

        int behind = Math.Clamp(count - 1, 0, MaxVisibleBehind);
        int width = Scaled(PopupCard.CardWidth), bottomPeek = Scaled(BottomPeek);
        int bottom = area.Bottom - Scaled(ScreenMargin) - behind * bottomPeek;
        int top = Math.Max(area.Top, bottom - frontHeight);
        int topPeek = behind == 0 ? 0 : Math.Min(Scaled(TopPeek), Math.Max(0, (top - area.Top) / behind));

        var places = new Rectangle[count];
        for (int i = 0; i < count; i++)
        {
            int step = i <= behind ? i : 0;
            places[i] = new Rectangle(area.Right - Scaled(ScreenMargin) - width, top - step * topPeek, width,
                                      bottom - top + step * (topPeek + bottomPeek));
        }
        return places;
    }

    private static readonly IntPtr TopMostHandle = new(-1);
    private const uint NoActivate = 0x0010;
    private const uint NoOwnerOrder = 0x0200;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(IntPtr window, IntPtr insertAfter, int x, int y, int width, int height, uint flags);
}
