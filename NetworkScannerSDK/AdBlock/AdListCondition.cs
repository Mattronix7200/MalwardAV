namespace Malward.NetworkScanner.AdBlock;

public static class AdListCondition
{
    private static readonly HashSet<string> Absent = new(StringComparer.Ordinal)
    {
        "false", "ext_abp", "ext_ubol", "ext_devbuild", "env_mv3", "env_mobile", "env_safari", "env_legacy",
        "cap_ipaddress", "adguard_app_android", "adguard_app_ios", "adguard_app_mac", "adguard_app_cli",
        "adguard_ext_safari", "adguard_ext_android_cb", "adguard_ext_chromium_mv3", "adguard_ext_edge_mv3",
        "adguard_ext_opera_mv3",
    };

    private static readonly HashSet<string> Present = new(StringComparer.Ordinal) { "true", "cap_user_stylesheet" };

    private const int MaxLength = 1000;

    public static bool? Evaluate(string expression)
    {
        if (expression.Length > MaxLength) return null;
        int at = 0;
        var value = AnyOf(expression, ref at);
        SkipSpaces(expression, ref at);
        return at == expression.Length ? value : null;
    }

    private static bool? AnyOf(string text, ref int at)
    {
        var value = AllOf(text, ref at);
        while (Take(text, ref at, "||")) value |= AllOf(text, ref at);
        return value;
    }

    private static bool? AllOf(string text, ref int at)
    {
        var value = Single(text, ref at);
        while (Take(text, ref at, "&&")) value &= Single(text, ref at);
        return value;
    }

    private static bool? Single(string text, ref int at)
    {
        if (Take(text, ref at, "!")) return !Single(text, ref at);
        if (Take(text, ref at, "("))
        {
            var inner = AnyOf(text, ref at);
            return Take(text, ref at, ")") ? inner : null;
        }
        SkipSpaces(text, ref at);
        int from = at;
        while (at < text.Length && (char.IsAsciiLetterOrDigit(text[at]) || text[at] == '_')) at++;
        var token = text[from..at];
        return Absent.Contains(token) ? false : Present.Contains(token) ? true : null;
    }

    private static bool Take(string text, ref int at, string mark)
    {
        SkipSpaces(text, ref at);
        if (string.CompareOrdinal(text, at, mark, 0, mark.Length) != 0) return false;
        at += mark.Length;
        return true;
    }

    private static void SkipSpaces(string text, ref int at)
    {
        while (at < text.Length && char.IsWhiteSpace(text[at])) at++;
    }
}
