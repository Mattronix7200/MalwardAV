namespace Malward.ResidentShield.Rules;

public static class SecretStore
{
    private static readonly string[] ChromiumFiles = { "Login Data", "Login Data For Account", "Web Data", "Cookies" };
    private static readonly string[] GeckoFiles = { "logins.json", "key4.db", "key3.db", "cookies.sqlite", "signons.sqlite" };
    private static readonly string[] OtherFiles =
    {
        "wallet.dat", "exodus.conf.json", "seed.seco", "passphrase.json", "default_wallet", "key_datas",
        "sitemanager.xml", "recentservers.xml", "WinSCP.ini", "id_rsa", "id_ed25519", "id_ecdsa",
    };

    private static readonly string[] SignedBrowsers =
    {
        @"\Google\Chrome", @"\BraveSoftware\Brave-Browser", @"\Microsoft\Edge", @"\Opera Software\",
        @"\Vivaldi\", @"\Yandex\YandexBrowser", @"\Mozilla\Firefox", @"\Thunderbird\",
    };

    private static readonly string[][] ByLength = Index(ChromiumFiles.Concat(GeckoFiles).Concat(OtherFiles));

    private static string[][] Index(IEnumerable<string> names)
    {
        var groups = names.GroupBy(n => n.Length).ToDictionary(g => g.Key, g => g.ToArray());
        return Enumerable.Range(0, groups.Keys.Max() + 1).Select(n => groups.GetValueOrDefault(n) ?? []).ToArray();
    }

    public static bool HasSecretName(string path)
    {
        var name = path.AsSpan(path.LastIndexOf('\\') + 1);
        if (name.Length >= ByLength.Length) return false;
        foreach (var known in ByLength[name.Length])
            if (name.Equals(known, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    public static string? Owner(string path)
    {
        int cut = path.LastIndexOf('\\');
        if (cut <= 0) return null;
        string name = path[(cut + 1)..];

        if (Is(ChromiumFiles, name))
        {
            int data = path.IndexOf(@"\User Data\", StringComparison.OrdinalIgnoreCase);
            if (data > 0) return path[..data];
            int opera = path.IndexOf(@"\Opera Software\", StringComparison.OrdinalIgnoreCase);
            if (opera > 0) return path[..(opera + @"\Opera Software\".Length - 1)] + "\\";
            int discord = path.IndexOf(@"\discord", StringComparison.OrdinalIgnoreCase);
            return discord > 0 && path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ? path[..(discord + 8)] : null;
        }
        if (Is(GeckoFiles, name))
        {
            int profiles = path.IndexOf(@"\Profiles\", StringComparison.OrdinalIgnoreCase);
            return profiles > 0 ? path[..profiles] : null;
        }
        if (name.StartsWith("id_", StringComparison.OrdinalIgnoreCase))
            return path.Contains(@"\.ssh\", StringComparison.OrdinalIgnoreCase) ? path[..cut] : null;
        return Is(OtherFiles, name) ? path[..cut] : null;
    }

    private static bool Is(string[] names, string name) => names.Contains(name, StringComparer.OrdinalIgnoreCase);

    public static bool BelongsTo(string owner, string image)
    {
        if (image.Length == 0) return false;
        if (SignedBrowsers.Any(b => (owner + "\\").Contains(b, StringComparison.OrdinalIgnoreCase))) return false;

        string product = Path.GetFileName(owner.TrimEnd('\\'));
        if (product.Length < 3) return false;
        if (image.Contains($"\\{product}\\", StringComparison.OrdinalIgnoreCase)) return true;
        string stem = Path.GetFileNameWithoutExtension(image);
        return stem.Length >= 3 && product.StartsWith(stem, StringComparison.OrdinalIgnoreCase);
    }
}
