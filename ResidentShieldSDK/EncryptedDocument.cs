namespace Malward.ResidentShield;

public static class EncryptedDocument
{
    private const int SampleBytes = 4096;
    private const long MinimumSize = 1024;

    private static readonly string[] Zip = { "504B" };
    private static readonly string[] Office = { "504B", "D0CF11E0" };
    private static readonly string[] Text = Array.Empty<string>();

    private static readonly Dictionary<string, string[]> Headers = new(StringComparer.OrdinalIgnoreCase)
    {
        [".docx"] = Office, [".docm"] = Office, [".dotx"] = Office, [".xlsx"] = Office, [".xlsm"] = Office,
        [".xltx"] = Office, [".pptx"] = Office, [".pptm"] = Office, [".ppsx"] = Office, [".vsdx"] = Office,
        [".doc"] = new[] { "D0CF11E0", "7B5C727466", "504B" }, [".xls"] = Office, [".ppt"] = Office, [".msg"] = Office,
        [".odt"] = Zip, [".ods"] = Zip, [".odp"] = Zip, [".odg"] = Zip, [".epub"] = Zip,
        [".pdf"] = new[] { "25504446" },
        [".jpg"] = new[] { "FFD8" }, [".jpeg"] = new[] { "FFD8" },
        [".png"] = new[] { "89504E47" }, [".gif"] = new[] { "47494638" }, [".bmp"] = new[] { "424D" },
        [".tif"] = new[] { "49492A00", "4D4D002A" }, [".tiff"] = new[] { "49492A00", "4D4D002A" },
        [".psd"] = new[] { "38425053" }, [".zip"] = Zip, [".7z"] = new[] { "377ABCAF" }, [".rar"] = new[] { "52617221" },
        [".sqlite"] = new[] { "53514C69746520" }, [".accdb"] = new[] { "00010000" }, [".mdb"] = new[] { "00010000" },
        [".pst"] = new[] { "2142444E" }, [".dwg"] = new[] { "4143" },
        [".txt"] = Text, [".csv"] = Text, [".rtf"] = Text, [".xml"] = Text, [".json"] = Text, [".sql"] = Text,
        [".html"] = Text, [".htm"] = Text, [".md"] = Text, [".ini"] = Text, [".cs"] = Text, [".py"] = Text,
        [".php"] = Text, [".java"] = Text, [".cpp"] = Text, [".eml"] = Text, [".svg"] = Text, [".log"] = Text,
    };

    private static readonly string[] PackedHeaders =
    {
        "504B", "377ABCAF", "52617221", "1F8B", "28B52FFD", "FD377A58", "425A68", "4D534346", "FFD8", "89504E47",
        "47494638", "52494646", "4F676753", "494433", "FFFB", "25504446", "4D5A", "1A45DFA3", "774F46", "D0CF11E0",
    };

    public static bool IsEncrypted(string path, double threshold, Func<bool> originalsRemoved, out double entropy)
    {
        entropy = 0;
        var name = Path.GetFileName(path);
        var outer = Path.GetExtension(name);
        if (outer.Length == 0) return false;

        if (Headers.TryGetValue(outer, out var expected))
            return File.Exists(path) ? LooksRandom(path, threshold, expected, out entropy)
                                     : RenamedAway(path, threshold, out entropy);

        var original = path[..^outer.Length];
        if (Headers.ContainsKey(Path.GetExtension(original)))
            return !File.Exists(original) && LooksRandom(path, threshold, PackedHeaders, out entropy);

        return originalsRemoved() && LooksRandom(path, threshold, PackedHeaders, out entropy);
    }

    public static bool IsDocument(string path) => Headers.ContainsKey(Path.GetExtension(path));

    public static bool IsLockedAway(string path, double threshold)
    {
        string original = path[..^Path.GetExtension(path).Length];
        return Path.GetExtension(original).Length > 0 && !File.Exists(original)
            && LooksRandom(path, threshold, PackedHeaders, out _);
    }

    public static bool IsDamaged(string path, double threshold) => IsEncrypted(path, threshold, () => false, out _);

    public static bool IsReadable(string path, double threshold)
    {
        if (!Headers.TryGetValue(Path.GetExtension(path), out var expected) || ReadStart(path) is not { } start) return false;
        if (expected.Length > 0) return StartsWithAny(start, expected);
        double entropy = BehaviorAnalyzer.ShannonEntropy(start);
        return entropy > BlankedEntropy && entropy < threshold;
    }

    private const double BlankedEntropy = 1.0;

    private static byte[]? ReadStart(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1);
            if (file.Length < MinimumSize) return null;
            var buffer = new byte[(int)Math.Min(SampleBytes, file.Length)];
            int read = file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return buffer[..read];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool StartsWithAny(byte[] start, string[] headers)
    {
        var text = Convert.ToHexString(start.AsSpan(0, Math.Min(8, start.Length)));
        return headers.Any(h => text.StartsWith(h, StringComparison.Ordinal));
    }

    private const int RenamedInspected = 10;

    private static bool RenamedAway(string path, double threshold, out double entropy)
    {
        entropy = 0;
        try
        {
            string? folder = Path.GetDirectoryName(path);
            if (folder is null || !Directory.Exists(folder)) return false;
            foreach (string renamed in Directory.EnumerateFiles(folder, Path.GetFileName(path) + "*").Take(RenamedInspected))
                if (LooksRandom(renamed, threshold, PackedHeaders, out entropy)) return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return false;
    }

    private static bool LooksRandom(string path, double threshold, string[] knownHeaders, out double entropy)
    {
        entropy = 0;
        if (ReadStart(path) is not { } start || StartsWithAny(start, knownHeaders)) return false;
        entropy = BehaviorAnalyzer.ShannonEntropy(start);
        return entropy >= threshold;
    }
}
