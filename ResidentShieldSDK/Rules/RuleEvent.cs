namespace Malward.ResidentShield.Rules;

public enum RuleField
{
    Image, CommandLine, ParentImage, ParentCommandLine, TargetObject, TargetFilename, ImageLoaded, EventType,
    User, IntegrityLevel, Details, Signed, SignatureStatus, OriginalFileName, Description, Product, Company, Hashes,
}

public sealed class RuleEvent
{
    private static readonly int FieldCount = Enum.GetValues<RuleField>().Length;

    private readonly Func<RuleField, string?> _read;
    private readonly string?[] _raw = new string?[FieldCount];
    private readonly string?[] _lower = new string?[FieldCount];
    private readonly bool[] _known = new bool[FieldCount];

    public RuleEvent(string kind, Func<RuleField, string?> read)
    {
        Kind = kind;
        _read = read;
    }

    public string Kind { get; }

    public string? Raw(RuleField field)
    {
        int i = (int)field;
        if (_known[i]) return _raw[i];
        string? value;
        try { value = _read(field); }
        catch { value = null; }
        _raw[i] = string.IsNullOrEmpty(value) ? null : value;
        _lower[i] = _raw[i]?.ToLowerInvariant();
        _known[i] = true;
        return _raw[i];
    }

    public string? Lower(RuleField field)
    {
        Raw(field);
        return _lower[(int)field];
    }
}
