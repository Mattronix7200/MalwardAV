namespace Malward.NetworkScanner.AdBlock;

public sealed class AdSession
{
    public required string Host { get; init; }
    public int Port { get; init; }
    public bool Secure { get; init; }
    public bool ViaPlainProxy { get; init; }
    public bool FilterContent { get; init; }
    public bool FilterWebSockets { get; init; }
    public string? ProgramPath { get; init; }

    public string? ProgramName => ProgramPath == null ? null : Path.GetFileName(ProgramPath);
}
