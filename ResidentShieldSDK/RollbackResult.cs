namespace Malward.ResidentShield;

public sealed class RollbackResult
{
    public int Restored { get; set; }
    public int Failed { get; set; }
    public int FromBkf { get; set; }
    public int FromVss { get; set; }
}
