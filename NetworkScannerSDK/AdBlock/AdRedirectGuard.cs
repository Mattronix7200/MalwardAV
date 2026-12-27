using System.Collections.Concurrent;

namespace Malward.NetworkScanner.AdBlock;

public sealed class AdRedirectGuard
{
    private const int MaxRepeats = 3;
    private const int MaxAddresses = 2000;
    private const long RepeatWindowMs = 10_000;
    private const long RestMs = 30 * 60_000;

    private readonly ConcurrentDictionary<string, Visit> _visits = new(StringComparer.Ordinal);

    private readonly record struct Visit(int Count, long Since);

    public bool Allows(string address) => Allows(address, Environment.TickCount64);

    public bool Allows(string address, long now)
    {
        if (_visits.Count > MaxAddresses) _visits.Clear();
        var visit = _visits.AddOrUpdate(address, new Visit(1, now), (_, known) =>
        {
            bool tripped = known.Count > MaxRepeats;
            if (now - known.Since >= (tripped ? RestMs : RepeatWindowMs)) return new Visit(1, now);
            return tripped ? known : known with { Count = known.Count + 1 };
        });
        return visit.Count <= MaxRepeats;
    }
}
