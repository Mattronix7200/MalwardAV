using System.Diagnostics;

namespace Malward.ResidentShield.Rules;

public sealed class ImplantMonitor : IDisposable
{
    private const int MaxPlanned = 128;
    private const int ProbeTimeoutMs = 30_000;
    private const int CleanProbesToTrust = 3;

    private static readonly int[] ForeignDelaysMs = { 2_000, 10_000, 45_000 };
    private static readonly int[] OwnDelaysMs = { 8_000, 45_000 };

    private readonly record struct Plan(int Pid, DateTimeOffset Started, bool Foreign);
    private sealed record Finding(int Replaced, int Pe, int Shellcode, bool Managed, string Payload, string Text);

    private readonly ProcessTracker _tracker;
    private readonly Func<int, int> _offenderOf;
    private readonly Action<int> _reanalyse;
    private readonly string _scanner = Path.Combine(AppContext.BaseDirectory, "malscan.exe");
    private readonly PriorityQueue<Plan, long> _plans = new();
    private readonly Dictionary<string, int> _clean = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _stop = new();
    private readonly Thread? _thread;

    public ImplantMonitor(ProcessTracker tracker, Func<int, int> offenderOf, Action<int> reanalyse)
    {
        (_tracker, _offenderOf, _reanalyse) = (tracker, offenderOf, reanalyse);
        if (!File.Exists(_scanner) || !File.Exists(Path.Combine(AppContext.BaseDirectory, "pe-sieve.dll")))
        {
            Log.Warn("Implants", "pe-sieve.dll or malscan.exe is missing, process memory will not be checked.");
            return;
        }
        _thread = new Thread(Run) { Name = "Implants", IsBackground = true, Priority = ThreadPriority.BelowNormal };
        _thread.Start();
        Log.Info("Implants", "Memory check of started programs is active (PE-sieve).");
    }

    public void ProgramStarted(ProcessInfo process)
    {
        if (_thread is null || !process.ImagePath.Contains('\\')) return;
        if (Path.GetFileName(process.ImagePath).Equals("conhost.exe", StringComparison.OrdinalIgnoreCase)) return;

        int offender = _offenderOf(process.Pid);
        var owner = offender > 0 ? _tracker.GetProcess(offender) : null;
        if (owner is null || SystemGuard.IsOwnComponent(owner.ImagePath)) return;
        if (ProgramIdentity.HasSignature(owner)) return;

        bool foreign = SystemGuard.IsTrustedImage(process.ImagePath);
        if (!foreign && KnownClean(process.ImagePath)) return;
        long now = Environment.TickCount64;
        lock (_plans)
        {
            if (_plans.Count >= MaxPlanned) return;
            foreach (int delay in foreign ? ForeignDelaysMs : OwnDelaysMs)
                _plans.Enqueue(new Plan(process.Pid, process.StartTime, foreign), now + delay);
        }
    }

    private static string VersionKey(string image)
    {
        try { return image + "|" + File.GetLastWriteTimeUtc(image).Ticks; }
        catch { return image; }
    }

    private bool KnownClean(string image)
    {
        lock (_clean) return _clean.TryGetValue(VersionKey(image), out int probes) && probes >= CleanProbesToTrust;
    }

    private void Run()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (NextDue() is { } plan) Probe(plan);
                else _stop.Token.WaitHandle.WaitOne(500);
            }
            catch (Exception ex) { Log.Debug("Implants", ex.Message); }
        }
    }

    private Plan? NextDue()
    {
        lock (_plans)
        {
            while (_plans.TryPeek(out var plan, out long due) && due <= Environment.TickCount64)
            {
                _plans.Dequeue();
                if (!_tracker.IsGone(plan.Pid, plan.Started)) return plan;
            }
        }
        return null;
    }

    private void Probe(Plan plan)
    {
        var process = _tracker.GetProcess(plan.Pid);
        if (process is null || Ask(plan.Pid) is not { } found) return;

        bool injected = plan.Foreign && !found.Managed && (found.Replaced > 0 || found.Pe > 0);
        bool payload = found.Payload.Length > 0;
        if (!injected && !payload)
        {
            if (found.Replaced + found.Pe + found.Shellcode > 0)
            {
                string note = $"PID {plan.Pid} ({process.Name}): code outside loaded files, not enough to react "
                            + $"(replaced {found.Replaced}, PE {found.Pe}, shellcode {found.Shellcode}) {found.Text}";
                if (found.Replaced + found.Pe > 0) Log.Info("Implants", note);
                else Log.Debug("Implants", note);
            }
            else if (!plan.Foreign)
                lock (_clean)
                {
                    if (_clean.Count > 2048) _clean.Clear();
                    string key = VersionKey(process.ImagePath);
                    _clean[key] = _clean.GetValueOrDefault(key) + 1;
                }
            return;
        }

        int offender = _offenderOf(plan.Pid);
        var owner = offender > 0 ? _tracker.GetProcess(offender) : null;
        if (owner is null) return;
        Log.Alert("Implants", $"Foreign code in PID {plan.Pid} ({process.Name}), started by {owner.Name} (PID {owner.Pid}): "
                            + $"replaced {found.Replaced}, PE {found.Pe}, shellcode {found.Shellcode}, "
                            + $"payload '{found.Payload}' | {found.Text}");
        string text = plan.Foreign
            ? Malward.Engine.Util.Loc.F("Obcy kod w pamięci procesu {0}", process.Name)
            : Malward.Engine.Util.Loc.F("Ukryty szkodliwy kod w pamięci procesu {0}", process.Name);
        _tracker.NoteSignal(owner.Pid, new BehaviorSignal($"implant|{plan.Pid}|{plan.Started.UtcTicks}",
            plan.Foreign ? "ProcessInjection" : "MemoryPayload", BehaviorSeverity.High, text));
        _reanalyse(owner.Pid);
    }

    private Finding? Ask(int pid)
    {
        var start = new ProcessStartInfo(_scanner)
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
        };
        start.ArgumentList.Add("probe-process");
        start.ArgumentList.Add(pid.ToString());
        start.Environment["MALWARD_MACHINE_OUTPUT"] = "1";
        start.Environment["MALWARD_NO_CLOUD"] = "1";
        using var probe = Process.Start(start);
        if (probe is null) return null;
        try { probe.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }

        var output = probe.StandardOutput.ReadToEndAsync();
        if (!probe.WaitForExit(ProbeTimeoutMs))
        {
            try { probe.Kill(true); } catch { }
            Log.Info("Implants", $"Memory check of PID {pid} took too long and was stopped.");
            return null;
        }
        var line = output.GetAwaiter().GetResult().Split('\n').FirstOrDefault(l => l.StartsWith("PROBE\t", StringComparison.Ordinal));
        if (line is null) return null;
        var values = line.TrimEnd('\r').Split('\t').Skip(1).Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
                         .ToDictionary(p => p[0], p => p[1]);
        int Number(string name) => values.TryGetValue(name, out var v) && int.TryParse(v, out int n) ? n : 0;
        return new Finding(Number("replaced"), Number("implanted_pe"), Number("implanted_shc"), Number("managed") > 0,
                           values.GetValueOrDefault("payload", ""), values.GetValueOrDefault("findings", ""));
    }

    public void Dispose()
    {
        _stop.Cancel();
        if (_thread is not null && Thread.CurrentThread != _thread) _thread.Join(1000);
    }
}
