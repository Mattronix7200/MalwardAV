using System.Collections.Concurrent;
using Malward.Engine.Util;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace Malward.ResidentShield.Rules;

public sealed class KeyboardMonitor : IDisposable
{
    public const string Category = "Keylogger";
    public const string Capture = "KeyCapture";

    private const string SessionName = "MalwardInputGuard";
    private const ulong AuditApiCalls = 0x400;
    private const int RawInputRegistered = 1001, HookInstalled = 1002, KeyStatePolled = 1003;
    private const int KeyboardHook = 2, LowLevelKeyboardHook = 13;
    private const int GenericDesktop = 1, Keyboard = 6, InBackground = 0x100;
    private const long BackgroundPolls = 1000;
    private const int LookEveryMs = 3000;
    private const long WatchForMs = 900_000;

    private static readonly Guid Win32k = new("8c416c79-d49b-4f01-a467-e56d3aa8234c");

    private sealed record Watched(ProcessInfo Program, bool Covert, long Since);

    private readonly ProcessTracker _tracker;
    private readonly Func<int, bool> _worthFollowing;
    private readonly Func<int, int> _offenderOf;
    private readonly Action<BehaviorAlert, ProcessInfo> _alert;
    private readonly Action<int> _reanalyse;
    private readonly ConcurrentDictionary<int, Watched> _watched = new();
    private readonly Timer _timer;
    private TraceEventSession? _session;

    public KeyboardMonitor(ProcessTracker tracker, Func<int, bool> worthFollowing, Func<int, int> offenderOf,
                           Action<BehaviorAlert, ProcessInfo> alert, Action<int> reanalyse)
    {
        (_tracker, _worthFollowing, _offenderOf, _alert, _reanalyse) = (tracker, worthFollowing, offenderOf, alert, reanalyse);
        _timer = new Timer(_ => LookForConnections(), null, LookEveryMs, LookEveryMs);
        Start();
    }

    private void Start()
    {
        try
        {
            try { TraceEventSession.GetActiveSession(SessionName)?.Dispose(); } catch { }
            _session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create) { StopOnDispose = true };
            _session.EnableProvider(Win32k, TraceEventLevel.Informational, AuditApiCalls);
            _session.Source.Registered.All += OnEvent;
            new Thread(() =>
            {
                try { _session?.Source.Process(); }
                catch (Exception ex) { Log.Debug("Keyboard", ex.Message); }
            }) { IsBackground = true, Name = "ETW-Keyboard" }.Start();
            Log.Info("Keyboard", "Watching for programs that capture the keyboard.");
        }
        catch (Exception ex) { Log.Warn("Keyboard", $"Keyboard capture cannot be watched: {ex.Message}"); }
    }

    private static long Number(TraceEvent data, string field)
    {
        try { return Convert.ToInt64(data.PayloadByName(field) ?? 0); }
        catch { return 0; }
    }

    private void OnEvent(TraceEvent data)
    {
        try
        {
            int pid = data.ProcessID;
            switch ((int)data.ID)
            {
                case RawInputRegistered when Number(data, "UsagePage") == GenericDesktop && Number(data, "Usage") == Keyboard
                                             && (Number(data, "Flags") & InBackground) != 0:
                    Note(pid, covert: Number(data, "cVisWindows") == 0);
                    break;
                case HookInstalled when Number(data, "FilterType") is KeyboardHook or LowLevelKeyboardHook:
                    Note(pid, covert: false);
                    break;
                case KeyStatePolled when Number(data, "BackgroundCallCount") >= BackgroundPolls:
                    Note((int)Number(data, "PID") is > 0 and var caller ? caller : pid, covert: true);
                    break;
            }
        }
        catch (Exception ex) { Log.Debug("Keyboard", ex.Message); }
    }

    private void Note(int pid, bool covert)
    {
        if (!_worthFollowing(pid)) return;
        int offender = _offenderOf(pid);
        if (offender <= 0 || _tracker.GetProcess(offender) is not { } program) return;
        if (_watched.TryGetValue(offender, out var known) && known.Program.StartTime == program.StartTime && (known.Covert || !covert)) return;

        if (_watched.Count > 512) _watched.Clear();
        _watched[offender] = new Watched(program, covert, Environment.TickCount64);
        Log.Info("Keyboard", $"PID {program.Pid} {program.Name} ({ProgramIdentity.SubjectOf(program)}) captures the keyboard"
                           + (covert ? " without a visible window." : "."));
        _tracker.NoteSignal(offender, new BehaviorSignal(Capture, Capture, BehaviorSeverity.Medium,
            Loc.T("Program odczytuje klawisze naciskane w innych programach")));
        _reanalyse(offender);
    }

    private void LookForConnections()
    {
        if (_watched.IsEmpty) return;
        try
        {
            var online = Connections.Outside();
            foreach (var (pid, watched) in _watched)
            {
                if (_tracker.IsGone(pid, watched.Program.StartTime) || Environment.TickCount64 - watched.Since > WatchForMs)
                {
                    _watched.TryRemove(pid, out _);
                    continue;
                }
                if (!online.TryGetValue(pid, out string? server) || !_watched.TryRemove(pid, out _)) continue;

                string text = Loc.F("Program odczytuje klawisze naciskane w innych programach i łączy się z serwerem {0}", server);
                bool roaming = !SystemGuard.IsProtectedPath(ProgramIdentity.SubjectOf(watched.Program));
                if (watched.Covert && roaming)
                {
                    _alert(new BehaviorAlert(pid, watched.Program.Name, BehaviorSeverity.High, Category, text), watched.Program);
                    continue;
                }
                _tracker.NoteSignal(pid, new BehaviorSignal(Category, Category, BehaviorSeverity.Medium, text));
                _reanalyse(pid);
            }
        }
        catch (Exception ex) { Log.Debug("Keyboard", ex.Message); }
    }

    public void Dispose()
    {
        _timer.Dispose();
        try { _session?.Dispose(); } catch { }
        _session = null;
    }
}
