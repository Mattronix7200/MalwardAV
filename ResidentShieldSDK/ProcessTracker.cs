using System.Collections.Concurrent;
using System.Linq;

namespace Malward.ResidentShield;

public enum ChangeKind
{
    FileCreate,
    FileModify,
    FileDelete,
    RegCreate,
    RegSet,
    RegDelete,
    RegAutostart,
    ServiceCreate,
    ScheduledTask,
}

public sealed record ProcessInfo(
    int    Pid,
    int    ParentPid,
    string Name,
    string ImagePath,
    string CommandLine,
    DateTimeOffset StartTime);

public sealed record ProcessChange(
    int    Pid,
    ChangeKind Kind,
    string Location,
    string? Extra,
    bool   IsAutostart,
    DateTimeOffset Timestamp);

public sealed record BehaviorSignal(string Key, string Category, BehaviorSeverity Severity, string Description);

public enum ProcRep
{
    Unknown = 0,
    Whitelisted,
    SystemTrusted,
    VpsBad,
}

public readonly record struct RepRecord(ProcRep Kind, string ImagePath, long Size, DateTime MtimeUtc);

public sealed class ProcessTracker
{
    private readonly ConcurrentDictionary<int, ProcessInfo>          _procs   = new();
    private readonly ConcurrentDictionary<int, List<ProcessChange>>  _changes = new();
    private readonly ConcurrentDictionary<int, RansomTrack>          _ransom  = new();

    private readonly ConcurrentDictionary<int, RepRecord>            _rep     = new();

    private readonly ConcurrentDictionary<int, Dictionary<string, BehaviorSignal>> _signals = new();

    private const int MaxChangesPerProcess = 2000;
    private const int MaxSignalsPerProcess = 200;

    public void NoteSignal(int pid, BehaviorSignal signal)
    {
        if (!_procs.ContainsKey(pid)) return;
        var known = _signals.GetOrAdd(pid, _ => new Dictionary<string, BehaviorSignal>());
        lock (known)
        {
            if (known.TryGetValue(signal.Key, out var earlier) ? earlier.Severity < signal.Severity
                                                               : known.Count < MaxSignalsPerProcess)
                known[signal.Key] = signal;
        }
    }

    public IReadOnlyList<BehaviorSignal> GetSignals(int pid)
    {
        if (!_signals.TryGetValue(pid, out var known)) return [];
        lock (known) return known.Values.ToArray();
    }

    public void SetReputation(int pid, RepRecord rec)
    {
        if (pid <= 0) return;
        _rep[pid] = rec;
        if (_rep.Count > 4096) PruneReputation();
    }

    public ProcRep GetReputation(int pid, string? imagePath)
    {
        if (pid <= 0 || !_rep.TryGetValue(pid, out var r)) return ProcRep.Unknown;
        if (!string.IsNullOrEmpty(imagePath)
            && !string.Equals(r.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase))
            return ProcRep.Unknown;
        try
        {
            var fi = new FileInfo(r.ImagePath);
            if (fi.Exists && (fi.Length != r.Size || fi.LastWriteTimeUtc != r.MtimeUtc))
                return ProcRep.Unknown;
        }
        catch { return ProcRep.Unknown; }
        return r.Kind;
    }

    private void PruneReputation()
    {
        foreach (var pid in _rep.Keys)
            if (!_procs.ContainsKey(pid)) _rep.TryRemove(pid, out _);
    }

    public void Register(int pid, int parentPid, string name, string imagePath, string cmdLine,
        bool started = false, DateTimeOffset? startedAt = null)
    {
        bool reused = _procs.TryGetValue(pid, out var existing)
                   && ((existing.ImagePath.Contains('\\') && imagePath.Contains('\\')
                        && !string.Equals(existing.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase))
                       || (started && (_exited.ContainsKey(pid) || existing.ParentPid != parentPid)));

        var info = new ProcessInfo(pid, parentPid, name, imagePath, cmdLine, startedAt ?? DateTimeOffset.UtcNow);

        if (existing == null)
        {
            _exited.TryRemove(pid, out _);
            _procs[pid] = info;
            _changes[pid] = new List<ProcessChange>();
        }
        else if (reused)
        {
            _exited.TryRemove(pid, out _);
            _procs[pid]   = info;
            _changes[pid] = new List<ProcessChange>();
            _ransom.TryRemove(pid, out _);
            _rep.TryRemove(pid, out _);
            _signals.TryRemove(pid, out _);
            _clean.TryRemove(pid, out _);
        }
        else
        {
            var merged = existing;
            if (!existing.ImagePath.Contains('\\') && imagePath.Length > 0)
                merged = info with
                {
                    StartTime = existing.StartTime,
                    ParentPid = parentPid > 0 ? parentPid : existing.ParentPid,
                    CommandLine = cmdLine.Length > 0 ? cmdLine : existing.CommandLine,
                };
            else if (string.IsNullOrEmpty(existing.CommandLine) && !string.IsNullOrEmpty(cmdLine))
                merged = existing with { CommandLine = cmdLine, ParentPid = parentPid };
            _procs[pid] = merged;
            _changes.TryAdd(pid, new List<ProcessChange>());
        }
    }

    public void UpdateImagePath(int pid, string imagePath)
    {
        if (_procs.TryGetValue(pid, out var existing)
            && !string.Equals(existing.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase))
            _procs[pid] = existing with { ImagePath = imagePath };
    }

    public void Unregister(int pid)
    {
        _exited[pid] = DateTimeOffset.UtcNow;
        MaybeSweep();
    }

    private static readonly TimeSpan ExitedTtl = TimeSpan.FromMinutes(5);

    private const int MaxTracked = 6000;

    private readonly ConcurrentDictionary<int, DateTimeOffset> _exited = new();
    private DateTimeOffset _lastSweep = DateTimeOffset.MinValue;

    private void MaybeSweep()
    {
        var now = DateTimeOffset.UtcNow;
        bool nadSufit = _procs.Count > MaxTracked;
        if (!nadSufit && now - _lastSweep < TimeSpan.FromSeconds(30)) return;
        _lastSweep = now;

        foreach (var kv in _exited)
        {
            if (now - kv.Value <= ExitedTtl) continue;
            Forget(kv.Key);
        }

        if (_procs.Count > MaxTracked)
        {
            foreach (var kv in _exited.OrderBy(k => k.Value).Take(_procs.Count - MaxTracked))
                Forget(kv.Key);
        }
    }

    private void Forget(int pid)
    {
        _exited.TryRemove(pid, out _);
        _procs.TryRemove(pid, out _);
        _changes.TryRemove(pid, out _);
        _ransom.TryRemove(pid, out _);
        _rep.TryRemove(pid, out _);
        _signals.TryRemove(pid, out _);
        _clean.TryRemove(pid, out _);
    }

    public (int Tracked, int Exited) MemoryStats => (_procs.Count, _exited.Count);

    private const int MaxAuthors = 10_000;
    private readonly ConcurrentDictionary<string, int> _lastAuthor = new(StringComparer.OrdinalIgnoreCase);

    public bool ChangedByAnother(int pid, string path)
        => _lastAuthor.TryGetValue(path, out int author) && author != pid;

    public void RecordFileOp(int pid, ChangeKind kind, string path)
    {
        Add(pid, new ProcessChange(pid, kind, path, null, false, DateTimeOffset.UtcNow));
        if (kind is ChangeKind.FileModify or ChangeKind.FileDelete && EncryptedDocument.IsDocument(path))
        {
            if (_lastAuthor.Count >= MaxAuthors) _lastAuthor.Clear();
            _lastAuthor[path] = pid;
        }

        var track = _ransom.GetOrAdd(pid, _ => new RansomTrack());
        if (kind is ChangeKind.FileCreate)
            track.NoteCreated(path);
        else if (kind is ChangeKind.FileModify or ChangeKind.FileDelete)
            track.Add(path);
    }

    public void RecordRegistryOp(int pid, ChangeKind kind, string keyPath,
        string? valueName, bool isAutostart)
        => Add(pid, new ProcessChange(pid, kind, keyPath, valueName, isAutostart, DateTimeOffset.UtcNow));

    public void RecordServiceOp(int pid, string serviceName)
        => Add(pid, new ProcessChange(pid, ChangeKind.ServiceCreate, serviceName, null, false, DateTimeOffset.UtcNow));

    public void RecordScheduledTask(int pid, string taskName)
        => Add(pid, new ProcessChange(pid, ChangeKind.ScheduledTask, taskName, null, false, DateTimeOffset.UtcNow));

    private void Add(int pid, ProcessChange change)
    {
        if (!_changes.TryGetValue(pid, out var list)) return;
        lock (list)
        {
            if (list.Count >= MaxChangesPerProcess) MakeRoom(list);
            list.Add(change);
        }
    }

    private static void MakeRoom(List<ProcessChange> list)
    {
        int older = list.Count / 2, index = 0;
        list.RemoveAll(c => index++ < older && !c.IsAutostart
            && c.Kind is ChangeKind.RegCreate or ChangeKind.RegSet or ChangeKind.RegDelete or ChangeKind.FileModify);
        if (list.Count >= MaxChangesPerProcess * 3 / 4) list.RemoveRange(0, MaxChangesPerProcess / 4);
    }

    public ProcessInfo? GetProcess(int pid)
    {
        _procs.TryGetValue(pid, out var info);
        return info;
    }

    public bool HasExited(int pid) => _exited.ContainsKey(pid);

    public bool WasReplaced(int pid, DateTimeOffset seenAt)
        => GetProcess(pid) is { } current && current.StartTime > seenAt;

    public bool IsGone(int pid, DateTimeOffset seenAt) => HasExited(pid) || WasReplaced(pid, seenAt);

    public List<int> GetLineage(int pid, Func<int, int> liveParent, int maxDepth = 12)
    {
        var result = new List<int>();
        var seen = new HashSet<int> { pid };
        int current = pid;
        while (result.Count < maxDepth)
        {
            var child = GetProcess(current);
            int parent = child?.ParentPid ?? 0;
            if (parent <= 0) parent = liveParent(current);
            if (parent <= 4 || !seen.Add(parent)) break;
            if (child != null && GetProcess(parent) is { } known && known.StartTime > child.StartTime) break;
            result.Add(parent);
            current = parent;
        }
        return result;
    }

    private readonly ConcurrentDictionary<int, Dictionary<string, (DateTimeOffset Changed, bool Stage)>> _clean = new();

    public bool IsKnownClean(int pid, string path, DateTimeOffset changed, bool stage)
    {
        if (!_clean.TryGetValue(pid, out var files)) return false;
        lock (files) return files.TryGetValue(path, out var seen) && seen.Changed == changed && seen.Stage == stage;
    }

    public void MarkClean(int pid, string path, DateTimeOffset changed, bool stage)
    {
        if (!_procs.ContainsKey(pid)) return;
        var files = _clean.GetOrAdd(pid, _ => new(StringComparer.OrdinalIgnoreCase));
        lock (files)
        {
            if (files.Count > 2 * MaxChangesPerProcess) files.Clear();
            files[path] = (changed, stage);
        }
    }

    public IReadOnlyList<ProcessChange> GetChanges(int pid)
    {
        if (!_changes.TryGetValue(pid, out var list)) return [];
        lock (list) return list.ToArray();
    }

    public bool HasAutostartChanges(int pid)
    {
        if (!_changes.TryGetValue(pid, out var list)) return false;
        lock (list) return list.Any(c => c.IsAutostart);
    }

    public IEnumerable<ProcessInfo> AllProcesses => _procs.Values;

    public IReadOnlyList<int> FindProcessesTouchingFile(string path)
    {
        if (string.IsNullOrEmpty(path)) return [];
        var hits = new List<(int pid, DateTimeOffset ts)>();
        foreach (var kv in _changes)
        {
            ProcessChange[] snap;
            lock (kv.Value) snap = kv.Value.ToArray();
            DateTimeOffset best = default; bool found = false;
            foreach (var ch in snap)
            {
                if ((ch.Kind is ChangeKind.FileCreate or ChangeKind.FileModify)
                    && string.Equals(ch.Location, path, StringComparison.OrdinalIgnoreCase))
                { if (!found || ch.Timestamp > best) best = ch.Timestamp; found = true; }
            }
            if (found) hits.Add((kv.Key, best));
        }
        return hits.OrderByDescending(h => h.ts).Select(h => h.pid).ToList();
    }

    public int RansomwareScore(int pid, int windowMs)
        => _ransom.TryGetValue(pid, out var t) ? t.CountWithin(windowMs) : 0;

    public IEnumerable<ProcessInfo> GetChildren(int pid)
    {
        var since = GetProcess(pid)?.StartTime ?? DateTimeOffset.MinValue;
        return _procs.Values.Where(p => p.ParentPid == pid && p.Pid != pid && p.StartTime >= since);
    }

    public IReadOnlyList<int> GetProcessTree(int pid)
    {
        var result = new HashSet<int>();
        CollectTree(pid, result);
        return result.ToArray();
    }

    private void CollectTree(int pid, HashSet<int> visited)
    {
        foreach (var child in GetChildren(pid))
            if (visited.Add(child.Pid))
                CollectTree(child.Pid, visited);
    }

    public bool IsAncestor(int ancestorPid, int childPid)
    {
        var seen = new HashSet<int>();
        int current = childPid;
        while (_procs.TryGetValue(current, out var info))
        {
            if (info.ParentPid == ancestorPid) return true;
            if (!seen.Add(info.ParentPid)) break;
            current = info.ParentPid;
        }
        return false;
    }

    private sealed class RansomTrack
    {
        private const int MaxOwnPaths = 8000;

        private readonly object _lock = new();
        private readonly Queue<(long ms, string path)> _q = new();

        private readonly HashSet<string> _own = new(StringComparer.OrdinalIgnoreCase);
        private readonly Queue<string> _ownOrder = new();

        public void NoteCreated(string path)
        {
            lock (_lock)
            {
                if (_own.Add(path)) _ownOrder.Enqueue(path);
                while (_ownOrder.Count > MaxOwnPaths) _own.Remove(_ownOrder.Dequeue());
            }
        }

        public void Add(string path)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            lock (_lock)
            {
                if (_own.Contains(path)) return;
                _q.Enqueue((now, path));

                while (_q.Count > 500) _q.Dequeue();
            }
        }

        public int CountWithin(int windowMs)
        {
            long cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - windowMs;
            lock (_lock)
            {
                return _q.Where(e => e.ms >= cutoff)
                         .Select(e => e.path)
                         .Distinct(StringComparer.OrdinalIgnoreCase)
                         .Count();
            }
        }
    }
}
