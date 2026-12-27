using System.Text.Json.Nodes;

namespace Malward.ResidentShield;

public interface IBehaviorReaction
{
    bool Hold(ProcessInfo process);
    List<int> HoldFamily(ProcessInfo process);
    void Release(int pid);
    Task<bool> AskToBlockAsync(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject,
                               TimeSpan answerTime, CancellationToken ct);
    bool StopCommand(BehaviorAlert alert, ProcessInfo process, ProcessInfo program, string subject);
    Task<bool> HandleBehaviorAsync(BehaviorAlert alert, ProcessInfo proc, BehaviorAction action, CancellationToken ct = default);
}

public delegate void BehaviorReport(string ruleId, string ruleName, string process, string subject,
                                    string description, string action, JsonObject? fix);
