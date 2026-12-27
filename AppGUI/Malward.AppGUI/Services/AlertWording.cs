using System.IO;
using System.Text.RegularExpressions;

namespace Malward.AppGUI.Services;

public sealed record AlertWording(string Title, string Text, bool AboutProgram)
{
    private static AlertWording Program(string title, string text) => new(title, text, true);
    private static AlertWording Change(string title, string text) => new(title, text, false);

    private static readonly AlertWording
        Startup = Change("Nowy program w autostarcie", "Będzie się uruchamiał przy każdym włączeniu komputera."),
        Schedule = Change("Nowe zadanie uruchamiane automatycznie", "Program ustawił, że będzie włączał się sam, o wybranej porze."),
        SystemFile = Change("Nowy plik w folderze Windows", "Nieznany program zapisał plik w folderze, którego używa tylko system."),
        Internet = Change("Zmiana ustawień internetu", "Strony mogą otwierać się przez obcy serwer. Tak działają programy, które wykradają hasła do banku."),
        Shortcut = Change("Podmieniony skrót", "Skrót na pulpicie lub pasku zadań uruchamia teraz inny program."),
        Infector = Program("Program zmienia inne programy", "W ten sposób rozprzestrzeniają się wirusy."),
        Copies = Program("Program tworzy swoje kopie", "Zachowuje się tak, jakby chciał się rozprzestrzenić."),
        StrangeFile = Change("Podejrzany plik na dysku", "Nieznany program zapisał plik, który można uruchomić."),
        HiddenCommands = Program("Ukryte polecenia w tle", "Program uruchomił polecenia systemowe bez Twojej wiedzy."),
        Office = Change("Zmiana w dodatkach Office", "Dodatek będzie działał przy każdym otwarciu Worda lub Excela."),
        BadSource = Change("Plik z niebezpiecznego adresu", "Plik pochodzi z serwera znanego z rozsyłania wirusów."),
        SignIn = Change("Zmiana w ekranie logowania", "Ktoś mógłby wejść na Twoje konto bez hasła."),
        Accounts = Change("Zmiana kont na tym komputerze", "Program dodaje konto albo nadaje mu większe uprawnienia."),
        ForeignCode = Change("Obcy kod w innym programie", "Razem z zaufanym programem uruchomi się coś, czego nie znamy."),
        Service = Change("Zmiana usług Windows", "Nowa lub zmieniona usługa działa w tle z pełnymi uprawnieniami."),
        Protection = Change("Próba wyłączenia ochrony", "Program osłabia zabezpieczenia tego komputera."),
        Locked = Change("Zablokowane narzędzia Windows", "Program wyłącza Menedżera zadań, żeby nie dało się go zatrzymać."),
        Recovery = Change("Usuwanie kopii zapasowych Windows", "Od tego zaczyna się większość ataków, które szyfrują pliki."),
        Traces = Program("Zacieranie śladów", "Program usuwa zapisy o tym, co robił."),
        Remote = Change("Zdalny dostęp do komputera", "Ktoś mógłby połączyć się z Twoim komputerem przez internet."),
        Download = Program("Ukryte pobieranie pliku", "Program pobiera coś z internetu bez pytania o zgodę."),
        Passwords = Program("Próba odczytania haseł", "Program sięga do zapisanych haseł, ciasteczek lub innych danych logowania."),
        Keyboard = Program("Podglądanie klawiatury", "Program odczytuje to, co piszesz, i łączy się z internetem."),
        Disguise = Program("Program udaje część Windows", "Nazywa się jak plik systemowy, ale działa z innego folderu."),
        Closing = Program("Zamykanie ważnych programów", "Program wyłącza elementy, których Windows potrzebuje do działania."),
        Crowd = Program("Zbyt wiele programów naraz", "Program uruchamia kolejne procesy i może zablokować komputer."),
        Miner = Program("Koparka kryptowalut", "Program używa Twojego komputera do zarabiania dla kogoś innego."),
        Ransom = Program("Szyfrowanie Twoich plików", "Program zmienia lub blokuje Twoje dokumenty."),
        Memory = Program("Ukryty kod w pamięci", "Program chowa się wewnątrz innego, żeby nie było go widać."),
        Return = Program("Zagrożenie próbuje wrócić", "Ten program jest powiązany z zagrożeniem, które zostało już zatrzymane."),
        Suspicious = Program("Podejrzany program", "Kilka jego działań naraz wygląda jak atak."),
        Other = Change("Zmiana w ustawieniach Windows", "Program zmienił ważne ustawienie systemu.");

    private static readonly Dictionary<string, AlertWording> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["file.startup"] = Startup, ["file.startup_ext"] = Startup, ["reg.run"] = Startup, ["reg.active_setup"] = Startup,
        ["reg.shell_folders"] = Startup, ["reg.gpo_scripts"] = Startup, ["file.gpo_scripts"] = Startup,
        ["file.autorun_usb"] = Startup, ["reg.wmi_subscription"] = Startup,
        ["file.tasks"] = Schedule, ["act.task_create"] = Schedule, ["Persistence"] = Schedule,
        ["file.system"] = SystemFile, ["file.sys_subdirs"] = SystemFile, ["file.systemp"] = SystemFile,
        ["file.hosts"] = Internet, ["reg.dns"] = Internet, ["reg.proxy"] = Internet,
        ["file.shortcuts"] = Shortcut,
        ["file.infector"] = Infector, ["FileInfector"] = Infector,
        ["file.self_replicate"] = Copies, ["proc.self_copy"] = Copies, ["Replicator"] = Copies, ["SelfReplication"] = Copies,
        ["file.suspicious_create"] = StrangeFile, ["file.ads"] = StrangeFile, ["SuspiciousWrite"] = StrangeFile, ["MassPeCreation"] = StrangeFile,
        ["file.psprofile"] = HiddenCommands, ["reg.script_host"] = HiddenCommands, ["act.ps_hidden"] = HiddenCommands,
        ["act.remote_script"] = HiddenCommands, ["act.wmic"] = HiddenCommands, ["act.chain"] = HiddenCommands, ["act.recon"] = HiddenCommands,
        ["LolBinAbuse"] = HiddenCommands, ["LolBinHiddenScript"] = HiddenCommands, ["LolBinRemoteScript"] = HiddenCommands,
        ["LolBinWmic"] = HiddenCommands, ["SuspiciousChain"] = HiddenCommands, ["ReconBurst"] = HiddenCommands,
        ["file.office"] = Office,
        ["file.badip_source"] = BadSource,
        ["file.accessibility"] = SignIn, ["reg.winlogon"] = SignIn,
        ["reg.accounts"] = Accounts, ["act.account_change"] = Accounts, ["AccountChange"] = Accounts,
        ["reg.ifeo"] = ForeignCode, ["reg.file_assoc"] = ForeignCode, ["reg.com_hijack"] = ForeignCode, ["reg.appinit"] = ForeignCode,
        ["reg.dll_loadpoints"] = ForeignCode, ["reg.shell_ext"] = ForeignCode, ["reg.session_manager"] = ForeignCode,
        ["reg.aedebug"] = ForeignCode, ["reg.environment"] = ForeignCode, ["proc.unsigned_dll"] = ForeignCode, ["UnsignedModuleLoad"] = ForeignCode,
        ["reg.services"] = Service, ["reg.service_config"] = Service, ["reg.safeboot"] = Service, ["act.service_delete"] = Service,
        ["SecurityServiceDisable"] = Service,
        ["reg.defender_policy"] = Protection, ["reg.firewall_policy"] = Protection, ["reg.uac"] = Protection,
        ["reg.driver_blocklist"] = Protection, ["act.defender_off"] = Protection, ["act.defender_excl"] = Protection,
        ["act.firewall_off"] = Protection, ["proc.critical"] = Protection, ["DefenseImpairment"] = Protection,
        ["DefenderDisable"] = Protection, ["DefenderExclusion"] = Protection, ["DefenderRegTamper"] = Protection, ["FirewallDisable"] = Protection,
        ["reg.policy_lock"] = Locked,
        ["reg.system_restore"] = Recovery, ["act.shadow_delete"] = Recovery, ["act.boot_tamper"] = Recovery,
        ["ShadowCopyDeletion"] = Recovery, ["BootConfigTamper"] = Recovery,
        ["act.log_tamper"] = Traces, ["act.free_space_wipe"] = Traces, ["LogTampering"] = Traces, ["FreeSpaceWipe"] = Traces,
        ["UsnJournalDeletion"] = Traces,
        ["reg.rdp"] = Remote, ["act.anon_c2"] = Remote, ["AnonymisedC2"] = Remote,
        ["act.script_download"] = Download, ["LolBinDownload"] = Download,
        ["act.cred_dump"] = Passwords, ["proc.lsass_access"] = Passwords, ["reg.lsa_providers"] = Passwords,
        ["act.data_theft"] = Passwords, ["act.secret_access"] = Passwords, ["DataTheft"] = Passwords, ["SecretAccess"] = Passwords,
        ["act.keylogger"] = Keyboard, ["Keylogger"] = Keyboard,
        ["proc.spoof"] = Disguise, ["ProcessSpoofing"] = Disguise,
        ["act.proc_kill"] = Closing, ["proc.explorer"] = Closing, ["CriticalProcessKill"] = Closing, ["ExplorerTamper"] = Closing,
        ["proc.child_spawn"] = Crowd, ["ExcessiveChildSpawning"] = Crowd, ["ProcessBomb"] = Crowd,
        ["act.miner"] = Miner, ["CryptoMiner"] = Miner,
        ["Ransomware"] = Ransom, ["RansomNote"] = Ransom, ["EncryptionEntropy"] = Ransom, ["RansomExtension"] = Ransom, ["RawDiskWrite"] = Ransom,
        ["ProcessInjection"] = Memory, ["MemoryPayload"] = Memory,
        ["ThreatSpawn"] = Return, ["ThreatRestart"] = Return, ["OnHostBuild"] = Return,
        ["Malicious"] = Suspicious, ["RuleMatch"] = Suspicious,
    };

    private const string BehaviourPrefix = "Behaviour.";

    public static AlertWording ForRule(string rule, string name)
    {
        if (Known.TryGetValue(rule, out var byRule)) return byRule;
        if (name.StartsWith(BehaviourPrefix, StringComparison.OrdinalIgnoreCase)) name = name[BehaviourPrefix.Length..];
        if (Known.TryGetValue(name, out var byName)) return byName;
        return rule.StartsWith("reg.", StringComparison.OrdinalIgnoreCase) || rule.StartsWith("file.", StringComparison.OrdinalIgnoreCase)
            ? Other : Suspicious;
    }

    public static AlertWording ForDetection(string detection)
    {
        var category = Regex.Match(detection, @"Behaviour\.(\w+)", RegexOptions.IgnoreCase);
        return category.Success && Known.TryGetValue(category.Groups[1].Value, out var wording) ? wording : Suspicious;
    }

    private const string TaskFolder = @"\System32\Tasks\";

    public static (string Kind, string Name, string Folder) Subject(string where, string detail)
    {
        string path = where;
        if (path.Contains(TaskFolder, StringComparison.OrdinalIgnoreCase)) return ("Zadanie", Path.GetFileName(path), "");
        if (!IsFile(path) && Regex.Match(detail, @"= ""?([A-Za-z]:\\[^""|<>]+?\.[A-Za-z0-9]{2,4})(?=[""\s(]|$)") is { Success: true } target)
            path = target.Groups[1].Value;
        if (IsFile(path)) return ("Plik", Path.GetFileName(path.TrimEnd('\\')), Path.GetDirectoryName(path) ?? "");
        int value = path.LastIndexOf('|');
        string setting = value >= 0 ? path[(value + 1)..] : Path.GetFileName(path);
        return ("Ustawienie", setting.ToLowerInvariant() switch
        {
            "disabletaskmgr" => Loc.T("Menedżer zadań"),
            "disableregistrytools" => Loc.T("Edytor rejestru"),
            "disablecmd" => Loc.T("Wiersz polecenia"),
            _ => setting,
        }, "");
    }

    private static bool IsFile(string path) => path.Length > 3 && path[1] == ':' && path[2] == '\\';

    public static string Shorten(string path, int limit)
    {
        if (path.Length <= limit) return path;
        int tail = limit * 2 / 3;
        return path[..(limit - tail - 1)] + "…" + path[^tail..];
    }
}
