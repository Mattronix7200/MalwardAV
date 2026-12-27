using System.Text.Json;
using System.Text.RegularExpressions;

namespace Malward.ResidentShield;

internal static class LogEnglish
{
    private static readonly (Regex Pattern, string Replacement)[] Rules =
    {
        (R(@"(\d+) dokumentów zaszyfrowanych \(entropia ≥ ([\d.,]+), maks\. ([\d.,]+)\)"), "$1 documents encrypted (entropy ≥ $2, max $3)"),
        (R(@"(\d+) plików dostało rozszerzenie ransomware '([^']*)'"), "$1 files received the ransomware extension '$2'"),
        (R(@"\(możliwe wykonanie/wstrzyknięcie kodu\)"), "(possible code execution/injection)"),
        (R(@"uruchamia (\S+) bez polecenia \(podstawienie kodu do procesu systemowego\)"), "starts $1 without a command (code injected into a system process)"),
        (R(@"\(przez ([^)]+)\)"), "(via $1)"),
        (R(@"Podejrzana linia poleceń: "), "Suspicious command line: "),
        (R(@"Niepodpisana biblioteka (.+?) załadowana do zaufanego procesu "), "Unsigned library $1 loaded into the trusted process "),
        (R(@"Niepodpisana biblioteka "), "Unsigned library "),
        (R(@"podszycie się pod jego reputację"), "borrowing its reputation"),
        (R(@"Program odczytuje zapisane hasła i dane przeglądarki \((\d+)\): "), "The program reads saved passwords and browser data ($1): "),
        (R(@"Program odczytuje klawisze naciskane w innych programach i łączy się z serwerem "), "The program reads keys pressed in other programs and connects to "),
        (R(@"Program odczytuje klawisze naciskane w innych programach"), "The program reads keys pressed in other programs"),
        (R(@"Proaktywna ocena zachowania: wynik (\d+) \(próg (\d+)\); sygnały: "), "Proactive behaviour score $1 (threshold $2); signals: "),
        (R(@"Bombardowanie procesami"), "Process bombing"),
        (R(@"Dodano (\d+) wpis\(ów\) autostartu: "), "Added $1 autostart entr(ies): "),
        (R(@"Masowa modyfikacja plików: (\d+) plików w (\d+) ms"), "Mass file modification: $1 files in $2 ms"),
        (R(@"Modyfikacja klucza bezpieczeństwa: "), "Security key modified: "),
        (R(@"Proces ""([^""]+)"" uruchomiony spoza System32: "), "Process \"$1\" started outside System32: "),
        (R(@"Proces kopiuje własny plik wykonywalny \((\d+)×\), np\. (.+?) — cecha robaka/replikatora"), "Process copies its own executable ($1×), e.g. $2 — worm/replicator trait"),
        (R(@"Proces spawnuje (\d+) kopii samego siebie"), "Process spawns $1 copies of itself"),
        (R(@"Proces utworzył (\d+) nowych plików wykonywalnych"), "Process created $1 new executables"),
        (R(@"Proces z niezaufanej lokalizacji tworzy (\d+) procesów potomnych"), "Process from an untrusted location creates $1 child processes"),
        (R(@"Proces zapisuje kod do (\d+) cudzych plików wykonywalnych \(infekcja PE\): "), "Process writes code into $1 foreign executables (PE infection): "),
        (R(@"Proces zmodyfikował cudzy plik wykonywalny: "), "Process modified a foreign executable: "),
        (R(@"Próba zakończenia powłoki systemu: "), "Attempt to terminate the system shell: "),
        (R(@"Próba zakończenia procesu ochronnego: "), "Attempt to terminate a protection process: "),
        (R(@"Sabotaż kopii zapasowych / odzyskiwania: "), "Backup/recovery sabotage: "),
        (R(@"Seria poleceń rozpoznawczych \((\d+)\): "), "Series of reconnaissance commands ($1): "),
        (R(@"Utworzono notkę szantażową: "), "Ransom note created: "),
        (R(@"Utworzono usługę systemową: "), "System service created: "),
        (R(@"Zapis do chronionego katalogu: "), "Write to a protected folder: "),
        (R(@"Zmiana kont użytkowników: "), "User account change: "),
        (R(@"Proces utworzony przez wykryte wcześniej zagrożenie"), "Process created by a previously detected threat"),
        (R(@"Zapis wprost na dysk, z pominięciem systemu plików: "), "Direct write to the disk, bypassing the file system: "),
        (R(@"Program zatrzymany wcześniej jako zagrożenie uruchomił się ponownie"), "A program stopped earlier as a threat has started again"),
        (R(@"program z lokalizacji powiązanej z wykrytym zagrożeniem"), "a program from a location tied to that threat"),
        (R(@"potomek zagrożenia"), "a descendant of the threat"),
        (R(@"Usunięto wpis: "), "Removed entry: "),
        (R(@"\(było: ([^)]*)\)"), "(was: $1)"),
        (R(@"\(wpis usunięty\)"), "(entry deleted)"),
        (R(@"Plik o nazwie systemowej \(([^)]+)\) uruchamiany spoza katalogu systemowego: "), "File with a system name ($1) running outside the system folder: "),
        (R(@"Reguła Sigma: (.+?) \(autor: "), "Sigma rule: $1 (author: "),
        (R(@"Obcy kod w pamięci procesu "), "Foreign code in the memory of "),
        (R(@"Ukryty szkodliwy kod w pamięci procesu "), "Hidden malicious code in the memory of "),
        (R(@" — podszycie pod komponent Windows"), " — impersonating a Windows component"),
        (R(@"Proces (.*?) \(PID (.*?)\) trzyma uchwyt do lsass\.exe z prawem odczytu pamięci \(0x(.*?)\) — typowe dla wykradania poświadczeń\. Program: "), "Process $1 (PID $2) holds a handle to lsass.exe with memory read access (0x$3) — typical of credential theft. Program: "),
        (R(@"program bez zaufanego podpisu w katalogu tymczasowym systemu"), "program without a trusted signature in the system's temporary folder"),
        (R(@"skrót innego programu uruchamia teraz interpreter poleceń: "), "another program's shortcut now starts a command interpreter: "),
        (R(@"brak zaufanego podpisu, program w katalogu użytkownika: "), "no trusted signature, program in a user folder: "),
        (R(@"folder powłoki przekierowany poza profil użytkownika: "), "shell folder redirected outside the user profile: "),
        (R(@"do ścieżki wyszukiwania dopisano katalog tymczasowy: "), "a temporary folder was added to the search path: "),
        (R(@"folder powłoki przekierowany w miejsce tymczasowe: "), "shell folder redirected to a temporary location: "),
        (R(@"nie odnaleziono programu wskazanego przez wpis"), "the program named by the entry was not found"),
        (R(@"przesłania systemowy (.*?) przez "), "replaces the system $1 with "),
        (R(@"program w katalogu użytkownika: "), "program in a user folder: "),
        (R(@"zadanie w starym formacie"), "task in the old format"),
        (R(@"brak zaufanego podpisu: "), "no trusted signature: "),
        (R(@"Nowa subskrypcja WMI — "), "New WMI subscription — "),
        (R(@"Nowy wpis: "), "New entry: "),
        (R(@"Zmieniono: "), "Changed: "),
        (R(@"dodano: "), "added: "),
    };

    private static readonly Regex Bracketed = R(@"\[([^\[\]]{3,120})\]");
    private static readonly Regex PipeTail = R(@" \| ([^|]{3,120})$");

    private static Dictionary<string, string>? _dict;
    private static long _dictLoadedTicks;

    private static Regex R(string pattern) => new(pattern, RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static string Apply(string msg)
    {
        if (string.IsNullOrEmpty(msg) || !LooksPolish(msg)) return msg;
        try
        {
            var dict = Dictionary();
            if (dict != null)
            {
                msg = Bracketed.Replace(msg, m =>
                    dict.TryGetValue(m.Groups[1].Value, out var en) ? "[" + en + "]" : m.Value);
                msg = PipeTail.Replace(msg, m =>
                    dict.TryGetValue(m.Groups[1].Value.Trim(), out var en) ? " | " + en : m.Value);
            }

            foreach (var (pattern, replacement) in Rules)
                msg = pattern.Replace(msg, replacement);
        }
        catch { }
        return msg;
    }

    private static bool LooksPolish(string s)
    {
        foreach (var c in s)
            if ("ąćęłńóśźżĄĆĘŁŃÓŚŹŻ".IndexOf(c) >= 0) return true;
        return s.Contains("plików", StringComparison.Ordinal)
            || s.Contains("Proces ", StringComparison.Ordinal)
            || s.Contains("przez ", StringComparison.Ordinal);
    }

    private static Dictionary<string, string>? Dictionary()
    {
        long now = Environment.TickCount64;
        if (_dict != null && now - Interlocked.Read(ref _dictLoadedTicks) < 600_000) return _dict;
        try
        {
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Malward", "data", "i18n-en.json");
            if (File.Exists(path))
                _dict = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllBytes(path));
        }
        catch { }
        Interlocked.Exchange(ref _dictLoadedTicks, now);
        return _dict;
    }
}
