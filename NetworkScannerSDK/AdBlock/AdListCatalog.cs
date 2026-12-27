namespace Malward.NetworkScanner.AdBlock;

public sealed record AdListEntry(string Category, string Name, string Url,
                                 bool DefaultOn = false, bool DnsOnly = false, int AddedIn = 0);

public static class AdListCatalog
{
    public const int Revision = 2;

    public static readonly AdListEntry[] All =
    {
        new AdListEntry("Reklamy", "AdAway Hosts", "https://adaway.org/hosts.txt", DefaultOn: true, DnsOnly: true),
        new AdListEntry("Reklamy", "adblock.mahakala", "https://adblock.mahakala.is", DnsOnly: true),
        new AdListEntry("Reklamy", "AdGuard Base filter", "https://filters.adtidy.org/windows/filters/2.txt", DefaultOn: true),
        new AdListEntry("Reklamy", "AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "AdGuard Experimental", "https://filters.adtidy.org/windows/filters/5.txt"),
        new AdListEntry("Reklamy", "Admiral (Firebog)", "https://v.firebog.net/hosts/Admiral.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "allhosts", "https://smokingwheels.github.io/Pi-hole/allhosts", DnsOnly: true),
        new AdListEntry("Reklamy", "AnudeepND adservers (hmirror)", "https://raw.githubusercontent.com/hectorm/hmirror/master/data/anudeepnd-adservers/list.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "BBcan177 MS-2", "https://gist.githubusercontent.com/BBcan177/4a8bf37c131be4803cb2/raw/343ff780e15205b4dd0de37c86af34cfb26b2fbe/MS-2", DnsOnly: true),
        new AdListEntry("Reklamy", "BBcan177 MS-4", "https://gist.githubusercontent.com/BBcan177/b6df57cef74e28d90acf1eec93d62d3b/raw/f0996cf5248657ada2adb396f3636be8716b99eb/MS-4", DnsOnly: true),
        new AdListEntry("Reklamy", "Dawsey21 main blacklist", "https://raw.githubusercontent.com/Dawsey21/Lists/master/main-blacklist.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "EasyList", "https://easylist.to/easylist/easylist.txt"),
        new AdListEntry("Reklamy", "GoodbyeAds — Spotify", "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-Spotify-AdBlock.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "GoodbyeAds — YouTube", "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-YouTube-AdBlock.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "hostsfile.org", "https://hostsfile.org/Downloads/hosts.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "hostsVN", "https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts", DnsOnly: true),
        new AdListEntry("Reklamy", "Kowabit (Firebog)", "https://v.firebog.net/hosts/Kowabit.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "MajkiIT — AdGuard mobile", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/adguard_mobile_host.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "MajkiIT — EasyList hosts", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/easylist_host.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "MajkiIT — hostfile", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/hostfile.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "MajkiIT — KAD hosts", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/kad_host.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "MVPS hosts", "https://winhelp2002.mvps.org/hosts.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "Peter Lowe (yoyo.org)", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext", DnsOnly: true),
        new AdListEntry("Reklamy", "ppfeufer AdGuard blocklist", "https://raw.githubusercontent.com/ppfeufer/adguard-filter-list/refs/heads/master/blocklist"),
        new AdListEntry("Reklamy", "Prebake — obtrusive", "https://raw.githubusercontent.com/liamja/Prebake/master/obtrusive.txt"),
        new AdListEntry("Reklamy", "Prigent-Ads (Firebog)", "https://v.firebog.net/hosts/Prigent-Ads.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "someonewhocares", "https://someonewhocares.org/hosts/hosts", DnsOnly: true),
        new AdListEntry("Reklamy", "Spotify Ads", "https://raw.githubusercontent.com/w13d/adblockListABP-PiHole/master/Spotify.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "StevenBlack (hmirror)", "https://raw.githubusercontent.com/hectorm/hmirror/master/data/stevenblack/list.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "StevenBlack — 2o7Net", "https://raw.githubusercontent.com/StevenBlack/hosts/master/data/add.2o7Net/hosts", DnsOnly: true),
        new AdListEntry("Reklamy", "StevenBlack — UncheckyAds", "https://raw.githubusercontent.com/StevenBlack/hosts/master/data/UncheckyAds/hosts", DnsOnly: true),
        new AdListEntry("Reklamy", "tiuxo — ads", "https://raw.githubusercontent.com/tiuxo/hosts/refs/heads/master/ads", DnsOnly: true),
        new AdListEntry("Reklamy", "uBlock filters — Ads", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/filters.min.txt", DefaultOn: true),
        new AdListEntry("Reklamy", "Brave — First Party", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty.txt", DefaultOn: true, AddedIn: 1),
        new AdListEntry("Reklamy", "Brave — First Party (regionalne)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty-regional.txt", AddedIn: 1),
        new AdListEntry("Reklamy", "w3kbl (Firebog)", "https://v.firebog.net/hosts/static/w3kbl.txt", DnsOnly: true),
        new AdListEntry("Reklamy", "YouTube Ad blocklist (kboghdady)", "https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/master/black.list"),
        new AdListEntry("Reklamy", "YouTube — domeny reklamowe (kboghdady)", "https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/refs/heads/master/youtubelist.txt", DefaultOn: true, DnsOnly: true),

        new AdListEntry("Prywatność i śledzenie", "AdGuard CNAME Trackers", "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "AdGuard Mobile Spyware", "https://raw.githubusercontent.com/r-a-y/mobile-hosts/master/AdguardMobileSpyware.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "AdGuard Tracking Protection", "https://filters.adtidy.org/windows/filters/3.txt", DefaultOn: true),
        new AdListEntry("Prywatność i śledzenie", "AdGuard URL Tracking", "https://filters.adtidy.org/windows/filters/17.txt"),
        new AdListEntry("Prywatność i śledzenie", "blocklistproject — tracking", "https://raw.githubusercontent.com/blocklistproject/Lists/master/tracking.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Disconnect — malvertising", "https://s3.amazonaws.com/lists.disconnect.me/simple_malvertising.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Disconnect — reklamy", "https://s3.amazonaws.com/lists.disconnect.me/simple_ad.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Disconnect — tracking", "https://s3.amazonaws.com/lists.disconnect.me/simple_tracking.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "EasyPrivacy", "https://easylist.to/easylist/easyprivacy.txt"),
        new AdListEntry("Prywatność i śledzenie", "FadeMind — Risk", "https://raw.githubusercontent.com/hectorm/hmirror/master/data/fademind-add.risk/list.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "FadeMind — Spam", "https://raw.githubusercontent.com/hectorm/hmirror/master/data/fademind-add.spam/list.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "JoeWein — spam domains", "https://www.joewein.net/dl/bl/dom-bl-base.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Legitimate URL Shortener", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LegitimateURLShortener.txt"),
        new AdListEntry("Prywatność i śledzenie", "NoTrack Blocklist", "https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/notrack-blocklist.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "NoTracking", "https://raw.githubusercontent.com/notracking/hosts-blocklists/master/adblock/adblock.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Referrer Spam Blacklist", "https://raw.githubusercontent.com/matomo-org/referrer-spam-blacklist/master/spammers.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "Spam404 (kopia hmirror)", "https://raw.githubusercontent.com/hectorm/hmirror/master/data/spam404.com/list.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "StopForumSpam — toxic domains", "https://www.stopforumspam.com/downloads/toxic_domains_whole.txt", DnsOnly: true),
        new AdListEntry("Prywatność i śledzenie", "uBlock filters — Privacy", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/privacy.txt", DefaultOn: true),

        new AdListEntry("Uciążliwości", "AdGuard Annoyances", "https://filters.adtidy.org/windows/filters/14.txt", DefaultOn: true),
        new AdListEntry("Uciążliwości", "AdGuard Cookie Notices filter", "https://filters.adtidy.org/windows/filters/18.txt"),
        new AdListEntry("Uciążliwości", "AdGuard Mobile App Banners filter", "https://filters.adtidy.org/windows/filters/20.txt"),
        new AdListEntry("Uciążliwości", "AdGuard Other Annoyances filter", "https://filters.adtidy.org/windows/filters/21.txt"),
        new AdListEntry("Uciążliwości", "AdGuard Popups filter", "https://filters.adtidy.org/windows/filters/19.txt"),
        new AdListEntry("Uciążliwości", "AdGuard Social Media", "https://filters.adtidy.org/windows/filters/4.txt"),
        new AdListEntry("Uciążliwości", "AdGuard Widgets", "https://filters.adtidy.org/windows/filters/22.txt"),
        new AdListEntry("Uciążliwości", "ADfilt — Anti-Annoyances", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/AnnoyancesList"),
        new AdListEntry("Uciążliwości", "EasyList Cookie (Fanboy)", "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt"),
        new AdListEntry("Uciążliwości", "Fanboy Anti-Facebook", "https://fanboy.co.nz/fanboy-antifacebook.txt"),
        new AdListEntry("Uciążliwości", "Fanboy's Annoyances", "https://secure.fanboy.co.nz/fanboy-annoyance.txt"),
        new AdListEntry("Uciążliwości", "Fanboy's Social Blocking List", "https://secure.fanboy.co.nz/fanboy-social.txt"),
        new AdListEntry("Uciążliwości", "Fanboy's Notifications", "https://fanboy.co.nz/fanboy-notifications.txt"),
        new AdListEntry("Uciążliwości", "HaGeZi Popup Ads", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt", DnsOnly: true),
        new AdListEntry("Uciążliwości", "I don't care about cookies", "https://www.i-dont-care-about-cookies.eu/abp/"),
        new AdListEntry("Uciążliwości", "NoCoin (anti-cryptomining)", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt", DnsOnly: true),
        new AdListEntry("Uciążliwości", "Social (Sinfonietta)", "https://raw.githubusercontent.com/Sinfonietta/hostfiles/master/social-hosts", DnsOnly: true),
        new AdListEntry("Uciążliwości", "uBlock filters — Annoyances", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/annoyances.min.txt"),
        new AdListEntry("Uciążliwości", "uBlock filters — Annoyances cookies", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/annoyances-cookies.txt"),
        new AdListEntry("Uciążliwości", "Brave — Cookie notices", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-specific.txt", AddedIn: 1),
        new AdListEntry("Uciążliwości", "Brave — Social", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-social.txt", AddedIn: 1),
        new AdListEntry("Uciążliwości", "uBlock filters — Resource abuse", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/resource-abuse.txt"),
        new AdListEntry("Uciążliwości", "Web Annoyances Ultralist", "https://raw.githubusercontent.com/yourduskquibbles/webannoyances/master/ultralist.txt"),

        new AdListEntry("Poprawki i wyjątki", "Adblock Warning Removal", "https://easylist-downloads.adblockplus.org/antiadblockfilters.txt"),
        new AdListEntry("Poprawki i wyjątki", "AdGuard — reklamy w wyszukiwarkach (wyjątki)", "https://filters.adtidy.org/windows/filters/10.txt"),
        new AdListEntry("Poprawki i wyjątki", "Anti-paywall (liamengland1)", "https://raw.githubusercontent.com/liamengland1/miscfilters/master/antipaywall.txt"),
        new AdListEntry("Poprawki i wyjątki", "Bypass Paywalls Clean — filtry", "https://gitflic.ru/project/magnolia1234/bypass-paywalls-clean-filters/blob/raw?file=bpc-paywall-filter.txt"),
        new AdListEntry("Poprawki i wyjątki", "HaGeZi — wyjątki dla linków polecających", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-referral.txt", DnsOnly: true),
        new AdListEntry("Poprawki i wyjątki", "uBlock filters — Badware", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/badware.txt", DefaultOn: true),
        new AdListEntry("Poprawki i wyjątki", "uBlock filters — Quick fixes", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/quick-fixes.txt", DefaultOn: true),
        new AdListEntry("Poprawki i wyjątki", "uBlock filters — Unbreak", "https://raw.githubusercontent.com/uBlockOrigin/uAssetsCDN/main/filters/unbreak.txt", DefaultOn: true),
        new AdListEntry("Poprawki i wyjątki", "Brave — Unbreak", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt", DefaultOn: true, AddedIn: 1),

        new AdListEntry("Agregaty", "1Hosts Lite", "https://o0.pages.dev/Lite/adblock.txt", DnsOnly: true),
        new AdListEntry("Agregaty", "HaGeZi Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt", DnsOnly: true),
        new AdListEntry("Agregaty", "HaGeZi Multi Normal", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt", DnsOnly: true),
        new AdListEntry("Agregaty", "HaGeZi Multi PRO", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", DefaultOn: true, DnsOnly: true),
        new AdListEntry("Agregaty", "Lightswitch05 Ads&Tracking", "https://raw.githubusercontent.com/lightswitch05/hosts/master/docs/lists/ads-and-tracking-extended.txt", DnsOnly: true),
        new AdListEntry("Agregaty", "OISD Big", "https://big.oisd.nl/", DnsOnly: true),
        new AdListEntry("Agregaty", "OISD Small", "https://small.oisd.nl/", DnsOnly: true),

        new AdListEntry("Regionalne — Polska", "CERT.PL Warning List", "https://hole.cert.pl/domains/domains_hosts.txt", DnsOnly: true),
        new AdListEntry("Regionalne — Polska", "EasyList Polish", "https://easylist-downloads.adblockplus.org/easylistpolish.txt", DefaultOn: true),
        new AdListEntry("Regionalne — Polska", "Polish Ads Filter (MajkiIT)", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-adblock-filters/adblock.txt", DefaultOn: true),
        new AdListEntry("Regionalne — Polska", "Polish Anti-Adblock", "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/anti-adblock.txt"),
        new AdListEntry("Regionalne — Polska", "Polish Anti-Annoyances (KADhosts)", "https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt", DnsOnly: true),
        new AdListEntry("Regionalne — Polska", "Polish Cookies Filters (MajkiIT)", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/cookies_filters/cookies_uB_AG.txt"),
        new AdListEntry("Regionalne — Polska", "Polish Social Filters (MajkiIT)", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/adblock_social_filters/social_filters_uB_AG.txt"),
        new AdListEntry("Regionalne — Polska", "Polish Social Filters", "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/adblock.txt"),

        new AdListEntry("Regionalne — reszta świata", "AdBlockID (Indonesia)", "https://raw.githubusercontent.com/realodix/AdBlockID/master/dist/adblockid.adfl.txt"),
        new AdListEntry("Regionalne — Europa", "AdGuard Dutch filter", "https://filters.adtidy.org/windows/filters/8.txt"),
        new AdListEntry("Regionalne — Europa", "AdGuard French filter", "https://filters.adtidy.org/windows/filters/16.txt"),
        new AdListEntry("Regionalne — Europa", "AdGuard German filter", "https://filters.adtidy.org/windows/filters/6.txt"),
        new AdListEntry("Regionalne — Europa", "AdGuard Spanish/Portuguese", "https://filters.adtidy.org/windows/filters/9.txt"),
        new AdListEntry("Regionalne — Europa", "Bulgarian List", "https://stanev.org/abp/adblock_bg.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Czech and Slovak", "https://raw.githubusercontent.com/tomasko126/easylistczechandslovak/master/filters.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Dutch", "https://easylist-downloads.adblockplus.org/easylistdutch.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList France (Liste FR)", "https://easylist-downloads.adblockplus.org/liste_fr.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Germany", "https://easylist.to/easylistgermany/easylistgermany.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Italy", "https://easylist-downloads.adblockplus.org/easylistitaly.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Lithuania", "https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/easylistlithuania.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Portuguese", "https://easylist-downloads.adblockplus.org/easylistportuguese.txt"),
        new AdListEntry("Regionalne — Europa", "EasyList Spanish", "https://easylist-downloads.adblockplus.org/easylistspanish.txt"),
        new AdListEntry("Regionalne — Europa", "Finnish (easylist addition)", "https://raw.githubusercontent.com/finnish-easylist-addition/finnish-easylist-addition/master/Finland_adb.txt"),
        new AdListEntry("Regionalne — Europa", "Frellwit's Swedish", "https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Filter.txt"),
        new AdListEntry("Regionalne — Europa", "Greek AdBlock", "https://raw.githubusercontent.com/kargig/greek-adblockplus-filter/master/void-gr-filters.txt"),
        new AdListEntry("Regionalne — Europa", "Hungarian filter (hufilter)", "https://raw.githubusercontent.com/hufilter/hufilter/gh-pages/hufilter.txt"),
        new AdListEntry("Regionalne — Europa", "Latvian List", "https://raw.githubusercontent.com/Latvian-List/adblock-latvian/master/lists/latvian-list.txt"),
        new AdListEntry("Regionalne — Europa", "Nordic Filters (Norwegian)", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt"),
        new AdListEntry("Regionalne — Europa", "Romanian (ROad-Block)", "https://raw.githubusercontent.com/tcptomato/ROad-Block/master/road-block-filters-light.txt"),

        new AdListEntry("Regionalne — reszta świata", "AdGuard Chinese filter", "https://filters.adtidy.org/windows/filters/224.txt"),
        new AdListEntry("Regionalne — reszta świata", "AdGuard Japanese filter", "https://filters.adtidy.org/windows/filters/7.txt"),
        new AdListEntry("Regionalne — reszta świata", "AdGuard Russian filter", "https://filters.adtidy.org/windows/filters/1.txt"),
        new AdListEntry("Regionalne — reszta świata", "AdGuard Turkish filter", "https://filters.adtidy.org/windows/filters/13.txt"),
        new AdListEntry("Regionalne — reszta świata", "AdGuard Ukrainian filter", "https://filters.adtidy.org/windows/filters/23.txt"),
        new AdListEntry("Regionalne — reszta świata", "Arabic Filters (Liste AR)", "https://easylist-downloads.adblockplus.org/Liste_AR.txt"),
        new AdListEntry("Regionalne — reszta świata", "China (cjxlist)", "https://raw.githubusercontent.com/cjx82630/cjxlist/master/cjx-annoyance.txt"),
        new AdListEntry("Regionalne — reszta świata", "China (EasyList China)", "https://easylist-downloads.adblockplus.org/easylistchina.txt"),
        new AdListEntry("Regionalne — reszta świata", "India (IndianList)", "https://easylist-downloads.adblockplus.org/indianlist.txt"),
        new AdListEntry("Regionalne — reszta świata", "Israel (EasyList Hebrew)", "https://raw.githubusercontent.com/easylist/EasyListHebrew/master/EasyListHebrew.txt"),
        new AdListEntry("Regionalne — reszta świata", "Persian (PersianBlocker)", "https://codeberg.org/KhodeKiaa/PersianBlocker/raw/branch/main/PersianBlocker.txt"),
        new AdListEntry("Regionalne — reszta świata", "RU AdList (EasyList+Cyrillic)", "https://easylist-downloads.adblockplus.org/advblock+cssfixes.txt"),
        new AdListEntry("Regionalne — reszta świata", "RU AdList Counters", "https://easylist-downloads.adblockplus.org/cntblock.txt"),
        new AdListEntry("Regionalne — reszta świata", "Thailand (EasyList Thailand)", "https://raw.githubusercontent.com/easylist-thailand/easylist-thailand/master/subscription/easylist-thailand.txt"),
        new AdListEntry("Regionalne — reszta świata", "Turkish (Turk-Adlist)", "https://raw.githubusercontent.com/bkrucarci/turk-adlist/master/hosts", DnsOnly: true),
        new AdListEntry("Regionalne — reszta świata", "Vietnam (ABPVN)", "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn.txt"),

        new AdListEntry("Urządzenia i telemetria", "AdGuard Mobile Ads", "https://filters.adtidy.org/windows/filters/11.txt"),
        new AdListEntry("Urządzenia i telemetria", "AmazonFireTV (Perflyst)", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/AmazonFireTV.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "Android Tracking (Perflyst)", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "GoodbyeAds (hosts)", "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Hosts/GoodbyeAds.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "GoodbyeAds — Samsung", "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-Samsung-AdBlock.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "GoodbyeAds — Xiaomi", "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-Xiaomi-Extension.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Amazon", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.amazon.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Apple", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.apple.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Huawei", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.huawei.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — LG WebOS", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.lgwebos.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — OPPO/Realme", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.oppo-realme.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Samsung", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — TikTok", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Vivo", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.vivo.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Windows", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "HaGeZi Native — Xiaomi", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "Perflyst — SmartTV", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt", DnsOnly: true),
        new AdListEntry("Urządzenia i telemetria", "WindowsSpyBlocker Hosts", "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt", DnsOnly: true),

        new AdListEntry("Treści dla dorosłych i hazard", "Gambling (Sinfonietta)", "https://raw.githubusercontent.com/Sinfonietta/hostfiles/master/gambling-hosts", DnsOnly: true),
        new AdListEntry("Treści dla dorosłych i hazard", "HaGeZi Anti-Piracy", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/anti.piracy.txt", DnsOnly: true),
        new AdListEntry("Treści dla dorosłych i hazard", "HaGeZi Gambling", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt", DnsOnly: true),
        new AdListEntry("Treści dla dorosłych i hazard", "NSFW (Sinfonietta porn)", "https://raw.githubusercontent.com/Sinfonietta/hostfiles/master/pornography-hosts", DnsOnly: true),
        new AdListEntry("Treści dla dorosłych i hazard", "OISD NSFW", "https://nsfw.oisd.nl/", DnsOnly: true),
        new AdListEntry("Treści dla dorosłych i hazard", "StevenBlack + gambling", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts", DnsOnly: true),

        new AdListEntry("Agresywne (mogą psuć strony)", "1Hosts Xtra", "https://o0.pages.dev/Xtra/adblock.txt", DnsOnly: true),
        new AdListEntry("Agresywne (mogą psuć strony)", "HaGeZi Encrypted-DNS/DoH", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt", DnsOnly: true),
        new AdListEntry("Agresywne (mogą psuć strony)", "HaGeZi Multi PRO++", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt", DnsOnly: true),
        new AdListEntry("Agresywne (mogą psuć strony)", "HaGeZi Ultimate", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt", DnsOnly: true),
    };

    public static readonly IReadOnlyDictionary<string, string> Moved =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["https://raw.githubusercontent.com/nextdns/cname-cloaking-blocklist/master/domains"] =
                "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt",
            ["https://raw.githubusercontent.com/braveinnovators/ukrainian-security-filter/main/lists/domains.txt"] = "",
            ["https://secure.fanboy.co.nz/enhancedstats.txt"] = "https://easylist.to/easylist/easyprivacy.txt",
            ["https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts_without_controversies.txt"] =
                "https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt",
            ["https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlocker.txt"] =
                "https://codeberg.org/KhodeKiaa/PersianBlocker/raw/branch/main/PersianBlocker.txt",
            ["https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts;showintro=0"] =
                "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
        };

    public static AdListEntry? Find(string url) =>
        Array.Find(All, e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));

    public static IEnumerable<string> Categories()
    {
        var seen = new List<string>();
        foreach (var e in All) if (!seen.Contains(e.Category)) seen.Add(e.Category);
        return seen;
    }

    public static IEnumerable<string> Hosts()
    {
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in All)
            try { hosts.Add(new Uri(e.Url).Host); } catch { }
        return hosts;
    }
}
