using System.Text;

namespace Malward.NetworkScanner.AdBlock;

public sealed class AdHttpInspector
{
    private readonly AdBlockService? _adBlock;
    private readonly Action<AdSession, string, AdBlockVerdict>? _onBlocked;
    private readonly Func<AdSession, string?, string, Stream, CancellationToken, Task<bool>>? _pathGuard;
    private readonly Action? _onPageRewritten;
    private readonly Action<string, List<string>>? _onAddressCleaned;
    private readonly AdRedirectGuard _redirects = new();

    public AdHttpInspector(AdBlockService? adBlock,
                           Action<AdSession, string, AdBlockVerdict>? onBlocked = null,
                           Func<AdSession, string?, string, Stream, CancellationToken, Task<bool>>? pathGuard = null,
                           Action? onPageRewritten = null,
                           Action<string, List<string>>? onAddressCleaned = null)
    {
        _adBlock = adBlock;
        _onBlocked = onBlocked;
        _pathGuard = pathGuard;
        _onPageRewritten = onPageRewritten;
        _onAddressCleaned = onAddressCleaned;
    }

    public async Task<string?> RunAsync(AdHttpReader fromClient, Stream client, Stream upstream,
                                        AdSession session, CancellationToken ct, string? firstHead = null)
    {
        var fromUpstream = new AdHttpReader(upstream);
        var filter = session.FilterContent ? _adBlock : null;
        var pending = firstHead;

        while (!ct.IsCancellationRequested)
        {
            string? head;
            if (pending != null) { head = pending; pending = null; }
            else head = await fromClient.ReadHeadAsync(ct);
            if (head == null) return null;

            var request = AdHttpMessage.ParseRequest(head);
            if (request == null) return null;

            if (session.ViaPlainProxy)
            {
                if (firstHead == null && !BelongsTo(session, request)) return head;
                firstHead = null;
                UseOriginForm(request);
            }

            var ad = Describe(session, request);

            if (_pathGuard != null && await _pathGuard(session, PathOf(request), head, client, ct)) return null;

            bool skipRules = ad.Type == AdResourceType.WebSocket && !session.FilterWebSockets;
            if (filter != null && !skipRules && filter.Decide(ad) is { Blocked: true } verdict)
            {
                if (!await DrainBodyAsync(fromClient, request, ct)) return null;
                _onBlocked?.Invoke(session, ad.Url, verdict);
                await AdStubResponse.WriteAsync(client, ad.Type, verdict.Redirect, ad.Url, AdStubResponse.AdMarker, ct);
                if (request.WantsClose()) return null;
                continue;
            }

            if (filter?.CleanAddress(OnItsOwnPage(ad), request.Target) is { } cleaned)
            {
                var address = ad.Url[..^PathOf(request).Length] + cleaned.Target;
                bool navigation = IsNavigation(request, ad);
                if (navigation && _redirects.Allows(address))
                {
                    _onAddressCleaned?.Invoke(ad.Url, cleaned.Removed);
                    if (!await DrainBodyAsync(fromClient, request, ct)) return null;
                    await AdStubResponse.WriteRedirectAsync(client, address, ct);
                    if (request.WantsClose()) return null;
                    continue;
                }
                if (!navigation)
                {
                    _onAddressCleaned?.Invoke(ad.Url, cleaned.Removed);
                    request.Target = cleaned.Target;
                    request.StartLine = $"{request.Method} {request.Target} {request.Version}";
                }
            }

            if (filter != null)
            {
                ApplyRequestPrivacy(filter, request, ad);
                LimitAcceptEncoding(request);
            }

            await upstream.WriteAsync(request.Serialize(), ct);
            if (!await ForwardBodyAsync(fromClient, upstream, request, ct)) return null;
            await upstream.FlushAsync(ct);

            var responseHead = await fromUpstream.ReadHeadAsync(ct);
            if (responseHead == null) return null;

            var response = AdHttpMessage.ParseResponse(responseHead);
            if (response == null) return null;

            while (response.StatusCode is >= 100 and < 200 and not 101)
            {
                await client.WriteAsync(response.Serialize(), ct);
                await client.FlushAsync(ct);
                responseHead = await fromUpstream.ReadHeadAsync(ct);
                if (responseHead == null) return null;
                response = AdHttpMessage.ParseResponse(responseHead);
                if (response == null) return null;
            }

            bool noBody = response.StatusCode is 204 or 304
                          || (response.StatusCode >= 100 && response.StatusCode < 200)
                          || request.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);

            if (filter != null && !noBody && response.StatusCode is >= 200 and < 300
                && WantsRewrite(filter, request, response, ad))
            {
                var handled = await RewriteBodyAsync(filter, fromUpstream, client, response, ad, ct);
                if (handled == RewriteOutcome.Failed) return null;
                if (handled == RewriteOutcome.Done)
                {
                    await client.FlushAsync(ct);
                    if (response.WantsClose() || request.WantsClose()) return null;
                    continue;
                }
            }

            await client.WriteAsync(response.Serialize(), ct);

            if (response.StatusCode == 101)
            {
                await PumpBothAsync(fromClient, client, fromUpstream, upstream, ct);
                return null;
            }

            if (!noBody)
            {
                if (response.IsChunked())
                {
                    if (!await fromUpstream.CopyChunkedAsync(client, ct)) return null;
                }
                else
                {
                    long len = response.ContentLength();
                    if (len >= 0)
                    {
                        if (!await fromUpstream.CopyExactAsync(client, len, ct)) return null;
                    }
                    else
                    {
                        await fromUpstream.CopyRestAsync(client, ct);
                        return null;
                    }
                }
            }

            await client.FlushAsync(ct);
            if (response.WantsClose() || request.WantsClose()) return null;
        }
        return null;
    }

    private static AdRequest Describe(AdSession session, AdHttpMessage request)
    {
        bool webSocket = request.Get("Upgrade")?.Contains("websocket", StringComparison.OrdinalIgnoreCase) == true;
        string scheme = webSocket ? (session.Secure ? "wss" : "ws") : session.Secure ? "https" : "http";
        string url = scheme + "://" + (request.Get("Host") ?? session.Host) + PathOf(request);
        var type = AdResourceTypes.FromRequest(request.Get("Sec-Fetch-Dest"), url,
            request.Get("Accept"), request.Get("Upgrade"), request.Method);

        return new AdRequest(url, session.Host, DocumentHost(request), type)
        {
            CrossSite = request.Get("Sec-Fetch-Site")?.Trim().ToLowerInvariant() switch
            {
                "cross-site" => true,
                "same-origin" or "same-site" or "none" => false,
                _ => null,
            },
            Method = request.Method,
            Program = session.ProgramName,
        };
    }

    private static AdRequest OnItsOwnPage(AdRequest ad)
        => ad.IsPage
            ? new AdRequest(ad.Url, ad.Host, ad.Host, ad.Type) { Method = ad.Method, Program = ad.Program }
            : ad;

    private static bool IsNavigation(AdHttpMessage request, AdRequest ad)
        => request.Method == "GET" && ad.Type is AdResourceType.Document or AdResourceType.Subdocument
           && request.Get("Sec-Fetch-Mode")?.Trim() == "navigate";

    private static bool BelongsTo(AdSession session, AdHttpMessage request)
    {
        var (host, port) = UrlFilterProxy.SplitAuthority(
            UrlFilterProxy.HostOf(request.Target, "Host: " + request.Get("Host")), 80);
        return port == session.Port && string.Equals(host, session.Host, StringComparison.OrdinalIgnoreCase);
    }

    private static void UseOriginForm(AdHttpMessage request)
    {
        AdPageRewriter.Remove(request, "Proxy-Connection");
        AdPageRewriter.Remove(request, "Proxy-Authorization");
        request.Target = PathOf(request);
        request.StartLine = $"{request.Method} {request.Target} {request.Version}";
    }

    private enum RewriteOutcome { Done, Passthrough, Failed }

    private static bool WantsRewrite(AdBlockService filter, AdHttpMessage request, AdHttpMessage response, AdRequest ad)
    {
        var o = filter.Cosmetics;
        if (filter.Store is not { IsLoaded: true }) return false;
        if (AdCaptcha.IsChallenge(ad.Url, ad.Host)) return false;

        if (AdPageRewriter.LooksLikeHtml(response))
        {
            if (!o.Cosmetic && !o.Scriptlets && !o.YouTube) return false;
            var dest = request.Get("Sec-Fetch-Dest");
            if (dest != null && dest is not ("document" or "iframe" or "frame" or "empty"))
                return false;
            return true;
        }

        if (o.YouTube && AdYouTubeFilter.IsYouTubeHost(ad.Host) && AdYouTubeFilter.IsPlayerJson(ad.Url))
            return true;

        return filter.ReplaceRulesFor(ad).Count > 0;
    }

    private async Task<RewriteOutcome> RewriteBodyAsync(AdBlockService filter, AdHttpReader fromUpstream,
        Stream client, AdHttpMessage response, AdRequest ad, CancellationToken ct)
    {
        long declared = response.ContentLength();
        if (declared > AdPageRewriter.MaxBodyBytes) return RewriteOutcome.Passthrough;
        if (!response.IsChunked() && declared < 0) return RewriteOutcome.Passthrough;

        using var buffer = new MemoryStream(declared > 0 ? (int)declared : 64 * 1024);
        if (response.IsChunked())
        {
            using var framed = new MemoryStream();
            var copied = await fromUpstream.CopyChunkedAsync(framed, AdPageRewriter.MaxBodyBytes, ct);
            if (copied == ChunkedCopyResult.Failed) return RewriteOutcome.Failed;
            if (copied == ChunkedCopyResult.Overflow)
            {
                await client.WriteAsync(response.Serialize(), ct);
                framed.Position = 0;
                await framed.CopyToAsync(client, ct);
                if (!await fromUpstream.CopyChunkedAsync(client, ct)) return RewriteOutcome.Failed;
                await client.FlushAsync(ct);
                return RewriteOutcome.Done;
            }
            if (!Unchunk(framed.ToArray(), buffer)) return RewriteOutcome.Failed;
        }
        else if (!await fromUpstream.CopyExactAsync(buffer, declared, ct))
        {
            return RewriteOutcome.Failed;
        }

        var raw = buffer.ToArray();
        var text = AdPageRewriter.Decode(raw, response.Get("Content-Encoding"));
        if (text == null)
        {
            await SendBufferedAsync(client, response, raw, ct);
            return RewriteOutcome.Done;
        }

        bool changed = false;

        foreach (var rule in filter.ReplaceRulesFor(ad))
        {
            var replaced = rule.Apply(text);
            if (!ReferenceEquals(replaced, text) && replaced != text) { text = replaced; changed = true; }
        }

        if (filter.Cosmetics.YouTube && AdYouTubeFilter.IsYouTubeHost(ad.Host)
            && AdPageRewriter.LooksLikeJson(response) && AdYouTubeFilter.IsPlayerJson(ad.Url))
        {
            var (ytChanged, ytJson) = AdYouTubeFilter.StripPlayerJson(text);
            if (ytChanged) { text = ytJson; changed = true; }
        }

        if (AdPageRewriter.LooksLikeHtml(response) && LooksLikeDocument(text))
        {
            var result = AdPageRewriter.Rewrite(text, ad.Host, filter.Store!, filter.Cosmetics);
            if (result.Changed)
            {
                text = result.Html;
                changed = true;
                Interlocked.Increment(ref filter.CosmeticInjections);
                _onPageRewritten?.Invoke();
            }
        }

        if (!changed)
        {
            await SendBufferedAsync(client, response, raw, ct);
            return RewriteOutcome.Done;
        }

        var bytes = Encoding.UTF8.GetBytes(text);
        AdPageRewriter.PrepareRewrittenHeaders(response, bytes.Length);
        await client.WriteAsync(response.Serialize(), ct);
        await client.WriteAsync(bytes, ct);
        return RewriteOutcome.Done;
    }

    private static async Task SendBufferedAsync(Stream client, AdHttpMessage response, byte[] body,
                                                CancellationToken ct)
    {
        AdPageRewriter.Remove(response, "Transfer-Encoding");
        AdPageRewriter.Remove(response, "Content-Length");
        response.Headers.Add(new KeyValuePair<string, string>(
            "Content-Length", body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));

        await client.WriteAsync(response.Serialize(), ct);
        if (body.Length > 0) await client.WriteAsync(body, ct);
        await client.FlushAsync(ct);
    }

    private static bool LooksLikeDocument(string text)
    {
        var head = text.Length > 2048 ? text[..2048] : text;
        return head.Contains("<html", StringComparison.OrdinalIgnoreCase)
               || head.Contains("<head", StringComparison.OrdinalIgnoreCase)
               || head.Contains("<!doctype", StringComparison.OrdinalIgnoreCase);
    }

    private static bool Unchunk(byte[] framed, Stream target)
    {
        int i = 0;
        while (i < framed.Length)
        {
            int eol = Array.IndexOf(framed, (byte)'\n', i);
            if (eol < 0) return false;
            var sizeText = Encoding.ASCII.GetString(framed, i, eol - i).Split(';')[0].Trim();
            if (!int.TryParse(sizeText, System.Globalization.NumberStyles.HexNumber, null, out int size))
                return false;
            i = eol + 1;
            if (size == 0) return true;
            if (i + size > framed.Length) return false;
            target.Write(framed, i, size);
            i += size;
            while (i < framed.Length && (framed[i] == (byte)'\r' || framed[i] == (byte)'\n')) i++;
        }
        return true;
    }

    private static void ApplyRequestPrivacy(AdBlockService filter, AdHttpMessage request, AdRequest ad)
    {
        var o = filter.Cosmetics;
        if (!o.Stealth) return;
        var p = o.Privacy;

        var exemptions = filter.Store?.GetStealthExemptions(ad.DocHost ?? ad.Host);
        bool exemptAll = exemptions != null && exemptions.Contains("*");
        if (exemptAll) return;

        if (p.StripXClientData) AdPageRewriter.Remove(request, "X-Client-Data");

        if (p.DoNotTrack)
        {
            AdPageRewriter.Remove(request, "DNT");
            AdPageRewriter.Remove(request, "Sec-GPC");
            request.Headers.Add(new KeyValuePair<string, string>("DNT", "1"));
            request.Headers.Add(new KeyValuePair<string, string>("Sec-GPC", "1"));
        }

        if (p.HideSearchQueries)
        {
            var referer = request.Get("Referer");
            var trimmed = referer == null ? null : AdPrivacy.TrimSearchReferer(referer);
            if (trimmed != null)
            {
                AdPageRewriter.Remove(request, "Referer");
                if (trimmed.Length > 0)
                    request.Headers.Add(new KeyValuePair<string, string>("Referer", trimmed));
            }
        }
    }

    public async Task ServeGenericCssAsync(Stream client, CancellationToken ct)
    {
        var reader = new AdHttpReader(client);
        while (!ct.IsCancellationRequested)
        {
            var head = await reader.ReadHeadAsync(ct);
            if (head == null) return;
            var request = AdHttpMessage.ParseRequest(head);
            if (request == null) return;
            if (!await DrainBodyAsync(reader, request, ct)) return;
            await WriteGenericCssAsync(client, AdPageRewriter.SiteOf(request.Target), ct);
            if (request.WantsClose()) return;
        }
    }

    private static void LimitAcceptEncoding(AdHttpMessage request)
    {
        var value = request.Get("Accept-Encoding");
        if (value == null) return;

        var kept = new List<string>();
        foreach (var raw in value.Split(','))
        {
            var token = raw.Trim();
            if (token.Length == 0) continue;
            var name = token.Split(';')[0].Trim().ToLowerInvariant();
            if (name is "gzip" or "deflate" or "br" or "identity" or "*") kept.Add(token);
        }
        if (kept.Count == value.Split(',').Length) return;

        AdPageRewriter.Remove(request, "Accept-Encoding");
        request.Headers.Add(new KeyValuePair<string, string>(
            "Accept-Encoding", kept.Count > 0 ? string.Join(", ", kept) : "gzip, deflate, br"));
    }

    private async Task WriteGenericCssAsync(Stream client, string? site, CancellationToken ct)
    {
        var css = Encoding.UTF8.GetBytes(_adBlock?.GenericCssFor(site) ?? "");
        var header = "HTTP/1.1 200 OK\r\n"
                     + "Content-Type: text/css; charset=utf-8\r\n"
                     + $"Content-Length: {css.Length}\r\n"
                     + "Cache-Control: max-age=3600\r\n"
                     + "X-Malward-AdBlock: generic\r\n"
                     + "\r\n";
        await client.WriteAsync(Encoding.ASCII.GetBytes(header), ct);
        if (css.Length > 0) await client.WriteAsync(css, ct);
        await client.FlushAsync(ct);
    }

    private static string PathOf(AdHttpMessage request)
    {
        var target = request.Target;
        int scheme = target.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
        {
            int slash = target.IndexOf('/', scheme + 3);
            return slash < 0 ? "/" : target[slash..];
        }
        if (target.Length == 0) return "/";
        return target[0] == '/' ? target : "/" + target;
    }

    private static string? DocumentHost(AdHttpMessage request)
    {
        foreach (var name in new[] { "Referer", "Origin" })
        {
            var v = request.Get(name);
            if (string.IsNullOrEmpty(v)) continue;
            if (Uri.TryCreate(v, UriKind.Absolute, out var u)) return u.Host;
        }
        return null;
    }

    private static async Task<bool> DrainBodyAsync(AdHttpReader reader, AdHttpMessage request,
                                                   CancellationToken ct)
    {
        if (request.IsChunked()) return await reader.CopyChunkedAsync(null, ct);
        long len = request.ContentLength();
        if (len > 0) return await reader.CopyExactAsync(null, len, ct);
        return true;
    }

    private static async Task<bool> ForwardBodyAsync(AdHttpReader reader, Stream target,
                                                     AdHttpMessage request, CancellationToken ct)
    {
        if (request.IsChunked()) return await reader.CopyChunkedAsync(target, ct);
        long len = request.ContentLength();
        if (len > 0) return await reader.CopyExactAsync(target, len, ct);
        return true;
    }

    private static async Task PumpBothAsync(AdHttpReader clientReader, Stream client,
                                            AdHttpReader upstreamReader, Stream upstream,
                                            CancellationToken ct)
    {
        using var done = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var one = Pump(clientReader, upstream, done);
        var two = Pump(upstreamReader, client, done);
        await Task.WhenAny(one, two);
        done.Cancel();
        try { await Task.WhenAll(one, two); } catch { }

        static async Task Pump(AdHttpReader from, Stream to, CancellationTokenSource stop)
        {
            try { await from.CopyRestAsync(to, stop.Token); }
            catch { }
            finally { stop.Cancel(); }
        }
    }
}
