using System.Net;
using System.Net.Sockets;

namespace Malward.NetworkScanner;

internal static class UpstreamConnector
{
    private static readonly TimeSpan NextAttemptAfter = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    public static async Task<Socket> ConnectAsync(string host, int port, CancellationToken ct)
    {
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal)
            ? new[] { literal }
            : await Dns.GetHostAddressesAsync(host, ct);
        return await ConnectAsync(addresses, port, ct);
    }

    public static async Task<Socket> ConnectAsync(IPAddress[] addresses, int port, CancellationToken ct)
    {
        var order = Alternate(addresses);
        if (order.Count == 0) throw new SocketException((int)SocketError.HostNotFound);

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stop.CancelAfter(Limit);
        var running = new List<Task<Socket>>();
        Exception? failure = null;
        int next = 0;
        try
        {
            while (true)
            {
                if (next < order.Count) running.Add(DialAsync(order[next++], port, stop.Token));
                else if (running.Count == 0) throw failure!;

                Task pause = next < order.Count ? Task.Delay(NextAttemptAfter, stop.Token) : Task.Delay(Timeout.Infinite, stop.Token);
                while (running.Count > 0)
                {
                    var finished = await Task.WhenAny(running.Append(pause));
                    if (finished == pause) break;
                    var attempt = (Task<Socket>)finished;
                    running.Remove(attempt);
                    if (attempt.IsCompletedSuccessfully) return attempt.Result;
                    failure = attempt.Exception?.InnerException ?? failure ?? new SocketException((int)SocketError.TimedOut);
                    if (next < order.Count) break;
                }
                ct.ThrowIfCancellationRequested();
                if (stop.IsCancellationRequested) throw failure ?? new SocketException((int)SocketError.TimedOut);
            }
        }
        finally
        {
            stop.Cancel();
            foreach (var late in running)
                _ = late.ContinueWith(t => { if (t.IsCompletedSuccessfully) t.Result.Dispose(); else _ = t.Exception; },
                                      TaskScheduler.Default);
        }
    }

    private static async Task<Socket> DialAsync(IPAddress address, int port, CancellationToken ct)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), ct);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static List<IPAddress> Alternate(IPAddress[] addresses)
    {
        var result = new List<IPAddress>(addresses.Length);
        if (addresses.Length == 0) return result;
        var first = new Queue<IPAddress>(addresses.Where(a => a.AddressFamily == addresses[0].AddressFamily));
        var second = new Queue<IPAddress>(addresses.Where(a => a.AddressFamily != addresses[0].AddressFamily));
        while (first.Count + second.Count > 0)
        {
            if (first.TryDequeue(out var a)) result.Add(a);
            if (second.TryDequeue(out var b)) result.Add(b);
        }
        return result;
    }
}
