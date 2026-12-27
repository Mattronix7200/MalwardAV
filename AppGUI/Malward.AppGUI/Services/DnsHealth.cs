using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Malward.AppGUI.Services;

internal static class DnsHealth
{
    private static readonly string[] PublicServers = { "1.1.1.1", "9.9.9.9", "94.140.14.14" };

    public static async Task<string?> SilentServersAsync()
    {
        var silent = new List<string>();
        foreach (var nif in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nif.OperationalStatus != OperationalStatus.Up
                || nif.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            var props = nif.GetIPProperties();
            if (!props.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any) && !g.Address.Equals(IPAddress.IPv6Any))) continue;

            foreach (var server in props.DnsAddresses.Where(a => !a.IsIPv6SiteLocal && !IPAddress.IsLoopback(a)))
            {
                if (await AnswersAsync(server, 3)) return null;
                silent.Add(server.ToString());
            }
        }

        foreach (var server in PublicServers)
            if (await AnswersAsync(IPAddress.Parse(server), 2)) return string.Join(", ", silent.Distinct());
        return null;
    }

    private static async Task<bool> AnswersAsync(IPAddress server, int attempts)
    {
        for (int i = 0; i < attempts; i++)
        {
            try
            {
                using var udp = new UdpClient(server.AddressFamily);
                udp.Connect(server, 53);
                ushort id = (ushort)Random.Shared.Next(1, ushort.MaxValue);
                var query = new List<byte> { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                foreach (var label in "dns.msftncsi.com".Split('.'))
                {
                    query.Add((byte)label.Length);
                    query.AddRange(Encoding.ASCII.GetBytes(label));
                }
                query.AddRange(new byte[] { 0, 0, 1, 0, 1 });
                await udp.SendAsync(query.ToArray());

                using var limit = new CancellationTokenSource(1500);
                var reply = (await udp.ReceiveAsync(limit.Token)).Buffer;
                if (reply.Length >= 12 && reply[0] == query[0] && reply[1] == query[1]
                    && (reply[2] & 0x80) != 0 && (reply[3] & 0x0F) is 0 or 3) return true;
            }
            catch { }
        }
        return false;
    }
}
