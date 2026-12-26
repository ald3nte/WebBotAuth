using System.Net;
using System.Net.Sockets;

namespace WebBotAuth;

/// <summary>Network address filtering used to reduce SSRF exposure when fetching key directories.</summary>
public static class WebBotAuthNetworkGuard
{
    /// <summary>True when the address is loopback, private, link-local, carrier-grade NAT, multicast, reserved or otherwise not public unicast.</summary>
    public static bool IsBlockedAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            return IsBlockedV4(address.MapToIPv4().GetAddressBytes());
        }

        var bytes = address.GetAddressBytes();
        if (bytes.Length == 4)
        {
            return IsBlockedV4(bytes);
        }

        if (bytes.Length != 16)
        {
            return true;
        }

        // IPv6 loopback, unspecified and IPv4-compatible addresses.
        if (IPAddress.IPv6Loopback.Equals(address) || IPAddress.IPv6Any.Equals(address))
        {
            return true;
        }

        if (bytes.All(b => b == 0) || bytes.Take(12).All(b => b == 0))
        {
            return true;
        }

        // Unique local fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast ff00::/8.
        if ((bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
            || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0xc0) || bytes[0] == 0xff)
        {
            return true;
        }

        // Documentation range 2001:db8::/32, Teredo 2001:0000::/32, benchmarking 2001:2::/48.
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8)
        {
            return true;
        }

        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00)
        {
            return true;
        }

        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x02 && bytes[4] == 0 && bytes[5] == 0)
        {
            return true;
        }

        // NAT64 64:ff9b::/96 embeds an IPv4 address in the last four octets.
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b
            && bytes.Skip(4).Take(8).All(b => b == 0))
        {
            return IsBlockedV4(bytes.Skip(12).Take(4).ToArray());
        }

        // 6to4 2002::/16 embeds an IPv4 address in octets 2..5.
        if (bytes[0] == 0x20 && bytes[1] == 0x02)
        {
            return IsBlockedV4(bytes.Skip(2).Take(4).ToArray());
        }

        return false;
    }

    internal static async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context,
        bool allowPrivateNetwork,
        CancellationToken cancellationToken)
    {
        var host = context.DnsEndPoint.Host;
        var port = context.DnsEndPoint.Port;

        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            addresses = new[] { literal };
        }
        else
        {
            addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }

        if (addresses.Length == 0)
        {
            throw new HttpRequestException($"Host '{host}' did not resolve to any address.");
        }

        if (!allowPrivateNetwork && addresses.Any(IsBlockedAddress))
        {
            throw new HttpRequestException($"Host '{host}' resolves to a non-public address; the directory fetch was blocked.");
        }

        Exception? last = null;
        foreach (var address in addresses)
        {
            if (!allowPrivateNetwork && IsBlockedAddress(address))
            {
                continue;
            }

            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                socket.Dispose();
                last = ex;
            }
        }

        throw new HttpRequestException($"Could not connect to '{host}'.", last);
    }

    private static bool IsBlockedV4(byte[] bytes)
    {
        var first = bytes[0];
        var second = bytes[1];
        return first == 0 // 0.0.0.0/8 "this network"
            || first == 10 // 10.0.0.0/8
            || first == 127 // loopback
            || (first == 100 && second is >= 64 and <= 127) // carrier-grade NAT
            || (first == 169 && second == 254) // link-local / cloud metadata
            || (first == 172 && second is >= 16 and <= 31) // 172.16.0.0/12
            || (first == 192 && second == 168) // 192.168.0.0/16
            || (first == 192 && second == 0 && bytes[2] == 0) // 192.0.0.0/24 IETF protocol assignments
            || (first == 192 && second == 0 && bytes[2] == 2) // TEST-NET-1
            || (first == 198 && second is 18 or 19) // benchmarking
            || (first == 198 && second == 51 && bytes[2] == 100) // TEST-NET-2
            || (first == 203 && second == 0 && bytes[2] == 113) // TEST-NET-3
            || first >= 224; // multicast, reserved and broadcast
    }
}
