using System.Net;
using System.Net.Sockets;
using JustCryptDns.Core.Models;
using JustCryptDns.DNS.Proxy;
using JustCryptDns.DNS.Resolver;
using JustCryptDns.DNS.Wire;
using Microsoft.Extensions.Logging.Abstractions;

namespace JustCryptDns.Tests;

public sealed class Phase27Port53WildcardConflictTests
{
    [Fact]
    public async Task NonExclusiveWildcardUdpListener_DoesNotBlockSpecificLoopbackBindOrDnsRouting()
    {
        // Simulate Windows SharedAccess / HNS (svchost) listening on 0.0.0.0:<port> without SO_EXCLUSIVEADDRUSE.
        using var wildcardUdp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        wildcardUdp.Bind(new IPEndPoint(IPAddress.Any, 0));
        var sharedPort = ((IPEndPoint)wildcardUdp.LocalEndPoint!).Port;

        var loopback2 = IPAddress.Parse("127.0.0.2");
        var loopback3 = IPAddress.Parse("127.0.0.3");

        // Both specific loopback addresses must report no conflict alongside non-exclusive 0.0.0.0:<port>.
        Assert.Null(PortConflictDetector.CheckConflict(loopback2, sharedPort));
        Assert.Null(PortConflictDetector.CheckConflict(loopback3, sharedPort));

        // Verify LocalDnsProxy actually binds and answers UDP/TCP DNS queries on 127.0.0.2:<port>.
        await using var proxy = new LocalDnsProxy(
            loopback2,
            sharedPort,
            enableIpv6: false,
            (query, _) => Task.FromResult(DnsPacket.CreateErrorResponse(query.Span, DnsResponseCode.NoError)),
            NullLogger.Instance);

        proxy.Start();
        Assert.Equal(sharedPort, proxy.BoundPort);

        var endpoint = new IPEndPoint(loopback2, sharedPort);
        var queryBytes = DnsPacket.CreateQuery("wildcard-coexist.example.com", DnsRecordType.A, id: 0x4242);

        var udpResult = await UdpTcpDnsUpstream.QueryEndpointAsync(
            queryBytes,
            endpoint,
            "wildcard-coexist-test",
            DnsProtocol.UdpTcp,
            TimeSpan.FromSeconds(2));
        Assert.True(udpResult.Success);
        Assert.True(DnsPacket.TryReadTransactionId(udpResult.ResponseBytes, out var udpId));
        Assert.Equal(0x4242, udpId);

        // Once 127.0.0.2:<port> is bound specifically, 127.0.0.2 reports a true conflict while 127.0.0.3 stays free.
        var exactConflict = PortConflictDetector.CheckConflict(loopback2, sharedPort);
        Assert.NotNull(exactConflict);
        Assert.True(exactConflict!.HasConflict);
        Assert.Null(PortConflictDetector.CheckConflict(loopback3, sharedPort));
    }

    [Fact]
    public void ExclusiveWildcardUdpListener_IsDetectedAsTrueConflictOnSpecificLoopback()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var exclusiveWildcard = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        exclusiveWildcard.ExclusiveAddressUse = true;
        exclusiveWildcard.Bind(new IPEndPoint(IPAddress.Any, 0));
        var port = ((IPEndPoint)exclusiveWildcard.LocalEndPoint!).Port;

        var conflict = PortConflictDetector.CheckConflict(IPAddress.Parse("127.0.0.2"), port);
        Assert.NotNull(conflict);
        Assert.True(conflict!.HasConflict);
        Assert.Equal("UDP", conflict.Protocol);
    }

    [Fact]
    public void SuggestedLoopbackFromFindAvailable_IsGuaranteedConflictFree()
    {
        var exclude = IPAddress.Parse("127.0.0.2");
        var suggested = PortConflictDetector.FindAvailableLoopbackForPort53(exclude);
        if (suggested is not null)
        {
            var parsed = IPAddress.Parse(suggested);
            Assert.NotEqual(exclude, parsed);
            // Invariant: any loopback suggested by FindAvailableLoopbackForPort53 must never trigger CheckConflict
            // (eliminates 127.0.0.2 <-> 127.0.0.3 ping-pong loops).
            Assert.Null(PortConflictDetector.CheckConflict(parsed, 53));
        }
    }
}
