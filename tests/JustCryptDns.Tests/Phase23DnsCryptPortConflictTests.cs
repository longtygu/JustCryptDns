using System.Net;
using System.Net.Sockets;
using JustCryptDns.Core.Configuration;
using JustCryptDns.Core.Models;
using JustCryptDns.DNS.DnsCrypt;
using JustCryptDns.DNS.Proxy;
using JustCryptDns.DNS.Wire;
using JustCryptDns.Infrastructure.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace JustCryptDns.Tests;

public sealed class Phase23DnsCryptPortConflictTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "jcd-phase23", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private sealed class FakeDnsCryptManager(int boundPort) : IDnsCryptProxyManager
    {
        public string ExecutablePath => "dnscrypt-proxy.exe";
        public bool IsInstalled => true;
        public bool IsRunning => true;
        public int ActivePort => boundPort;
        public string? InstalledVersion => "2.1.20";
        public int? LastRequestedPort { get; private set; }

        public Task<string?> DetectInstalledVersionAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<string?>("2.1.20");

        public Task<(bool Success, string? Version, string? Error)> InstallOrUpdateAsync(
            HttpClient? httpClient = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<(bool, string?, string?)>((true, "2.1.20", null));

        public Task<(bool Success, string? Error)> EnsureRunningAsync(
            DnsResolverEndpoint resolver,
            int internalPort,
            CancellationToken cancellationToken = default)
        {
            LastRequestedPort = internalPort;
            return Task.FromResult<(bool, string?)>((true, null));
        }

        public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public void SelectAvailablePort_AvoidsTcpOnlyListenerConflict()
    {
        // Reproduces mDNSResponder.exe holding TCP 127.0.0.1:port while UDP on the same port stays free.
        using var tcpBlocker = new TcpListener(IPAddress.Loopback, 0);
        tcpBlocker.Start();
        var blockedTcpPort = ((IPEndPoint)tcpBlocker.LocalEndpoint).Port;

        var selected = DnsCryptProxyManager.SelectAvailablePort(blockedTcpPort);

        Assert.NotEqual(blockedTcpPort, selected);
        Assert.InRange(selected, 1024, 65535);
        Assert.True(PortConflictDetector.CanBindUdpAndTcp(IPAddress.Loopback, selected));
    }

    [Fact]
    public void SelectAvailablePort_FallsBackAndHonorsExcludedPort()
    {
        var busyPorts = new HashSet<int> { 5354, 15354, 15355 };
        var selected = DnsCryptProxyManager.SelectAvailablePort(
            preferredPort: 5354,
            isPortFree: port => !busyPorts.Contains(port),
            excludePort: 15356);

        Assert.Equal(25354, selected);
    }

    [Fact]
    public async Task DnsCryptUpstream_ForwardsToManagerActivePort_WhenFallbackPortSelected()
    {
        await using var proxy = new LocalDnsProxy(
            IPAddress.Loopback,
            port: 0,
            enableIpv6: false,
            (query, _) => Task.FromResult(DnsPacket.CreateErrorResponse(query.Span, DnsResponseCode.NoError)),
            NullLogger.Instance);
        proxy.Start();

        var manager = new FakeDnsCryptManager(proxy.BoundPort);
        var upstream = new DnsCryptUpstream(manager, () => 5354);
        var resolver = new DnsResolverEndpoint
        {
            Id = "test-dnscrypt",
            Name = "Test DNSCrypt",
            Provider = "Test",
            Protocol = DnsProtocol.DnsCrypt,
            Endpoint = "sdns://test",
            PrimaryIp = "1.1.1.1",
            Port = 443,
        };

        var query = DnsPacket.CreateQuery("example.com", DnsRecordType.A, id: 0x2468);
        var result = await upstream.QueryAsync(query, resolver, TimeSpan.FromSeconds(2));

        Assert.True(result.Success, result.Error);
        Assert.Equal(5354, manager.LastRequestedPort);
        Assert.True(DnsPacket.TryReadTransactionId(result.ResponseBytes, out var id));
        Assert.Equal(0x2468, id);
    }

    [Fact]
    public void Defaults_ConfigFilePath_AndBindConflictDetection_AreConfiguredSafely()
    {
        Assert.Equal(15354, DnsSettings.DefaultDnsCryptInternalPort);

        var paths = new AppPaths(_tempRoot);
        var manager = new DnsCryptProxyManager(paths, NullLogger<DnsCryptProxyManager>.Instance);
        Assert.Contains($"dnscrypt-proxy-runtime-{Environment.ProcessId}.toml", manager.ConfigFilePath, StringComparison.OrdinalIgnoreCase);

        Assert.True(DnsCryptProxyManager.IsBindConflictError(
            "[2026-11-27 00:24:18] [FATAL] listen tcp4 127.0.0.1:5354: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted."));
        Assert.False(DnsCryptProxyManager.IsBindConflictError("Certificate magic mismatch"));
    }
}
