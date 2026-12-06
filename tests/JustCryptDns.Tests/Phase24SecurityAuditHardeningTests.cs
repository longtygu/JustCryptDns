using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using JustCryptDns.Core.Configuration;
using JustCryptDns.Core.Interfaces;
using JustCryptDns.Core.Ipc;
using JustCryptDns.Core.Models;
using JustCryptDns.Core.Security;
using JustCryptDns.Core.Services;
using JustCryptDns.DNS.Filtering;
using JustCryptDns.DNS.Resolver;
using JustCryptDns.DNS.Wire;
using JustCryptDns.Infrastructure.Ipc;
using JustCryptDns.Infrastructure.Updates;
using JustCryptDns.Network.Bypass;
using Microsoft.Extensions.Logging.Abstractions;

namespace JustCryptDns.Tests;

public sealed class Phase24SecurityAuditHardeningTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "jcd-phase24-sec-tests", Guid.NewGuid().ToString("N"));
    private readonly AppPaths _paths;

    public Phase24SecurityAuditHardeningTests()
    {
        _paths = new AppPaths(_tempRoot);
        _paths.EnsureCreated();
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore best-effort temp cleanup.
        }
    }

    private sealed class MemorySettingsStore(AppSettings? initial = null) : ISettingsStore
    {
        private AppSettings _current = (initial ?? new AppSettings()).Clone().Normalize();

        public SettingsLoadResult Load() => new(_current.Clone().Normalize(), SettingsLoadOutcome.Loaded);

        public Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
        {
            _current = settings.Clone().Normalize();
            return Task.CompletedTask;
        }
    }

    private sealed class DelegateHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(responder(request));
        }
    }

    private sealed class RebindingLoopbackDns : IDnsEngine
    {
        public event EventHandler<DnsEngineRuntimeStats>? StateChanged { add { } remove { } }
        public DnsEngineRuntimeStats GetStats() => new() { State = DnsEngineState.Running, ActiveResolverId = "r", ActiveResolverName = "r", ActiveProtocol = DnsProtocol.DnsOverHttps, ListenEndpoint = "127.0.0.1:53" };
        public Task<(bool Success, string? Error)> StartAsync(CancellationToken cancellationToken = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<(bool Success, string? Error)> RestartAsync(CancellationToken cancellationToken = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool Success, string? Error)> SwitchResolverAsync(string resolverId, CancellationToken cancellationToken = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<DnsQueryResult> ProbeActiveResolverAsync(CancellationToken cancellationToken = default) => Task.FromResult(new DnsQueryResult(true, [], 1, "r", DnsProtocol.DnsOverHttps));
        public Task<(bool Success, double LatencyMs, string Summary)> TestLocalProxyAsync(CancellationToken cancellationToken = default) => Task.FromResult((true, 1.0, "OK"));
        public Task<IReadOnlyList<IPAddress>> ResolveHostAsync(string host, bool includeIpv6 = false, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Loopback]);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public void PathSafetyGuard_TrustedGitHubUrls_AcceptsOfficialHostsAndRejectsSpoofedOrHttp()
    {
        Assert.True(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://github.com/longtygu/JustCryptDns/releases/download/v1.8.7/JustCryptDns-1.8.7-win-x64-portable.zip"));
        Assert.True(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://objects.githubusercontent.com/github-production-release-asset-2e65be/asset.zip"));
        Assert.True(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://release-assets.githubusercontent.com/pkg.exe"));

        Assert.False(PathSafetyGuard.IsTrustedGitHubDownloadUrl("http://github.com/longtygu/JustCryptDns/releases/download/v1.8.7/pkg.zip"));
        Assert.False(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://evil-attacker.example.com/github.com/pkg.zip"));
        Assert.False(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://notgithub.com/pkg.zip"));
        Assert.False(PathSafetyGuard.IsTrustedGitHubDownloadUrl("https://token@github.com/longtygu/JustCryptDns/pkg.zip"));
    }

    [Fact]
    public void PathSafetyGuard_SafePublicFeedUrls_BlocksHttpLoopbackLanAndImds()
    {
        Assert.True(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"));
        Assert.True(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://v.firebog.net/hosts/Easyprivacy.txt"));

        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("http://v.firebog.net/hosts/Easyprivacy.txt"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://localhost/hosts.txt"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://router.local/hosts.txt"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://127.0.0.1:8080/hosts.txt"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://169.254.169.254/latest/meta-data/"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://192.168.1.1/admin"));
        Assert.False(PathSafetyGuard.IsSafeHttpsPublicFeedUrl("https://10.0.0.5/internal"));
    }

    [Fact]
    public void PathSafetyGuard_ForbiddenProxyTargetIps_FlagsLoopbackAnyAndLinkLocal()
    {
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("127.0.0.1")));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("127.25.0.9")));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.IPv6Loopback));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("::ffff:127.0.0.1")));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("0.0.0.0")));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("169.254.169.254")));
        Assert.True(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("fe80::1")));

        Assert.False(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("1.1.1.1")));
        Assert.False(PathSafetyGuard.IsForbiddenProxyTargetIp(IPAddress.Parse("93.184.216.34")));
    }

    [Fact]
    public async Task GitHubUpdateService_PinsTrustedRepository_EnforcesChecksumEntry_BlocksZipSlip_AndGuardsUpdaterScript()
    {
        // 1. Tampered RepositoryOwner/RepositoryName in user-writable settings.json is ignored by default
        var tamperedSettings = new AppSettings();
        tamperedSettings.Updates.RepositoryOwner = "evil-attacker";
        tamperedSettings.Updates.RepositoryName = "TrojanRepo";

        Uri? requestedUri = null;
        using var settingsSvc = new SettingsService(new MemorySettingsStore(tamperedSettings), NullLogger<SettingsService>.Instance);
        using (var http = new HttpClient(new DelegateHttpHandler(req =>
        {
            requestedUri = req.RequestUri;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"tag_name":"v1.3.0","name":"v1.3.0","draft":false,"prerelease":false,"assets":[]}""", Encoding.UTF8, "application/json"),
            };
        })))
        using (var updater = new GitHubUpdateService(_paths, settingsSvc, NullLogger<GitHubUpdateService>.Instance, http, currentVersionOverride: "1.3.0"))
        {
            await updater.CheckForUpdatesAsync();
            Assert.NotNull(requestedUri);
            Assert.Equal("https://api.github.com/repos/longtygu/JustCryptDns/releases/latest", requestedUri!.AbsoluteUri);
        }

        // 2. ChecksumsUrl present without matching filename entry MUST fail closed (no silent downgrade to ChecksumVerified=false)
        byte[] validZip;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("JustCryptDns.exe");
                await using var entryStream = entry.Open();
                await entryStream.WriteAsync("MZ-test"u8.ToArray());
            }

            validZip = ms.ToArray();
        }

        var otherHash = Convert.ToHexString(SHA256.HashData("other"u8)).ToLowerInvariant();
        var incompleteManifest = $"{otherHash}  SomeOtherFile.zip\n";

        using (var http = new HttpClient(new DelegateHttpHandler(req =>
            req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(incompleteManifest) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(validZip) })))
        using (var updater = new GitHubUpdateService(_paths, settingsSvc, NullLogger<GitHubUpdateService>.Instance, http))
        {
            var rel = new UpdateReleaseInfo(
                "v1.9.0",
                "1.9.0",
                "1.9.0",
                "",
                DateTimeOffset.UtcNow,
                "",
                false,
                new UpdateAssetInfo("JustCryptDns-1.9.0-win-x64-portable.zip", "https://downloads.test/p.zip", validZip.Length, UpdatePackageKind.PortableZip, "https://downloads.test/SHA256SUMS.txt"));

            await Assert.ThrowsAsync<InvalidDataException>(() => updater.DownloadAndPrepareAsync(rel));
        }

        // 3. Zip-Slip path traversal entry (../escape.dll) is rejected before extraction
        byte[] zipSlipBytes;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                zip.CreateEntry("JustCryptDns.exe");
                zip.CreateEntry("../escape.dll");
            }

            zipSlipBytes = ms.ToArray();
        }

        var zipSlipHash = Convert.ToHexString(SHA256.HashData(zipSlipBytes)).ToLowerInvariant();
        var zipSlipSums = $"{zipSlipHash}  JustCryptDns-1.9.1-win-x64-portable.zip\n";
        using (var http = new HttpClient(new DelegateHttpHandler(req =>
            req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(zipSlipSums) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipSlipBytes) })))
        using (var updater = new GitHubUpdateService(_paths, settingsSvc, NullLogger<GitHubUpdateService>.Instance, http))
        {
            var rel = new UpdateReleaseInfo(
                "v1.9.1",
                "1.9.1",
                "1.9.1",
                "",
                DateTimeOffset.UtcNow,
                "",
                false,
                new UpdateAssetInfo("JustCryptDns-1.9.1-win-x64-portable.zip", "https://downloads.test/slip.zip", zipSlipBytes.Length, UpdatePackageKind.PortableZip, "https://downloads.test/SHA256SUMS.txt"));

            await Assert.ThrowsAsync<InvalidDataException>(() => updater.DownloadAndPrepareAsync(rel));
        }

        // 4. Unverified InstallerExe is refused before execution, and generated PowerShell script guards against ReparsePoint
        using (var http = new HttpClient(new DelegateHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound))))
        using (var updater = new GitHubUpdateService(_paths, settingsSvc, NullLogger<GitHubUpdateService>.Instance, http))
        {
            var fakeInstallerPath = Path.Combine(_tempRoot, "unverified-setup.exe");
            File.WriteAllText(fakeInstallerPath, "stub");
            var unverifiedInstaller = new PreparedUpdatePackage(
                "1.9.2",
                fakeInstallerPath,
                UpdatePackageKind.InstallerExe,
                StagingDirectory: null,
                ChecksumVerified: false,
                ExpectedSha256: null,
                ActualSha256: "abc");

            Assert.False(updater.LaunchPreparedUpdate(unverifiedInstaller, out var launchError));
            Assert.Contains("SHA-256", launchError ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        var script = GitHubUpdateService.BuildPortableUpdateScript(9999, @"C:\Staging", @"C:\Program Files\JustCryptDns", @"C:\Updates", isPortableMode: false);
        Assert.Contains("FileAttributes]::ReparsePoint", script, StringComparison.Ordinal);
    }

    [Fact]
    public void NamedPipeServiceClient_IsTrustedServerImagePath_DefendsAgainstPipeSquatting()
    {
        const string installDir = @"C:\Program Files\JustCryptDns";
        const string installedUiExe = @"C:\Program Files\JustCryptDns\JustCryptDns.exe";

        Assert.True(NamedPipeServiceClient.IsTrustedServerImagePath(
            @"C:\Program Files\JustCryptDns\JustCryptDns.Service.exe",
            installDir,
            installedUiExe));

        // Attacker binary named JustCryptDns.Service.exe in %TEMP% must be rejected
        Assert.False(NamedPipeServiceClient.IsTrustedServerImagePath(
            @"C:\Users\Attacker\AppData\Local\Temp\JustCryptDns.Service.exe",
            installDir,
            installedUiExe));

        // Arbitrary dotnet.exe or testhost.exe must NOT be trusted when client is the production JustCryptDns.exe
        Assert.False(NamedPipeServiceClient.IsTrustedServerImagePath(
            @"C:\Program Files\dotnet\dotnet.exe",
            installDir,
            installedUiExe));

        // In-process test runner (testhost.exe -> testhost.exe) remains allowed for integration tests
        Assert.True(NamedPipeServiceClient.IsTrustedServerImagePath(
            @"C:\TestRunner\testhost.exe",
            installDir,
            @"C:\TestRunner\testhost.exe"));
    }

    [Fact]
    public async Task LocalPacHttpServer_RejectsDnsRebindingHostHeadersWith403_AndAllowsLoopbackHosts()
    {
        await using var pacServer = new LocalPacHttpServer(
            IPAddress.Loopback,
            0,
            () => "function FindProxyForURL(url, host) { return 'DIRECT'; }",
            NullLogger.Instance);
        pacServer.Start();

        static async Task<string> SendRawGetAsync(int port, string hostHeader)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port);
            await using var stream = client.GetStream();
            var raw = Encoding.ASCII.GetBytes($"GET /proxy.pac HTTP/1.1\r\nHost: {hostHeader}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(raw);
            await stream.FlushAsync();
            using var reader = new StreamReader(stream, Encoding.ASCII);
            return await reader.ReadToEndAsync();
        }

        var okLoopback = await SendRawGetAsync(pacServer.BoundPort, $"127.0.0.1:{pacServer.BoundPort}");
        Assert.StartsWith("HTTP/1.1 200 OK", okLoopback, StringComparison.Ordinal);

        var okLocalhost = await SendRawGetAsync(pacServer.BoundPort, $"localhost:{pacServer.BoundPort}");
        Assert.StartsWith("HTTP/1.1 200 OK", okLocalhost, StringComparison.Ordinal);

        var rebindBlocked = await SendRawGetAsync(pacServer.BoundPort, $"rebind.evil-attacker.com:{pacServer.BoundPort}");
        Assert.StartsWith("HTTP/1.1 403 Forbidden", rebindBlocked, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LocalSmartBypassProxy_BlocksLoopbackImdsAndDnsReboundDestinationsWhenHardened()
    {
        using var localAdminService = new TcpListener(IPAddress.Loopback, 0);
        localAdminService.Start();
        var adminPort = ((IPEndPoint)localAdminService.LocalEndpoint).Port;
        var hitCount = 0;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        _ = Task.Run(async () =>
        {
            try
            {
                using var accepted = await localAdminService.AcceptTcpClientAsync(cts.Token);
                Interlocked.Increment(ref hitCount);
            }
            catch
            {
                // Expected: proxy must never connect to localAdminService.
            }
        }, cts.Token);

        var settings = new BypassSettings
        {
            CoverageMode = BypassCoverageMode.AllWebsitesSmart,
            ResolveTargetViaLocalDns = true,
        };
        settings.Normalize();

        await using var proxy = new LocalSmartBypassProxy(
            IPAddress.Loopback,
            0,
            () => 0,
            () => settings,
            () => false,
            new BypassRuleMatcher(),
            new UpstreamTunnelConnector(new RebindingLoopbackDns()),
            (_, _, _, _, _, _, _) => { },
            NullLogger.Instance,
            blockForbiddenDestinationIps: true);
        proxy.Start();

        static async Task<string> SendConnectAsync(int proxyPort, string targetAuthority, CancellationToken token)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, token);
            await using var stream = client.GetStream();
            var req = Encoding.ASCII.GetBytes($"CONNECT {targetAuthority} HTTP/1.1\r\nHost: {targetAuthority}\r\n\r\n");
            await stream.WriteAsync(req, token);
            await stream.FlushAsync(token);

            var buf = new byte[512];
            var read = await stream.ReadAsync(buf, token);
            return read > 0 ? Encoding.ASCII.GetString(buf, 0, read) : string.Empty;
        }

        // 1. Direct loopback IP targeting another local service port (e.g. Chrome DevTools / local admin port) -> 403 Forbidden
        var directLoopbackResp = await SendConnectAsync(proxy.BoundPort, $"127.0.0.1:{adminPort}", cts.Token);
        Assert.StartsWith("HTTP/1.1 403 Forbidden", directLoopbackResp, StringComparison.Ordinal);

        // 2. Cloud IMDS link-local IP -> 403 Forbidden
        var imdsResp = await SendConnectAsync(proxy.BoundPort, "169.254.169.254:80", cts.Token);
        Assert.StartsWith("HTTP/1.1 403 Forbidden", imdsResp, StringComparison.Ordinal);

        // 3. DNS-rebound external hostname resolving to 127.0.0.1 -> immediate 403 Forbidden, zero hits on localAdminService
        var reboundResp = await SendConnectAsync(proxy.BoundPort, $"rebind.attacker.example:{adminPort}", cts.Token);
        Assert.StartsWith("HTTP/1.1 403 Forbidden", reboundResp, StringComparison.Ordinal);
        Assert.Equal(0, Volatile.Read(ref hitCount));
    }

    [Fact]
    public void UdpTcpDnsUpstream_MatchesExpectedQuestion_EnforcesRfc5452QnameAndQtype()
    {
        var legitQueryWire = DnsPacket.CreateQuery("example.com", DnsRecordType.A, id: 0x4242);
        Assert.True(DnsPacket.TryParse(legitQueryWire, out var expectedPacket));

        var legitRespWire = DnsPacket.CreateErrorResponse(legitQueryWire, DnsResponseCode.NoError);
        Assert.True(UdpTcpDnsUpstream.MatchesExpectedQuestion(legitRespWire, expectedPacket));

        // Spoofed response with same TXID (0x4242) but wrong QNAME
        var wrongDomainQuery = DnsPacket.CreateQuery("spoofed.evil.com", DnsRecordType.A, id: 0x4242);
        var wrongDomainResp = DnsPacket.CreateErrorResponse(wrongDomainQuery, DnsResponseCode.NoError);
        Assert.False(UdpTcpDnsUpstream.MatchesExpectedQuestion(wrongDomainResp, expectedPacket));

        // Spoofed response with same TXID & QNAME but wrong QTYPE (TXT instead of A)
        var wrongTypeQuery = DnsPacket.CreateQuery("example.com", DnsRecordType.TXT, id: 0x4242);
        var wrongTypeResp = DnsPacket.CreateErrorResponse(wrongTypeQuery, DnsResponseCode.NoError);
        Assert.False(UdpTcpDnsUpstream.MatchesExpectedQuestion(wrongTypeResp, expectedPacket));
    }

    [Fact]
    public async Task DnsFilteringService_RejectsUntrustedBlocklistUrlsBeforeNetworkCall()
    {
        var initial = new AppSettings();
        initial.Filtering.Blocklists =
        [
            new DnsBlocklistSource
            {
                Id = "custom-http",
                Name = "Insecure HTTP Feed",
                Category = BlocklistCategory.Custom,
                SourceUrl = "http://example.com/hosts.txt",
                IsEnabled = true,
                IsBuiltIn = false,
            },
            new DnsBlocklistSource
            {
                Id = "custom-ssrf",
                Name = "Loopback SSRF Feed",
                Category = BlocklistCategory.Custom,
                SourceUrl = "https://127.0.0.1:9000/secret",
                IsEnabled = true,
                IsBuiltIn = false,
            },
        ];

        using var settingsSvc = new SettingsService(new MemorySettingsStore(initial), NullLogger<SettingsService>.Instance);
        var filtering = new DnsFilteringService(settingsSvc, NullLogger<DnsFilteringService>.Instance, _paths);

        var networkCalled = false;
        using var http = new HttpClient(new DelegateHttpHandler(_ =>
        {
            networkCalled = true;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("0.0.0.0 bad.example.com"),
            };
        }));

        var (httpOk, _, httpErr) = await filtering.UpdateBlocklistAsync("custom-http", http);
        Assert.False(httpOk);
        Assert.Contains("HTTPS", httpErr ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        var (ssrfOk, _, ssrfErr) = await filtering.UpdateBlocklistAsync("custom-ssrf", http);
        Assert.False(ssrfOk);
        Assert.Contains("private network", ssrfErr ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        Assert.False(networkCalled);
    }
}
