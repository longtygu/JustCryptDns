using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using JustCryptDns.App.Converters;
using JustCryptDns.App.Localization;
using JustCryptDns.App.Services;
using JustCryptDns.App.Views;
using JustCryptDns.Core.Configuration;
using JustCryptDns.Core.Interfaces;
using JustCryptDns.Core.Ipc;
using JustCryptDns.Core.Models;
using JustCryptDns.Core.Services;
using JustCryptDns.DNS.Cache;
using JustCryptDns.DNS.Filtering;
using JustCryptDns.DNS.Wire;
using JustCryptDns.Network.Bypass;
using Microsoft.Extensions.Logging.Abstractions;

namespace JustCryptDns.Tests;

[Collection("WpfApplication")]
public sealed class Phase25PerformanceAndTrayModeTests
{
    private sealed class MemoryStore(AppSettings? initial = null) : ISettingsStore
    {
        private AppSettings _current = (initial ?? new AppSettings()).Clone().Normalize();

        public SettingsLoadResult Load() => new(_current.Clone().Normalize(), SettingsLoadOutcome.Loaded);

        public Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
        {
            _current = settings.Clone().Normalize();
            return Task.CompletedTask;
        }
    }

    private sealed class LoopbackDnsEngine : IDnsEngine
    {
        public event EventHandler<DnsEngineRuntimeStats>? StateChanged { add { } remove { } }
        public DnsEngineRuntimeStats GetStats() => new() { State = DnsEngineState.Running, ActiveResolverId = "r", ActiveResolverName = "Cloudflare", ActiveProtocol = DnsProtocol.DnsOverHttps, ListenEndpoint = "127.0.0.1:53" };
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

    private sealed class FakeOperationModeService : IOperationModeService
    {
        public OperationModeState CurrentState { get; private set; } = new(
            AppOperationMode.Auto,
            AppOperationMode.Balanced,
            default,
            null,
            MinimizeVisualEffects: false,
            IsApplying: false);

        public List<AppOperationMode> RequestedModes { get; } = [];

        public event EventHandler<OperationModeState>? StateChanged;

        public void Start() { }

        public Task SetModeAsync(AppOperationMode mode, CancellationToken cancellationToken = default)
        {
            RequestedModes.Add(mode);
            var effective = mode == AppOperationMode.Auto ? AppOperationMode.Balanced : mode;
            CurrentState = new OperationModeState(mode, effective, default, null, mode == AppOperationMode.Gaming, false);
            StateChanged?.Invoke(this, CurrentState);
            return Task.CompletedTask;
        }

        public OperationModeProfile GetProfileCopy(AppOperationMode mode) => new();
        public AutoModeRulesSettings GetAutoRulesCopy() => new();
        public Task UpdateModeProfileAsync(AppOperationMode mode, OperationModeProfile updatedProfile, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task UpdateAutoRulesAsync(AutoModeRulesSettings updatedRules, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task ResetModeToDefaultAsync(AppOperationMode mode, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public void Dispose() { }
    }

    private static byte[] CreateAResponse(ReadOnlySpan<byte> requestWire, IPAddress ip, uint ttlSeconds)
    {
        var baseResp = DnsPacket.CreateErrorResponse(requestWire, DnsResponseCode.NoError);
        BinaryPrimitives.WriteUInt16BigEndian(baseResp.AsSpan(6, 2), 1);

        using var ms = new MemoryStream();
        ms.Write(baseResp);
        Span<byte> rr = stackalloc byte[16];
        rr[0] = 0xC0;
        rr[1] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(rr[2..4], (ushort)DnsRecordType.A);
        BinaryPrimitives.WriteUInt16BigEndian(rr[4..6], 1);
        BinaryPrimitives.WriteUInt32BigEndian(rr[6..10], ttlSeconds);
        BinaryPrimitives.WriteUInt16BigEndian(rr[10..12], 4);
        ip.GetAddressBytes().CopyTo(rr[12..16]);
        ms.Write(rr);
        return ms.ToArray();
    }

    [Fact]
    public void DnsCacheService_FastPathQuestionLookup_AndPriorityQueueCapacityEvictionWork()
    {
        var now = DateTimeOffset.UtcNow;
        var initial = new AppSettings();
        initial.Cache.IsCacheEnabled = true;
        initial.Cache.MaxEntries = 100;
        initial.Cache.MinPositiveTtlSeconds = 10;
        initial.Cache.MaxPositiveTtlSeconds = 3600;

        using var settings = new SettingsService(new MemoryStore(initial), NullLogger<SettingsService>.Instance);
        var cache = new DnsCacheService(settings, () => now);

        // 1. Insert 220 entries with ascending TTLs; bounded PriorityQueue eviction must cap size and keep newest entries.
        for (var i = 0; i < 220; i++)
        {
            var q = DnsPacket.CreateQuery($"host{i}.example.test", DnsRecordType.A, id: (ushort)(1000 + i));
            var r = CreateAResponse(q, IPAddress.Parse("93.184.216.34"), ttlSeconds: (uint)(30 + i * 5));
            cache.StoreResponse(q, r);
        }

        var stats = cache.GetStats();
        Assert.InRange(stats.CurrentEntries, 1, 100);

        // 2. Fast-path overload avoids re-parsing the query wire while rewriting TXID and remaining TTL.
        var newestQuery = DnsPacket.CreateQuery("host219.example.test", DnsRecordType.A, id: 0xBEEF);
        Assert.True(cache.TryGetResponse(newestQuery, 0xBEEF, "host219.example.test", (ushort)DnsRecordType.A, out var cachedBytes, out _));
        Assert.True(DnsPacket.TryReadTransactionId(cachedBytes, out var rxId));
        Assert.Equal((ushort)0xBEEF, rxId);

        // Oldest entry (host0) should have been evicted first.
        var oldestQuery = DnsPacket.CreateQuery("host0.example.test", DnsRecordType.A, id: 0x1111);
        Assert.False(cache.TryGetResponse(oldestQuery, 0x1111, "host0.example.test", (ushort)DnsRecordType.A, out _, out _));
    }

    [Fact]
    public async Task DnsFilteringService_FrozenMergedBlocklist_MatchesSubdomainsAndRebuildsOnToggle()
    {
        using var settings = new SettingsService(new MemoryStore(), NullLogger<SettingsService>.Instance);
        var filtering = new DnsFilteringService(settings, NullLogger<DnsFilteringService>.Instance);

        // Seed ad domain and subdomain match via merged FrozenDictionary
        var blocked = filtering.EvaluateDomain("cdn.sub.ad.doubleclick.net");
        Assert.True(blocked.IsBlocked);
        Assert.Equal(FilterAction.BlockedByBlocklist, blocked.Action);

        // Clean domain returns fast-path Allowed
        var allowed = filtering.EvaluateDomain("github.com");
        Assert.False(allowed.IsBlocked);
        Assert.Equal(FilterAction.Allowed, allowed.Action);

        // Disabling the advertising blocklist rebuilds FrozenDictionary snapshot immediately
        await filtering.SetBlocklistEnabledAsync("list-ads-stevenblack", false);
        var afterDisable = filtering.EvaluateDomain("cdn.sub.ad.doubleclick.net");
        Assert.False(afterDisable.IsBlocked);
    }

    [Fact]
    public async Task LocalSmartBypassProxy_HandlesFragmentedConnectHeaders_AndRelaysMultiMegabyteBurstAccurately()
    {
        const int payloadSize = 1024 * 1024; // 1 MB burst across multiple 64 KB chunks
        var expectedPayload = new byte[payloadSize];
        for (var i = 0; i < expectedPayload.Length; i++)
        {
            expectedPayload[i] = (byte)((i * 31) & 0xFF);
        }

        using var upstreamServer = new TcpListener(IPAddress.Loopback, 0);
        upstreamServer.Start();
        var upstreamPort = ((IPEndPoint)upstreamServer.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serverTask = Task.Run(async () =>
        {
            using var conn = await upstreamServer.AcceptTcpClientAsync(cts.Token);
            await using var s = conn.GetStream();
            var rx = new byte[payloadSize];
            await s.ReadExactlyAsync(rx, cts.Token);
            await s.WriteAsync(rx, cts.Token);
            conn.Client.Shutdown(SocketShutdown.Send);
        }, cts.Token);

        var bypassSettings = new BypassSettings
        {
            CoverageMode = BypassCoverageMode.RuleListOnly,
        };
        bypassSettings.Normalize();

        await using var proxy = new LocalSmartBypassProxy(
            IPAddress.Loopback,
            0,
            () => 0,
            () => bypassSettings,
            () => false,
            new BypassRuleMatcher(),
            new UpstreamTunnelConnector(new LoopbackDnsEngine()),
            (_, _, _, _, _, _, _) => { },
            NullLogger.Instance,
            blockForbiddenDestinationIps: false);
        proxy.Start();

        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token);
        await using var stream = client.GetStream();

        // Send fragmented HTTP CONNECT header in 2 parts to verify ReadHttpHeadersWithTrailingAsync without Peek spin-wait
        var part1 = Encoding.ASCII.GetBytes($"CONNECT burst.test:{upstreamPort} HTTP/1.1\r\n");
        var part2 = Encoding.ASCII.GetBytes($"Host: burst.test:{upstreamPort}\r\n\r\n");
        await stream.WriteAsync(part1, cts.Token);
        await Task.Delay(10, cts.Token);
        await stream.WriteAsync(part2, cts.Token);

        var respBuf = new byte[64];
        var respRead = await stream.ReadAsync(respBuf, cts.Token);
        var respText = Encoding.ASCII.GetString(respBuf, 0, respRead);
        Assert.StartsWith("HTTP/1.1 200 Connection Established", respText, StringComparison.Ordinal);

        // Relay 1 MB out and read 1 MB echo back through optimized CopyOneDirectionAsync
        var writeTask = Task.Run(async () =>
        {
            await stream.WriteAsync(expectedPayload, cts.Token);
            client.Client.Shutdown(SocketShutdown.Send);
        }, cts.Token);

        var echoed = new byte[payloadSize];
        await stream.ReadExactlyAsync(echoed, cts.Token);
        await writeTask;
        await serverTask;

        Assert.Equal(expectedPayload, echoed);
    }

    [Fact]
    public void TrayControlCenterWindow_RendersFiveOperationModes_AndSwitchesModeOnClick()
    {
        RunOnStaThread(() =>
        {
            EnsureApplicationResources();

            var fakeOpMode = new FakeOperationModeService();
            using var settings = new SettingsService(new MemoryStore(), NullLogger<SettingsService>.Instance);

            var popup = new TrayControlCenterWindow(
                serviceClient: null,
                localEngine: new LoopbackDnsEngine(),
                bypassEngine: null,
                gamingEngine: null,
                settings: settings,
                firewall: null,
                cache: null,
                openRequested: null,
                exitRequested: null,
                operationMode: fakeOpMode);

            try
            {
                Assert.True(popup.Width >= 350);
                popup.RefreshState();

                // Auto mode shows "Auto -> Balanced" style badge
                Assert.Contains("→", popup.ActiveModeBadgeText.Text, StringComparison.Ordinal);

                // Switch to Security mode directly via Tray Control Center
                popup.SelectModeAsync(AppOperationMode.Security).GetAwaiter().GetResult();

                Assert.Equal([AppOperationMode.Security], fakeOpMode.RequestedModes);
                Assert.Equal(AppOperationMode.Security, fakeOpMode.CurrentState.SelectedMode);
                Assert.DoesNotContain("→", popup.ActiveModeBadgeText.Text, StringComparison.Ordinal);
                Assert.Equal(FontWeights.Bold, popup.LabelModeSecurity.FontWeight);
                Assert.Equal(FontWeights.Normal, popup.LabelModeAuto.FontWeight);
            }
            finally
            {
                popup.Close();
            }
        });
    }

    private static void RunOnStaThread(Action action)
    {
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                captured = ex;
            }
            finally
            {
                System.Windows.Threading.Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (captured is not null)
        {
            throw new Xunit.Sdk.XunitException($"STA test failed: {captured}");
        }
    }

    private static void EnsureApplicationResources()
    {
        Application.ResourceAssembly ??= typeof(JustCryptDns.App.App).Assembly;
        var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        if (app.Resources.MergedDictionaries.Count == 0)
        {
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/JustCryptDns;component/Themes/Dark.xaml", UriKind.Absolute),
            });
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/JustCryptDns;component/Styles/Controls.xaml", UriKind.Absolute),
            });

            app.Resources["BoolToVisibility"] = new BoolToVisibilityConverter();
            app.Resources["InverseBoolToVisibility"] = new BoolToVisibilityConverter { Invert = true };
            app.Resources["NullToVisibility"] = new NullToVisibilityConverter();
            app.Resources["NullToCollapsed"] = new NullToVisibilityConverter { Invert = true };
            app.Resources["EnumEquals"] = new EnumEqualsConverter();
            app.Resources["InverseBool"] = new InverseBoolConverter();
            app.Resources["BoolEquals"] = new BoolEqualsConverter();
            app.Resources["AddressList"] = new AddressListConverter();
            app.Resources["LinkSpeed"] = new LinkSpeedConverter();
            app.Resources["WidthToColumns"] = new WidthToColumnsConverter();
            app.Resources["WidthToFiveColumns"] = new WidthToColumnsConverter { TwoColumnMin = 400, ThreeColumnMin = 640, FourColumnMin = 860, MaxColumns = 5 };
            app.Resources["NoAdapterVisibility"] = new NoAdapterVisibilityConverter();
            app.Resources["LocKey"] = new LocKeyConverter();
            app.Resources["LocFormat"] = new LocFormatConverter();
        }
    }
}
