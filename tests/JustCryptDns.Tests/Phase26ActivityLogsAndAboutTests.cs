using JustCryptDns.App.Localization;
using JustCryptDns.App.Services;
using JustCryptDns.App.ViewModels;
using JustCryptDns.Core.Configuration;
using JustCryptDns.Core.Interfaces;
using JustCryptDns.Core.Models;
using Microsoft.Extensions.Logging.Abstractions;

namespace JustCryptDns.Tests;

public sealed class Phase26ActivityLogsAndAboutTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "jcd-phase26-logs", Guid.NewGuid().ToString("N"));
    private readonly AppPaths _paths;

    public Phase26ActivityLogsAndAboutTests()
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
            // Ignore temp cleanup races.
        }
    }

    private sealed class StubBugCollector : IBugDiagnosticsCollector
    {
        public BugDiagnosticsSnapshot Capture() => new("1.9.0", "Windows 11", "Running", "Cloudflare", "Running", "AllWebsitesSmart", "Ethernet", []);
    }

    [Fact]
    public async Task ActivityLogsViewModel_ParsesServiceUiAndRecoveryLogs_FiltersBySourceLevelAndSearch_AndCleansOldFiles()
    {
        var today = DateTime.Now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        var serviceLog = Path.Combine(_paths.LogsDirectory, $"service-{today}.log");
        var uiLog = Path.Combine(_paths.LogsDirectory, $"ui-{today}.log");
        var oldRecoveryLog = Path.Combine(_paths.LogsDirectory, "recovery-20250101.log");

        File.WriteAllText(serviceLog,
            "2026-12-09 10:00:01.100 +07:00 [INF] JustCryptDns.DNS.Proxy.DnsEngineService: DNS engine started on 127.0.0.2:53\n" +
            "2026-12-09 10:01:05.250 +07:00 [ERR] JustCryptDns.DNS.DnsCrypt.DnsCryptProxyManager: Failed binding port 5354\n" +
            "   at DnsCryptProxyManager.Start()\n");

        File.WriteAllText(uiLog,
            "2026-12-09 10:02:10.500 +07:00 [WRN] JustCryptDns.App.Services.TrayIconService: Retrying service IPC reconnect\n");

        File.WriteAllText(oldRecoveryLog,
            "2026-12-09 09:55:00.000 +07:00 [INF] JustCryptDns.Recovery: Restored adapter DNS cleanly\n");

        using var vm = new ActivityLogsViewModel(_paths, NullLogger<ActivityLogsViewModel>.Instance);
        await vm.RefreshLogsAsync(force: true);

        Assert.Equal(4, vm.TotalEntriesCount);
        Assert.Equal(4, vm.VisibleEntriesCount);
        Assert.Equal(1, vm.WarningCount);
        Assert.Equal(1, vm.ErrorCount);
        Assert.True(vm.HasEntries);

        // Newest-first ordering: UI (10:02) -> Service ERR (10:01) -> Service INF (10:00) -> Recovery (09:55)
        Assert.Equal("UI", vm.FilteredEntries[0].Source);
        Assert.Equal("ERR", vm.FilteredEntries[1].Level);
        Assert.Contains("at DnsCryptProxyManager.Start()", vm.FilteredEntries[1].Message, StringComparison.Ordinal);
        Assert.Equal("DnsCryptProxyManager", vm.FilteredEntries[1].Component);

        // Source filter
        vm.SelectSourceCommand.Execute("Service");
        Assert.Equal(2, vm.VisibleEntriesCount);
        Assert.All(vm.FilteredEntries, e => Assert.Equal("Service", e.Source));

        // Level filter
        vm.SelectLevelCommand.Execute("ERR");
        Assert.Single(vm.FilteredEntries);
        Assert.Equal("ERR", vm.FilteredEntries[0].Level);

        // Search filter across all sources/levels
        vm.SelectSourceCommand.Execute("All");
        vm.SelectLevelCommand.Execute("All");
        vm.SearchQuery = "adapter DNS";
        Assert.Single(vm.FilteredEntries);
        Assert.Equal("Recovery", vm.FilteredEntries[0].Source);

        // CleanArchivedLogs removes only non-today archived logs and keeps today's logs intact
        var removed = ActivityLogsViewModel.CleanArchivedLogs(_paths.LogsDirectory);
        Assert.Equal(1, removed);
        Assert.False(File.Exists(oldRecoveryLog));
        Assert.True(File.Exists(serviceLog));
        Assert.True(File.Exists(uiLog));
    }

    [Fact]
    public void AboutViewModel_ExposesNewLogoAndUpdatedRecentReleaseStrings()
    {
        using var aboutVm = new AboutViewModel(
            _paths,
            new StubBugCollector(),
            new NavigationService(),
            NullLogger<AboutViewModel>.Instance);

        Assert.EndsWith("Resources/AppLogo.png", aboutVm.AppLogoPackUri, StringComparison.Ordinal);

        var loc = LocalizationManager.Instance;
        Assert.Contains("1.9.0", loc["About_RecentUpdates_Body"], StringComparison.Ordinal);
        Assert.Contains("1.8.9", loc["About_RecentUpdates_Body"], StringComparison.Ordinal);
        Assert.Contains("1.8.8", loc["About_RecentUpdates_Body"], StringComparison.Ordinal);
        Assert.False(string.IsNullOrWhiteSpace(loc["Nav_ActivityLogs"]));
    }
}
