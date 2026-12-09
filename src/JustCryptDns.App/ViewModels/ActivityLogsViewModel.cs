using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustCryptDns.App.Localization;
using JustCryptDns.Core.Configuration;
using JustCryptDns.Core.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace JustCryptDns.App.ViewModels;

public sealed record ActivityLogEntry(
    DateTimeOffset Timestamp,
    string TimeDisplay,
    string Source,
    string SourceShort,
    string Level,
    string Component,
    string FullComponent,
    string Message,
    string RawLine,
    string FileName);

public sealed record ActivityLogLoadResult(
    IReadOnlyList<ActivityLogEntry> Entries,
    int FileCount,
    long TotalBytes,
    string Fingerprint);

public sealed partial class ActivityLogsViewModel : PageViewModel
{
    public const int MaxLoadedEntries = 2000;
    private const long MaxTailBytesPerFile = 512 * 1024;

    private static readonly Regex SerilogLineRegex = new(
        @"^(?<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+[+-]\d{2}:\d{2})\s+\[(?<lvl>[A-Z]{3})\]\s+(?<rest>.*)$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(50));

    private readonly IAppPaths _paths;
    private readonly ILogger<ActivityLogsViewModel> _logger;
    private readonly List<ActivityLogEntry> _allEntries = [];
    private DispatcherTimer? _refreshTimer;
    private bool _isLoading;
    private bool _isShellSuspended;
    private bool _isActive;
    private string _lastFingerprint = string.Empty;

    [ObservableProperty] private string _selectedSource = "All";
    [ObservableProperty] private string _selectedLevel = "All";
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private bool _isAutoRefreshEnabled = true;

    [ObservableProperty] private int _totalEntriesCount;
    [ObservableProperty] private int _visibleEntriesCount;
    [ObservableProperty] private int _warningCount;
    [ObservableProperty] private int _errorCount;
    [ObservableProperty] private string _filesSummaryText = "0";
    [ObservableProperty] private string? _feedbackMessage;
    [ObservableProperty] private bool _hasEntries;

    public ActivityLogsViewModel(
        IAppPaths paths,
        ILogger<ActivityLogsViewModel> logger)
        : base("Nav_ActivityLogs", "Page_ActivityLogs_Subtitle")
    {
        _paths = paths;
        _logger = logger;
    }

    public ObservableCollection<ActivityLogEntry> FilteredEntries { get; } = [];

    public bool IsSourceAll => string.Equals(SelectedSource, "All", StringComparison.OrdinalIgnoreCase);
    public bool IsSourceService => string.Equals(SelectedSource, "Service", StringComparison.OrdinalIgnoreCase);
    public bool IsSourceUi => string.Equals(SelectedSource, "UI", StringComparison.OrdinalIgnoreCase);
    public bool IsSourceRecovery => string.Equals(SelectedSource, "Recovery", StringComparison.OrdinalIgnoreCase);

    public bool IsLevelAll => string.Equals(SelectedLevel, "All", StringComparison.OrdinalIgnoreCase);
    public bool IsLevelInfo => string.Equals(SelectedLevel, "INF", StringComparison.OrdinalIgnoreCase);
    public bool IsLevelWarning => string.Equals(SelectedLevel, "WRN", StringComparison.OrdinalIgnoreCase);
    public bool IsLevelError => string.Equals(SelectedLevel, "ERR", StringComparison.OrdinalIgnoreCase);
    public bool IsLevelDebug => string.Equals(SelectedLevel, "DBG", StringComparison.OrdinalIgnoreCase);

    public override void OnNavigatedTo()
    {
        _isActive = true;
        _ = RefreshLogsAsync(force: true);
        EnsureTimerState();
    }

    public override void OnNavigatedFrom()
    {
        _isActive = false;
        StopTimer();
    }

    public override void OnShellSuspended()
    {
        _isShellSuspended = true;
        StopTimer();
    }

    public override void OnShellResumed()
    {
        _isShellSuspended = false;
        if (_isActive)
        {
            _ = RefreshLogsAsync(force: false);
            EnsureTimerState();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _isActive = false;
            StopTimer();
        }

        base.Dispose(disposing);
    }

    partial void OnSelectedSourceChanged(string value)
    {
        OnPropertyChanged(nameof(IsSourceAll));
        OnPropertyChanged(nameof(IsSourceService));
        OnPropertyChanged(nameof(IsSourceUi));
        OnPropertyChanged(nameof(IsSourceRecovery));
        ApplyFilter();
    }

    partial void OnSelectedLevelChanged(string value)
    {
        OnPropertyChanged(nameof(IsLevelAll));
        OnPropertyChanged(nameof(IsLevelInfo));
        OnPropertyChanged(nameof(IsLevelWarning));
        OnPropertyChanged(nameof(IsLevelError));
        OnPropertyChanged(nameof(IsLevelDebug));
        ApplyFilter();
    }

    partial void OnSearchQueryChanged(string value) => ApplyFilter();

    partial void OnIsAutoRefreshEnabledChanged(bool value) => EnsureTimerState();

    [RelayCommand]
    private void SelectSource(string? source)
    {
        if (!string.IsNullOrWhiteSpace(source))
        {
            SelectedSource = source;
        }
    }

    [RelayCommand]
    private void SelectLevel(string? level)
    {
        if (!string.IsNullOrWhiteSpace(level))
        {
            SelectedLevel = level;
        }
    }

    [RelayCommand]
    private Task RefreshAsync() => RefreshLogsAsync(force: true);

    [RelayCommand]
    private void CopyFiltered()
    {
        if (FilteredEntries.Count == 0)
        {
            return;
        }

        try
        {
            var sb = new StringBuilder(FilteredEntries.Count * 120);
            foreach (var entry in FilteredEntries)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"[{entry.SourceShort}] {entry.RawLine}");
            }

            Clipboard.SetText(sb.ToString());
            FeedbackMessage = string.Format(
                CultureInfo.CurrentCulture,
                LocalizationManager.Instance["ActivityLog_CopiedFeedback"],
                FilteredEntries.Count);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogDebug(ex, "Could not copy activity logs to clipboard.");
        }
    }

    [RelayCommand]
    private void ExportFiltered()
    {
        if (FilteredEntries.Count == 0)
        {
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = LocalizationManager.Instance["ActivityLog_Export"],
            Filter = "Log files (*.log)|*.log|Text files (*.txt)|*.txt",
            FileName = $"JustCryptDns-activity-{DateTime.Now:yyyyMMdd-HHmmss}.log",
        };

        if (dialog.ShowDialog() != true || string.IsNullOrWhiteSpace(dialog.FileName))
        {
            return;
        }

        try
        {
            var sb = new StringBuilder(FilteredEntries.Count * 120);
            foreach (var entry in FilteredEntries)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"[{entry.SourceShort}] {entry.RawLine}");
            }

            File.WriteAllText(dialog.FileName, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            FeedbackMessage = string.Format(
                CultureInfo.CurrentCulture,
                LocalizationManager.Instance["ActivityLog_ExportedFeedback"],
                FilteredEntries.Count,
                Path.GetFileName(dialog.FileName));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Failed to export activity logs.");
            FeedbackMessage = ex.Message;
        }
    }

    [RelayCommand]
    private void OpenLogsFolder()
    {
        try
        {
            Directory.CreateDirectory(_paths.LogsDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_paths.LogsDirectory}\"")
            {
                UseShellExecute = true,
            });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogWarning(ex, "Failed to open logs folder.");
        }
    }

    [RelayCommand]
    private async Task CleanOldLogsAsync()
    {
        var removed = await Task.Run(() => CleanArchivedLogs(_paths.LogsDirectory)).ConfigureAwait(true);
        FeedbackMessage = string.Format(
            CultureInfo.CurrentCulture,
            LocalizationManager.Instance["ActivityLog_CleanedFeedback"],
            removed);
        await RefreshLogsAsync(force: true).ConfigureAwait(true);
    }

    public async Task RefreshLogsAsync(bool force = false)
    {
        if (_isLoading)
        {
            return;
        }

        _isLoading = true;
        try
        {
            var logsDir = _paths.LogsDirectory;
            var prevFingerprint = force ? string.Empty : _lastFingerprint;
            var result = await Task.Run(() => LoadFromDirectory(logsDir, MaxLoadedEntries, prevFingerprint)).ConfigureAwait(false);
            if (result is null)
            {
                return;
            }

            void Apply()
            {
                _lastFingerprint = result.Fingerprint;
                _allEntries.Clear();
                _allEntries.AddRange(result.Entries);

                TotalEntriesCount = _allEntries.Count;
                var warns = 0;
                var errs = 0;
                foreach (var e in _allEntries)
                {
                    if (e.Level is "WRN")
                    {
                        warns++;
                    }
                    else if (e.Level is "ERR" or "FTL")
                    {
                        errs++;
                    }
                }

                WarningCount = warns;
                ErrorCount = errs;
                FilesSummaryText = result.FileCount == 0
                    ? "0"
                    : $"{result.FileCount} · {FormatBytes(result.TotalBytes)}";

                ApplyFilter();
            }

            if (Application.Current?.Dispatcher is { } dispatcher && !dispatcher.CheckAccess())
            {
                await dispatcher.InvokeAsync(Apply);
            }
            else
            {
                Apply();
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogDebug(ex, "Activity log refresh failed.");
        }
        finally
        {
            _isLoading = false;
        }
    }

    private void ApplyFilter()
    {
        var source = SelectedSource;
        var level = SelectedLevel;
        var query = SearchQuery?.Trim() ?? string.Empty;

        FilteredEntries.Clear();
        foreach (var entry in _allEntries)
        {
            if (!string.Equals(source, "All", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(entry.Source, source, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.Equals(level, "All", StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(level, "ERR", StringComparison.OrdinalIgnoreCase))
                {
                    if (entry.Level is not ("ERR" or "FTL"))
                    {
                        continue;
                    }
                }
                else if (!string.Equals(entry.Level, level, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            if (query.Length > 0
                && !entry.Message.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !entry.Component.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !entry.FullComponent.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !entry.Source.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !entry.FileName.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            FilteredEntries.Add(entry);
        }

        VisibleEntriesCount = FilteredEntries.Count;
        HasEntries = FilteredEntries.Count > 0;
    }

    private void EnsureTimerState()
    {
        if (!_isActive || _isShellSuspended || !IsAutoRefreshEnabled)
        {
            StopTimer();
            return;
        }

        if (_refreshTimer is null && Application.Current?.Dispatcher is { } dispatcher)
        {
            _refreshTimer = new DispatcherTimer(
                TimeSpan.FromSeconds(2),
                DispatcherPriority.Background,
                (_, _) => _ = RefreshLogsAsync(force: false),
                dispatcher);
        }

        _refreshTimer?.Start();
    }

    private void StopTimer()
    {
        if (_refreshTimer is not null)
        {
            _refreshTimer.Stop();
            _refreshTimer = null;
        }
    }

    internal static ActivityLogLoadResult? LoadFromDirectory(
        string logsDirectory,
        int maxEntries = MaxLoadedEntries,
        string? skipIfFingerprintMatches = null)
    {
        if (string.IsNullOrWhiteSpace(logsDirectory)
            || !Directory.Exists(logsDirectory)
            || PathSafetyGuard.HasReparsePoint(logsDirectory))
        {
            return new ActivityLogLoadResult([], 0, 0, "empty");
        }

        FileInfo[] files;
        try
        {
            files = new DirectoryInfo(logsDirectory)
                .GetFiles("*.log", SearchOption.TopDirectoryOnly)
                .Where(f => !PathSafetyGuard.HasReparsePoint(f.FullName, logsDirectory))
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ActivityLogLoadResult([], 0, 0, "err");
        }

        var totalBytes = 0L;
        var fpBuilder = new StringBuilder(files.Length * 48);
        foreach (var file in files)
        {
            totalBytes += file.Length;
            fpBuilder.Append(file.Name).Append('|').Append(file.Length).Append('|').Append(file.LastWriteTimeUtc.Ticks).Append(';');
        }

        var fingerprint = fpBuilder.ToString();
        if (!string.IsNullOrEmpty(skipIfFingerprintMatches)
            && string.Equals(skipIfFingerprintMatches, fingerprint, StringComparison.Ordinal))
        {
            return null;
        }

        var collected = new List<ActivityLogEntry>(Math.Min(maxEntries, 512));
        // Read up to the 12 most recently modified log files (covers today + recent days across Service/UI/Recovery).
        foreach (var file in files.Take(12))
        {
            var (source, sourceShort) = ClassifyLogSource(file.Name);
            var parsed = ReadLogFileTail(file.FullName, file.Name, source, sourceShort);
            collected.AddRange(parsed);
        }

        collected.Sort((a, b) => b.Timestamp.CompareTo(a.Timestamp));
        if (collected.Count > maxEntries)
        {
            collected.RemoveRange(maxEntries, collected.Count - maxEntries);
        }

        return new ActivityLogLoadResult(collected, files.Length, totalBytes, fingerprint);
    }

    internal static (string Source, string SourceShort) ClassifyLogSource(string fileName)
    {
        if (fileName.StartsWith("service", StringComparison.OrdinalIgnoreCase))
        {
            return ("Service", "SVC");
        }

        if (fileName.StartsWith("ui", StringComparison.OrdinalIgnoreCase))
        {
            return ("UI", "UI");
        }

        if (fileName.StartsWith("recovery", StringComparison.OrdinalIgnoreCase))
        {
            return ("Recovery", "REC");
        }

        return ("Other", "LOG");
    }

    internal static List<ActivityLogEntry> ReadLogFileTail(string fullPath, string fileName, string source, string sourceShort)
    {
        var result = new List<ActivityLogEntry>();
        try
        {
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var truncatedStart = false;
            if (fs.Length > MaxTailBytesPerFile)
            {
                fs.Seek(-MaxTailBytesPerFile, SeekOrigin.End);
                truncatedStart = true;
            }

            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            if (truncatedStart)
            {
                _ = reader.ReadLine(); // Discard partial first line after mid-file seek.
            }

            ActivityLogEntry? current = null;
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var match = SerilogLineRegex.Match(line);
                if (match.Success)
                {
                    if (current is not null)
                    {
                        result.Add(current);
                    }

                    var tsText = match.Groups["ts"].Value;
                    var level = match.Groups["lvl"].Value;
                    var rest = match.Groups["rest"].Value;
                    var timestamp = DateTimeOffset.TryParse(tsText, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsedTs)
                        ? parsedTs
                        : DateTimeOffset.MinValue;

                    string fullComponent;
                    string message;
                    var colonIdx = rest.IndexOf(": ", StringComparison.Ordinal);
                    if (colonIdx > 0 && colonIdx < 120 && !rest[..colonIdx].Contains(' '))
                    {
                        fullComponent = rest[..colonIdx].Trim();
                        message = rest[(colonIdx + 2)..].Trim();
                    }
                    else
                    {
                        fullComponent = source;
                        message = rest.Trim();
                    }

                    var shortComponent = ShortenComponentName(fullComponent);
                    var timeDisplay = timestamp == DateTimeOffset.MinValue
                        ? tsText
                        : timestamp.ToLocalTime().ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

                    current = new ActivityLogEntry(
                        timestamp,
                        timeDisplay,
                        source,
                        sourceShort,
                        level,
                        shortComponent,
                        fullComponent,
                        message,
                        line,
                        fileName);
                }
                else if (current is not null)
                {
                    current = current with
                    {
                        Message = $"{current.Message}\n{line.TrimEnd()}",
                        RawLine = $"{current.RawLine}\n{line.TrimEnd()}",
                    };
                }
            }

            if (current is not null)
            {
                result.Add(current);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RegexMatchTimeoutException)
        {
            // Skip unreadable or rotating log files cleanly.
        }

        return result;
    }

    internal static int CleanArchivedLogs(string logsDirectory)
    {
        if (string.IsNullOrWhiteSpace(logsDirectory)
            || !Directory.Exists(logsDirectory)
            || PathSafetyGuard.HasReparsePoint(logsDirectory))
        {
            return 0;
        }

        var todayToken = DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var removed = 0;
        foreach (var file in Directory.GetFiles(logsDirectory, "*.log", SearchOption.TopDirectoryOnly))
        {
            if (PathSafetyGuard.HasReparsePoint(file, logsDirectory))
            {
                continue;
            }

            var name = Path.GetFileName(file);
            if (name.Contains(todayToken, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                File.Delete(file);
                removed++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Active/locked files are safely skipped.
            }
        }

        return removed;
    }

    private static string ShortenComponentName(string fullComponent)
    {
        if (string.IsNullOrWhiteSpace(fullComponent))
        {
            return "App";
        }

        var lastDot = fullComponent.LastIndexOf('.');
        return lastDot >= 0 && lastDot < fullComponent.Length - 1
            ? fullComponent[(lastDot + 1)..]
            : fullComponent;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return $"{bytes / 1024.0:0.0} KB";
        }

        return $"{bytes / (1024.0 * 1024.0):0.00} MB";
    }
}
