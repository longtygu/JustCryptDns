using System.Windows;
using JustCryptDns.App.ViewModels;
using JustCryptDns.App.Views;
using JustCryptDns.Core.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JustCryptDns.App.Services;

public interface IDonateWindowService
{
    void Show(Window? owner = null);
}

public sealed class DonateWindowService : IDonateWindowService
{
    private readonly IServiceProvider _services;
    private readonly IAppearanceService _appearance;
    private readonly IProcessPerformanceService _performance;
    private readonly ILogger<DonateWindowService> _logger;
    private DonateWindow? _activeWindow;

    public DonateWindowService(
        IServiceProvider services,
        IAppearanceService appearance,
        IProcessPerformanceService performance,
        ILogger<DonateWindowService> logger)
    {
        _services = services;
        _appearance = appearance;
        _performance = performance;
        _logger = logger;
    }

    public void Show(Window? owner = null)
    {
        var app = Application.Current;
        if (app is null)
        {
            return;
        }

        if (!app.Dispatcher.CheckAccess())
        {
            app.Dispatcher.BeginInvoke(() => Show(owner));
            return;
        }

        if (_activeWindow is { } existing)
        {
            if (existing.WindowState == WindowState.Minimized)
            {
                existing.WindowState = WindowState.Normal;
            }

            existing.Activate();
            existing.Focus();
            return;
        }

        var vm = _services.GetRequiredService<DonateViewModel>();
        var window = new DonateWindow(vm, _appearance);

        var resolvedOwner = owner
            ?? app.Windows.OfType<AboutWindow>().FirstOrDefault(w => w.IsVisible)
            ?? (app.MainWindow is { IsVisible: true } main ? main : null);

        if (resolvedOwner is not null && !ReferenceEquals(resolvedOwner, window))
        {
            window.Owner = resolvedOwner;
        }
        else
        {
            window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        window.Closed += (_, _) =>
        {
            _activeWindow = null;
            _ = Task.Run(() => _performance.TrimWorkingSet());
        };

        _activeWindow = window;
        window.Show();
        window.Activate();
        _logger.LogDebug("Opened DonateWindow.");
    }
}
