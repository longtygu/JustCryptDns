using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using JustCryptDns.App.Services;
using JustCryptDns.App.ViewModels;
using JustCryptDns.Infrastructure.Windows;

namespace JustCryptDns.App.Views;

public partial class DonateWindow : Window
{
    private readonly IAppearanceService _appearance;

    public DonateWindow(DonateViewModel viewModel, IAppearanceService appearance)
    {
        _appearance = appearance;
        InitializeComponent();
        DataContext = viewModel;
        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible)
            {
                HideNativeCaptionButtons();
            }
        };
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        _appearance.AttachSecondaryWindow(this);
        HideNativeCaptionButtons();
    }

    private void HideNativeCaptionButtons()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            DwmInterop.TryHideNativeCaptionButtons(hwnd);
        }
    }

    private void OnWindowPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            Close();
            e.Handled = true;
        }
    }

    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
