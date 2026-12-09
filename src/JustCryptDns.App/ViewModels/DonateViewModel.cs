using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace JustCryptDns.App.ViewModels;

public sealed partial class DonateTierItem : ObservableObject
{
    public DonateTierItem(
        string id,
        int amountVnd,
        string amountDisplay,
        string titleLocKey,
        string transferContent,
        string glyph,
        string qrPackUri)
    {
        Id = id;
        AmountVnd = amountVnd;
        AmountDisplay = amountDisplay;
        TitleLocKey = titleLocKey;
        TransferContent = transferContent;
        Glyph = glyph;
        QrPackUri = qrPackUri;
    }

    public string Id { get; }

    public int AmountVnd { get; }

    public string AmountDisplay { get; }

    public string TitleLocKey { get; }

    public string TransferContent { get; }

    public string Glyph { get; }

    public string QrPackUri { get; }

    [ObservableProperty]
    private bool _isSelected;
}

public sealed partial class DonateViewModel : ObservableObject
{
    public const string DefaultBankName = "VP Bank";
    public const string DefaultAccountNumber = "59182087777";
    public const string DefaultAccountHolder = "NGUYEN THANH LONG";

    [ObservableProperty]
    private DonateTierItem _selectedTier;

    public DonateViewModel()
    {
        Tiers =
        [
            new DonateTierItem(
                id: "10k",
                amountVnd: 10_000,
                amountDisplay: "10,000 đ",
                titleLocKey: "Donate_Tier_10k",
                transferContent: "mua cho long banh my",
                glyph: "\uED56",
                qrPackUri: "pack://application:,,,/JustCryptDns;component/Resources/Donate/qr-10k.jpg"),
            new DonateTierItem(
                id: "50k",
                amountVnd: 50_000,
                amountDisplay: "50,000 đ",
                titleLocKey: "Donate_Tier_50k",
                transferContent: "mua cho long coc tra sua",
                glyph: "\uEC32",
                qrPackUri: "pack://application:,,,/JustCryptDns;component/Resources/Donate/qr-50k.jpg"),
            new DonateTierItem(
                id: "100k",
                amountVnd: 100_000,
                amountDisplay: "100,000 đ",
                titleLocKey: "Donate_Tier_100k",
                transferContent: "mua cho long bat pho dac biet",
                glyph: "\uE735",
                qrPackUri: "pack://application:,,,/JustCryptDns;component/Resources/Donate/qr-100k.jpg"),
            new DonateTierItem(
                id: "200k",
                amountVnd: 200_000,
                amountDisplay: "200,000 đ",
                titleLocKey: "Donate_Tier_200k",
                transferContent: "mua cho long tien xang nua thang",
                glyph: "\uE804",
                qrPackUri: "pack://application:,,,/JustCryptDns;component/Resources/Donate/qr-200k.jpg"),
            new DonateTierItem(
                id: "500k",
                amountVnd: 500_000,
                amountDisplay: "500,000 đ",
                titleLocKey: "Donate_Tier_500k",
                transferContent: "ban phuoc ban loc",
                glyph: "\uEB52",
                qrPackUri: "pack://application:,,,/JustCryptDns;component/Resources/Donate/qr-500k.jpg"),
        ];

        _selectedTier = Tiers[0];
        _selectedTier.IsSelected = true;
    }

    public string BankName => DefaultBankName;

    public string AccountNumber => DefaultAccountNumber;

    public string AccountHolder => DefaultAccountHolder;

    public string AppLogoPackUri => "pack://application:,,,/JustCryptDns;component/Resources/AppLogo.png";

    public IReadOnlyList<DonateTierItem> Tiers { get; }

    partial void OnSelectedTierChanged(DonateTierItem? oldValue, DonateTierItem newValue)
    {
        if (oldValue is not null)
        {
            oldValue.IsSelected = false;
        }

        if (newValue is not null)
        {
            newValue.IsSelected = true;
        }
    }

    [RelayCommand]
    private void SelectTier(DonateTierItem? tier)
    {
        if (tier is null || ReferenceEquals(tier, SelectedTier))
        {
            return;
        }

        SelectedTier = tier;
    }
}
