using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using CyberIncidentCollector.Services;
using CyberIncidentCollector.Sources;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Views;

public partial class SettingsWindow : Window
{
    public sealed class SourceItem
    {
        public required string Id { get; init; }
        public required string Name { get; init; }
        public required string Kind { get; init; }
        public string? Url { get; init; }
        public bool IsCustom { get; init; }
        public bool Enabled { get; set; }

        public string Detail => Url ?? Id;
        public Visibility RemoveVisibility => IsCustom ? Visibility.Visible : Visibility.Collapsed;
    }

    private readonly ObservableCollection<string> _keywords;
    private readonly ObservableCollection<SourceItem> _sources;

    public SettingsWindow(AppSettings settings)
    {
        InitializeComponent();

        IntervalBox.Text = settings.RefreshMinutes.ToString(CultureInfo.InvariantCulture);
        LanguageBox.SelectedItem = LanguageBox.Items.Cast<ComboBoxItem>().FirstOrDefault(i => (string)i.Tag == settings.Language)
            ?? LanguageBox.Items[0];
        _keywords = new(settings.Keywords);
        KeywordList.ItemsSource = _keywords;

        _sources = new(SourceCatalog.CreateAll(settings).Select(s => new SourceItem
        {
            Id = s.Id,
            Name = s.Name,
            Kind = s switch
            {
                RssSource { IsCustom: true } => Strings.Settings_KindCustom,
                RssSource => "RSS",
                _ when SourceCatalog.IsPlugin(s) => "Plugin",
                _ => "API",
            },
            Url = (s as RssSource)?.Url,
            IsCustom = s is RssSource { IsCustom: true },
            Enabled = !settings.DisabledSources.Contains(s.Id),
        }));
        SourceList.ItemsSource = _sources;

        var errors = SourceCatalog.Errors;
        SourcesHint.Text = Strings.Format(Strings.Settings_PluginHint, SourceCatalog.PluginDir) +
            (errors.Count > 0 ? $"\n⚠ {string.Join("\n⚠ ", errors)}" : "");
    }

    /// <summary>The edited settings, set when the user saved.</summary>
    public AppSettings? Result { get; private set; }

    private void AddKeyword_Click(object sender, RoutedEventArgs e) => AddKeyword();

    private void KeywordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        AddKeyword();
        e.Handled = true; // don't trigger the default "Speichern" button
    }

    private void AddKeyword()
    {
        var keyword = KeywordBox.Text.Trim();
        if (keyword.Length > 0 && !_keywords.Contains(keyword, StringComparer.OrdinalIgnoreCase))
            _keywords.Add(keyword);
        KeywordBox.Clear();
        KeywordBox.Focus();
    }

    private void RemoveKeyword_Click(object sender, RoutedEventArgs e) =>
        _keywords.Remove((string)((FrameworkElement)sender).DataContext);

    private void AddFeed_Click(object sender, RoutedEventArgs e)
    {
        var name = FeedNameBox.Text.Trim();
        var url = FeedUrlBox.Text.Trim();
        if (name.Length == 0 || !Text.IsWebUrl(url))
        {
            ErrorText.Text = Strings.Settings_ErrorFeed;
            return;
        }
        var id = new RssSource(name, url).Id;
        if (_sources.Any(s => s.Id == id))
        {
            ErrorText.Text = Strings.Settings_ErrorFeedExists;
            return;
        }

        _sources.Add(new SourceItem { Id = id, Name = name, Kind = Strings.Settings_KindCustom, Url = url, IsCustom = true, Enabled = true });
        FeedNameBox.Clear();
        FeedUrlBox.Clear();
        ErrorText.Text = "";
    }

    private void RemoveFeed_Click(object sender, RoutedEventArgs e) =>
        _sources.Remove((SourceItem)((FrameworkElement)sender).DataContext);

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(IntervalBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var minutes) || minutes is < 1 or > 1440)
        {
            ErrorText.Text = Strings.Settings_ErrorInterval;
            IntervalBox.Focus();
            return;
        }

        Result = new AppSettings
        {
            Language = (string)((ComboBoxItem)LanguageBox.SelectedItem).Tag,
            RefreshMinutes = minutes,
            Keywords = [.. _keywords],
            Feeds = [.. _sources.Where(s => s.IsCustom).Select(s => new AppSettings.Feed(s.Name, s.Url!))],
            DisabledSources = [.. _sources.Where(s => !s.Enabled).Select(s => s.Id)],
        };
        DialogResult = true;
    }
}
