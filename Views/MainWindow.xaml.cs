using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Navigation;
using System.Windows.Threading;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Views;

public sealed record Section(string Title, IReadOnlyList<string> Lines);

public partial class MainWindow : Window
{
    private const int ScreenMargin = 12;

    private readonly FeedService _feed;
    private readonly Enricher _enricher;
    private IReadOnlyList<Incident> _incidents = [];
    private DateTimeOffset? _lastUpdate;
    private bool _busy;
    private readonly DispatcherTimer _undoTimer = new() { Interval = TimeSpan.FromSeconds(10) };
    private IReadOnlyList<string> _lastBulkKeys = [];
    private bool _lastBulkDone;

    private static readonly string AllSources = Strings.Adv_AllSources;
    private Func<Incident, bool> _advancedFilter = _ => true;
    private bool _updatingSourceFilter;

    // Sort order as a snapshot (incident -> position): background updates (e.g. a score loaded from NVD)
    // must not move rows while the user is checking them off
    private Dictionary<Incident, int> _order = [];
    private bool _listRefreshPending;
    private Incident? _current;
    private DateTime _hiddenAt;
    private bool _allowClose;

    public event EventHandler? RefreshRequested;
    public event EventHandler? SettingsRequested;

    public MainWindow(FeedService feed, Enricher enricher)
    {
        _feed = feed;
        _enricher = enricher;
        InitializeComponent();
        _undoTimer.Tick += (_, _) => HideUndo();
    }

    public void ShowNearTray()
    {
        var area = SystemParameters.WorkArea;
        Height = Math.Min(660, area.Height - 2 * ScreenMargin);
        Left = area.Right - Width - ScreenMargin;
        Top = area.Bottom - Height - ScreenMargin;

        View()?.Refresh(); // update relative times
        Show();
        Activate();
    }

    /// <summary>Tray click: the click itself deactivates (hides) the window first, so ignore an immediate re-show.</summary>
    public void Toggle()
    {
        if (IsVisible) Hide();
        else if ((DateTime.Now - _hiddenAt).TotalMilliseconds > 300) ShowNearTray();
    }

    public void ShowIncident(Incident incident)
    {
        ShowNearTray();
        OpenDetail(incident);
    }

    public void AllowClose()
    {
        _allowClose = true;
        Close();
    }

    /// <summary>Re-applies filters and redraws the rows, e.g. after details were loaded in the background.</summary>
    public void RefreshList()
    {
        // Don't change the result set while a bulk confirmation for it is pending
        if (ConfirmBar.Visibility == Visibility.Visible) return;

        // Don't rearrange rows under the mouse; catch up when it leaves the list
        if (IncidentList.IsMouseOver)
        {
            _listRefreshPending = true;
            return;
        }

        _listRefreshPending = false;
        UpdateSortOrder();
        KeepScrollPosition(ApplyFilter);
    }

    private void IncidentList_MouseLeave(object sender, MouseEventArgs e)
    {
        if (_listRefreshPending) RefreshList();
    }

    private void Sort_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!IsInitialized || IncidentList.ItemsSource is null) return;
        UpdateSortOrder();
        ApplyFilterAndResetConfirm();
        FindChild<ScrollViewer>(IncidentList)?.ScrollToTop();
    }

    /// <summary>Takes a snapshot of the order: newest first, or by severity (level, CVSS) and then date.</summary>
    private void UpdateSortOrder()
    {
        var sorted = SortBox.SelectedIndex == 1
            ? _incidents.OrderByDescending(i => i.Level).ThenByDescending(i => i.Cvss ?? -1).ThenByDescending(i => i.Published)
            : _incidents.OrderByDescending(i => i.Published);
        _order = sorted.Select((incident, index) => (incident, index)).ToDictionary(x => x.incident, x => x.index);
    }

    /// <summary>
    /// Refreshing the view can snap a half-scrolled list to a row boundary; restoring the exact offset keeps
    /// the rows (and their checkboxes) under the mouse, so several rows can be checked off in a row.
    /// </summary>
    private void KeepScrollPosition(Action change)
    {
        var scroll = FindChild<ScrollViewer>(IncidentList);
        var offset = scroll?.VerticalOffset ?? 0;
        change();
        if (scroll is null) return;
        IncidentList.UpdateLayout();
        scroll.ScrollToVerticalOffset(offset);
    }

    public void SetBusy(bool busy)
    {
        _busy = busy;
        RefreshButton.IsEnabled = !busy;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        UpdateStatus();
    }

    public void SetIncidents(IReadOnlyList<Incident> incidents, DateTimeOffset? lastUpdate, IReadOnlyList<string> errors)
    {
        _lastUpdate = lastUpdate;
        ErrorList.ItemsSource = errors;
        ErrorButton.Visibility = errors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (errors.Count == 0) ErrorPopup.IsOpen = false;
        if (ReferenceEquals(incidents, _incidents))
        {
            UpdateStatus();
            return;
        }
        _incidents = incidents;

        // Keep the scroll position when the list is replaced in the background
        var scroll = FindChild<ScrollViewer>(IncidentList);
        var offset = scroll?.VerticalOffset ?? 0;

        IncidentList.ItemsSource = incidents;
        UpdateSourceFilter();
        UpdateAdvancedFilter();
        UpdateSortOrder();
        var view = (ListCollectionView)View()!;
        view.CustomSort = Comparer<object>.Create((a, b) =>
            _order.GetValueOrDefault((Incident)a, int.MaxValue).CompareTo(_order.GetValueOrDefault((Incident)b, int.MaxValue)));
        view.Filter = Matches;
        UpdateEmptyText();
        UpdateStatus();
        scroll?.ScrollToVerticalOffset(offset);
    }

    private void UpdateStatus()
    {
        if (_lastUpdate is not { } at)
        {
            StatusText.Text = _busy ? Strings.Status_Searching : Strings.Status_NoData;
            return;
        }

        var local = at.ToLocalTime();
        var open = _incidents.Count(i => !i.IsDone && i.IsVulnerability);
        var stand = local.Date == DateTime.Today ? local.ToString("t") : local.ToString("g");
        StatusText.Text = Strings.Format(Strings.Status_Summary, stand, open) + (_busy ? Strings.Status_SearchingNew : "");
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        // Windows 11 rounded corners for the borderless window
        var preference = DwmRoundCorners;
        DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, DwmWindowCornerPreference, ref preference, sizeof(int));
    }

    protected override void OnDeactivated(EventArgs e)
    {
        base.OnDeactivated(e);
        _hiddenAt = DateTime.Now;
        Hide();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
        }
        base.OnClosing(e);
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Key != Key.Escape) return;
        if (DetailPanel.IsVisible) CloseDetail();
        else Hide();
    }

    private bool Matches(object item)
    {
        var i = (Incident)item;
        if (i.IsDone != (FilterDone.IsChecked == true)) return false;
        if (!_advancedFilter(i)) return false;

        var category = FilterExploited.IsChecked == true ? i.Exploited
            : FilterCritical.IsChecked == true ? i.Level == Level.Critical
            : FilterKeywords.IsChecked == true ? i.HasKeyword
            : FilterRelevant.IsChecked == true ? i.IsVulnerability
            : true;
        if (!category) return false;

        var query = SearchBox.Text.Trim();
        return query.Length == 0
            || i.Title.Contains(query, StringComparison.OrdinalIgnoreCase)
            || i.Sources.Any(s => s.Contains(query, StringComparison.OrdinalIgnoreCase))
            || i.Cves.Any(c => c.Contains(query, StringComparison.OrdinalIgnoreCase))
            || i.Affected.Any(a => a.Contains(query, StringComparison.OrdinalIgnoreCase));
    }

    private ICollectionView? View() =>
        IncidentList?.ItemsSource is null ? null : CollectionViewSource.GetDefaultView(IncidentList.ItemsSource);

    private void ApplyFilter()
    {
        if (!IsInitialized) return; // RadioButton.Checked fires during InitializeComponent
        UpdateAdvancedFilter();
        View()?.Refresh();
        UpdateEmptyText();

        var reopen = FilterDone.IsChecked == true;
        BulkDoneButton.ToolTip = reopen ? Strings.Bulk_Reopen : Strings.Bulk_CheckOff;
        BulkDoneButton.IsEnabled = IncidentList.Items.Count > 0;
    }

    private void UpdateEmptyText() =>
        EmptyText.Visibility = IncidentList.Items.Count == 0 && _incidents.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

    private void Filter_Changed(object sender, RoutedEventArgs e) => ApplyFilterAndResetConfirm();

    private void AdvancedFilter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_updatingSourceFilter) ApplyFilterAndResetConfirm();
    }

    private void AdvancedFilter_Toggled(object sender, RoutedEventArgs e) =>
        AdvancedFilterPanel.Visibility = AdvancedFilterButton.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

    private void ResetAdvancedFilter_Click(object sender, RoutedEventArgs e)
    {
        SortBox.SelectedIndex = 0;
        DateFilter.SelectedIndex = 0;
        DateFrom.SelectedDate = null;
        DateTo.SelectedDate = null;
        SourceFilter.SelectedIndex = 0;
        LevelFilter.SelectedIndex = 0;
        OnlyCve.IsChecked = OnlyFix.IsChecked = OnlyExploit.IsChecked = OnlyNew.IsChecked = false;
    }

    /// <summary>Builds the predicate for the advanced filter panel and marks the filter button while it is active.</summary>
    private void UpdateAdvancedFilter()
    {
        const int custom = 4;
        CustomDateRow.Visibility = DateFilter.SelectedIndex == custom ? Visibility.Visible : Visibility.Collapsed;

        var now = DateTimeOffset.Now;
        DateTimeOffset? from = DateFilter.SelectedIndex switch
        {
            1 => now.AddHours(-24),
            2 => now.AddDays(-7),
            3 => now.AddDays(-30),
            custom when DateFrom.SelectedDate is { } d => new DateTimeOffset(d.Date),
            _ => null,
        };
        DateTimeOffset? to = DateFilter.SelectedIndex == custom && DateTo.SelectedDate is { } t
            ? new DateTimeOffset(t.Date.AddDays(1)) // "bis" is inclusive
            : null;
        var source = SourceFilter.SelectedIndex > 0 ? SourceFilter.SelectedItem as string : null;
        var minLevel = LevelFilter.SelectedIndex switch { 1 => Level.Medium, 2 => Level.High, 3 => Level.Critical, _ => Level.None };
        bool cve = OnlyCve.IsChecked == true, fix = OnlyFix.IsChecked == true,
             exploit = OnlyExploit.IsChecked == true, isNew = OnlyNew.IsChecked == true;

        _advancedFilter = i =>
            (from is null || i.Published >= from)
            && (to is null || i.Published < to)
            && (source is null || i.Sources.Contains(source))
            && i.Level >= minLevel
            && (!cve || i.Cves.Count > 0)
            && (!fix || i.Fixes.Count > 0)
            && (!exploit || i.ExploitPublic || i.Exploited)
            && (!isNew || i.IsNew);

        var active = from is not null || to is not null || source is not null || minLevel != Level.None || cve || fix || exploit || isNew;
        AdvancedFilterButton.SetResourceReference(ForegroundProperty,
            active ? "AccentTextFillColorPrimaryBrush" : "TextFillColorPrimaryBrush");
        AdvancedFilterButton.ToolTip = active ? Strings.Filter_AdvancedActive : Strings.Filter_Advanced;
    }

    /// <summary>Lists the sources present in the data; keeps the current choice if it still exists.</summary>
    private void UpdateSourceFilter()
    {
        var selected = SourceFilter.SelectedItem as string;
        var names = _incidents.SelectMany(i => i.Sources).Distinct().Order().ToList();

        _updatingSourceFilter = true;
        SourceFilter.ItemsSource = names.Prepend(AllSources).ToList();
        SourceFilter.SelectedItem = selected is not null && names.Contains(selected) ? selected : AllSources;
        _updatingSourceFilter = false;
    }
    private void Search_Changed(object sender, TextChangedEventArgs e) => ApplyFilterAndResetConfirm();

    /// <summary>A pending bulk confirmation refers to the old result set, so it is dropped when the filter changes.</summary>
    private void ApplyFilterAndResetConfirm()
    {
        if (IsInitialized) ConfirmBar.Visibility = Visibility.Collapsed;
        ApplyFilter();
    }
    private void Refresh_Click(object sender, RoutedEventArgs e) => RefreshRequested?.Invoke(this, EventArgs.Empty);
    private void Errors_Click(object sender, RoutedEventArgs e) => ErrorPopup.IsOpen = !ErrorPopup.IsOpen;

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        Hide();
        SettingsRequested?.Invoke(this, EventArgs.Empty);
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Hide();
    private void Back_Click(object sender, RoutedEventArgs e) => CloseDetail();
    private void OpenSource_Click(object sender, RoutedEventArgs e) => OpenUrl(_current?.Url);

    private void Done_Click(object sender, RoutedEventArgs e)
    {
        var checkBox = (CheckBox)sender;
        SetDone((Incident)checkBox.DataContext, checkBox.IsChecked == true);
    }

    private void DetailDone_Click(object sender, RoutedEventArgs e)
    {
        if (_current is null) return;
        SetDone(_current, !_current.IsDone);
        if (_current.IsDone) CloseDetail();
        else UpdateDoneButton();
    }

    private void SetDone(Incident incident, bool done)
    {
        _feed.SetDone([incident], done);
        incident.IsNew = false;
        KeepScrollPosition(ApplyFilter);
        UpdateStatus();
    }

    /// <summary>Checks off (or, in the "Erledigt" view, reopens) everything the current filter and search show.</summary>
    private void BulkDone_Click(object sender, RoutedEventArgs e)
    {
        var count = IncidentList.Items.Count;
        if (count == 0) return;

        var done = FilterDone.IsChecked != true;
        ConfirmText.Text = Strings.Format(done ? Strings.Confirm_CheckOff : Strings.Confirm_Reopen, count);
        ConfirmBulkButton.Content = done ? Strings.Confirm_CheckOffButton : Strings.Confirm_ReopenButton;
        HideUndo();
        ConfirmBar.Visibility = Visibility.Visible;
    }

    private void CancelBulk_Click(object sender, RoutedEventArgs e) => ConfirmBar.Visibility = Visibility.Collapsed;

    private void ConfirmBulk_Click(object sender, RoutedEventArgs e)
    {
        ConfirmBar.Visibility = Visibility.Collapsed;
        var visible = IncidentList.Items.Cast<Incident>().ToList();
        if (visible.Count == 0) return;

        var done = FilterDone.IsChecked != true;
        _lastBulkKeys = _feed.SetDone(visible, done);
        ApplyFilter();
        UpdateStatus();

        _lastBulkDone = done;
        UndoText.Text = Strings.Format(done ? Strings.Undo_CheckedOff : Strings.Undo_Reopened, visible.Count);
        UndoBar.Visibility = Visibility.Visible;
        _undoTimer.Stop();
        _undoTimer.Start();
    }

    private void Undo_Click(object sender, RoutedEventArgs e)
    {
        // Revert only what this step changed, never check-offs that existed before
        _feed.SetDoneKeys(_lastBulkKeys, !_lastBulkDone);
        HideUndo();
        ApplyFilter();
        UpdateStatus();
    }

    private void HideUndo()
    {
        _undoTimer.Stop();
        _lastBulkKeys = [];
        UndoBar.Visibility = Visibility.Collapsed;
    }

    private void UpdateDoneButton()
    {
        var done = _current?.IsDone == true;
        DoneButton.Content = done ? "\uE7A7" : "\uE73E"; // Undo : CheckMark
        DoneButton.ToolTip = done ? Strings.Action_Reopen : Strings.Action_CheckOff;
    }

    private void List_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IncidentList.SelectedItem is not Incident incident) return;
        IncidentList.SelectedItem = null;
        OpenDetail(incident);
    }

    private void Link_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        OpenUrl(e.Uri.AbsoluteUri);
        e.Handled = true;
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (_current is null) return;
        var text = new StringBuilder()
            .AppendLine(_current.Title)
            .AppendLine($"{_current.Source} · {_current.Published.ToLocalTime():g}");
        foreach (var section in BuildSections(_current))
        {
            text.AppendLine().AppendLine(section.Title);
            foreach (var line in section.Lines) text.AppendLine($"- {line}");
        }
        text.AppendLine().AppendLine(Strings.Common_Sources);
        foreach (var link in _current.Links) text.AppendLine($"- {link.Title}: {link.Url}");
        try
        {
            Clipboard.SetText(text.ToString());
        }
        catch (ExternalException)
        {
            // Clipboard is locked by another process; the user can simply retry
        }
    }

    private async void OpenDetail(Incident incident)
    {
        _current = incident;
        incident.IsNew = false;
        ListPanel.Visibility = Visibility.Collapsed;
        DetailPanel.Visibility = Visibility.Visible;
        DetailScroll.ScrollToTop();
        UpdateDoneButton();
        RenderDetail(incident);

        if (incident.Enriched || incident.Cves.Count == 0)
        {
            DetailStatus.Text = "";
            return;
        }

        DetailStatus.Text = Strings.Detail_Loading;
        var complete = await _enricher.EnrichAsync(incident, CancellationToken.None);
        incident.MatchKeywords(_feed.Keywords); // enrichment may add affected products
        if (_current != incident) return;

        RenderDetail(incident);
        DetailStatus.Text = complete ? "" : Strings.Detail_LoadFailed;
    }

    private void CloseDetail()
    {
        _current = null;
        DetailPanel.Visibility = Visibility.Collapsed;
        ListPanel.Visibility = Visibility.Visible;
        KeepScrollPosition(ApplyFilter); // clears the "new" dot of the opened item
    }

    private void RenderDetail(Incident i)
    {
        DetailMeta.Text = $"{string.Join(", ", i.Sources)}  ·  {i.Published.ToLocalTime():g}";
        DetailTitle.Text = i.Title;

        DetailTags.Children.Clear();
        AddTag(i.Cvss is null ? i.Badge : $"CVSS {i.Badge}", LevelBrushConverter.For(i.Level));
        if (i.Exploited) AddTag(Strings.Tag_ActivelyExploited, LevelBrushConverter.For(Level.Critical));
        foreach (var keyword in i.MatchedKeywords) AddTag($"★ {keyword}", KeywordBrush, Brushes.Black);
        if (i.Epss is { } epss) AddTag($"EPSS {epss:P1}", LevelBrushConverter.For(epss >= 0.1 ? Level.High : Level.Low));

        DetailSections.ItemsSource = BuildSections(i);
        DetailLinks.ItemsSource = i.Links.DistinctBy(l => l.Url).ToList();
    }

    private static readonly Brush KeywordBrush = new SolidColorBrush(Color.FromRgb(0xFF, 0xB0, 0x20));

    private void AddTag(string text, Brush background, Brush? foreground = null) =>
        DetailTags.Children.Add(new Border
        {
            Style = (Style)FindResource("Tag"),
            Background = background,
            Child = new TextBlock { Text = text, Foreground = foreground ?? Brushes.White, FontSize = 11, FontWeight = FontWeights.SemiBold },
        });

    private static List<Section> BuildSections(Incident i)
    {
        var scores = new List<string>
        {
            i.Cves.Count > 0 ? string.Join(", ", i.Cves) : Strings.Detail_NoCve,
            i.Cvss is not null ? Strings.Format(Strings.Detail_CvssBase, i.Badge, LevelName(i.Level))
                : i.Severity is not null ? Strings.Format(Strings.Detail_SourceRating, i.Severity)
                : Strings.Detail_NoCvss,
        };
        if (i.Epss is { } epss)
            scores.Add(Strings.Format(Strings.Detail_Epss, epss));

        var sections = new List<Section> { new(Strings.Section_Cve, scores) };
        if (i.Summary.Length > 0)
            sections.Add(new(Strings.Section_Description, [i.Summary]));
        sections.Add(new(Strings.Section_Affected, OrDefault(i.Affected, Strings.Section_AffectedNone)));
        sections.Add(new(Strings.Section_Exploitation, OrDefault(i.Exploitation, Strings.Section_ExploitationNone)));
        sections.Add(new(Strings.Section_Exploit, OrDefault(i.ExploitAvailability, Strings.Section_ExploitNone)));
        sections.Add(new(Strings.Section_Recommendation, i.Recommendations().ToList()));
        sections.Add(new(Strings.Section_Fix, OrDefault(i.Fixes, Strings.Section_FixNone)));
        return sections;
    }

    private static IReadOnlyList<string> OrDefault(List<string> lines, string fallback) => lines.Count > 0 ? lines : [fallback];

    private static string LevelName(Level level) => level switch
    {
        Level.Critical => Strings.Level_Critical,
        Level.High => Strings.Level_High,
        Level.Medium => Strings.Level_Medium,
        Level.Low => Strings.Level_Low,
        _ => Strings.Level_Unknown,
    };

    private static void OpenUrl(string? url)
    {
        // Links come from external feeds: only ever hand http(s) URLs to the shell
        if (Text.IsWebUrl(url))
            Process.Start(new ProcessStartInfo(url!) { UseShellExecute = true });
    }

    private static T? FindChild<T>(DependencyObject parent) where T : DependencyObject
    {
        for (var n = 0; n < VisualTreeHelper.GetChildrenCount(parent); n++)
        {
            var child = VisualTreeHelper.GetChild(parent, n);
            if (child is T match) return match;
            if (FindChild<T>(child) is { } nested) return nested;
        }
        return null;
    }

    private const int DwmWindowCornerPreference = 33;
    private const int DwmRoundCorners = 2;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
