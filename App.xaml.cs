using System.Net;
using System.Windows;
using System.Windows.Threading;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;
using CyberIncidentCollector.Views;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace CyberIncidentCollector;

public partial class App : Application
{
    private const string AppName = "CyberIncidentCollector";
    private const string BackgroundArg = "--background";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    private readonly HttpClient _http = CreateHttpClient();
    private readonly DispatcherTimer _timer = new();
    private Mutex? _singleInstance;
    private FeedService _feed = null!;
    private MainWindow _window = null!;
    private Forms.NotifyIcon _tray = null!;
    private System.Drawing.Icon _icon = null!;
    private System.Drawing.Icon _alertIcon = null!;
    private Incident? _notified;
    private AppSettings _settings = null!;
    private SettingsWindow? _settingsWindow;
    private bool _refreshing;
    private bool _refreshAgain;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _singleInstance = new Mutex(true, $@"Local\{AppName}", out var isFirstInstance);
        if (!isFirstInstance)
        {
            Shutdown();
            return;
        }

        AppPaths.MigrateLegacyData();
        MigrateAutostart();

        _icon = LoadIcon("app.ico");
        _alertIcon = LoadIcon("alert.ico");

        _settings = AppSettings.Load();
        _feed = new FeedService(_http, _settings);
        _window = new MainWindow(_feed, new Enricher(_http));
        _window.RefreshRequested += async (_, _) => await RefreshAsync();
        _window.SettingsRequested += (_, _) => OpenSettings();
        _window.IsVisibleChanged += (_, _) =>
        {
            if (_window.IsVisible) _tray.Icon = _icon;
        };

        _tray = CreateTray();

        // Show the last known state right away, then look for news in the background
        _feed.LoadCache();
        _window.SetIncidents(_feed.Incidents, _feed.LastUpdate, []);
        _timer.Interval = _settings.RefreshInterval;
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();

        if (!e.Args.Contains(BackgroundArg))
            _window.ShowNearTray();
        _ = RefreshAsync();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _icon?.Dispose();
        _alertIcon?.Dispose();
        _http.Dispose();
        _singleInstance?.Dispose();
        base.OnExit(e);
    }

    /// <summary>Runs a refresh; a request while one is running (e.g. after changing sources) is queued.</summary>
    private async Task RefreshAsync()
    {
        if (_refreshing)
        {
            _refreshAgain = true;
            return;
        }

        _refreshing = true;
        _window.SetBusy(true);
        try
        {
            do
            {
                _refreshAgain = false;
                var fresh = await _feed.RefreshAsync(CancellationToken.None);
                ShowIncidents();
                Notify(fresh);
            }
            while (_refreshAgain);
        }
        finally
        {
            _refreshing = false;
            _window.SetBusy(false);
        }
    }

    private void ShowIncidents()
    {
        _window.SetIncidents(_feed.Incidents, _feed.LastUpdate, _feed.Errors.ToList());
        var open = _feed.Incidents.Where(i => !i.IsDone && i.IsVulnerability).ToList();
        _tray.Text = Text.Truncate($"Cyber Incident Collector – {open.Count} offen, {open.Count(i => i.Exploited)} ausgenutzt", 127);
    }

    /// <summary>Windows notification (toast) for new vulnerability reports; the most severe one is shown.</summary>
    private void Notify(IReadOnlyList<Incident> fresh)
    {
        var reports = fresh
            .Where(i => i.IsVulnerability || i.HasKeyword)
            .OrderByDescending(i => i.HasKeyword)
            .ThenByDescending(i => i.Exploited)
            .ThenByDescending(i => i.Level)
            .ToList();
        if (reports.Count == 0) return;

        var top = reports[0];
        var exploited = reports.Count(i => i.Exploited);
        _notified = reports.Count == 1 ? top : null;

        var title = reports.Count > 1
                ? $"{reports.Count} neue Sicherheitsmeldungen" + (exploited > 0 ? $", {exploited} aktiv ausgenutzt" : "")
            : top.HasKeyword ? $"Schlagwort-Treffer: {top.KeywordText}"
            : top.Exploited ? "Aktiv ausgenutzte Schwachstelle"
            : top.Level == Level.Critical ? "Kritische Schwachstelle"
            : "Neue Sicherheitsmeldung";
        var detail = string.Join(" · ", new[] { top.Source, top.CveText, top.Cvss is null ? "" : $"CVSS {top.Badge}" }.Where(s => s.Length > 0));
        var urgent = top.Exploited || top.Level == Level.Critical || top.HasKeyword;

        if (urgent) _tray.Icon = _alertIcon;
        _tray.ShowBalloonTip(10_000, title, Text.Truncate($"{top.Title}\n{detail}", 250),
            top.Exploited ? Forms.ToolTipIcon.Error : urgent ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }

    private Forms.NotifyIcon CreateTray()
    {
        var autostart = new Forms.ToolStripMenuItem("Mit Windows starten") { Checked = IsAutostartEnabled(), CheckOnClick = true };
        autostart.CheckedChanged += (_, _) => SetAutostart(autostart.Checked);

        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Öffnen", null, (_, _) => _window.ShowNearTray());
        menu.Items.Add("Jetzt aktualisieren", null, async (_, _) => await RefreshAsync());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(autostart);
        menu.Items.Add("Einstellungen …", null, (_, _) => OpenSettings());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Beenden", null, (_, _) => Quit());

        var tray = new Forms.NotifyIcon
        {
            Icon = _icon,
            Text = "Cyber Incident Collector",
            ContextMenuStrip = menu,
            Visible = true,
        };
        tray.MouseClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left) _window.Toggle();
        };
        tray.BalloonTipClicked += (_, _) =>
        {
            if (_notified is not null) _window.ShowIncident(_notified);
            else _window.ShowNearTray();
        };
        return tray;
    }

    /// <summary>Loads an embedded .ico in the size Windows uses for the notification area.</summary>
    private static System.Drawing.Icon LoadIcon(string name)
    {
        using var stream = GetResourceStream(new Uri($"pack://application:,,,/CyberIncidentCollector;component/Assets/{name}")).Stream;
        return new System.Drawing.Icon(stream, Forms.SystemInformation.SmallIconSize);
    }

    private void Quit()
    {
        _timer.Stop();
        _tray.Visible = false;
        _window.AllowClose();
        Shutdown();
    }

    private async void OpenSettings()
    {
        if (_settingsWindow is not null)
        {
            _settingsWindow.Activate();
            return;
        }

        _settingsWindow = new SettingsWindow(_settings);
        var saved = _settingsWindow.ShowDialog() == true ? _settingsWindow.Result : null;
        _settingsWindow = null;
        if (saved is null) return;

        // Apply immediately: show cached items of enabled sources, then fetch
        _settings = saved;
        _settings.Save();
        _timer.Interval = _settings.RefreshInterval;
        _feed.Configure(_settings);
        ShowIncidents();
        await RefreshAsync();
    }

    /// <summary>Replaces an autostart entry of the app's former name, which points to the old exe.</summary>
    private static void MigrateAutostart()
    {
        const string legacyName = "IncidentWarning";
        using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true);
        if (key?.GetValue(legacyName) is null) return;

        key.DeleteValue(legacyName, throwOnMissingValue: false);
        SetAutostart(true);
    }

    private static bool IsAutostartEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey);
        return key?.GetValue(AppName) is not null;
    }

    private static void SetAutostart(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled)
            key.SetValue(AppName, $"\"{Environment.ProcessPath}\" {BackgroundArg}");
        else
            key.DeleteValue(AppName, throwOnMissingValue: false);
    }

    private static HttpClient CreateHttpClient()
    {
        var http = new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        })
        {
            Timeout = TimeSpan.FromSeconds(90),
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"{AppName}/1.0");
        return http;
    }
}
