using System.Text.Json;

namespace CyberIncidentCollector.Services;

public static class AppPaths
{
    private static readonly string LocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    public static string DataDir { get; } = Path.Combine(LocalAppData, "CyberIncidentCollector");

    /// <summary>
    /// The app was called "IncidentWarning" before: copy its data once, so check-offs and settings survive the rename.
    /// The old folder is left untouched.
    /// </summary>
    public static void MigrateLegacyData()
    {
        var legacy = Path.Combine(LocalAppData, "IncidentWarning");
        if (Directory.Exists(DataDir) || !Directory.Exists(legacy)) return;

        try
        {
            Directory.CreateDirectory(DataDir);
            foreach (var file in Directory.EnumerateFiles(legacy, "*.json"))
                File.Copy(file, Path.Combine(DataDir, Path.GetFileName(file)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not fatal: the app starts with empty data
        }
    }
}

/// <summary>User settings, stored in %LOCALAPPDATA%\CyberIncidentCollector\settings.json and edited in the settings window.</summary>
public sealed record AppSettings
{
    public sealed record Feed(string Name, string Url);

    public static string FilePath { get; } = Path.Combine(AppPaths.DataDir, "settings.json");

    private static readonly JsonSerializerOptions Options = new(JsonSerializerOptions.Web)
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true,
    };

    /// <summary>UI language: "auto" (Windows language), "de" or "en".</summary>
    public string Language { get; init; } = UiLanguage.Auto;

    /// <summary>How often (in minutes) all sources are checked for new incidents.</summary>
    public int RefreshMinutes { get; init; } = 15;

    /// <summary>Incidents mentioning one of these terms are highlighted (case-insensitive).</summary>
    public List<string> Keywords { get; init; } = [];

    /// <summary>The user's own RSS/Atom feeds.</summary>
    public List<Feed> Feeds { get; init; } = [];

    /// <summary>Ids of sources that are switched off (built-in, custom or plugin).</summary>
    public List<string> DisabledSources { get; init; } = [];

    public TimeSpan RefreshInterval => TimeSpan.FromMinutes(Math.Clamp(RefreshMinutes, 1, 24 * 60));

    public IEnumerable<Feed> ValidFeeds => Feeds.Where(f => !string.IsNullOrWhiteSpace(f.Name) && Text.IsWebUrl(f.Url));

    /// <summary>Loads the settings; a missing file is created, an unreadable one falls back to defaults.</summary>
    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Options) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AppSettings();
        }

        var defaults = new AppSettings();
        defaults.Save();
        return defaults;
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Options));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Settings stay active for this session; saving is retried on the next change
        }
    }
}
