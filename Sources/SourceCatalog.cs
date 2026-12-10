using System.Reflection;
using CyberIncidentCollector.Services;

namespace CyberIncidentCollector.Sources;

/// <summary>
/// Knows all available sources:
/// <list type="bullet">
/// <item>code sources: every <see cref="ISource"/> class in this app or in <c>plugins\*.dll</c> next to the exe,</item>
/// <item>built-in RSS/Atom feeds (<see cref="BuiltInFeeds"/>) and the user's own feeds from the settings.</item>
/// </list>
/// </summary>
public static class SourceCatalog
{
    /// <summary>Adding a feed here is all it takes to ship a new RSS/Atom source.</summary>
    public static IReadOnlyList<AppSettings.Feed> BuiltInFeeds { get; } =
    [
        new("CERT.at", "https://www.cert.at/cert-at.de.warnings.rss_2.0.xml"),
        new("BSI WID", "https://wid.cert-bund.de/content/public/securityAdvisory/rss"),
        new("heise Security", "https://www.heise.de/security/feed.xml"),
        new("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
        new("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
        new("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"),
        new("Fortinet PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml"),
        new("Palo Alto Networks", "https://security.paloaltonetworks.com/rss.xml"),
    ];

    public static string PluginDir { get; } = Path.Combine(AppContext.BaseDirectory, "plugins");

    private static readonly List<string> LoadErrors = [];
    private static readonly Lazy<IReadOnlyList<Type>> CodeSourceTypes = new(DiscoverSourceTypes);

    /// <summary>Plugin DLLs or types that could not be loaded.</summary>
    public static IReadOnlyList<string> Errors
    {
        get
        {
            _ = CodeSourceTypes.Value;
            return LoadErrors;
        }
    }

    /// <summary>Creates all known sources (enabled or not), without duplicates.</summary>
    public static IReadOnlyList<ISource> CreateAll(AppSettings settings)
    {
        var codeSources = CodeSourceTypes.Value.Select(TryCreate).OfType<ISource>();
        var builtInFeeds = BuiltInFeeds.Select(f => new RssSource(f.Name, f.Url));
        var customFeeds = settings.ValidFeeds.Select(f => new RssSource(f.Name, f.Url, isCustom: true));

        return codeSources.Concat(builtInFeeds).Concat(customFeeds)
            .DistinctBy(s => s.Id)
            .ToList();
    }

    public static bool IsPlugin(ISource source) => source.GetType().Assembly != typeof(ISource).Assembly;

    private static IReadOnlyList<Type> DiscoverSourceTypes()
    {
        var assemblies = new List<Assembly> { typeof(ISource).Assembly };
        if (Directory.Exists(PluginDir))
        {
            foreach (var dll in Directory.EnumerateFiles(PluginDir, "*.dll"))
            {
                try
                {
                    assemblies.Add(Assembly.LoadFrom(dll));
                }
                catch (Exception ex) when (ex is BadImageFormatException or FileLoadException or FileNotFoundException)
                {
                    LoadErrors.Add($"{Path.GetFileName(dll)}: {ex.Message}");
                }
            }
        }

        return assemblies
            .SelectMany(LoadableTypes)
            .Where(t => t is { IsClass: true, IsAbstract: false }
                && typeof(ISource).IsAssignableFrom(t)
                && t.GetConstructor(Type.EmptyTypes) is not null)
            .ToList();
    }

    private static IEnumerable<Type> LoadableTypes(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            LoadErrors.Add($"{assembly.GetName().Name}: {ex.LoaderExceptions.FirstOrDefault()?.Message}");
            return ex.Types.OfType<Type>();
        }
    }

    private static ISource? TryCreate(Type type)
    {
        try
        {
            return (ISource)Activator.CreateInstance(type)!;
        }
        catch (TargetInvocationException ex)
        {
            LoadErrors.Add($"{type.Name}: {ex.InnerException?.Message}");
            return null;
        }
    }
}
