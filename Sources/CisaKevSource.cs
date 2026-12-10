using System.Globalization;
using System.Net.Http.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;

namespace CyberIncidentCollector.Sources;

/// <summary>CISA Known Exploited Vulnerabilities. The full catalog is also used to flag CVEs from other sources.</summary>
public sealed class CisaKevSource : ISource
{
    private const string FeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private const int RecentDays = 30;

    public sealed record KevEntry(string Cve, DateOnly Added, string RequiredAction, DateOnly? Due, bool Ransomware);

    private sealed record Feed(List<Item> Vulnerabilities);
    private sealed record Item(
        string CveID, string VendorProject, string Product, string VulnerabilityName, string DateAdded,
        string ShortDescription, string RequiredAction, string DueDate, string KnownRansomwareCampaignUse, string Notes);

    public string Id => "cisa-kev";
    public string Name => "CISA KEV";

    public IReadOnlyDictionary<string, KevEntry> Catalog { get; private set; } = new Dictionary<string, KevEntry>();

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        var feed = await http.GetFromJsonAsync<Feed>(FeedUrl, ct) ?? throw new InvalidDataException("Leerer KEV-Feed");

        var entries = feed.Vulnerabilities.Select(v => (Item: v, Entry: new KevEntry(
            v.CveID,
            DateOnly.ParseExact(v.DateAdded, "yyyy-MM-dd", CultureInfo.InvariantCulture),
            v.RequiredAction,
            DateOnly.TryParseExact(v.DueDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var due) ? due : null,
            v.KnownRansomwareCampaignUse.Equals("Known", StringComparison.OrdinalIgnoreCase)))).ToList();

        Catalog = entries.ToDictionary(e => e.Entry.Cve, e => e.Entry, StringComparer.OrdinalIgnoreCase);

        var since = DateOnly.FromDateTime(DateTime.Today.AddDays(-RecentDays));
        return entries.Where(e => e.Entry.Added >= since).Select(e => ToIncident(e.Item, e.Entry)).ToList();
    }

    private Incident ToIncident(Item v, KevEntry entry)
    {
        var incident = new Incident
        {
            Key = $"KEV|{v.CveID}",
            Source = Name,
            Title = v.VulnerabilityName.StartsWith(v.VendorProject, StringComparison.OrdinalIgnoreCase)
                ? v.VulnerabilityName
                : $"{v.VendorProject} {v.Product}: {v.VulnerabilityName}",
            Url = $"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={v.CveID}",
            Published = new DateTimeOffset(entry.Added.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero),
            Summary = v.ShortDescription,
            Cves = [v.CveID],
        };
        // Affected versions are filled in from NVD when the incident is opened
        Apply(incident, entry);

        foreach (var url in v.Notes.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                     .Where(Text.IsWebUrl))
            incident.Links.Add(new Link(Text.Host(url), url));
        incident.Links.Add(new Link("CISA KEV-Katalog", incident.Url));
        return incident;
    }

    /// <summary>Marks an incident as actively exploited according to the KEV catalog (idempotent).</summary>
    public static void Apply(Incident incident, KevEntry entry)
    {
        incident.Exploited = true;
        incident.Exploitation.AddDistinct($"Aktiv ausgenutzt: {entry.Cve} ist seit {entry.Added:dd.MM.yyyy} im CISA-KEV-Katalog.");
        if (entry.Ransomware)
            incident.Exploitation.AddDistinct($"{entry.Cve} wird von Ransomware-Kampagnen genutzt.");
        incident.ExploitPublic = true;
        incident.ExploitAvailability.AddDistinct("Funktionierender Exploit existiert (In-the-wild-Ausnutzung bestätigt).");
        if (!string.IsNullOrWhiteSpace(entry.RequiredAction))
            incident.Actions.AddDistinct(entry.Due is { } due
                ? $"CISA: {entry.RequiredAction} (Frist für US-Behörden: {due:dd.MM.yyyy})"
                : $"CISA: {entry.RequiredAction}");
    }
}
