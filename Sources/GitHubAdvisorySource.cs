using System.Net.Http.Json;
using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;

namespace CyberIncidentCollector.Sources;

/// <summary>GitHub-reviewed security advisories (open-source packages), high and critical only.</summary>
public sealed class GitHubAdvisorySource : ISource
{
    private const string FeedUrl = "https://api.github.com/advisories?type=reviewed&per_page=60";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    private sealed record Advisory(
        string GhsaId, string? CveId, string HtmlUrl, string Summary, string? Description, string Severity,
        DateTimeOffset PublishedAt, List<string>? References, CvssScore? Cvss, CvssSet? CvssSeverities, List<Vulnerability>? Vulnerabilities);
    private sealed record CvssScore(double? Score);
    private sealed record CvssSet(CvssScore? CvssV3, CvssScore? CvssV4);
    private sealed record Vulnerability(Package? Package, string? VulnerableVersionRange, JsonElement FirstPatchedVersion);
    private sealed record Package(string Ecosystem, string Name);

    public string Id => "github-advisories";
    public string Name => "GitHub Advisories";

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        var advisories = await http.GetFromJsonAsync<List<Advisory>>(FeedUrl, Json, ct) ?? [];
        return advisories
            .Where(a => a.Severity is "critical" or "high")
            .Select(ToIncident)
            .ToList();
    }

    private Incident ToIncident(Advisory a)
    {
        var score = new[] { a.CvssSeverities?.CvssV4?.Score, a.CvssSeverities?.CvssV3?.Score, a.Cvss?.Score }
            .FirstOrDefault(s => s > 0);

        var incident = new Incident
        {
            Key = $"GHSA|{a.GhsaId}",
            Source = Name,
            Title = a.Summary,
            Url = a.HtmlUrl,
            Published = a.PublishedAt,
            Summary = Text.Truncate(a.Description?.Replace("#", "").Trim() ?? "", 1500),
            Cves = a.CveId is { } cve ? [cve] : [],
            Cvss = score,
            Severity = a.Severity,
        };

        var vulns = (a.Vulnerabilities ?? []).Where(v => v.Package is not null).ToList();
        incident.Affected.AddCapped(vulns.Select(v => $"{v.Package!.Ecosystem}: {v.Package.Name} {v.VulnerableVersionRange}".Trim()), 8);

        var patched = vulns
            .Select(v => (v.Package!.Name, Version: PatchedVersion(v.FirstPatchedVersion)))
            .Where(p => p.Version is not null)
            .ToList();
        incident.Fixes.AddCapped(patched.Select(p => $"{p.Name} ≥ {p.Version}"), 8);
        incident.Actions.Add(patched.Count > 0
            ? "Abhängigkeiten auf die gepatchte Version aktualisieren und neu bauen/deployen."
            : "Noch keine gepatchte Version – Workarounds im Advisory prüfen, Paket ggf. ersetzen.");

        incident.Links.Add(new Link("GitHub Advisory", a.HtmlUrl));
        foreach (var url in (a.References ?? []).Where(r => Text.IsWebUrl(r) && r != a.HtmlUrl).Take(6))
            incident.Links.Add(new Link(Text.Host(url), url));
        return incident;
    }

    // The API returns either a plain string or { "identifier": "1.2.3" }
    private static string? PatchedVersion(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString(),
        JsonValueKind.Object when e.TryGetProperty("identifier", out var id) => id.GetString(),
        _ => null,
    };
}
