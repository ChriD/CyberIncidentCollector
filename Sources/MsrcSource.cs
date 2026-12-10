using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;

namespace CyberIncidentCollector.Sources;

/// <summary>
/// Microsoft Security Response Center, monthly CVRF document. Only Microsoft-assigned CVEs that are
/// exploited, publicly disclosed or rated critical are shown (the document also lists thousands of
/// third-party Linux/Chromium CVEs).
/// </summary>
public sealed class MsrcSource : ISource
{
    private const string UpdatesUrl = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";

    // CVRF type codes
    private const int NoteDescription = 2, NoteCustomerAction = 6, NoteCna = 8;
    private const int ThreatExploitStatus = 1, ThreatSeverity = 3;
    private const int StatusKnownAffected = 3, RemediationVendorFix = 2;

    private sealed record Updates(List<Release> Value);
    private sealed record Release(string ID, DateTimeOffset InitialReleaseDate, DateTimeOffset CurrentReleaseDate, string CvrfUrl);

    private string? _loadedVersion;
    private IReadOnlyList<Incident> _cached = [];

    public string Id => "microsoft-msrc";
    public string Name => "Microsoft MSRC";

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        var updates = await http.GetFromJsonAsync<Updates>(UpdatesUrl, ct) ?? throw new InvalidDataException("Leere MSRC-Antwort");
        // Old months get re-released too, so pick by initial release date
        var latest = updates.Value.MaxBy(r => r.InitialReleaseDate) ?? throw new InvalidDataException("Kein MSRC-Release");

        // The document is ~20 MB: only download it again when it changed
        var version = $"{latest.ID}@{latest.CurrentReleaseDate:O}";
        if (version == _loadedVersion) return _cached;

        using var request = new HttpRequestMessage(HttpMethod.Get, latest.CvrfUrl);
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);

        var products = new Dictionary<string, string>();
        CollectProducts(doc.RootElement.Prop("ProductTree") ?? default, products);

        _cached = doc.RootElement.Arr("Vulnerability")
            .Select(v => ToIncident(v, products))
            .OfType<Incident>()
            .ToList();
        _loadedVersion = version;
        return _cached;
    }

    private Incident? ToIncident(JsonElement v, Dictionary<string, string> products)
    {
        var notes = v.Arr("Notes").ToList();
        if (NoteValue(notes, NoteCna) != "Microsoft") return null;

        var cve = v.Str("CVE");
        if (cve is null) return null;

        var threats = v.Arr("Threats").ToList();
        var status = ParseExploitStatus(threats.Where(t => t.Num("Type") == ThreatExploitStatus)
            .Select(t => t.Prop("Description")?.Str("Value")).FirstOrDefault(s => s is not null));
        var severity = threats.Where(t => t.Num("Type") == ThreatSeverity)
            .Select(t => t.Prop("Description")?.Str("Value"))
            .MaxBy(Incident.ParseSeverity);

        var exploited = status.GetValueOrDefault("Exploited") == "Yes";
        var disclosed = status.GetValueOrDefault("Publicly Disclosed") == "Yes";
        if (!exploited && !disclosed && Incident.ParseSeverity(severity) != Level.Critical) return null;

        var url = $"https://msrc.microsoft.com/update-guide/vulnerability/{cve}";
        var incident = new Incident
        {
            Key = $"MSRC|{cve}",
            Source = Name,
            Title = v.Prop("Title")?.Str("Value") ?? cve,
            Url = url,
            Published = v.Arr("RevisionHistory")
                .Select(r => DateTimeOffset.TryParse(r.Str("Date"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : default)
                .DefaultIfEmpty(DateTimeOffset.Now).Max(),
            Summary = Text.StripHtml(NoteValue(notes, NoteDescription)),
            Cves = [cve],
            Cvss = v.Arr("CVSSScoreSets").Select(s => s.Num("BaseScore")).Max(),
            Severity = severity,
            Exploited = exploited,
        };

        if (exploited) incident.Exploitation.Add("Laut Microsoft: Ausnutzung bereits festgestellt (Exploited: Yes).");
        if (disclosed) incident.ExploitAvailability.Add("Laut Microsoft: Details öffentlich bekannt (Publicly Disclosed: Yes).");
        if (status.GetValueOrDefault("Latest Software Release") is { } assessment)
            incident.ExploitAvailability.Add($"Microsoft-Einschätzung: {assessment}.");

        var affectedIds = v.Arr("ProductStatuses")
            .Where(s => s.Num("Type") == StatusKnownAffected)
            .SelectMany(s => s.Arr("ProductID"))
            .Select(id => id.GetString()!);
        incident.Affected.AddCapped(affectedIds.Select(id => products.GetValueOrDefault(id, id)).Order(), 12);

        var fixes = v.Arr("Remediations").Where(r => r.Num("Type") == RemediationVendorFix).ToList();
        var kbs = fixes
            .Select(r => r.Prop("Description")?.Str("Value"))
            .Where(d => d is not null && d.All(char.IsDigit))
            .Distinct()
            .ToList();
        incident.Fixes.AddCapped(fixes.Select(FixText), 12);

        if (NoteValue(notes, NoteCustomerAction) == "No")
            incident.Actions.Add("Keine Aktion nötig – von Microsoft serverseitig behoben.");
        else if (kbs.Count > 0)
            incident.Actions.Add("Sicherheitsupdates über Windows Update / WSUS / Intune oder den Microsoft Update Catalog verteilen.");

        incident.Links.Add(new Link("MSRC Security Update Guide", url));
        foreach (var kb in kbs.Take(5))
            incident.Links.Add(new Link($"KB{kb}", $"https://support.microsoft.com/help/{kb}"));
        return incident;
    }

    private static string FixText(JsonElement remediation)
    {
        var description = remediation.Prop("Description")?.Str("Value") ?? "";
        var build = remediation.Str("FixedBuild");
        var name = description.Length > 0 && description.All(char.IsDigit) ? $"KB{description}" : description;
        return string.IsNullOrEmpty(build) ? name : $"{name} (Build {build})";
    }

    private static string? NoteValue(List<JsonElement> notes, int type) =>
        notes.Where(n => n.Num("Type") == type).Select(n => n.Str("Value")).FirstOrDefault(s => s is not null);

    // "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation More Likely"
    private static Dictionary<string, string> ParseExploitStatus(string? value) =>
        (value ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => part.Split(':', 2))
            .Where(kv => kv.Length == 2)
            .ToDictionary(kv => kv[0].Trim(), kv => kv[1].Trim());

    private static void CollectProducts(JsonElement e, Dictionary<string, string> products)
    {
        if (e.ValueKind == JsonValueKind.Object)
        {
            if (e.Str("ProductID") is { } id && e.Str("Value") is { } name)
                products[id] = name;
            foreach (var p in e.EnumerateObject())
                CollectProducts(p.Value, products);
        }
        else if (e.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in e.EnumerateArray())
                CollectProducts(item, products);
        }
    }
}
