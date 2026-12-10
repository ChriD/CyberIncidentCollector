using System.Globalization;
using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Sources;

/// <summary>NIST National Vulnerability Database: newly published critical CVEs, plus per-CVE lookups for enrichment.</summary>
public sealed class NvdSource : ISource
{
    public const string SourceName = "NVD";
    private const string ApiUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";

    public string Id => "nvd";
    public string Name => SourceName;

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        var end = DateTime.UtcNow;
        var start = end.AddDays(-3);
        var url = $"{ApiUrl}?cvssV3Severity=CRITICAL&resultsPerPage=200&pubStartDate={Iso(start)}&pubEndDate={Iso(end)}";

        await using var stream = await http.GetStreamAsync(url, ct);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);

        return doc.RootElement.Arr("vulnerabilities")
            .Select(v => v.Prop("cve"))
            .OfType<JsonElement>()
            .Select(ToIncident)
            .OfType<Incident>()
            .ToList();
    }

    /// <summary>Loads a single CVE record; returns null if NVD does not know it.</summary>
    public static async Task<JsonElement?> LookupAsync(HttpClient http, string cve, CancellationToken ct)
    {
        await using var stream = await http.GetStreamAsync($"{ApiUrl}?cveId={Uri.EscapeDataString(cve)}", ct);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        return doc.RootElement.Arr("vulnerabilities").Select(v => v.Prop("cve")).FirstOrDefault()?.Clone();
    }

    private static Incident? ToIncident(JsonElement cve)
    {
        var id = cve.Str("id");
        if (id is null) return null;

        var description = Description(cve);
        var incident = new Incident
        {
            Key = $"NVD|{id}",
            Source = SourceName,
            Title = Text.Truncate(description.Split(". ")[0].TrimEnd('.'), 160),
            Url = $"https://nvd.nist.gov/vuln/detail/{id}",
            Published = DateTimeOffset.TryParse(cve.Str("published"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : DateTimeOffset.Now,
            Cves = [id],
        };
        Apply(incident, cve);
        return incident;
    }

    /// <summary>Adds CVSS, affected versions, fixes, KEV status and reference links from an NVD CVE record.</summary>
    public static void Apply(Incident incident, JsonElement cve)
    {
        var id = cve.Str("id") ?? "";
        if (incident.Summary.Length == 0) incident.Summary = Description(cve);
        incident.Cvss ??= BaseScore(cve);

        if (cve.Str("cisaExploitAdd") is { } added && DateOnly.TryParse(added, CultureInfo.InvariantCulture, out var addedDate))
        {
            DateOnly? due = DateOnly.TryParse(cve.Str("cisaActionDue"), CultureInfo.InvariantCulture, out var d) ? d : null;
            CisaKevSource.Apply(incident, new CisaKevSource.KevEntry(id, addedDate, cve.Str("cisaRequiredAction") ?? "", due, false));
        }

        if (incident.Affected.Count == 0)
            ApplyAffected(incident, cve);

        var links = 0;
        foreach (var reference in cve.Arr("references"))
        {
            var url = reference.Str("url");
            if (!Text.IsWebUrl(url) || incident.Links.Any(l => l.Url == url)) continue;
            var tags = reference.Arr("tags").Select(t => t.GetString()).ToHashSet();

            var label = tags.Contains("Exploit") ? "Exploit"
                : tags.Contains("Patch") ? "Patch"
                : tags.Contains("Mitigation") ? "Mitigation"
                : tags.Contains("Vendor Advisory") ? Strings.Nvd_VendorAdvisory
                : null;
            if (label is null) continue;

            if (label == "Exploit")
            {
                incident.ExploitPublic = true;
                incident.ExploitAvailability.AddDistinct(Strings.Format(Strings.Nvd_ExploitReference, Text.Host(url!)));
            }
            if (links++ < 10)
                incident.Links.Add(new Link($"{label}: {Text.Host(url!)}", url!));
        }

        if (!incident.Links.Any(l => l.Url.Contains("nvd.nist.gov")))
            incident.Links.Add(new Link($"NVD {id}", $"https://nvd.nist.gov/vuln/detail/{id}"));
    }

    private static string Description(JsonElement cve) =>
        cve.Arr("descriptions").FirstOrDefault(d => d.Str("lang") == "en").Str("value") ?? "";

    private static double? BaseScore(JsonElement cve)
    {
        var metrics = cve.Prop("metrics");
        if (metrics is null) return null;
        foreach (var key in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            var entries = metrics.Value.Arr(key).ToList();
            var best = entries.FirstOrDefault(m => m.Str("type") == "Primary");
            if (best.ValueKind == JsonValueKind.Undefined) best = entries.FirstOrDefault();
            if (best.Prop("cvssData")?.Num("baseScore") is { } score) return score;
        }
        return null;
    }

    /// <summary>Prefers the CNA's CVE 5 "affected" data (readable product names), falls back to CPE matches.</summary>
    private static void ApplyAffected(Incident incident, JsonElement cve)
    {
        var products = cve.Arr("affected")
            .Select(a => a.Arr("affectedData").ToList())
            .FirstOrDefault(list => list.Any(p => p.Arr("versions").Any(v => v.Str("status") == "affected")));

        if (products is not null)
        {
            foreach (var p in products)
            {
                var name = $"{p.Str("vendor")} {p.Str("product")}".Trim();
                var versions = p.Arr("versions").Where(v => v.Str("status") == "affected").ToList();
                if (versions.Count == 0) continue;

                var ranges = versions.Select(v =>
                {
                    var from = v.Str("version") is { } f and not ("0" or "*" or "") ? Strings.Format(Strings.Nvd_RangeFrom, f) : "";
                    return v.Str("lessThan") is { } lt ? $"{from}< {lt}"
                        : v.Str("lessThanOrEqual") is { } le ? $"{from}≤ {le}"
                        : v.Str("version") ?? "";
                }).Where(r => r.Length > 0).Distinct().ToList();

                incident.Affected.Add(ranges.Count > 0 ? $"{name}: {string.Join(", ", ranges.Take(6))}{(ranges.Count > 6 ? ", …" : "")}" : name);

                var fixedIn = versions.Select(v => v.Str("lessThan")).OfType<string>().Distinct().ToList();
                if (fixedIn.Count > 0)
                    incident.Fixes.AddDistinct($"{name}: {string.Join(", ", fixedIn.Take(8))}");
            }
            return;
        }

        // CPE: cpe:2.3:part:vendor:product:version:...
        var matches = cve.Arr("configurations")
            .SelectMany(c => c.Arr("nodes"))
            .SelectMany(n => n.Arr("cpeMatch"))
            .Where(m => m.Prop("vulnerable")?.GetBoolean() == true)
            .ToList();

        incident.Affected.AddCapped(matches.Select(m =>
        {
            var parts = (m.Str("criteria") ?? "").Split(':');
            if (parts.Length < 6) return "";
            var name = $"{parts[3]} {parts[4]}".Replace('_', ' ');
            var range = string.Join(" ", new[]
            {
                m.Str("versionStartIncluding") is { } si ? $"≥ {si}" : null,
                m.Str("versionStartExcluding") is { } se ? $"> {se}" : null,
                m.Str("versionEndExcluding") is { } ee ? $"< {ee}" : null,
                m.Str("versionEndIncluding") is { } ei ? $"≤ {ei}" : null,
            }.OfType<string>());
            return range.Length > 0 ? $"{name} {range}" : parts[5] is "*" or "-" ? name : $"{name} {parts[5]}";
        }), 10);

        incident.Fixes.AddCapped(matches
            .Where(m => m.Str("versionEndExcluding") is not null)
            .Select(m => $"{string.Join(' ', (m.Str("criteria") ?? "").Split(':').Skip(3).Take(2)).Replace('_', ' ')} {m.Str("versionEndExcluding")}"), 6);
    }

    private static string Iso(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
