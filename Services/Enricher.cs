using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Sources;

namespace CyberIncidentCollector.Services;

/// <summary>Loads NVD details and the FIRST EPSS score on demand, when an incident is opened.</summary>
public sealed class Enricher(HttpClient http)
{
    private const int MaxCves = 3;

    private sealed record EpssResponse(List<EpssItem> Data);
    private sealed record EpssItem(string Cve, string Epss);

    /// <returns>False if a lookup failed (e.g. NVD rate limit); the incident can be enriched again later.</returns>
    public async Task<bool> EnrichAsync(Incident incident, CancellationToken ct)
    {
        if (incident.Enriched || incident.Cves.Count == 0) return true;
        var cves = incident.Cves.Take(MaxCves).ToList();
        var ok = true;

        if (incident.Source != NvdSource.SourceName)
        {
            foreach (var cve in cves)
            {
                try
                {
                    if (await NvdSource.LookupAsync(http, cve, ct) is { } record)
                        NvdSource.Apply(incident, record);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException) { ok = false; }
            }
        }

        try
        {
            var epss = await http.GetFromJsonAsync<EpssResponse>(
                $"https://api.first.org/data/v1/epss?cve={string.Join(',', cves)}", ct);
            incident.Epss = epss?.Data
                .Select(d => double.TryParse(d.Epss, CultureInfo.InvariantCulture, out var v) ? v : (double?)null)
                .Max();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException) { ok = false; }

        incident.Enriched = ok;
        return ok;
    }
}
