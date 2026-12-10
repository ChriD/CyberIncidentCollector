using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Sources;

namespace CyberIncidentCollector.Services;

/// <summary>
/// Loads NVD details and the FIRST EPSS score for an incident – when it is opened, and in the background
/// for all open incidents. NVD requests are throttled and cached per CVE (the same CVE often comes from
/// several sources).
/// </summary>
public sealed class Enricher(HttpClient http)
{
    private const int MaxCves = 3;

    // NVD without API key allows 5 requests per rolling 30 seconds
    private static readonly TimeSpan NvdInterval = TimeSpan.FromSeconds(6.5);
    private readonly SemaphoreSlim _nvdGate = new(1, 1);
    private readonly Dictionary<string, JsonElement?> _nvdCache = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _lastNvdRequest = DateTime.MinValue;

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
                    if (await LookupNvdAsync(cve, ct) is { } record)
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

    private async Task<JsonElement?> LookupNvdAsync(string cve, CancellationToken ct)
    {
        if (_nvdCache.TryGetValue(cve, out var cached)) return cached;

        await _nvdGate.WaitAsync(ct);
        try
        {
            if (_nvdCache.TryGetValue(cve, out cached)) return cached;
            var wait = _lastNvdRequest + NvdInterval - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
            try
            {
                return _nvdCache[cve] = await NvdSource.LookupAsync(http, cve, ct);
            }
            finally
            {
                _lastNvdRequest = DateTime.UtcNow;
            }
        }
        finally
        {
            _nvdGate.Release();
        }
    }
}
