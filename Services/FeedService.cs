using System.Text.Json;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Sources;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Services;

/// <summary>Polls all sources, merges results, tracks which incidents are new and which were checked off.</summary>
public sealed class FeedService
{
    private sealed record Snapshot(IReadOnlyList<Incident> Items, string? Error);
    private sealed record CacheFile(DateTimeOffset? SavedAt, Dictionary<string, List<Incident>> Sources);

    private static readonly string CachePath = Path.Combine(AppPaths.DataDir, "cache.json");

    private readonly HttpClient _http;
    // Keyed by ISource.Id; also holds items of currently disabled sources so re-enabling is instant
    private readonly Dictionary<string, Snapshot> _state = [];
    private readonly KeyStore _seen = new("seen.json", TimeSpan.FromDays(90));
    private readonly KeyStore _done = new("done.json", TimeSpan.FromDays(365));
    private IReadOnlyList<ISource> _sources = [];
    private bool _busy;

    public FeedService(HttpClient http, AppSettings settings)
    {
        _http = http;
        Configure(settings);
    }

    public IReadOnlyList<Incident> Incidents { get; private set; } = [];
    public IReadOnlyList<string> Keywords { get; private set; } = [];
    public DateTimeOffset? LastUpdate { get; private set; }
    public IEnumerable<string> Errors => _sources
        .Where(s => _state.TryGetValue(s.Id, out var st) && st.Error is not null)
        .Select(s => $"{s.Name}: {_state[s.Id].Error}")
        .Concat(SourceCatalog.Errors);

    /// <summary>Applies enabled sources and keywords; existing source instances (and their caches) are kept.</summary>
    public void Configure(AppSettings settings)
    {
        var previous = _sources;
        _sources = SourceCatalog.CreateAll(settings)
            .Where(s => !settings.DisabledSources.Contains(s.Id))
            .Select(s => previous.FirstOrDefault(p => p.Id == s.Id) ?? s)
            .ToList();
        Keywords = settings.Keywords;
        Merge();
    }

    /// <summary>Loads the result of the last refresh, so the list can be shown immediately at startup.</summary>
    public void LoadCache()
    {
        try
        {
            if (!File.Exists(CachePath)) return;
            var cache = JsonSerializer.Deserialize<CacheFile>(File.ReadAllText(CachePath));
            if (cache is null) return;

            foreach (var (id, items) in cache.Sources)
                _state[id] = new Snapshot(items, null);
            Merge();
            LastUpdate = cache.SavedAt;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // A missing or broken cache only means the first refresh has to be awaited
        }
    }

    /// <summary>Fetches all sources and returns incidents that were neither seen nor checked off before.</summary>
    public async Task<IReadOnlyList<Incident>> RefreshAsync(CancellationToken ct)
    {
        if (_busy) return [];
        _busy = true;
        try
        {
            await Task.WhenAll(_sources.ToList().Select(s => FetchAsync(s, ct)));
        }
        finally
        {
            _busy = false;
        }

        Merge();
        LastUpdate = DateTimeOffset.Now;

        // Very first run: record everything as baseline instead of reporting hundreds of "new" items
        var baseline = _seen.Count == 0;
        var fresh = new List<Incident>();
        foreach (var incident in Incidents)
        {
            // Add every key of a merged group, so a later report of a known CVE does not count as new
            var unseen = false;
            foreach (var report in incident.Others.Prepend(incident))
                unseen |= _seen.Add(report.Key);
            if (unseen && !baseline && !incident.IsDone)
            {
                incident.IsNew = true;
                fresh.Add(incident);
            }
        }
        _seen.Save();
        await SaveCacheAsync();
        return fresh;
    }

    /// <summary>
    /// Checks incidents off (or reopens them). Incidents with CVEs are tracked by CVE, so the same
    /// vulnerability reported by several sources is checked off everywhere at once.
    /// </summary>
    /// <returns>The keys that actually changed – pass them to <see cref="SetDoneKeys"/> to undo exactly this step.</returns>
    public IReadOnlyList<string> SetDone(IEnumerable<Incident> incidents, bool done) =>
        SetDoneKeys(incidents.SelectMany(DoneKeys), done);

    public IReadOnlyList<string> SetDoneKeys(IEnumerable<string> keys, bool done)
    {
        var changed = new List<string>();
        foreach (var key in keys.Distinct())
        {
            if (done ? _done.Add(key) : _done.Remove(key))
                changed.Add(key);
        }
        _done.Save();

        foreach (var i in Incidents)
            i.IsDone = IsDone(i);
        return changed;
    }

    private void Merge()
    {
        var kev = _sources.OfType<CisaKevSource>().FirstOrDefault();
        var all = _sources
            .Where(s => _state.ContainsKey(s.Id))
            .SelectMany(s => _state[s.Id].Items)
            .ToList();

        foreach (var incident in all)
        {
            incident.Others.Clear();
            if (kev is null || incident.Source == kev.Name) continue;
            foreach (var cve in incident.Cves)
                if (kev.Catalog.TryGetValue(cve, out var entry))
                    CisaKevSource.Apply(incident, entry);
        }

        var merged = GroupByCve(all);
        foreach (var incident in merged)
        {
            incident.IsDone = IsDone(incident);
            incident.MatchKeywords(Keywords);
        }
        Incidents = merged.OrderByDescending(i => i.Published).ToList();
    }

    /// <summary>
    /// Merges reports that share a CVE (also transitively: A and B share one CVE, B and C another) into one incident.
    /// The structured advisory (not a news/RSS item) wins, then the newest; the others are absorbed into it.
    /// </summary>
    private List<Incident> GroupByCve(List<Incident> all)
    {
        var parent = Enumerable.Range(0, all.Count).ToArray();
        int Root(int i)
        {
            while (parent[i] != i) i = parent[i] = parent[parent[i]];
            return i;
        }

        var firstWithCve = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < all.Count; i++)
        {
            foreach (var cve in all[i].Cves)
            {
                if (firstWithCve.TryGetValue(cve, out var j)) parent[Root(i)] = Root(j);
                else firstWithCve[cve] = i;
            }
        }

        var news = _sources.OfType<RssSource>().Select(s => s.Name).ToHashSet();
        var result = new List<Incident>();
        foreach (var group in Enumerable.Range(0, all.Count).GroupBy(Root, i => all[i]))
        {
            var reports = group
                .OrderByDescending(i => i.IsVulnerability)
                .ThenBy(i => news.Contains(i.Source))
                .ThenByDescending(i => i.Published)
                .ToList();
            foreach (var other in reports.Skip(1)) reports[0].Absorb(other);
            result.Add(reports[0]);
        }
        return result;
    }

    public async Task SaveCacheAsync()
    {
        // Serialize on the UI thread (incidents may be enriched there), write in the background
        var cache = new CacheFile(LastUpdate, _state.ToDictionary(kv => kv.Key, kv => kv.Value.Items.ToList()));
        var json = JsonSerializer.Serialize(cache);
        try
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            await File.WriteAllTextAsync(CachePath, json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not fatal: next start simply waits for the first refresh
        }
    }

    private bool IsDone(Incident incident) => DoneKeys(incident).All(_done.Contains);

    private static IEnumerable<string> DoneKeys(Incident incident) =>
        incident.Cves.Count > 0 ? incident.Cves : [incident.Key];

    private async Task FetchAsync(ISource source, CancellationToken ct)
    {
        try
        {
            // Run on the thread pool: some documents are large to parse (MSRC ~20 MB)
            var items = await Task.Run(() => source.FetchAsync(_http, ct), ct);
            if (_state.TryGetValue(source.Id, out var previous))
            {
                // Keep details that were loaded for the previous copies (otherwise every refresh would lose them)
                var enriched = previous.Items.Where(i => i.Enriched).DistinctBy(i => i.Key).ToDictionary(i => i.Key);
                foreach (var item in items)
                    if (enriched.TryGetValue(item.Key, out var old)) item.TakeEnrichmentFrom(old);
            }
            _state[source.Id] = new Snapshot(items, null);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // A broken feed must not take the app down; keep its last good items
            var previous = _state.TryGetValue(source.Id, out var st) ? st.Items : [];
            _state[source.Id] = new Snapshot(previous, ex is TaskCanceledException ? Strings.Error_Timeout : ex.Message);
        }
    }
}
