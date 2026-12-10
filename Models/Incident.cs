using System.Globalization;
using System.Text.Json.Serialization;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Models;

public enum Level { None, Low, Medium, High, Critical }

public sealed record Link(string Title, string Url);

/// <summary>A single warning, advisory or news item, normalized across all sources.</summary>
/// <remarks>Serialized to the local cache; get-only lists are filled in place when deserializing.</remarks>
[JsonObjectCreationHandling(JsonObjectCreationHandling.Populate)]
public sealed class Incident
{
    public required string Key { get; init; }
    public required string Source { get; init; }
    public required string Title { get; init; }
    public required string Url { get; init; }
    public DateTimeOffset Published { get; init; }
    public string Summary { get; set; } = "";

    /// <summary>False for general news that does not look like a vulnerability report.</summary>
    public bool IsVulnerability { get; init; } = true;

    public List<string> Cves { get; init; } = [];
    public double? Cvss { get; set; }
    public string? Severity { get; set; }
    public double? Epss { get; set; }
    public bool Exploited { get; set; }

    /// <summary>Working exploit or proof of concept is known (not just a vendor's likelihood assessment).</summary>
    public bool ExploitPublic { get; set; }

    public List<string> Affected { get; } = [];
    public List<string> Exploitation { get; } = [];
    public List<string> ExploitAvailability { get; } = [];
    public List<string> Actions { get; } = [];
    public List<string> Fixes { get; } = [];
    public List<Link> Links { get; } = [];

    public bool Enriched { get; set; }

    // Session state, derived again after loading
    [JsonIgnore] public bool IsNew { get; set; }
    [JsonIgnore] public bool IsDone { get; set; }
    [JsonIgnore] public IReadOnlyList<string> MatchedKeywords { get; private set; } = [];
    [JsonIgnore] public bool HasKeyword => MatchedKeywords.Count > 0;
    [JsonIgnore] public string KeywordText => string.Join(", ", MatchedKeywords);

    /// <summary>Carries details loaded later (NVD, EPSS) over to the freshly fetched copy of the same incident.</summary>
    public void TakeEnrichmentFrom(Incident previous)
    {
        if (!previous.Enriched || ReferenceEquals(previous, this)) return;

        Cvss ??= previous.Cvss;
        Epss ??= previous.Epss;
        Exploited |= previous.Exploited;
        ExploitPublic |= previous.ExploitPublic;
        if (Summary.Length == 0) Summary = previous.Summary;
        foreach (var (target, source) in new[]
                 {
                     (Affected, previous.Affected), (Exploitation, previous.Exploitation),
                     (ExploitAvailability, previous.ExploitAvailability), (Actions, previous.Actions), (Fixes, previous.Fixes),
                 })
        {
            foreach (var line in source) target.AddDistinct(line);
        }
        foreach (var link in previous.Links.Where(l => Links.All(own => own.Url != l.Url)))
            Links.Add(link);
        Enriched = true;
    }

    /// <summary>Records which of the user's keywords appear in title, summary, affected products or CVEs.</summary>
    public void MatchKeywords(IEnumerable<string> keywords) =>
        MatchedKeywords = keywords
            .Where(k => Title.Contains(k, StringComparison.OrdinalIgnoreCase)
                || Summary.Contains(k, StringComparison.OrdinalIgnoreCase)
                || Affected.Any(a => a.Contains(k, StringComparison.OrdinalIgnoreCase))
                || Cves.Any(c => c.Contains(k, StringComparison.OrdinalIgnoreCase)))
            .ToList();

    [JsonIgnore]
    public Level Level => Cvss switch
    {
        >= 9 => Level.Critical,
        >= 7 => Level.High,
        >= 4 => Level.Medium,
        > 0 => Level.Low,
        _ => ParseSeverity(Severity),
    };

    [JsonIgnore]
    public string Badge => Cvss is { } score
        ? score.ToString("0.0", CultureInfo.InvariantCulture)
        : Level switch
        {
            Level.Critical => Strings.Badge_Critical,
            Level.High => Strings.Badge_High,
            Level.Medium => Strings.Badge_Medium,
            Level.Low => Strings.Badge_Low,
            _ => IsVulnerability ? "–" : Strings.Badge_Info,
        };

    [JsonIgnore]
    public string CveText => Cves.Count switch
    {
        0 => "",
        1 => Cves[0],
        _ => $"{Cves[0]} +{Cves.Count - 1}",
    };

    /// <summary>Source-provided actions, completed with generic advice derived from the known facts.</summary>
    public IEnumerable<string> Recommendations()
    {
        foreach (var action in Actions)
            yield return action;

        if (Exploited)
            yield return Strings.Rec_Exploited;
        else if (Level == Level.Critical)
            yield return Strings.Rec_Critical;

        yield return Fixes.Count > 0
            ? Strings.Rec_Patch
            : Strings.Rec_Workaround;
    }

    public static Level ParseSeverity(string? severity) => severity?.Trim().ToLowerInvariant() switch
    {
        "kritisch" or "critical" => Level.Critical,
        "hoch" or "high" or "important" => Level.High,
        "mittel" or "medium" or "moderate" => Level.Medium,
        "niedrig" or "low" => Level.Low,
        _ => Level.None,
    };
}

public static class ListExtensions
{
    public static void AddDistinct(this List<string> list, string? item)
    {
        if (!string.IsNullOrWhiteSpace(item) && !list.Contains(item))
            list.Add(item);
    }

    /// <summary>Adds distinct items up to <paramref name="max"/>, then a single "… N more" line.</summary>
    public static void AddCapped(this List<string> list, IEnumerable<string> items, int max)
    {
        var distinct = items.Where(i => !string.IsNullOrWhiteSpace(i)).Distinct().ToList();
        list.AddRange(distinct.Take(max));
        if (distinct.Count > max)
            list.Add(Strings.Format(Strings.More_Items, distinct.Count - max));
    }
}
