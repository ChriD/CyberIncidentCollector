using System.Globalization;
using System.Xml.Linq;
using CyberIncidentCollector.Models;
using CyberIncidentCollector.Services;
using CyberIncidentCollector.Resources;

namespace CyberIncidentCollector.Sources;

/// <summary>Generic RSS 2.0 / Atom source. CVEs, CVSS and exploitation hints are extracted from the text.</summary>
/// <remarks>Not discovered automatically (it needs a URL); instances come from <see cref="SourceCatalog"/>.</remarks>
public sealed class RssSource(string name, string url, bool isCustom = false, int maxItems = 30) : ISource
{
    private static readonly XNamespace Atom = "http://www.w3.org/2005/Atom";

    public string Id => $"rss:{url}";
    public string Name => name;
    public string Url => url;

    /// <summary>Added by the user in the settings (as opposed to <see cref="SourceCatalog.BuiltInFeeds"/>).</summary>
    public bool IsCustom => isCustom;

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        await using var stream = await http.GetStreamAsync(url, ct);
        var doc = await XDocument.LoadAsync(stream, LoadOptions.None, ct);

        var rss = doc.Descendants("item").Select(e => Create(
            (string?)e.Element("title"),
            (string?)e.Element("link"),
            (string?)e.Element("description"),
            (string?)e.Element("pubDate"),
            (string?)e.Element("category")));

        var atom = doc.Descendants(Atom + "entry").Select(e => Create(
            (string?)e.Element(Atom + "title"),
            (string?)e.Elements(Atom + "link").FirstOrDefault(l => (string?)l.Attribute("rel") is null or "alternate")?.Attribute("href"),
            (string?)e.Element(Atom + "summary") ?? (string?)e.Element(Atom + "content"),
            (string?)e.Element(Atom + "published") ?? (string?)e.Element(Atom + "updated"),
            null));

        return rss.Concat(atom)
            .OfType<Incident>()
            .OrderByDescending(i => i.Published)
            .Take(maxItems)
            .ToList();
    }

    private Incident? Create(string? rawTitle, string? link, string? rawText, string? date, string? category)
    {
        var title = Text.StripHtml(rawTitle);
        link = link?.Trim();
        if (title.Length == 0 || !Text.IsWebUrl(link)) return null;

        var text = Text.StripHtml(rawText);
        var all = $"{title}\n{text}";

        var incident = new Incident
        {
            Key = $"{name}|{link}",
            Source = name,
            Title = title,
            Url = link!,
            Published = DateTimeOffset.TryParse(date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : DateTimeOffset.Now,
            Summary = Text.Truncate(text, 700),
            Cves = Text.FindCves(all),
            Cvss = Text.FindCvss(all),
            // BSI WID puts the rating ("hoch", "kritisch", …) into <category>
            Severity = Incident.ParseSeverity(category) != Level.None ? category : null,
            IsVulnerability = Text.MentionsVulnerability(all),
        };

        if (Text.MentionsExploitation(all))
        {
            incident.Exploited = true;
            incident.Exploitation.Add(Strings.Format(Strings.Rss_Exploited, name));
        }
        if (Text.MentionsPublicExploit(all))
        {
            incident.ExploitPublic = true;
            incident.ExploitAvailability.Add(Strings.Format(Strings.Rss_PublicExploit, name));
        }

        incident.Links.Add(new Link(name, link!));
        return incident;
    }
}
