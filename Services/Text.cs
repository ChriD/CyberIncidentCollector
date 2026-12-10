using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace CyberIncidentCollector.Services;

/// <summary>Text helpers for extracting facts from free-text feeds.</summary>
public static partial class Text
{
    public static List<string> FindCves(string text) =>
        CveRegex().Matches(text).Select(m => m.Value.ToUpperInvariant()).Distinct().ToList();

    public static double? FindCvss(string text)
    {
        var match = CvssRegex().Match(text);
        return match.Success
            && double.TryParse(match.Groups[1].Value.Replace(',', '.'), CultureInfo.InvariantCulture, out var score)
            && score is > 0 and <= 10
            ? score
            : null;
    }

    public static bool MentionsExploitation(string text) => HasAffirmedMatch(ExploitedRegex(), text);
    public static bool MentionsPublicExploit(string text) => HasAffirmedMatch(PublicExploitRegex(), text);
    public static bool MentionsVulnerability(string text) => VulnerabilityRegex().IsMatch(text);

    /// <summary>Converts (possibly double-encoded) HTML to plain text with paragraph breaks.</summary>
    public static string StripHtml(string? html)
    {
        if (string.IsNullOrEmpty(html)) return "";
        var text = WebUtility.HtmlDecode(html);
        text = BlockEndRegex().Replace(text, "\n");
        text = TagRegex().Replace(text, "");
        text = WebUtility.HtmlDecode(text);
        text = SpacesRegex().Replace(text, " ");
        return BlankLinesRegex().Replace(text, "\n").Trim();
    }

    public static string Truncate(string text, int max) =>
        text.Length <= max ? text : text[..max].TrimEnd() + "…";

    public static bool IsWebUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);

    public static string Host(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host.Replace("www.", "") : url;

    /// <summary>True if a match is not negated shortly before ("not known to be actively exploited").</summary>
    private static bool HasAffirmedMatch(Regex regex, string text) =>
        regex.Matches(text).Any(m => !NegationRegex().IsMatch(text[Math.Max(0, m.Index - 40)..m.Index]));

    [GeneratedRegex(@"\b(not|no|never|unaware|nicht|kein\w*)\b", RegexOptions.IgnoreCase)]
    private static partial Regex NegationRegex();

    [GeneratedRegex(@"CVE-\d{4}-\d{4,}", RegexOptions.IgnoreCase)]
    private static partial Regex CveRegex();

    [GeneratedRegex(@"CVSS[^\d\n]{0,40}?(\d{1,2}[.,]\d)", RegexOptions.IgnoreCase)]
    private static partial Regex CvssRegex();

    [GeneratedRegex(@"aktiv ausgenutzt|bereits ausgenutzt|wird ausgenutzt|werden ausgenutzt|attacken laufen|angriffe laufen|in freier wildbahn|actively exploited|exploited in (the )?(wild|attacks)|under active exploitation|exploitation in the wild|zero[- ]day|0-day", RegexOptions.IgnoreCase)]
    private static partial Regex ExploitedRegex();

    [GeneratedRegex(@"proof[- ]of[- ]concept|\bpoc\b|exploit[- ]?code|public(ly available)? exploit|exploit (ist |wurde )?(öffentlich|veröffentlicht|verfügbar)|exploit (released|published|available)", RegexOptions.IgnoreCase)]
    private static partial Regex PublicExploitRegex();

    [GeneratedRegex(@"sicherheitslücke|schwachstelle|sicherheitsupdate|sicherheitswarnung|lücke|patch|vulnerab|exploit|zero[- ]day|0-day|cve-\d|security (update|advisory|flaw|bug)|flaw|advisory", RegexOptions.IgnoreCase)]
    private static partial Regex VulnerabilityRegex();

    [GeneratedRegex(@"<\s*(br|/p|/h\d|/li|/div|/tr)\s*/?>", RegexOptions.IgnoreCase)]
    private static partial Regex BlockEndRegex();

    [GeneratedRegex(@"<[^>]+>")]
    private static partial Regex TagRegex();

    [GeneratedRegex(@"[ \t\r\f\v ]+")]
    private static partial Regex SpacesRegex();

    [GeneratedRegex(@"\s*\n\s*")]
    private static partial Regex BlankLinesRegex();
}
