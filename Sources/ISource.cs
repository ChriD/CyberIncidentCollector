using CyberIncidentCollector.Models;

namespace CyberIncidentCollector.Sources;

/// <summary>
/// A source of incidents. Every non-abstract implementation with a parameterless constructor is
/// picked up automatically – from this app or from a DLL in the <c>plugins</c> folder (see <see cref="SourceCatalog"/>).
/// </summary>
public interface ISource
{
    /// <summary>Stable identifier, used to store whether the source is enabled and to cache its items.</summary>
    string Id { get; }

    /// <summary>Display name, also shown as <see cref="Incident.Source"/>.</summary>
    string Name { get; }

    Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct);
}
