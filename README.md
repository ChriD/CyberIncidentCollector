# Cyber Incident Collector

A small Windows tray app that collects security warnings and vulnerability reports from official sources and security news, and notifies you as soon as something new comes in.

The focus is on the facts you need to act: CVE and CVSS, affected versions, active exploitation, exploit availability, recommended actions, patches/KB numbers/fixed versions and direct links to the original sources.

> Available in English and German.

<p>
  <img src="docs/screenshot-list.png" alt="List view" width="380">
  <img src="docs/screenshot-detail.png" alt="Detail view" width="380">
</p>

## Features

- **Tray app** – lives in the notification area; click the icon to open a compact flyout.
- **Many sources** – CISA KEV, Microsoft MSRC, NVD, GitHub Security Advisories, CERT.at, BSI WID, heise Security, BleepingComputer, The Hacker News, Cisco PSIRT, Fortinet PSIRT, Palo Alto Networks, plus your own RSS/Atom feeds.
- **Enrichment on demand** – opening an entry loads CVSS, affected and fixed versions and exploit references from the NVD, and the EPSS score from FIRST.
- **Cross-referencing** – every CVE is checked against the CISA Known Exploited Vulnerabilities catalog.
- **Notifications** – Windows notifications for new reports; actively exploited, critical and keyword matches come first.
- **Keywords** – highlight everything that mentions the vendors or products you use (e.g. `Fortinet`, `MikroTik`).
- **Check off** – mark reports as done (per CVE, across all sources), in bulk with confirmation and undo.
- **Filters** – quick filters (relevant, exploited, critical, keywords, all, done), search, and an advanced filter for date range, source, minimum severity, CVE / fix / known exploit / new.
- **Fast start** – the last state is shown instantly from a local cache; new reports are fetched in the background.
- **English and German** – follows the Windows language or can be set in the settings.
- **Extensible** – new sources are discovered automatically, including plugin DLLs (see below).

## Requirements

- Windows 10/11
- [.NET 10 SDK](https://dotnet.microsoft.com/download) (to build) or .NET 10 Desktop Runtime (to run a framework-dependent build)

## Build and run

```powershell
dotnet run
```

Create a standalone build:

```powershell
dotnet publish -c Release -r win-x64 --self-contained false -o publish
```

Then start `publish\CyberIncidentCollector.exe`.

Ready-made builds are on the [releases page](https://github.com/ChriD/CyberIncidentCollector/releases). Use **Mit Windows starten** in the tray menu to launch it at sign-in (starts minimized to the tray).

## Usage

- **Left click** on the tray icon opens/closes the window; **right click** opens the menu (refresh, autostart, settings, exit).
- **Settings** (gear icon or tray menu): language, refresh interval, keywords, enable/disable every source, add your own feeds. Changes apply immediately (a language change restarts the app).
- A **⚠** icon in the header appears when a source could not be loaded; click it for details.

## Data

Everything is stored locally in `%LOCALAPPDATA%\CyberIncidentCollector\`:

| File | Content |
|---|---|
| `settings.json` | Language, interval, keywords, custom feeds, disabled sources |
| `cache.json` | Last fetched reports, shown immediately on start |
| `done.json` | Checked-off CVEs / reports |
| `seen.json` | Reports already notified about |

No account, no telemetry. The app only talks to the sources listed above.

## Adding sources

- **RSS/Atom feed** – add it in the settings, or ship it as one line in `SourceCatalog.BuiltInFeeds`.
- **Any other source** (API, scraper, …) – create a class implementing `ISource` with a parameterless constructor. It is discovered automatically, shows up in the settings and can be switched on and off. Put it into `Sources/`, or build it as a separate DLL (referencing `CyberIncidentCollector`) and drop it into a `plugins` folder next to the exe.

```csharp
public sealed class MyVendorSource : ISource
{
    public string Id => "my-vendor";          // stable, used in settings.json and cache.json
    public string Name => "My Vendor PSIRT";

    public async Task<IReadOnlyList<Incident>> FetchAsync(HttpClient http, CancellationToken ct)
    {
        // Load data and map it to Incident (Key, Source, Title, Url, Cves, Cvss, Fixes, Links, …)
        return [];
    }
}
```

Plugins run with the same permissions as the app – only use DLLs you trust.

## Translations

UI texts live in `Resources/Strings.resx` (English, also the fallback) and `Resources/Strings.de.resx` (German). To add a text, add the key to both files and a one-line property to `Resources/Strings.cs`. To add a language, copy `Strings.resx` to `Strings.<language>.resx` (e.g. `Strings.fr.resx`), translate the values and add the language to the settings window.

## Notes

- **X/Twitter** has no freely accessible feeds; accounts can only be added as custom feeds via an RSS bridge.
- **NVD** allows 5 requests per 30 seconds without an API key; opening many entries in quick succession may leave some details unloaded until the next attempt.
- Exploitation and exploit hints from news articles are detected from the text and can be imprecise – always check the linked original source.

## Releasing

Push a version tag; the [release workflow](.github/workflows/release.yml) builds both variants, has them signed via SignPath and publishes the GitHub release:

```powershell
git tag v1.2.3
git push origin v1.2.3
```

The signing setup (secret, variables, artifact configuration in [.signpath/](.signpath/artifact-configuration.xml)) is described at the top of the workflow file.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org). Details, team roles and privacy policy: [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## License

[MIT](LICENSE)
