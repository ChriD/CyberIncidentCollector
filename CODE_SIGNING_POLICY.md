# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## What is signed

Release binaries (`CyberIncidentCollector.exe`, `CyberIncidentCollector.dll` and the language resource assemblies) published on the [GitHub releases page](https://github.com/ChriD/CyberIncidentCollector/releases). They are built from this repository by the [release workflow](.github/workflows/release.yml) on GitHub-hosted runners and signed via SignPath; every signing request is approved manually.

## Team roles

- Committers and reviewers: [ChriD](https://github.com/ChriD)
- Approvers: [ChriD](https://github.com/ChriD)

Changes from contributors outside this list (e.g. pull requests) are reviewed by a committer before they are merged. All team members use multi-factor authentication for GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

To do its job, the program downloads public security feeds and vulnerability data from the sources listed in the [README](README.md#features) (e.g. CISA, Microsoft, NVD, GitHub, FIRST EPSS and the RSS feeds the user enables or adds). These requests contain no personal data. Sources can be switched off in the settings. All other data (settings, checked-off reports, cache) stays on the local machine in `%LOCALAPPDATA%\CyberIncidentCollector\`.
