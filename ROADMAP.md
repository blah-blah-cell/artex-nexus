# ARTEX-Nexus roadmap

## Shipped

- **Shannon read-only report importer.** Implemented in `nexus-sync import shannon` and the `:8088` web console (`integrations/shannon/manifest.json`). Strictly read-only: strips raw exploit blocks, redacts secrets/tokens/cookies, cross-references local CVEs, and exports JSON/Markdown/SARIF 2.1.0 without vendoring or executing AGPL-3.0 Shannon code.
- **Integrations & Skill Pack Shrine.** Manifest spec (`integrations/*/manifest.json`), static skill safety auditor (`nexus-sync integrations audit-skills`), audited opt-in pack installer for `elementalsouls/Claude-BugHunter` (CC BY 4.0 attributed), and original MIT `linux-sec-expert` skill pack.

## Future work

- Continue the weekly audited integration drop cadence documented in [`INTEGRATIONS.md`](INTEGRATIONS.md) (one vetted feed, importer, or skill pack per week with offline fixture tests).
