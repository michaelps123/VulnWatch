# VulnWatch Trends v1.0

VulnWatch Trends turns public vulnerability records into a local briefing for the products you follow. Start with one vendor or product, then open a matching CVE to see why it appeared. Confirm affected versions against your own inventory.

## Highlights

- Track publications, revisions, KEV additions and EPSS changes in My Briefing.
- Compare CVSS assessments, inspect scoring differences and review historical coverage.
- Choose a data profile, review scheduled checks and maintain recoverable backups outside the application folder.
- Keep annual NVD enrichment current automatically or select fixed years. A delayed new annual file is reported and retried.
- Review KEV additions through the catalog date, including additions newer than the last complete CVE publication day.

## Installation and upgrade

See the [installation guide](INSTALL.md) for checksums, upgrade steps and rollback. Windows 11 x64 uses a per-user installer with a bundled Python runtime. Ubuntu 26.04 x86-64 uses a separate launcher. Allow 10 minutes or longer for the first catalog build. The first page visit may take longer than repeat visits.

Before upgrading, verify a Complete backup, disable the previous startup entry and stop the older app. Keep the shared Library and the previous version for recovery. After setup, check the Watchlist, refresh schedule, NVD year selection and startup setting.

## Limits

Watchlists depend on available product records. Some KEV entries may precede the matching local CVE. Historical trends depend on available observations. Daily refresh requires a running launcher and is due 24 hours after the last successful check, including manual refreshes. Review exports for private information and import raw CSV as text.

Original project code and documentation are MIT licensed. Both packages include the matching project source through Download Source in the sidebar. Third-party components and downloaded data have separate terms.

## Export and dependency changes

Use **Filters → CSV Exports** for optional raw research data. The default app downloads protect formula-like text, including in ZIPs. Older reports retain their original contents. Windows is unsigned. Both platforms verify pinned application wheels during installation or packaging. Review the [security notes](SECURITY.md) before use.

## Recent NVD headlines and download names

Recent NVD headlines now use UTF-8 independently of the Windows language setting. Use **My Briefing → Recently Published by NVD → Update NVD Feed** to retry headlines independently of Rolling 30. Failed parsing preserves the previous headlines.

New download filenames include the source view, report, UTC generation time and a short ID. KEV and EPSS use their abbreviations. Cross-source CSVs identify the selected NVD version and EPSS observation date. The same inputs on different pages yield the same analysis. The RAW prefix remains visible. Reusing an already rendered download may reuse its filename. Internal archive entries and previously saved files are unchanged.
