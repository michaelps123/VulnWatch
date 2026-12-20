# VulnWatch Trends

**Vulnerability intelligence and analytics for security practitioners.**

[Explore the project showcase](https://vulnwatch-demo.wakingclay16.chatgpt.site/) · [Beta 2 source](https://github.com/michaelps123/VulnWatch/tree/v0.27-beta.2) · [Development backlog](https://github.com/michaelps123/VulnWatch/issues)

> **Development status: v0.27 Beta 2 — active testing.** This is a working research and portfolio project, not a production vulnerability management platform. The Beta 2 application baseline is frozen while operational testing and feedback are collected. Native Windows 11 testing is pending.

## Project background

VulnWatch grew out of my data analytics graduation capstone, **ExploitSignal**, which investigated the relationship between EPSS scores and known ransomware campaign use in vulnerabilities listed in CISA KEV.

The project extends that research into a practical, local-first application. As a vulnerability management practitioner, I wanted to explore how public vulnerability data can be transformed into a smaller, evidence-backed set of disclosures worth analyst attention, while also providing a way to study longer-term vulnerability trends.

VulnWatch is both an applied data analytics project and a tool for daily vulnerability intelligence. It has been developed iteratively through collaboration with ChatGPT, combining domain expertise, product design, AI-assisted software development, testing and source review.

## What VulnWatch does

| Capability | Purpose |
| --- | --- |
| Technology Watchlists | Follow vendors and products of interest and investigate relevant CVEs. |
| My Briefing | Review recent publications, KEV additions and available exploitation indicators. |
| CVE Explorer | Examine affected products, versions, source descriptions and attributed scoring evidence. |
| Historical analytics | Explore publication trends, severity distributions, CVSS scoring differences and EPSS observations. |
| Change intelligence | Compare retained snapshots and identify changes, including eligible EPSS movements. |
| Local data management | Build and refresh datasets, retain provenance, export reports, and manage backups. |

The application combines public CVE records, CISA KEV, FIRST EPSS and NVD enrichment in a local SQLite data store, with a Python and Streamlit interface. Source manifests, checksums and dated observations support reproducible analysis.

VulnWatch does not scan assets or establish that an organization is vulnerable. It supports investigation and prioritization; analysts must validate actual exposure and affected versions.

## Showcase and development

The [VulnWatch showcase](https://vulnwatch-demo.wakingclay16.chatgpt.site/) introduces the project and its analytical and operational goals. The GitHub repository contains the application source, tests and documentation. The showcase is separate from the locally installed application.

- Current baseline: `v0.27-beta.2`.
- Ubuntu installation has been successfully tested by the project owner; native Windows validation is pending.
- The preliminary source review is recorded in [GitHub Issues](https://github.com/michaelps123/VulnWatch/issues). Same-day feed caching, reporting-window accuracy and KEV catalog coverage are known areas for validation and improvement.
- A dependency audit of the pinned Beta 2 requirements on December 20, 2026 reported no known vulnerabilities; this does not establish that the application or its dependencies are free of vulnerabilities.

## Beta 2 user guide

A local dashboard for checking vulnerabilities in the software you use. This beta targets Windows 11 x64 and Ubuntu 26.04 with standard Python 3.14. Keep previous releases separate. Native Windows 11 testing is pending.

## Start locally

- **Windows 11 x64** — Install [Python 3.14 x64](https://www.python.org/downloads/windows/) for your own account with pip and venv. Choose Extract All and double-click **Start VulnWatch.cmd**. This unsigned script uses a private Python environment and needs no administrator rights or WSL. Respect device restrictions. Keep data on a local drive.
- **Ubuntu** — Open a terminal in the extracted folder and run `bash run.sh`.

Windows keeps the environment, settings, downloaded data and backups under `%LOCALAPPDATA%\VulnWatchTrends\Beta2` by default. Copies of this beta under one Windows account share this location. Ubuntu defaults to the release directory. Earlier releases are never automatically migrated. Back up before removing any data. Windows storage totals use file lengths when allocated space is unavailable.

## Get your first briefing

The app runs at [localhost on port 8529](http://127.0.0.1:8529/). Keep the terminal open. No account or API key is needed.

1. Select **Build My Briefing**. The Essential profile downloads the published CVE catalog, CISA KEV, one day of EPSS scores and current-year NVD enrichment. Allow 5 GiB free for installation and staging. The first download includes dashboard dependencies plus roughly 850 MiB of feeds. Download time and storage vary.
2. Select a vendor shortcut or type a vendor, a product, or both. **Create My Watchlist** saves matches locally. **All KEV** follows KEV entries that match published CVE records in the selected snapshot. The sample preview shown during setup is fictional.
3. Select a row to read the description and open CVE Explorer. Dates refer to the selected snapshot. **All** covers every matching record. **7d**, **14d** and **30d** show CVEs published or added to KEV within the CVE snapshot's reporting window; newer KEV additions may fall outside that cutoff. Use **Filters** to search for a CVE or change the selected Watchlists.
4. Open **Watchlists** to add multiple products, edit matches or set alert rules. Save changes before leaving. If a product search misses, try the vendor alone or use CVE Explorer to check the recorded product name.

A Watchlist match signals that a record names software you follow. Check the affected release and vendor advisory before concluding your system is vulnerable.

## Read the scores

- **KEV** means the vulnerability appears in CISA’s Known Exploited Vulnerabilities catalog. An older CVE can be listed today.
- **CVSS** describes technical severity. Different versions and scoring organizations can disagree.
- **EPSS** estimates exploitation probability over the next 30 days. Missing scores are unknown.
- **Recently Published by NVD** is a separate 24- or 48-hour feed across vendors. Check its timestamp and refresh it independently. NVD data is provided without NVD endorsement or certification.

## Update and recover

Open **Data Sources & Methodology → Manage Data**. Updates are manual by default. Select **Refresh Now** after another dated CVE snapshot becomes available. KEV and annual NVD captures may be reused within the same UTC day. Comparison features appear once there is an earlier snapshot. Daily and weekly schedules run only while the launcher is running. Closing the browser alone leaves the launcher running. Press Ctrl+C in the terminal to stop it. A background build already started may finish separately.

**Essential** keeps one EPSS day. **Standard** adds 90 daily observations and earlier month ends. Use Standard for movement alerts. **Compact** omits NVD enrichment and comparison history. **Custom** selects an EPSS start date. **Research** requests all available EPSS days since April 2021 and can take many hours and more than 100 GiB. Full Research acquisition has not been validated.

Review the estimates before changing profiles. Backups and previous snapshots can accumulate. **Back Up Now** saves the dashboard databases, Watchlists and saved reports. Keep a verified copy on a separate drive. Backups exclude raw source archives and the refresh schedule. To recover, choose the backup folder under setup options, save settings and use **Backup and Recovery**. Restoring creates a new copy and pauses scheduled refreshes. **Retention and Cleanup** requires a review before any deletion.

## Privacy and scope

This is a single-user local beta. Keep it bound to localhost. It has no multi-user authentication. Installation contacts the Python package index. Refresh downloads public files from the [CVE Program](https://github.com/CVEProject/cvelistV5/releases), [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST](https://www.first.org/epss/data) and [NVD](https://nvd.nist.gov/). Following an external link opens that site. Watchlists and settings are stored locally. Exported reports may contain local paths or Watchlist details. Share only the original release ZIP with other testers.

## Troubleshooting

- **Setup stops** — Check Python 3.14 and venv, available space, network access and write access to the extracted folder. Retry the launcher. Do not run it with sudo.
- **Browser stays blank** — Check the terminal, open the localhost link above and stop any other copy using port 8529.
- **A feed is unavailable** — Check Technical Details, keep the existing snapshot and retry later. A provider may publish an archive late.
- **No matches** — Select All, clear the CVE search and try a vendor alone. Results depend on source coverage and naming.
- **No changes** — A second distinct CVE snapshot and retained comparison history are required. A one-day EPSS profile cannot show multi-day movement.

## Beta feedback

Try the short exercise in BETA-TEST.txt. Share feedback through the channel where you received the build or open a [GitHub issue](https://github.com/michaelps123/VulnWatch/issues). Do not include private Watchlists, organization-specific information, local paths, logs or data exports. No automatic reporting is enabled. Developers can run `.venv/bin/python -m unittest discover` in the release folder and `bash run.sh check` after building the data.
