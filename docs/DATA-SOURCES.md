# Data sources and attribution

VulnWatch Trends downloads public records on the user's computer. Installers and source archives exclude the intelligence feeds, local database and Watchlists. The [MIT License](../LICENSE) covers original project material only. Preserve the applicable notices if you distribute data or reports.

| Source | Use and interpretation |
| --- | --- |
| [CVE Program](https://github.com/CVEProject/cvelistV5/releases) | The midnight CVE snapshot provides published records, products, descriptions and attributed assessments. The final complete publication day is the previous UTC date. See the [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse). Copies of CVE material must carry MITRE's copyright designation and license. |
| [CISA KEV](https://github.com/cisagov/kev-data) | CISA publishes the Known Exploited Vulnerabilities catalog under CC0. The date added tells you when CISA listed the CVE. Exploitation may have begun earlier. Watchlists need a matching local CVE record. The unfiltered KEV view identifies unmatched listings separately. |
| [NIST National Vulnerability Database](https://nvd.nist.gov/vuln/data-feeds) | The app uses annual and recent JSON feeds. NIST does not endorse or certify VulnWatch Trends. A capture date is when the app obtained a feed. It does not establish when an analyst changed a score. |
| [EPSS](https://www.first.org/epss/data) | Credit FIRST's EPSS Special Interest Group and Empirical Security for the scores and supporting data. [EPSS FAQ](https://www.first.org/epss/faq). A score estimates exploitation probability over the next 30 days. Gaps in observations stay unknown. |
| [CVSS](https://www.first.org/cvss/specification-document) | CVSS is owned by FIRST and used by permission. The app displays attributed ratings. Preserve the version, vector and source with published assessments and review FIRST's publication guidance. |

## Before sharing

Review the original source terms for any included data. Keep MITRE's notices with copied CVE material. Check reports for local paths, software inventory and Watchlist names, including inside ZIPs. Treat CSV fields as untrusted text when importing into spreadsheets. A checksum establishes file integrity against a trusted reference. It does not establish who published the file.
