# VulnWatch Trends

VulnWatch Trends lets you build **custom watchlists** to monitor newly published vulnerabilities in the software you use. It collects CVE records, CISA’s Known Exploited Vulnerabilities (KEV) catalog, and FIRST’s EPSS scores on your computer. **My Briefing** shows which vulnerabilities match your watchlists, which are known to be exploited, and how their likelihood of exploitation has changed.

[Explore the project showcase](https://vulnwatch-demo.wakingclay16.chatgpt.site/) · [Beta 2 source](https://github.com/michaelps123/VulnWatch/tree/v0.27-beta.2) · [Development backlog](https://github.com/michaelps123/VulnWatch/issues)

## Try it locally

VulnWatch Trends supports optional NVD enrichment. It does not scan your devices or confirm that an installed version is vulnerable.

**VulnWatch Trends 1.0.0** · [Install or upgrade](docs/INSTALL.md) · [Release notes](docs/RELEASE-NOTES.md) · [Security review](docs/SECURITY.md)

Choose the installer for your operating system from [GitHub Releases](https://github.com/michaelps123/VulnWatch/releases). Use the named Ubuntu package instead of the automatically generated GitHub source archives for normal installation.

| System | File | First step |
| --- | --- | --- |
| Windows 11 x64 | `VulnWatch-Trends-v1.0-Windows-x64.exe` | Verify the unsigned installer and run it under your account. Python is included. |
| Ubuntu 26.04 x86-64 | `VulnWatch-Trends-v1.0-Ubuntu.zip` | Extract to a new directory and run `bash run.sh` with Python 3.14 and its venv package installed. |

Allow at least 10 minutes for the first catalog build. Review the disk estimate before downloading. Existing users should verify a Complete backup and stop the previous dashboard before upgrading.

## From disclosure to decision

1. Save a Watchlist for the products your team runs.
2. Open **My Briefing** to see what changed and why each CVE appeared.
3. Inspect the affected versions, CVSS assessments, CISA listing and EPSS history in **CVE Explorer**.
4. Check the actual installation and vendor advisory before deciding what to patch.

[Installation and recovery](docs/OPERATIONS.md) · [Data sources and attribution](docs/DATA-SOURCES.md) · [Build and test](docs/BUILD.md)

## Local operation and privacy

The Python and Streamlit app runs on loopback and stores data in a shared per-user library. It needs internet access for downloads. Windows packages include a private Python runtime. Ubuntu setup downloads pinned dependencies. This is a single-user dashboard without multi-user authentication. Keep it local.

Review reports before sharing. Watchlist names, software details and file paths can appear in exports. Import raw CSV fields as text. Never attach private libraries, logs, backups or credentials to a public issue.

## Project Philosophy

Vulnerability intelligence should be accessible to everyone.

VulnWatch Trends is built on the principle that freely available information, transparent methodology and community collaboration contribute to better security outcomes.

You are welcome to use, modify, redistribute and build commercial solutions with this software.

While the MIT License does not require contributions to be returned to the project, I strongly encourage anyone who improves VulnWatch Trends to share those improvements with the community.

**Information wants to be free. Security benefits when we share it.**

## Project background

VulnWatch grew out of my data analytics graduation capstone, **ExploitSignal**, which investigated the relationship between EPSS scores and known ransomware campaign use in vulnerabilities listed in CISA KEV.

The project extends that research into a practical, local-first application. As a vulnerability management practitioner, I wanted to explore how public vulnerability data can be transformed into a smaller, evidence-backed set of disclosures worth analyst attention, while also providing a way to study longer-term vulnerability trends.

VulnWatch is both an applied data analytics project and a tool for daily vulnerability intelligence. It has been developed iteratively, combining domain expertise, product design, agentic software development, testing and source review.

## Feedback

[Open an issue](https://github.com/michaelps123/VulnWatch/issues) with the release, operating system, steps to reproduce and observed result. Use synthetic examples. Report security concerns privately to the maintainer.

## License

Original VulnWatch Trends code and documentation are available under the [MIT License](LICENSE), copyright © 2026 MichaelPS123. Keep the copyright and permission notices with copies or substantial portions. Third-party software and [source data](docs/DATA-SOURCES.md) retain their own terms.

Both packaged dashboards include **Download Source** for offline access to the matching source code. See [third-party software](docs/DEPENDENCIES.md) for dependency credits and source links.
