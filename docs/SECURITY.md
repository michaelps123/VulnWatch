# Security and release checks

Use the local launcher and keep the service on loopback. Report suspected security defects privately to the maintainer. Keep personal data, Watchlists and credentials out of issue reports.

## Export behavior

App CSV downloads and newly generated report CSVs prefix potential formula text with an apostrophe, including after leading whitespace and invisible controls. Numeric columns remain numeric in the source and retain their values. Use the provided download buttons. The launcher disables Streamlit's separate table export and clipboard feature. Under **Filters → CSV Exports**, raw research mode preserves input text. RAW files, historical reports and data copied by hand may contain formulas. Import text columns explicitly as text. CSV readers differ and editing or re-saving a file can undo protection. See [OWASP CSV guidance](https://owasp.org/www-community/attacks/CSV_Injection).

## Dependency review

The 31 December 2026 PyPI check found [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) for Pillow 13.0.0. No fixed version was listed. The affected ImageMath arithmetic has no identified caller in this app or bundled third-party Python code outside Pillow. This is an open review item. Recheck before release and before adding image processing. Upgrade and retest when a fix is available.

Ubuntu uses the distribution venv bootstrap to install the hash-pinned pip before installing application packages. Keep the OS Python and venv packages updated. Windows embeds CPython 3.14.11. Package scans do not cover every native library, interpreter, build tool or OS component.

For the unsigned Windows build, compare the installer hash against a trusted, independently obtained SHA256SUMS.txt with PowerShell Get-FileHash. On Ubuntu use sha256sum. A matching file list received alongside an installer alone cannot authenticate its publisher. Retain the accompanying third-party notices.
