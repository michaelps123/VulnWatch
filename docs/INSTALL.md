# VulnWatch Trends · v1.0

Use Watchlists to see newly published or revised CVEs, KEV additions and EPSS movements in My Briefing. VulnWatch runs on your computer. It downloads public feeds and stores your settings locally.

## Windows 11 x64

Download **VulnWatch-Trends-v1.0-Windows-x64.exe** and run it once under your own account. It includes private Python 3.14.11 and creates desktop and Start menu shortcuts. No administrator access, system Python or WSL is needed. The Windows installer is unsigned. In PowerShell, from the download directory, run

```powershell
Get-FileHash .\VulnWatch-Trends-v1.0-Windows-x64.exe -Algorithm SHA256
```

Compare the result with the installer entry in a trusted copy of `SHA256SUMS.txt`. Stop on a mismatch. Keep the third-party notices with the installer. Review the separate Microsoft runtime terms during setup. The app and its matching source are available under the MIT License. Use Download Source at the bottom of the sidebar to get the source offline.

On a fresh install choose **Build My Briefing**. Leave the window open for 10 minutes or longer. Use the displayed disk estimate. Once the catalog is ready, add the products you use to Watchlists. Open the desktop shortcut to return. The dashboard listens locally at http://127.0.0.1:8537/.

## Windows upgrade

For a v1.0 preview already installed, verify a Complete backup, stop the preview and run the final installer under the same account. It replaces files in the existing v1.0 folder. Check for version 1.0.0 and your saved Watchlists.

### From RC 8

1. In Data Sources & Methodology, open Backups. Select Complete and choose Create Complete Backup. Wait for successful verification. Keep a separate protected copy.
2. Disable Automatic Startup in RC 8 if enabled. Wait for refresh and backup to finish. Choose Stop VulnWatch under Stop VulnWatch or Get Help.
3. Run the v1.0 installer and confirm Library reuse. Check the v1.0 label, Watchlist, briefing period, data coverage and refresh schedule. If offered a first build unexpectedly, stop and check the account and Library location.
4. Enable Automatic Startup in v1.0 if desired. Use only one version at a time. Running the installer again while stopped replaces packaged files.

## Everyday use

Leave startup enabled if you want refreshes to continue after sign-in. Close the browser tab when done. Reopen the shortcut to return. A first visit after restart may take longer while the dashboard reads local data.

My Briefing compares product changes within each Watchlist. Open Filters and select **Include product and version-only changes** to see revised version ranges. A count above the table shows how many CVEs were hidden. Other reasons such as KEV additions or CVSS revisions remain visible.

Under **Data Sources & Methodology**, Configuration contains startup, schedule, data profile, automatic backups and folders. Save settings before switching sections. Health & History lists operations. Backups creates, verifies or restores a copy. Storage & Cleanup previews retention changes. Sources & Reports contains coverage, scoring methodology and export.

## Stop, remove or roll back

Open Data Sources & Methodology → Configuration → Stop VulnWatch. Closing a browser tab leaves the server running. The uninstaller clears its own startup entry automatically. For removal choose Windows Settings → Apps → Installed apps → VulnWatch Trends v1.0 → Uninstall. This removes v1.0, its private runtime, shortcuts and matching sign-in entry. It keeps other versions, the downloaded installer, shared Library, external folders, backups and unrecognized files. Review retained data in %LOCALAPPDATA%\VulnWatchTrends\Library. There is no automatic data purge.

For rollback disable v1.0 startup, stop it, then open RC 8 and re-enable its startup if desired. Both versions share live data. Switching applications does not revert changes to data. Keep your verified backup.

## Ubuntu

Use Ubuntu 26.04 x86-64 with Python 3.14, python3.14-venv and unzip installed. In the download folder compare the result below with the Ubuntu entry in a trusted copy of `SHA256SUMS.txt`.

```bash
sha256sum VulnWatch-Trends-v1.0-Ubuntu.zip
```

Stop on a mismatch. Extract to a new directory. If upgrading, verify a Complete backup, disable the previous startup entry and stop the earlier service first. Keep the old directory for rollback.

```bash
unzip VulnWatch-Trends-v1.0-Ubuntu.zip
cd VulnWatch-Trends-v1.0-Ubuntu
bash run.sh
```

First launch installs dependencies from the internet. Use Ctrl+C when idle to stop a foreground session. For the installed background service use `bash background.sh status` or `bash background.sh stop`.

For a test use a separate account or set VULNWATCH_LIBRARY to an empty absolute directory. Port 8537 must be free. Avoid running multiple versions with one library.

## Troubleshooting

If a certificate error occurs check the system clock and trusted certificate configuration. Keep verification enabled. Basic Diagnostics under Stop VulnWatch or Get Help saves a small JSON file without raw logs, paths or Watchlists. If startup is blocked check for an earlier dashboard, a background refresh or an earlier sign-in entry.
