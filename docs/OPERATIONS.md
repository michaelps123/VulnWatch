# Running VulnWatch Trends

## First briefing

Read the [installation guide](INSTALL.md) before upgrading. On Windows 11 x64, run the installer under your own account. On Ubuntu 26.04 x86-64, extract the Ubuntu ZIP into a new folder and run `bash run.sh` with Python 3.14 and its venv package installed. Keep the launcher open until setup finishes.

Choose **Build My Briefing** to use Rolling 30. The first build can take 10 minutes or longer. Check the displayed space estimate. Once the catalog is ready, choose a vendor or product and save a Watchlist. You can add multiple vendors to a list. Find a known CVE to check how a product is named. Select a CVE in My Briefing for evidence or open it in CVE Explorer.

## Daily operation

Open [the local dashboard](http://127.0.0.1:8537/). Under **Data Sources & Methodology → Configuration**, choose Daily, Weekly or Manual and save. Automatic Startup controls sign-in. Closing the browser leaves the launcher running. Daily checks are due 24 hours after the last successful check. An overdue check runs when the launcher resumes. See **Health & History** for the trigger, outcome and backup status.

### NVD rollover

**Automatically include the current NVD year** uses UTC at refresh time. The selected years and current year are combined without duplicates. Successful years remain selected until you remove them. To use only fixed years, turn the checkbox off, choose the years, then save. Leave the list empty with automatic selection off to disable annual NVD enrichment. Compact always skips annual enrichment. This setting does not limit the full CVE catalog or the separate recent NVD headlines.

Older configurations keep their selected years. The app assumes automatic selection when the list includes the last successful check year or matches the original January default outside Custom. Check the preview if you deliberately use fixed years. Each added year costs storage. Review retained years under Configuration.

If a newly requested automatic feed returns 404 before its first appearance, the other feeds can update with a warning. The app retries on the next refresh. Errors for explicitly requested or previously present feeds stop the refresh, leaving the active snapshot intact. Compare planned years in Configuration with actual coverage in **Sources & Reports**.

RC 8 uses a fixed selection. For RC 8, add the new year manually under **NVD Enrichment Years** after it becomes available.

### Reading the briefing

Publication windows end the day before the midnight CVE snapshot. KEV windows end on the catalog release date. Both include their endpoints. A late KEV addition can surface an older CVE. Open **Filters** to include product-only revisions. With a single snapshot you can still review publications and KEV additions. Comparing revisions takes a second snapshot.

## Upgrade or recover

1. Wait for refreshes to finish. Create a Complete backup under **Backups** and verify it. Keep an independent protected copy on another device.
2. When switching releases, disable the older copy's startup if enabled. Stop the running app before installing. Keep the previous version for rollback.
3. Use the same account. Check the Watchlist, source coverage, schedule and backup location before enabling startup. If prompted to build again unexpectedly, check the library location before continuing.
4. Standard backups protect the active and comparison databases, preferences and saved reports. Complete backups also include source archives. Automatic backups run before changed data is activated. Unchanged checks can skip backup.
5. To recover, verify the backup and choose **Restore as New Copy**. Confirm the restored data and re-enable your preferred schedule after recovery. If the active data drive is unavailable, reconnect it or select an accessible backup.

Default shared libraries are `%LOCALAPPDATA%\VulnWatchTrends\Library` on Windows and `~/.local/share/VulnWatchTrends/Library` on Linux unless overridden. Windows uninstall retains the Library. Never run two releases against one Library at the same time.
