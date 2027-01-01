# VulnWatch Trends v1.0 build and acceptance

Release 1.0.0 freezes features at v1.0.0-pre.5. This build adds licensing notices, access to matching source and a separate Windows runtime terms page. The source ZIP contains build and test tools. Use a clean checkout of the tag for Git-based export.

Use a clean source export. Keep installers, test profiles, wheels and databases outside Git. With Python 3.14 and app/ubuntu.lock installed with --require-hashes --only-binary=:all:, run from app with an isolated HOME, XDG_DATA_HOME, XDG_CONFIG_HOME and VULNWATCH_LIBRARY and PYTHONPATH=. using python -B -m unittest discover -s ../tests.

On Linux put NSIS 3.10 makensis on PATH. From an empty external directory run python3 /path/to/source/build/windows.py /path/to/python-3.14.11-embed-amd64.zip /path/to/wheels /path/to/VulnWatch-Trends-v1.0-Source.zip. Use the exact Windows x64 wheels listed in build/wheels.sha256. Obtain them with pip download --only-binary=:all: --platform win_amd64 --python-version 314 --implementation cp --abi cp314 -r app/requirements.lock. The build checks every input hash and derives removal from the payload. Run python3 /path/to/source/build/check.py v1.0.exe RC8.exe with wine64 and disposable storage. Silent setup is for authorized testing after separately reviewing and accepting applicable Windows runtime terms. It skips launching and assumes the operator has made a backup. Silent removal always preserves the Library.

Use the export steps below. Keep all artifacts private pending approval.

## Windows acceptance

- On Windows 11 x64 with a standard account, verify a fresh install without Python. Confirm progress, first build, Watchlist creation, saved briefing period and numeric EPSS sorting.
- Verify an RC 8 upgrade using a verified Complete backup. Check schedule and Watchlists, enable startup, sign out and in, then verify refresh and backup history. An unchanged refresh may skip backup.
- Check the busy guard, stop button, reinstall for repair and Windows Settings removal. Confirm shortcuts and v1.0 startup are gone and the Library remains. Reinstall and confirm the same Watchlist. Try the RC 8 rollback only while v1.0 is stopped.
- Record pass or failure, release label and stage. No raw data or Watchlists are needed.

## Rehearse an export

Use a clean checkout. From its root, run the following with a new output path outside Git.

```bash
python3 build/preview.py ../preview
(cd ../preview && sha256sum -c SHA256SUMS)
```

This exports committed HEAD only. Review COMMIT and both archive listings. The source ZIP includes tests and build scripts. The Ubuntu ZIP embeds the full source archive under docs. The Windows builder also embeds that source and requires the Debian NSIS copyright file, Apache 2.0 and MPL 2.0 texts, and the OFL font license. Set NSIS_COPYRIGHT to the nsis Debian copyright path, or use /usr/share/doc/nsis/copyright. Run the isolated tests above from the extracted source. Build Windows only from a fresh, unmodified source extraction in a separate empty directory. Supply the original source ZIP as the third argument. The builder checks every file against that ZIP. Rebuild both packages after any source change.

The Windows package already contains docs/Third-Party-Notices.zip. Use that exact archive for the companion asset. To regenerate for inspection, run the following from the directory containing the Windows payload. Replace the source path with the extracted source directory.

```bash
python3 /path/to/source/build/notices.py payload/runtime Notices.zip /usr/share/common-licenses/Apache-2.0
unzip -t Notices.zip
```

Review bundled components and their redistribution terms individually. This checks installed package identities against the lock and collects available metadata and notices. It does not audit vendored libraries. Check Python and the installer toolchain separately. Ubuntu and Windows use separate wheel hashes.

Before a final build, resolve licensing, update version strings and upgrade checks together, test the resulting installer and regenerate the archives from the approved tag. Record final SHA-256 values after any signing. Keep draft and final assets separate.

## Dependency maintenance

Use Python 3.14 on Ubuntu 26.04 x86-64. Keep downloaded wheels outside the repository. For a pin change, resolve into two fresh directories with the Windows download command above and its Linux equivalent without the cross-platform arguments. Compare Windows wheel hashes with PyPI before updating build/wheels.sha256. Check the pip wheel hash in app/bootstrap.lock against PyPI independently.

Run the following from source before each release and monthly. Capture stdout in a temporary file and review the differences before intentionally updating app/ubuntu.lock. A nonzero advisory result requires review even if a lock was emitted. Never auto-apply updates.

```bash
python3 build/audit.py /path/linux-wheels /path/windows-wheels /path/venv/lib/python3.14/site-packages /path/payload/runtime/lib > ../review.lock
diff -u app/ubuntu.lock ../review.lock
python3 build/check_windows.py /path/payload/runtime/lib
```

The Windows metadata check requires packaging. Test a fresh Ubuntu install with bash install.sh, including pip check, then run the isolated suite. Use the Windows installer on a disposable Windows account for final acceptance. Rehearse removal in Wine using build/check.py. Wine 10 lacks a runtime function used by NumPy. The Wine check validates the real foreground and background CLI configuration with a mocked server. Check actual page rendering on native Windows. Preserve the previous release and a verified Complete backup.

For versioned exports run python3 build/preview.py ../output v1.0.0-release with the exact reviewed local tag checked out.
