## NetworkLuki CyberLab 0.3.1

CyberLab 0.3.1 is a correction release. A code review of 0.3.0 confirmed 106 defects, ten of them serious; this release corrects all but one, which is listed under [known limitations](#known-limitations). There are no new pages. Everyone who uses the Forensics lab, Infrastructure intel or DNSSEC validation should upgrade.

Documentation for this release: [README](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/README.md) · [workspace guide](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/WORKSPACE.md) · [Forensics lab](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/FORENSICS_LAB.md) · [Infrastructure intel](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/INFRASTRUCTURE_INTEL.md) · [security boundaries](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/SECURITY.md) · [verification notes](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/VERIFICATION.md)

### Check work done with 0.2.0 and 0.3.0

Saved results are never rewritten, so review these after upgrading:

- **Case reports:** reports with more than 500 timeline rows in one result could lack the newest events, and a case with many later results could lack evidence baselines or a hash mismatch, without saying so. Generate the report again.
- **Memory images:** saved results and exports can contain parts of passwords from URLs. Review them before sharing, and analyze the image again if needed.
- **Disk images:** an old filesystem signature could hide every MBR partition, and a leftover GPT could be shown instead of the MBR in use. Analyze such images again.
- **PDF metadata:** titles and dates could come from a bookmark, an attachment or an older revision of the file. The case report marks values saved by earlier versions.
- **Access times:** earlier versions could overwrite the last-access time of evidence without recording the original. The case report names the baselines this applies to.
- **Infrastructure history:** relations could be shown as ended after a failed DNS query or a RIPEstat error. The next complete collection restores relations that still exist; the wrong end stays in the change history.
- **DNSSEC:** a `secure` verdict could cover data that was not validated or not read completely, and correct CNAME names were reported as `bogus`. Collect important seeds again.

### Corrected: Forensics lab

- **Case report and AI brief:** all evidence baselines and verifications are loaded first, the timeline is merged before it is shortened and keeps its oldest and newest rows, and everything that is left out is stated. A date out of range no longer blocks the report. Text from evidence can no longer add disguised links, images or HTML.
- **Disk images:** all partition layouts are listed and the one in effect is named, including hybrid MBR entries, leftover GPTs and 4096-byte sectors that a filesystem confirms. Journal recovery and recorded errors on ext volumes, BitLocker To Go, non-ASCII volume labels and the VHD type are reported correctly. A partition table that was not verified is no longer called valid.
- **Memory images:** UTF-16LE text is searched for signals, IPv4 and e-mail addresses. Passwords in URLs are redacted much more completely, but not in every case; see known limitations.
- **Metadata:** damaged EXIF, Office and PDF files give a note instead of a failed job. Damaged or cut JPEG and PNG files and reached limits are named in the result. An Info dictionary that a later revision of a PDF replaced is not shown as the current one, or the note says that a newer one can exist in a part that is not decoded. Metadata late in large TIFF and PNG files is found, macOS dates and birth times are read, and unset camera dates no longer appear as events.
- **Access times:** on Linux, evidence is read without changing its last-access time where the system allows it. Otherwise the original time is recorded and the result says so.
- **Custody:** the chain check reports an entry whose hash was removed. An entry with damaged content is shown and makes the chain invalid; before, it could stop the application from starting. Logs from earlier versions verify as before. Evidence with a very long path gets its automatic entry.

### Corrected: Infrastructure intel

- **DNSSEC:** a `secure` verdict covers only validated data that was read completely; an answer beyond the limits is `indeterminate`. Aliases (CNAME, wildcard CNAME and DNAME) are followed and validated in the target's own zone, and a delegated `_dmarc` zone is judged with its own keys. Several rearranged answers that passed as secure are rejected. Records that were not asked for are ignored and cannot hide the ones that were. A zone with oversized keys or many signatures no longer keeps validation busy for tens of seconds.
- **History:** a query that fails, is refused or is cut off no longer ends relations. IPv4 and IPv6 addresses are judged separately, so an old address ends even if the other family is never answered. Aliases, RDAP, live TLS, Team Cymru and certificate data no longer cause a false change on every run.
- **Reliability:** one malformed answer or oversized value no longer discards a run; values that could not be stored are counted and listed. Cancel and time limits work at every stage of a request.
- **Scheduled collection:** `--intel-collect-due` reaches hourly items on every hourly timer run, has no limit of 50 items, and exits with status 1 when no source answered for an item.
- **International names:** names with characters that IDNA versions encode differently, such as ß, are refused with an explanation instead of being investigated as another domain. Enter them in their `xn--` form.

### Corrected: application

- A stored result with a very large number no longer breaks History or stops the application from starting.
- Collected names are shown literally in graph tooltips. Before, a prepared name could make the application open a file or network path when the pointer rested on it.
- Selecting a task with linked evidence, copying utility output, exporting an empty graph and using an unsaved result in AI now work or say why they cannot.
- Automatic collection opens no dialogs and keeps the focus and the selected record. Switching the language keeps selections and custody warnings.
- Every page fits the minimum window size. Controls have accessible names, and Tab leaves text fields.
- Exports, case reports and graph exports cannot replace a file that the project's results name as analyzed.
- Security headers after a malformed header line are reported. A port scan of your own computer no longer reports a port as open because the scan connected to itself.
- An AI answer that was cut off at the output limit is marked as incomplete.
- The Debian package depends on `ca-certificates`.

### Changed behavior

- **One last change entry:** the first collection after the upgrade can record one change for certificates, RDAP objects, aliases, addresses with several routed prefixes and DNSSEC verdicts, because they are now stored in a fixed form, and for a `_dmarc` query that fails, because 0.3.0 stored that as an empty answer.
- **Python 3.12 for running from source:** on Python 3.11, PySide6 6.12.0 makes the interpreter abort after some minutes of use, so 3.11 is no longer supported. The installers bundle Python and are not affected.
- **Overview:** the counters for network and file results count only what their captions name, so they can be lower than before.
- **Colors:** placeholder text and graph lines have a higher contrast in both themes. All other colors are unchanged.
- **Project names:** a name entered with no-break spaces or invisible characters means the project with ordinary spaces, which the header shows when you leave the field. A project that an earlier version saved under exactly the entered name keeps it.

### Known limitations

- The same certificate can appear as two entities in the graph, one from a live TLS handshake and one from Certificate Transparency.
- A URL password in a memory image that contains several unescaped separators can still be partly stored.

### Upgrading

**Back up the application-data directory with CyberLab closed before upgrading.** Upgrading an installed package in place has not been tested.

- **From 0.3.0:** the database format and the custody hash format are unchanged. Existing results, tasks, custody events and intelligence data are not modified.
- **Back to 0.3.0:** the same database works there. First remove watchlist items from projects whose names contain no-break spaces or invisible characters; 0.3.0 stops its scheduled collection at such an item.
- **From 0.2.0:** the first start adds the `preferences` table with `CREATE TABLE IF NOT EXISTS`, without a backup.
- **From 0.1.2:** the 0.2.0 tasks migration also applies, including its `results.pre-workspace.sqlite3` backup; see [upgrading](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/docs/WORKSPACE.md#upgrading-an-existing-installation).
- **No encryption:** local results, tasks, custody events, intelligence graphs and exports are still stored unencrypted. Protect the data directory and exported reports.

### Network behavior and privacy

The contacted sources are the same as in 0.3.0. A DNSSEC validation can send more DNS queries, because aliases and `_dmarc` are followed. There is no telemetry. Network activity happens only when you start it:
- web and TCP checks against your chosen target
- infrastructure collection to its documented sources, when you collect, when automatic watchlist collection is enabled, or when `--intel-collect-due` runs
- AI requests to a loopback Ollama endpoint

Ollama and models are not bundled. Before sending evidence, set **`OLLAMA_NO_CLOUD=1`** in Ollama's environment, restart it and use a downloaded local model. A loopback endpoint does not by itself guarantee local inference. Respect each intelligence source's terms of use.

### Packages

| Platform | File | Installation |
| --- | --- | --- |
| Windows x64 | `NetworkLuki-CyberLab-0.3.1-Setup-x64.exe` | Installs for the current user under `%LOCALAPPDATA%\Programs\NetworkLuki CyberLab`, without administrator privileges. **Unsigned**: Windows SmartScreen may warn |
| Debian 13 amd64 | `networkluki-cyberlab_0.3.1_amd64.deb` | `sudo apt install ./networkluki-cyberlab_0.3.1_amd64.deb`, then run `networkluki-cyberlab`. Installs under `/opt/networkluki-cyberlab` with a launcher and desktop entry |

Python and Qt are bundled. There is no macOS installer; macOS remains a source-only, unverified target. This release is not published to an APT repository.

### Verifying this release

Before publishing, the release workflow runs the test suite on Windows and Debian, builds both packages, smoke-tests them, installs each package on its disposable CI runner and smoke-tests the installed application. Every check must succeed. The GUI tests run with Qt's offscreen platform. Build tools and Python packages are installed from hash-locked lists. The attached `installation-verification-windows.json` and `installation-verification-deb.json` record the results. `SOURCE_COMMIT.txt` names the exact source commit, and `SHA256SUMS` covers every asset. Verify downloads with:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

On Windows, compare `(Get-FileHash .\NetworkLuki-CyberLab-0.3.1-Setup-x64.exe -Algorithm SHA256).Hash` with the matching line in `SHA256SUMS`; the comparison is case-insensitive.

The checks cover what the workflow ran, not every Windows or Linux desktop configuration. **Not verified in this release:**
- a native desktop session on Windows, Linux or macOS, and screen readers
- inference with a real AI model
- live responses from the RDAP, Team Cymru, crt.sh and RIPEstat sources, and DNSSEC validation of real internet zones (both were tested against fixtures and a private BIND-signed hierarchy)
- real disk images and memory captures from physical systems, including BitLocker To Go media
- in-place upgrades and code signing

### Licenses

Original CyberLab code is MIT-licensed. Qt for Python and the other bundled components, including Qt's translation files, keep their own licenses. Corresponding Qt/PySide source archives and license materials are attached separately; see [THIRD_PARTY_NOTICES.md](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.1/THIRD_PARTY_NOTICES.md). The Ed25519 verifier follows the RFC 8032 reference algorithm (IETF Trust, Revised BSD License). Nmap, TShark, YARA and Ghidra integrations remain planned and are not included.
