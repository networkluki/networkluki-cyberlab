## NetworkLuki CyberLab 0.3.2

CyberLab 0.3.2 corrects the one confirmed defect that [0.3.1](https://github.com/networkluki/networkluki-cyberlab/releases/tag/v0.3.1) left open: the same certificate could appear twice in the infrastructure graph. There are no new pages. If you upgrade from 0.3.0 or 0.2.0, also read the 0.3.1 release notes; they list what to check in work done with those versions.

Documentation for this release: [README](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/README.md) · [workspace guide](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/WORKSPACE.md) · [Forensics lab](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/FORENSICS_LAB.md) · [Infrastructure intel](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/INFRASTRUCTURE_INTEL.md) · [security boundaries](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/SECURITY.md) · [verification notes](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/VERIFICATION.md)

### Corrected: Infrastructure intel

- **One certificate, one entity:** a live TLS handshake and Certificate Transparency now give a certificate the same ID. Before, it became two entities when the issuer's name has a state, city or unit, or a comma, as in `GoDaddy.com, Inc.`. Its relations were split between the two, and **Shared infrastructure** could list it twice.
- **The issuer's organization** from live TLS is no longer cut at a comma: `GoDaddy.com, Inc.` instead of `GoDaddy.com`. Quotation marks in the name of an organization are read correctly from both sources.

### Changed behavior

- **Saved graphs are corrected:** the next collection in a project joins certificates that are stored twice there. Snapshots, relations and changes keep their dates and move to the remaining entity. A certificate that is stored once under its former ID gets the new one when it is collected again, and an organization name that was cut or read wrongly is replaced when its certificate is joined or collected again. None of this is recorded as a change. The number of joined certificates is in the run's history record, as `certificates_joined` under `graph_update`.
- **Former IDs:** results, reports and change texts that were saved before still name the former ID. Search for the part before the `@`, the serial number without leading zeros, to find the certificate.

### Known limitations

- If an issuer's name is longer than 200 characters, certificates that earlier versions stored from live TLS are not matched: they stay, or become, two entities. If the organization of such an issuer was read wrongly, replacing it is recorded as a change.
- A URL password in a memory image that contains several unescaped separators can still be partly stored.

### Upgrading

**Back up the application-data directory with CyberLab closed before upgrading.** Upgrading an installed package in place has not been tested.

- **From 0.3.1 or 0.3.0:** the database format and the custody hash format are unchanged. Results, tasks and custody events are not modified; intelligence graphs are modified only as described above.
- **Back to 0.3.1:** the same database works there, and joined certificates stay joined. A live TLS run with 0.3.1 stores the shorter ID again; the next collection with 0.3.2 joins it.
- **Back to 0.3.0:** first remove watchlist items from projects whose names contain no-break spaces or invisible characters; 0.3.0 stops its scheduled collection at such an item.
- **From 0.2.0:** the first start adds the `preferences` table with `CREATE TABLE IF NOT EXISTS`, without a backup.
- **From 0.1.2:** the 0.2.0 tasks migration also applies, including its `results.pre-workspace.sqlite3` backup; see [upgrading](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/docs/WORKSPACE.md#upgrading-an-existing-installation).
- **No encryption:** local results, tasks, custody events, intelligence graphs and exports are still stored unencrypted. Protect the data directory and exported reports.

### Network behavior and privacy

The contacted sources and what is sent to them are the same as in 0.3.1. There is no telemetry. Network activity happens only when you start it:
- web and TCP checks against your chosen target
- infrastructure collection to its documented sources, when you collect, when automatic watchlist collection is enabled, or when `--intel-collect-due` runs
- AI requests to a loopback Ollama endpoint

Ollama and models are not bundled. Before sending evidence, set **`OLLAMA_NO_CLOUD=1`** in Ollama's environment, restart it and use a downloaded local model. A loopback endpoint does not by itself guarantee local inference. Respect each intelligence source's terms of use.

### Packages

| Platform | File | Installation |
| --- | --- | --- |
| Windows x64 | `NetworkLuki-CyberLab-0.3.2-Setup-x64.exe` | Installs for the current user under `%LOCALAPPDATA%\Programs\NetworkLuki CyberLab`, without administrator privileges. **Unsigned**: Windows SmartScreen may warn |
| Debian 13 amd64 | `networkluki-cyberlab_0.3.2_amd64.deb` | `sudo apt install ./networkluki-cyberlab_0.3.2_amd64.deb`, then run `networkluki-cyberlab`. Installs under `/opt/networkluki-cyberlab` with a launcher and desktop entry |

Python and Qt are bundled. There is no macOS installer; macOS remains a source-only, unverified target. This release is not published to an APT repository.

### Verifying this release

Before publishing, the release workflow runs the test suite on Windows and Debian, builds both packages, smoke-tests them, installs each package on its disposable CI runner and smoke-tests the installed application. Every check must succeed. The GUI tests run with Qt's offscreen platform. Build tools and Python packages are installed from hash-locked lists. The attached `installation-verification-windows.json` and `installation-verification-deb.json` record the results. `SOURCE_COMMIT.txt` names the exact source commit, and `SHA256SUMS` covers every asset. Verify downloads with:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

On Windows, compare `(Get-FileHash .\NetworkLuki-CyberLab-0.3.2-Setup-x64.exe -Algorithm SHA256).Hash` with the matching line in `SHA256SUMS`; the comparison is case-insensitive.

The checks cover what the workflow ran, not every Windows or Linux desktop configuration. **Not verified in this release:**
- a native desktop session on Windows, Linux or macOS, and screen readers
- inference with a real AI model
- live responses from the RDAP, Team Cymru, crt.sh and RIPEstat sources, and DNSSEC validation of real internet zones (both were tested against fixtures and a private BIND-signed hierarchy)
- real disk images and memory captures from physical systems, including BitLocker To Go media
- in-place upgrades and code signing

### Licenses

Original CyberLab code is MIT-licensed. Qt for Python and the other bundled components, including Qt's translation files, keep their own licenses. Corresponding Qt/PySide source archives and license materials are attached separately; see [THIRD_PARTY_NOTICES.md](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.2/THIRD_PARTY_NOTICES.md). The Ed25519 verifier follows the RFC 8032 reference algorithm (IETF Trust, Revised BSD License). Nmap, TShark, YARA and Ghidra integrations remain planned and are not included.
