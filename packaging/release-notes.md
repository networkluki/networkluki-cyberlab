## NetworkLuki CyberLab 0.2.0

CyberLab 0.2.0 turns the 0.1.2 security workbench into a unified desktop workspace for daily work, server operations, development review, digital forensics and infrastructure intelligence, with an optional local AI assistant. The interface is English, the application runs as an ordinary user, and all analysis is local, read-only and bounded. The footer still shows `Skapat av Luki Hackwell` on the left and `Powered by networkluki.com` on the right.

Documentation for this release: [README](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/README.md) · [workspace guide](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/WORKSPACE.md) · [code review and utilities](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/WORKBENCH.md) · [Forensics lab](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/FORENSICS_LAB.md) · [Infrastructure intel](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/INFRASTRUCTURE_INTEL.md) · [security boundaries](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/SECURITY.md) · [verification notes](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/docs/VERIFICATION.md)

### New in 0.2.0

**Workspace**
- **Daily tasks:** a project-scoped checklist with due dates, open/done state and explicit links to History evidence. At most 1,000 tasks per project.
- **Servers:** on-demand local snapshots, validated JSON import and bounded UTF-8 log keyword review. Headless collection with `networkluki-cyberlab --collect-snapshot NEW_JSON`. No SSH, remote agent, continuous polling or server changes.
- **Development:** bounded project metadata inventory and Python AST triage. No project commands, tests or source code are executed.
- **Code review and Utilities:** five Python AST rule groups (`eval`/`exec`, `shell=True`, pickle, unverified TLS contexts, Requests `verify=False`), strict JSON formatting and bounded text comparison. Findings require review and are not confirmed vulnerabilities.
- **AI assistant:** optional Ollama integration for evidence you review and explicitly send. Output is stored as unverified and never executes actions.

**Digital Forensics Intelligence Lab** (Forensics lab page)
- SHA-256 evidence baselines for files up to 1 TiB, and constant-time verification with a visible mismatch warning.
- **Disk images:** MBR and GPT parsing with CRC32 checks, plus identification of NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, HFS+, APFS, ISO 9660, LUKS, BitLocker, swap and LVM2. E01, qcow2 and VMDK containers are identified but not parsed.
- **Memory images:** LiME, ELF core, crash dump and hibernation identification, and an indicator scan of the first 1 GiB with redaction. Private keys are recorded as offsets only.
- **Metadata:** EXIF/GPS, PNG text, PDF Info and risk names, and Office/OpenDocument properties and macro indicators.
- **Timelines:** MACB timelines built from directory metadata, without opening files.
- **Chain of custody:** an append-only, hash-chained custody log with chain verification, Markdown case reports and an AI hypothesis brief. The log is not signed; keep its head hash outside the computer.

**Infrastructure intel** (Infrastructure intel page)
- **Sources:** DNS, RDAP through the IANA bootstrap, ASN through Team Cymru, Certificate Transparency through crt.sh, and RIPEstat, from a fixed allowlist with per-host rate limits and a request budget per run. An optional live TLS handshake is the only source that contacts the investigated host.
- **DNSSEC validation:** validated by CyberLab itself from the built-in IANA root trust anchors (KSK-2017 and KSK-2024), using RSA/SHA-256 and SHA-512, ECDSA P-256 and P-384, and Ed25519. Missing DS records or data must be backed by NSEC/NSEC3 proofs. SHA-1 algorithms and NSEC3 with more than 100 iterations are treated as insecure. Limits guard against KeyTrap (CVE-2023-50387) and NSEC3 hashing attacks (CVE-2023-50868).
- **Knowledge graph:** domains, IPs, prefixes, ASNs, organizations and certificates with change-based history. Relations that disappear are marked ended and are restored if they reappear.
- **Analysis and export:** interactive graph, shared-infrastructure pivots ranked by signal strength, an AI relationship brief, and GraphML/JSON export.
- **Continuous collection:** a watchlist collected in-app or headless with `networkluki-cyberlab --intel-collect-due` (example systemd timer in the guide).

### Upgrading from 0.1.2

**Back up the application-data directory with CyberLab closed before upgrading.** Upgrading an existing installation in place has not been tested.

- **Tasks migration:** the first start migrates a results-only database to add tasks, after creating `results.pre-workspace.sqlite3`. That backup includes committed WAL data, gets private POSIX permissions (`0600`) and is never overwritten. If the backup path already exists or the backup fails, migration stops.
- **New tables:** the custody and infrastructure-intelligence tables are added without modifying existing results or tasks.
- **No encryption:** local results, tasks, custody events, intelligence graphs and exports are stored unencrypted. Protect the data directory and exported reports.

### Network behavior and privacy

There is no telemetry. Network activity happens only when you start it:
- web and TCP checks against your chosen target
- infrastructure collection to its documented sources, when you collect, when automatic watchlist collection is enabled, or when `--intel-collect-due` runs
- AI requests to a loopback Ollama endpoint

Ollama and models are not bundled. Before sending evidence, set **`OLLAMA_NO_CLOUD=1`** in Ollama's environment, restart it and use a downloaded local model. A loopback endpoint does not by itself guarantee local inference. Respect each intelligence source's terms of use.

### Packages

| Platform | File | Installation |
| --- | --- | --- |
| Windows x64 | `NetworkLuki-CyberLab-0.2.0-Setup-x64.exe` | Installs for the current user under `%LOCALAPPDATA%\Programs\NetworkLuki CyberLab`, without administrator privileges. **Unsigned**: Windows SmartScreen may warn |
| Debian 13 amd64 | `networkluki-cyberlab_0.2.0_amd64.deb` | `sudo apt install ./networkluki-cyberlab_0.2.0_amd64.deb`, then run `networkluki-cyberlab`. Installs under `/opt/networkluki-cyberlab` with a launcher and desktop entry |

Python and Qt are bundled. There is no macOS installer; macOS remains a source-only, unverified target. This release is not published to an APT repository.

### Verifying this release

Before publishing, the release workflow runs the test suite on Windows and Debian, builds both packages, smoke-tests them, installs each package on its disposable CI runner and smoke-tests the installed application. Every check must succeed. The attached `installation-verification-windows.json` and `installation-verification-deb.json` record those results. `SOURCE_COMMIT.txt` names the exact source commit, and `SHA256SUMS` covers every asset. Verify downloads with:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

On Windows, compare `(Get-FileHash .\NetworkLuki-CyberLab-0.2.0-Setup-x64.exe -Algorithm SHA256).Hash` with the matching line in `SHA256SUMS`; the comparison is case-insensitive.

The checks cover what the workflow ran, not every Windows or Linux desktop configuration. **Not verified in this release:**
- inference with a real AI model
- live responses from the RDAP, Team Cymru, crt.sh and RIPEstat sources, and DNSSEC validation of real internet zones (both were tested against fixtures and a private BIND-signed hierarchy)
- real disk images and memory captures from physical systems
- in-place upgrades and code signing

### Licenses

Original CyberLab code is MIT-licensed. Qt for Python and the other bundled components keep their own licenses. Corresponding Qt/PySide source archives and license materials are attached separately; see [THIRD_PARTY_NOTICES.md](https://github.com/networkluki/networkluki-cyberlab/blob/v0.2.0/THIRD_PARTY_NOTICES.md). The Ed25519 verifier follows the RFC 8032 reference algorithm (IETF Trust, Revised BSD License). Nmap, TShark, YARA and Ghidra integrations remain planned and are not included.
