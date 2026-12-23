# Verification

## 0.3.2 correction

Executed on 2026-12-23 in an Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0 (Qt offscreen). These are local checks of the source tree, not a release workflow run:

- `python -m unittest`, one process per module: **603 tests passed**, no skips. They also pass with `os.O_NOATIME` removed; the one test that needs it is then skipped. The new test that collects one certificate from a live TLS server and from a prepared crt.sh answer failed on the 0.3.1 code, which gave it two IDs.
- **Issuer names:** 4,400 certificates with random issuer names, among them separators, quotation marks, control characters, bit strings and unknown attributes, were printed by OpenSSL 3.0 with the flags in the source of crt.sh's libx509pq. The name that live TLS gives was identical for all of them.
- **Saved graphs:** 0.3.1 and this version took turns on one database. The certificate that 0.3.1 had stored twice became one, no change was recorded, the results were kept, and SQLite's `integrity_check` and `foreign_key_check` found nothing. Going back to 0.3.1 and forward again works. Randomized sequences of runs by both versions were compared with an independent model of the expected graph.
- **Time:** joining 100 duplicates in a graph with 2,000 certificates took 0.2 seconds, once.
- The change was reviewed by reviewers who had not written it. Among the problems that they found and that are corrected: an issuer name of several megabytes from crt.sh could take over 2 GB of memory, live TLS failed for an issuer with a bit string in its name, and an organization with quotation marks in its name gave a false change after the upgrade.
- `--smoke-test` passed all 19 checks from source.

Not verified: answers from the live crt.sh service.

## 0.3.2 native release workflow

**Run 51357694088** was dispatched on the working branch at `62a39ff`, so its `publish` job was skipped. Every other job succeeded:

- **Windows Server 2025** (Python 3.14.10): 603 tests ran without failures; 9 of them were skipped because they do not apply there. The packaged smoke test passed. The Inno Setup installer was installed, the installed application's `--smoke-test` passed, and the application was uninstalled.
- **Debian 13** (Python 3.13.5): 603 tests passed, no skips. The packaged and extracted-`.deb` smoke tests passed. The package was installed with `apt-get`, the installed application's `--smoke-test` passed with the xcb platform under Xvfb, and the package was removed.

Before that, ten tests failed on Windows in the pull request's own test run at `12c4282`: the system refused the test DNS server a TCP port that UDP had been given. The test helper now lets UDP and TCP take turns to choose the port.

Publishing: **run 51358994780** was dispatched on `main` at `6cc1f84`, the merge of PR #14, whose tree is identical to `62a39ff`. All four jobs succeeded with the same test counts, and the `publish` job created tag `v0.3.2` on `6cc1f84` and published the release. Its 15 assets were downloaded afterwards: every file listed in `SHA256SUMS` matched, `SOURCE_COMMIT.txt` names `6cc1f841407bd457041398b71b94d36e3f30e191`, and both installation reports show `ok`, `installer_verified`, version 0.3.2 and 19 checks (Windows Server 2025 with the offscreen platform, Debian 13 with xcb). The installer digests are `37010012a71ab1355e7a9d5fe679d276247c1c2471f5a42180a5d597f73024ad` (Windows) and `81353d78dd7740a651e184d10e76429badb7b407ac580eead7c9870feb5d5e23` (Debian).

## 0.3.1 corrections

Executed on 2026-12-22 and 2026-12-23 in an Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0 (Qt offscreen). These are local checks of the source tree, not a release workflow run:

- A code review of 0.3.0 gave 109 findings. Separate reviewers then tried to refute each one: 106 were confirmed, one could not be shown, and two were duplicates. 105 of the 106 are corrected in 0.3.1; the remaining one, a certificate that could appear twice in the infrastructure graph, is corrected in 0.3.2.
- `python -m unittest`, one process per module: **584 tests passed**, no skips (250 in 0.3.0). They also pass with `os.O_NOATIME` removed, which makes evidence reads behave as on Windows and macOS; the one test that needs it is then skipped. Each corrected defect has a test that failed on the earlier code. Tests that only close a gap in coverage were proven by breaking a copy of the code instead.
- The corrections were reviewed twice by reviewers who had not written them. The first round confirmed 23 further problems and the second 11, among them an answer with 100 unsigned records in front of a signed one, which hid the genuine record while the verdict stayed `secure`. All that concern the code or the guides are corrected. A last check of the whole application, including databases filled by the 0.2.0 and 0.3.0 windows and a dry run of `tools/publish_release.py` against a local stand-in for GitHub, found six smaller problems, among them that a result export could replace another evidence file of the project. They are corrected or, for going back to 0.3.0, described in the release notes.
- **Python 3.11:** PySide6-Essentials 6.12.0 loses a reference to `None` in every call without a return value, so the interpreter aborts after a few thousand calls (`Fatal Python error: none_dealloc`); a loop around `QLabel.setText` alone shows it. Python 3.12 and later are not affected, and source installs now require 3.12.
- **DNSSEC:** the fixture was recorded again from BIND 9.18.39 and now has 49 cases and 515 responses. The verdict matches BIND's in 47; the other two are the policy differences described under [DNSSEC validation](#dnssec-validation). `tests/test_dnssec_forgeries.py` rearranges genuine answers without any key, and none of them may be `secure`.
- **Database compatibility:** databases written by the 0.2.0 and 0.3.0 code keep their schema (0.2.0 gains only `preferences`), their rows and their custody head hash, and the chain still verifies.
- **Windows:** the first run of the new `Tests` workflow showed that Cancel did not interrupt a stalled TLS handshake there. TLS requests now wait in short steps, and a test that disables `shutdown` shows the same defect on every platform.
- **Memory scan speed** on 128 MiB of synthetic data, best of three: 113 MiB/s on random data (0.3.0: 121), 76 MiB/s on ASCII text (95) and 5 MiB/s where every 64 bytes contain a URL, an e-mail address and an IPv4 address (4).
- `--smoke-test` passed all 19 checks from source. The new `memory_scan` check makes sure that the packages contain the text codecs that the scan needs; it failed as intended when they were made unavailable.

Not verified: native desktop sessions, screen readers, live infrastructure sources, real-zone DNSSEC, real disk and memory captures, and inference with a real model.

## 0.3.1 native release workflow

**Run 51210423304** was dispatched on the working branch at `765b865`, so its `publish` job was skipped. Every other job succeeded:

- **Windows Server 2025** (Python 3.14.10): 584 tests ran without failures; 9 of them were skipped because they do not apply there. The packaged smoke test passed. The Inno Setup installer was installed, the installed application's `--smoke-test` passed, and the application was uninstalled.
- **Debian 13** (Python 3.13.5): 584 tests passed, no skips. The packaged and extracted-`.deb` smoke tests passed. The package was installed with `apt-get`, the installed application's `--smoke-test` passed with the xcb platform under Xvfb, and the package was removed.

Publishing: **run 51211853214** was dispatched on `main` at `0b3bfde`, the merge of PR #12, whose tree is identical to `765b865`. All four jobs succeeded with the same test counts, and the `publish` job created tag `v0.3.1` on `0b3bfde` and published the release. Its 15 assets were downloaded afterwards: every file listed in `SHA256SUMS` matched, `SOURCE_COMMIT.txt` names `0b3bfde225cffd4a66280354373cab8e3040dd47`, and both installation reports show `ok`, `installer_verified`, version 0.3.1 and 19 checks (Windows Server 2025 with the offscreen platform, Debian 13 with xcb). The installer digests are `ed7cfa132e304226c0cbcc59fdb0a5dc407a3290c1e810d68ed2bab5b74a1b95` (Windows) and `e0a7a324d3dfc0dfede868b5c5d9c9393bf04dcf690b45ae131007d614080bff` (Debian).

## Interface language and theme (0.3.0)

Executed on 2026-12-11 in an Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0 (Qt offscreen). These are local checks of the source tree, not a release workflow run:

- `python -m unittest discover -s tests`: **250 tests passed**, no skips. 22 added tests cover the Swedish catalog and the theme palettes (`tests/test_i18n.py`), preference validation, tamper handling and the additive table on an existing database (`tests/test_storage.py`), and 11 offscreen GUI tests (`tests/test_language_theme_ui.py`).
- An AST check in the tests extracts every literal passed to the UI's translation helpers and requires a Swedish entry with the same format fields; f-strings in those calls are rejected. Changing a status message to an untranslated string and to an f-string made the check fail, as intended.
- Switching to Swedish and back restores every one of the window's recorded interface strings exactly; the graph keeps manually moved node positions across language and theme changes.
- The dark stylesheet generated from the theme template is byte-identical to the 0.2.0 stylesheet, and the dark graph colors equal the 0.2.0 colors.
- The header and the 14 sidebar entries fit the 960 × 700 minimum window in both languages. Overview, Forensics lab, AI, Infrastructure intel and Daily tasks pages were visually inspected as Qt offscreen renders in both themes, not in a native desktop session. `docs/overview.png` was re-rendered the same way as for 0.2.0 (Qt offscreen, 1200 × 850, Fusion style, English, dark theme) to show the new selectors and version 0.3.0. On 2026-12-11, after the release, it was replaced by a composite of two such renders of the overview, one per theme: the dark render up to x = 707 and the light render from x = 707 on, so the split runs through the gap between the two top cards. Both halves are unmodified pixels from their renders; the dark half is identical to the previous image.
- `--smoke-test` passed all 16 checks from source. For 0.3.0 it gained two checks, `interface_language` and `theme`: it switches the window to Swedish and the light theme, requires Qt's Swedish catalog (`&Yes` → `&Ja`), an unchanged footer and the stored preferences, then switches back. It passed with all 18 checks from source and reported failure when loading Qt's catalog was made to fail.
- Database compatibility, using the storage module of the `v0.2.0` tag: a 0.2.0 database opened by 0.3.0 gains only the `preferences` table, without a backup and with results and tasks intact. A database written by 0.3.0 was read and written by 0.2.0, which ignored the new table, then reopened by 0.3.0 with its preferences intact; SQLite's `integrity_check` returned `ok`.
- A PyInstaller 6.22.3 onedir bundle built with the release workflow's command and pinned versions contained `qtbase_sv.qm`; a probe built the same way loaded it through `QLibraryInfo` and translated `&Yes` to `&Ja`. A bundle of the 0.3.0 source built the same way passed all 18 `--smoke-test` checks. The Debian package and Windows installer were not built locally.

Not verified: native Windows/macOS rendering, screen readers, and translation quality review by a second Swedish speaker. The release workflow results for the 0.3.0 packages are recorded below once a run completes.

## 0.3.0 native release workflow

The release workflow was dispatched three times on the verification branch `nlmaster/optimistic-sagan-7gj646` on 2026-12-11, so its `publish` job was skipped:

- **Run 48812142734** on `d287dc0`. Sources and Debian 13 succeeded. Windows failed in the test step: `test_header_and_sidebar_fit_the_minimum_window_in_both_languages` measured 1083 px (English) and 1070 px (Swedish) for sidebar plus header against the 960 px minimum window. Packaging and installation were therefore not run on Windows.
- **Run 48813039573** on `906c641`, with the test using the application's Fusion style and font through `ui.configure_application()` and reporting each header item's width. Windows failed again with the same widths. The report showed an empty font family and text widths about 1.45 times the Linux values. On Windows, Qt's offscreen platform uses `QFreeTypeFontDatabase`, which loads fonts only from `QT_QPA_FONTDIR` or Qt's own `lib/fonts` directory (qtbase v6.12.0 `qoffscreenintegration.cpp` and `QPlatformFontDatabase::fontDir()`); PySide6 ships no fonts, so every glyph was drawn as a box. Windows GUI tests in earlier runs, including the 0.2.0 runs, therefore measured box glyphs, not the application's text.
- **Run 48813903843** on `5640e4b`, with the language and theme test module defaulting `QT_QPA_FONTDIR` to the Windows Fonts directory for the offscreen platform and requiring a resolved font. Every job succeeded:
  - **Windows Server 2025:** 250 tests passed, 5 skipped (POSIX-only), including the header-fit and sidebar-fit tests with real Windows fonts. The packaged smoke test passed. The Inno Setup installer was installed, the installed application's `--smoke-test` passed, and the application was uninstalled.
  - **Debian 13:** 250 tests passed. The packaged and extracted-`.deb` smoke tests passed. The package was installed with `apt-get`, the installed application's `--smoke-test` passed with the xcb platform under Xvfb, and the package was removed.

Publishing: **run 48817055303** was dispatched on `main` at `126d1a9`, the merge of PR #9, whose tree is identical to the verified `09ad3c1`. All four jobs succeeded and the `publish` job created tag `v0.3.0` on `126d1a9` and published the release. Its assets were downloaded afterwards: every file listed in `SHA256SUMS` matched, `SOURCE_COMMIT.txt` names `126d1a9e427a1ec375f07d4f2c7bb179dd259a04`, and both installation reports show `ok`, `installer_verified`, version 0.3.0 and 18 checks (Windows Server 2025 with the offscreen platform, Debian 13 with xcb). The installer digests are `7f0e99ae337df88c6a93d028e6822bf1b66658f9785d1f8081f58253d3fac801` (Windows) and `c0d6638387858fcc1523772a44494fff3e969b1404eadcb4158fa2d19928a500` (Debian).

The smoke test reports success only after all 18 checks pass, including `interface_language` and `theme`, and installation verification requires that success and version 0.3.0. The packaged and installed applications on both platforms therefore switched to Swedish and the light theme, loaded Qt's bundled Swedish catalog and stored both choices. The CI artifacts of the verification-branch runs could not be downloaded into the verification container because its network policy blocks the artifact storage host; their results come from the job logs. The published release assets above were downloaded and checked directly. Not covered: native desktop rendering beyond these offscreen and Xvfb runs, in-place upgrades from 0.2.0 or 0.1.2, code signing and macOS.

## 0.2.0 native release workflow

The release workflow was dispatched on a verification branch, so its `publish` job was skipped, both times on 2026-12-09:

- **Run 48241544842** on `fb8b263`, the merge of PR #5, identical to `main` at the time. Sources and Debian 13 succeeded. Windows failed in the test step: 225 of 226 tests passed, and `test_chain_detects_edits_and_deletions` failed with `WinError 32`. That test left a `sqlite3` connection open through the module's context manager, which commits but does not close, so Windows could not delete the temporary database. Packaging and installation were therefore not run on Windows.
- **Run 48242023621** on `1f2b150`, with the test closing its connection explicitly. Every job succeeded:
  - **Windows Server 2025:** 226 tests passed, 5 skipped (POSIX-only). The packaged smoke test passed. The Inno Setup installer was installed, the installed application's `--smoke-test` passed, and the application was uninstalled.
  - **Debian 13:** 226 tests passed. The packaged and extracted-`.deb` smoke tests passed. The package was installed with `apt-get`, the installed application's `--smoke-test` passed under Xvfb, and the package was removed.

`docs/overview.png` was re-rendered on 2026-12-09 after removing the "MVP" labels and placing the Forensics lab and Infrastructure intel cards at the top of the overview. The overview was also inspected at the 960 × 700 minimum window size, where both cards stay visible. The sidebar was then made denser (5 px item padding instead of 10 px), so all 14 entries fit without scrolling at that size; a UI test asserts this. Its first version failed on Windows CI (run 48244108932): it read the item geometry after a single event pass, before Windows had applied the resize, so every row appeared outside the viewport. The test now waits for the minimum window size and compares the rows' required height with the available height, reporting both on failure. It is a Qt offscreen render at 1200 × 850 with the Fusion style and the application's default font settings, not a capture of a native desktop session.

The installed smoke test includes the evidence-integrity, custody-chain, case-report, intelligence-graph and DNSSEC-verifier checks, and it must report the expected version. The packages and verification reports were kept as 14-day CI artifacts. The published release carries the reports of the run that builds it. Not covered: in-place upgrades from 0.1.2, code signing, macOS, and desktop configurations other than these CI runners.

## DNSSEC validation

Executed on 2026-12-08 in the Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0:

- `python -m unittest discover -s tests -v`: **226 tests passed**, no skips (23 added for DNSSEC).
- **Cryptography against OpenSSL 3.0.13.** In a one-off check, 30 random messages per case were signed by OpenSSL for RSA-1024/2048 with SHA-256, RSA-2048/4096 with SHA-512, ECDSA P-256 and P-384, and Ed25519. All 210 valid signatures were accepted and all modified messages, signatures and keys were rejected. The unit tests repeat a smaller version of this when `openssl` is installed. RFC 8032 test vector 1 passes, and a non-canonical S is rejected. The curve generators lie on their curves, and n·G is the point at infinity.
- **Independent oracle (BIND 9.18.39).** `tests/fixtures/dnssec_bind_hierarchy.sh` builds a private root with zones signed by `dnssec-signzone`, serves them from an authoritative `named`, and runs a validating recursive `named` that trusts only the test root key. Across the 18 cases of the first recording, CyberLab's verdict matched BIND's in 16:
  - secure zones for all five algorithms
  - NSEC and NSEC3 NODATA and NXDOMAIN
  - an empty non-terminal
  - wildcard answers and wildcard NODATA
  - unsigned delegations proven by NSEC, by NSEC3 and by NSEC3 opt-out
  - a DS that matches no DNSKEY
  - expired signatures
  - a record changed after signing

  The two remaining cases are deliberate policy differences: RSASHA1 is insecure for CyberLab and secure for BIND, and NSEC3 with 120 iterations is insecure for CyberLab (RFC 9276 limit 100) and secure for BIND (limit 150). The first comparison found a real defect: empty non-terminals and wildcard NODATA were misclassified as bogus. It was fixed before the fixture was recorded.
- **Recorded fixture.** `tests/fixtures/dnssec_bind.json` holds responses recorded with DO+CD from that resolver, plus BIND's verdicts: 174 responses in 0.2.0 and 0.3.0, and 515 responses for 49 cases since 0.3.1. The tests replay them at the recording time, and add:
  - a modified signature
  - a stripped DS without proof (bogus, not insecure)
  - stripped record signatures
  - wrong and real-root trust anchors
  - validation 90 days later and 30 days earlier
  - a mismatched response
  - global signature and query limits
  - 15 keys sharing one key tag (KeyTrap bound)
  - forced TCP fallback
  - checks that queries carry DO and CD
- `--smoke-test` passed with the added `dnssec_crypto` check.

Not verified: validation of real internet zones. This environment's resolver filtering returns NXDOMAIN without signatures for the root and most names, so the built-in IANA trust anchors were checked against Ubuntu `dns-root-data` 2024071801, not against a live root DNSKEY RRset. Also not verified: IPv6 resolvers, resolvers that strip DNSSEC data (which should yield bogus), and native Windows/macOS performance.

## Infrastructure intel

Executed on 2026-12-08 in the same Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0 (Qt offscreen):

- `python -m unittest discover -s tests -v`: **197 tests passed**, no skips. 29 added tests cover seed and resolver validation; the DNS client against a local UDP/TCP server (record types, name compression, spoofed-ID datagram ignored, TCP fallback on truncation, compression loops, timeout, cancellation); HTTPS allowlist, redirect, rate-limit, content-type, non-finite JSON and budget enforcement; the real pinned HTTPS path against a local TLS server (verified request, untrusted certificate and host-name mismatch refused, size limit); refusal of non-public source addresses; a full domain collection against fixtures (relations, RDAP minimization, certificate deduplication, source failure isolation); ended and restored relations, unchanged snapshots, project isolation, pivot strength and false-pivot regressions, deterministic layout, brief size, ingest validation, watchlist scheduling and `collect_due`; the headless `--intel-collect-due` command without site packages; and six offscreen GUI tests.
- `--smoke-test` passed with the added offline `intel_graph_history` check.
- The DNS client was used against a real resolver (`9.9.9.9`) from this container: a CNAME-plus-A answer for an allowed name parsed correctly. This environment's network policy answers NXDOMAIN for most names and blocks `data.iana.org`, RDAP servers, `crt.sh` and `stat.ripe.net`, so **no live RDAP, Team Cymru, Certificate Transparency or RIPEstat response was tested**. Their parsers are verified only against fixtures written from the RFC 9083/9224 structures and the documented response formats.
- Layout of a 200-node, 400-edge graph took 0.13 s. The populated graph page was visually inspected as a Qt offscreen render at 1280 × 1000.

Graph export (added later the same day): GraphML and JSON exports of a full fixture collection were loaded with NetworkX 3.7, installed only in the verification environment and not a project dependency. `read_graphml` returned a directed graph with all 19 nodes and 20 relations and typed attributes (`active` as boolean), and `node_link_graph` built a `MultiDiGraph` with 19 nodes and 20 relations from the JSON. A first JSON version omitted `multigraph` and lost a parallel relation in that check; it is fixed and covered by a test. Gephi, yEd and Cytoscape were not tested.

Not verified: live responses from the six external sources, behavior under real rate limiting, the systemd/Task Scheduler examples, IPv6 resolvers, native Windows/macOS behavior, and AI relationship-analysis quality with a real model.

## Digital Forensics Intelligence Lab

Executed on 2026-12-08 in an Ubuntu 24.04.5 LTS x86_64 container with Python 3.13.18 and PySide6-Essentials 6.12.0 (Qt offscreen):

- `python -m unittest discover -s tests -v`: **168 tests passed**, no skips. 32 added tests cover evidence baselines and constant-time verification, GPT (including CRC mismatch), MBR with a looping extended chain, unpartitioned NTFS, E01 identification, memory indicators with redaction and exact counting across chunk boundaries, LiME and ELF core parsing, JPEG/PNG/PDF/OOXML metadata including DTD rejection and malformed inputs, MACB timelines with link skipping and escaped names, custody-chain edit/deletion detection and validation, report escaping, time normalization, and seven offscreen GUI tests of the lab page.
- `--smoke-test` passed with the added `evidence_integrity`, `custody_chain` and `case_report` checks.
- Disk parsing was compared with real tools: a GPT image created with `sfdisk` and partitions formatted with `mkfs.ext4`, `mkfs.vfat`, `mkfs.ntfs`, `mkfs.xfs` and `mkfs.btrfs`, plus an MBR image with an extended partition, FAT32 and swap. Partition offsets, types and names matched `sfdisk`; filesystem types, labels and UUIDs/serials matched `blkid -p` for all five filesystems. The NTFS label lives in the `$Volume` MFT record and is intentionally not reported.
- Metadata was compared with ExifTool on JPEG and TIFF files (make, model, software, artist, `DateTimeOriginal`, offset, GPS), PNG text chunks and an ImageMagick PDF (Info dictionary): all values matched.
- Memory scan throughput, measured locally: about 120 MiB/s on random data and 105 MiB/s on dense ASCII text, about 24 MiB/s on synthetic data containing an indicator every 64 bytes. A 1 GiB scan therefore takes on the order of seconds to a minute on comparable hardware.
- The lab page and overview card were visually inspected as Qt offscreen renders at 1240 × 900.

Not verified: native Windows/macOS behavior of the lab page, real disk images from physical media, real memory captures (LiME/WinPmem/crash dumps from live systems), Office documents produced by Microsoft Office, and AI hypothesis quality with a real model.

## 0.2.0 workspace checks during development (historical, 2026-11-15)

This section records checks of the workspace preview before the later additions. It is kept as history; the sections above describe the final 0.2.0 tree.

Executed on 2026-11-15 with Linux x86_64, Python 3.12.14 and PySide6 6.12.0:

- `python -m unittest discover -s tests -v`: **106 tests passed**, no skips. This includes the previous 43 regressions and 63 added tests across tasks/migration, operations, development, AI, headless CLI and workspace UI.
- Task persistence, project boundaries, state changes, record links, date validation and capacity are covered. The migration tests verify a private SQLite backup including committed WAL records, no overwrite, and unchanged legacy schema when backup publication fails.
- Operations tests use generated snapshot/log fixtures and a real local system snapshot; no remote machine is contacted. The headless CLI runs with site packages disabled and an invalid Qt platform setting, then refuses to overwrite its output.
- Development tests exercise bounded inventory, Python AST signals, redacted evidence, cancellation, changed-file rejection and a directory-to-symlink swap. Inspected source is never executed.
- AI tests use actual HTTP servers bound to loopback and controlled responses, not a real Ollama model. They cover direct connections without DNS/proxies, redirects, input/output bounds, invalid JSON, cancellation, slow headers, cloud-tag rejection, and the retained evidence/hash.
- Eight new offscreen GUI integration tests cover task persistence, explicit evidence preview, consent invalidation, model-list isolation, unverified plain-text output, real snapshot/source workers and project switching.
- `--smoke-test` passed desktop startup, both footer labels/placement, hashing, SQLite, JSON export, tasks, system snapshot and development checks.
- Visually inspected the rendered overview at 1200 × 850 and all four new workspaces at 960 × 700. Pages scroll vertically; the footer remains visible. These were Qt offscreen renders, not a native desktop session.

The first native preview run passed Debian installation checks and exposed Windows issues. The follow-up fixes use fresh non-following path metadata instead of Windows' zero-valued cached directory identities, close SQLite test fixture connections explicitly, hash actual CRLF file bytes, and poll response reads for portable AI cancellation/deadlines. Six new regressions cover fallback traversal/link substitution, CRLF source evidence, stalled responses, delayed reads and socket ownership. The final local suite above includes these fixes. See [Python DirEntry.stat documentation](https://docs.python.org/3.14/library/os.html#os.DirEntry.stat), checked 2026-11-15.

The branch build workflow separately builds and installs Windows x64 and Debian 13 amd64 packages. Until its result is recorded, these local checks do not establish that the new installers pass. Branch builds upload CI artifacts and do not publish a 0.2.0 release automatically. The published 0.1.2 installers remain a separate version.

Not verified for 0.2.0: real-model answer quality, Ollama server privacy configuration, remote server identity, continuous monitoring, macOS execution, or every Linux/Windows desktop configuration. No SSH execution, automatic remediation or tool-calling agent is implemented. The checks support a workspace preview, not a security-certification claim.

### PR #4 pre-merge verification evidence

Before conflict resolution, the `codex/combined-workbench-20261115` branch independently reported **90 passing tests with no skips** on Linux x86_64, Python 3.12.14 and PySide6-Essentials 6.12.0. Those checks covered the five-rule Python review, strict JSON/text utilities, the branch's Ollama fixtures and its combined-workbench GUI. They apply to the pre-merge branch, not automatically to this merged tree.

The conflict resolution keeps the newer 0.2.0 workspace implementation from `main`, adds the dedicated Code review and Utilities pages, and reuses the newer workspace AI client instead of retaining a second parallel Ollama adapter. The merged state must be verified again by the repository test/workflow checks; pre-merge counts are historical evidence only.


## 0.1.2 release checks

On 2026-11-14, all 41 existing tests passed locally after the footer and version changes, using Linux x86_64, Python 3.12.14 and PySide6 6.12.0. The new isolated `--smoke-test` passed, and the footer screenshot was visually inspected. A local PyInstaller 6.22.3 build also passed the packaged desktop/footer/hash/SQLite/export smoke checks.

The Windows CI run exposed differing path/descriptor ctime semantics. Cross-method comparisons now use Windows creation time while descriptor-before/after comparisons retain change time; two added regressions bring the locally passing suite to **43 tests**. See [CPython issue 157671](https://github.com/python/cpython/issues/157671).

The native release workflow separately builds Windows x64 and Debian 13 amd64 packages. Publication is gated on source tests, frozen-runtime checks, and successful installation checks on both runners. The Linux installed-app check uses xcb under Xvfb. The release assets `build-verification-*.json` and `installation-verification-*.json` record the actual native outcomes; do not treat an uncompleted workflow as a passing test. These checks do not establish compatibility with every Windows/Linux desktop configuration. macOS is not tested by this workflow, and the binaries are unsigned.

## Historical 0.1.1 MVP checks

Performed on 2026-11-14 in Linux x86_64 (kernel 6.18.57), Python 3.12.14 and PySide6 6.12.0. The complete test suite was rerun after translating the interface and documentation into English.

## Executed checks

- `python -m unittest discover -s tests -v`: **41 tests passed**, exit status 0, no skips in the final run.
- 12 file-analysis tests: reference hashes, empty files, bounded previews, signatures, cancellation, changed-file rejection, size cap, symlink/FIFO/directory rejection.
- 18 network tests: IP/port validation, local open/closed ports, cancellation and expired DNS prevent connections, DNS pinning, HEAD-only behavior, no redirect following, header size/deadline limits, TLS verification failure/SNI, result redaction while preserving the actual request.
- 7 storage tests: project filters and SQL parameter binding, atomic export, private POSIX permissions, database/source overwrite protection, malformed JSON rejection, aggregate history limits.
- 4 GUI integration tests using Qt offscreen: real file hashing in a worker through SQLite history and JSON export, target changes reset scope confirmation, project filtering, closing cancels active work without saving partial output.
- `python -m pip install .`: successfully built and installed `networkluki-cyberlab==0.1.1` from `pyproject.toml`.
- Launched the installed English 0.1.1 package outside the source directory with temporary user data. All six pages were registered, the English navigation was confirmed, startup ran no analysis, and closing returned 0. The English overview screenshot was captured separately from the source build.
- Visually inspected the overview layout. GUI checks used offscreen rendering, not a native Windows/macOS desktop session.
- Compared the old and translated UI abstract syntax trees with string constants normalized: program logic is unchanged.

Network tests use local fixtures or mocks. TLS rejection/SNI are mocked regression checks; an internet TLS scan was not tested. No third-party target was scanned.

## Not verified

- Windows/macOS runtime behavior or other OS/CPU combinations.
- A packaged EXE, DMG, AppImage, installer, signing, notarization or updates.
- External Nmap, TShark, YARA or Ghidra integrations: not implemented.
- Full penetration testing, exhaustive vulnerability detection, decompilation, malware detonation or a forensic chain of custody.
- All IPv6 deployments, desktop-driver compatibility, network-mounted files or cryptographic protection of stored results.

These checks support an initial MVP, not a production-certification claim.

## Reproduce

From the extracted project directory after installing its dependencies:

```bash
python -m unittest discover -s tests -v
```

Use `.venv/bin/python` on Linux/macOS or `.\.venv\Scripts\python.exe` on Windows when the environment is not activated. GUI tests select Qt offscreen unless `QT_QPA_PLATFORM` is already set. On Windows, the language and theme tests also point Qt's offscreen platform at the Windows Fonts directory unless `QT_QPA_FONTDIR` is already set; without fonts, the offscreen platform on Windows draws every glyph as a box. If PySide6 is absent, GUI tests are skipped; such a run does not verify the interface.
