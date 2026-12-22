# Security model

NetworkLuki CyberLab 0.3.0 is a local, unprivileged workspace. Use network functions only within your authorized scope. The application does not establish ownership or authorization and does not provide a security boundary against another process running as the same user.

## Network and file boundaries

- The TCP module accepts one explicit IP address and at most 128 selected ports. Unspecified addresses, multicast addresses, and the IPv4 limited-broadcast address are rejected. Subnet-directed broadcast addresses cannot be inferred without subnet metadata and are not separately detected. It uses at most 8 workers and a 0.6-second connection timeout per port. No exploitation, credential testing, or service detection is implemented.
- The web module accepts HTTP/HTTPS URLs without embedded credentials or fragments. It resolves a hostname once, validates returned addresses, and connects to the first address directly. HTTPS uses normal certificate and hostname verification. Redirects are not followed and environment proxy settings are not used.
- A web job sends one `HEAD` request, limits received header data to 64 KiB, and has an eight-second overall deadline. OS DNS resolution cannot be interrupted portably; an abandoned resolver may finish in a background daemon thread without making a subsequent target connection.
- File operations read regular files only and reject a selected final-component symbolic link. Hashing is limited to 2 GiB. Static binary inspection examines at most 4 MiB and bounds string and hex output. Files are never executed, imported as code, loaded as libraries, or automatically extracted.
- Opened-file identity and metadata are checked before and after inspection. Detectable changes discard the result. These are best-effort checks, not proof against every hostile concurrent modification.
- Core validation is independent of UI validation. Background tasks support cooperative cancellation; completion can wait for a bounded OS operation.

## Workspace input boundaries

Server snapshots are collected on demand from the local computer, or imported from a selected JSON file. There is no SSH client, remote agent, continuous polling, privileged helper, or system-change runner. Imported snapshot hostnames, timestamps, and metrics are user-supplied claims. Strict schema/type/range validation and recomputed threshold signals do not authenticate them. Unavailable metrics are explicit `null` values; the collector measures only its root filesystem.

Snapshot imports and UTF-8 log excerpts are limited to 1 MiB. Logs are limited to 10,000 lines, with at most 100 matching samples and 240 display characters per sample. Keyword matches are signals for review, not verified incidents. Log excerpts are not automatically redacted for secrets. File and line hashes identify bytes; they do not establish authenticity or a chain of custody.

Project inventory reads metadata only, with a 2,000-entry limit, depth limit of 32, explicit skips, and at most 100 manifest paths. It skips links/junctions and common dependency/build/cache directories. The selected directory and visible parent paths cannot be links/junctions. On supported POSIX systems, descriptor-relative traversal rejects link substitution. This is not an atomic filesystem snapshot. No Git configuration, manifest contents, tests, builds, plugins, or project code are loaded or executed.

Python source review accepts UTF-8 `.py`/`.pyw` files up to 512 KiB and bounds AST traversal to 30,000 nodes and 100 findings. It identifies four limited syntax patterns, documented in [WORKSPACE.md](WORKSPACE.md#development). Findings are `review_required`, not verified vulnerabilities. Evidence omits literal arguments and redacts credential-assignment values; no source line is automatically copied wholesale into a finding. This does not make arbitrary source, filenames, logs, or manually pasted AI evidence secret-free. No other source language, data-flow analysis, or complete audit is implemented.

## Dedicated code review and utilities

The **Code review** page is separate from the Development page's broader source triage. It accepts UTF-8 `.py`/`.pyw` regular files up to 256 KiB and checks five bounded AST rule groups: dynamic `eval`/`exec`, subprocess calls with literal `shell=True`, pickle deserialization, explicitly unverified TLS contexts, and Requests calls with literal `verify=False`. Findings include source hashes and locations but omit source snippets and string values. Every finding is `review_required`; data flow, exploitability and complete vulnerability coverage are not established. Source is never imported or executed.

The **Utilities** page formats strict JSON and compares two text inputs locally. Each input is capped at 128 KiB. JSON duplicate keys and nonstandard numeric constants are rejected and nesting is limited to 64 levels. Text comparison is capped at 1,000 LF-delimited lines per input and 256 KiB of output. Utilities do not write back to source files, but successful outputs are stored in the unencrypted project history and can therefore retain sensitive pasted content.

Tasks are project-scoped checklist records, with at most 1,000 tasks per project. Evidence links must refer to a result in the same project. Creating a task, completing it, or storing an AI suggestion never executes an action.

## Forensics lab boundaries

The Forensics lab reads evidence through the same regular-file checks as file analysis: final-component symbolic links, FIFOs and directories are rejected, and opened-file identity and metadata are compared before and after each run. Evidence hashing accepts files up to 1 TiB; disk-image analysis reads only partition tables and filesystem headers; the memory indicator scan stops after the first 1 GiB; metadata extraction accepts files up to 2 GiB. Evidence is never executed, mounted, decompressed to disk or modified. Compressed PNG text is inflated in memory to at most 64 KiB per chunk; Office/OpenDocument XML parts above 512 KiB or declaring a DTD/entity are not parsed.

Timeline construction reads directory metadata only, never file contents, with a 1,000-entry and 32-level limit. The selected directory and visible parents cannot be links/junctions; links inside the tree are skipped. On supported POSIX systems, descriptor-relative traversal rejects link substitution. Reading metadata on a writable mount can still update directory access times; mount evidence read-only.

Memory results redact URL queries, fragments and userinfo, exclude `user:password@host` userinfo from e-mail candidates, and record only offsets for private-key markers. Other indicators (IP addresses, e-mail addresses, file names, EXIF GPS coordinates, author names) are stored as found because they are case evidence.

The custody log is append-only from the application and hash-chained, but not signed or encrypted. It detects modification, insertion and deletion inside the chain. Deletion of the newest events or a fully rebuilt chain is only detectable against a head hash kept outside the computer. Indicators, metadata and AI hypotheses are review candidates, not confirmed compromise. See [FORENSICS_LAB.md](FORENSICS_LAB.md).

## Infrastructure intel boundaries

Infrastructure intel contacts only fixed sources: the selected DNS resolver (including Team Cymru's IP-to-ASN zones through it), `data.iana.org` and the RDAP servers listed in its bootstrap files, `crt.sh` and `stat.ripe.net`. HTTPS requests require an exact allow-listed host, certificate and host-name verification, a pinned global address (private, loopback and other non-global addresses are refused, limiting redirect- and DNS-based request forgery), no environment proxy, at most three HTTPS redirects inside the allowlist, identity encoding, JSON content, strict parsing without non-finite constants, and size limits (2 MiB, 16 MiB for crt.sh). Every run is limited to 40 HTTPS requests and 120 DNS queries with per-host rate limits; 429/503 responses are not retried. Cancellation closes in-flight sockets.

The DNS client uses random query IDs, connected UDP sockets, question matching, bounded name decompression (32 pointers, 255 octets) and at most 100 answers; spoofed or unrelated datagrams are ignored until the deadline. Optional DNSSEC validation (on by default) builds the chain of trust from built-in IANA root anchors with CyberLab's own standard-library verifiers (RSA/SHA-256 and SHA-512, ECDSA P-256 and P-384, Ed25519). It requires authenticated NSEC/NSEC3 proofs before accepting missing DS records or data, caps signature checks (KeyTrap, CVE-2023-50387), NSEC3 iterations (CVE-2023-50868) and the RSA exponent (64 bits), and treats SHA-1 algorithms as unsupported (insecure). Bogus data is kept for analysis but flagged and reported as an error; it is never shown as authentic. The records of the seed domain and of its `_dmarc` name are validated, including every alias and the data at its target in the target's own zone. Records in those answers that the seed does not lead to are ignored, and a CNAME beside other data at the same name is rejected. Other names, reverse DNS and origin-AS lookups are not validated. Seeds must be domains, globally routable IP addresses or valid AS numbers, and discovered names are never collected recursively. The optional live TLS handshake is the only request to an investigated host and is off by default.

RDAP contact data is minimized: telephone numbers, postal addresses and non-abuse e-mail addresses are dropped before storage, and redacted registrant names are not linked. Stored relations are claims from their sources; shared infrastructure is a lead and not proof of common ownership. Watchlist collection only runs when enabled in the open application or through `--intel-collect-due`, advances its schedule after failures, and is bounded to 200 items per project. Respect each source's terms of use. See [INFRASTRUCTURE_INTEL.md](INFRASTRUCTURE_INTEL.md).

## Optional AI boundary

The AI client accepts only literal loopback HTTP endpoints (`127.0.0.1` or `[::1]`). It does not use DNS, inherited proxies, or redirects. Model listing and generation are initiated explicitly; selecting **Use in AI** only copies a saved result to the editable preview. Confirmation is cleared when AI inputs change.

**Loopback does not guarantee local inference.** Before using the assistant, set `OLLAMA_NO_CLOUD=1` in the Ollama process/service environment, restart Ollama, and use a downloaded local model. Ollama documents cloud models reachable through its local API. Cloud-tagged model names are rejected, but the client cannot verify aliases, server configuration, inference location, or backend data handling. See the [Ollama FAQ](https://docs.ollama.com/faq) and [cloud documentation](https://docs.ollama.com/cloud), checked 2026-11-15.

Questions are capped at 2,000 characters and evidence at 24,000 UTF-8 bytes. Requests are bounded to 60 seconds overall and 3 seconds to connect, with 64 KiB response headers, a 1 MiB JSON body, and 64,000 answer characters. Model lists are capped at 128 entries. Invalid, duplicate-key, incomplete, compressed, or oversized responses are rejected.

The system prompt treats evidence as untrusted and asks for evidence-grounded answers. This is not a guarantee against prompt injection, hallucination, or leaked secrets. The assistant has no command execution, file-write, download, or remediation tool. Review every suggestion before acting outside the application. Successful results store the exact `input_evidence`, `question`, and `response` unencrypted. Their hash identifies the submitted evidence, not factual correctness. Real-model inference has not been tested; current AI checks use fixtures.

## Data handling and migration

SQLite uses parameterized queries. Result payloads must be JSON objects, are limited to 2 MiB each, and are validated again on load; nonstandard JSON constants are rejected. History loads at most the latest 200 results and 16 MiB of combined payloads. These are loading limits, not retention or total disk-usage limits. The `preferences` table accepts only the `language` and `theme` names with printable ASCII values of at most 32 characters; the interface uses a stored value only if it names a supported language or theme and otherwise falls back to English and the dark theme.

POSIX application-data directory and database permissions are restricted to the current user; Windows relies on the account's application-data permissions. Before an existing results-only database receives the tasks table, SQLite's backup API creates `results.pre-workspace.sqlite3`, including committed WAL data, with private POSIX permissions (`0600`). Migration fails if a backup cannot be created or its reserved path already exists; the backup is never overwritten. Already-migrated or newly created databases do not generate another pre-workspace backup.

Export uses a temporary file and atomic replacement of the selected destination. Destinations inside the application data directory, including SQLite companion files and the migration backup, are rejected. Export also rejects overwriting the analyzed source file and selected symbolic links. Headless snapshot collection instead creates a new file exclusively and refuses overwriting; an interrupted write can leave an incomplete new file, which should be discarded.

The database, tasks, backups, JSON reports and case reports are **not encrypted or signed**. Apart from the Forensics lab custody hash chain, they are not tamper evident. Stored URL query data is redacted; `Location` and `Content-Location` also omit embedded credentials and fragments. Cookie-setting and selected authentication headers are redacted. This affects recorded results, not the request sent to the target. URL paths, arbitrary headers, logs, local paths, extracted strings, manually entered evidence, and model output can contain secrets. Review before sharing or sending to AI; protect backups and keep the app closed during manual data-directory backup or restoration.

No telemetry or remote result-storage service is implemented. Requested DNS lookups, target connections, infrastructure-intel collection and explicit AI requests are network activity. Dependency/model installation contacts their configured sources. A local model service may itself have separate network behavior that CyberLab cannot constrain.

## Interpretation and distribution

An open port, missing header, threshold crossing, keyword match, syntax pattern, signature match, extracted string, or AI response is not a confirmed vulnerability. TLS success records one connection's validation outcome, not a full TLS audit. File hashing and metadata are not disk acquisition or malware detonation. The Forensics lab custody log records handling steps but does not replace a signed, organizational chain-of-custody procedure.

The app is not a malware sandbox. No dynamic plugin loading or third-party security-tool execution is included. Keep untrusted-file handling appropriately isolated.

Release builds produce Windows x64 and Debian 13 amd64 installers that the release workflow tests and installation-verifies before publishing; each release attaches its verification reports and checksums. Consult [VERIFICATION.md](VERIFICATION.md) for actual checks. Windows installers are unsigned; macOS remains source-only and unverified. Code signing, notarization, automatic update verification, and automatic rollback are not implemented.
