# Infrastructure intel

The **Infrastructure intel** page is a self-hosted intelligence workspace for mapping and analyzing public internet infrastructure. It collects DNS, RDAP, ASN and TLS-certificate data from allow-listed public sources, stores entities and relations as a project-scoped knowledge graph with history, shows that graph interactively, finds shared infrastructure, and can hand a reviewed relationship brief to the optional AI assistant. A watchlist provides continuous collection.

Collection is **passive by default**: queries go to DNS resolvers, RDAP registries, Certificate Transparency search and RIPEstat, not to the investigated hosts. The optional live TLS handshake is the only source that connects to the target itself. Observations are claims made by their sources. They do not prove ownership, control or attribution.

## Sources

Only these sources are contacted. HTTPS sources are restricted to an exact host allowlist, verified with the system's CA store, pinned to a public address returned by DNS (private, loopback, multicast, reserved and other non-global addresses are refused), never accessed through environment proxies, and followed through at most three HTTPS redirects that stay inside the allowlist.

| Checkbox | Source | Data | Notes |
| --- | --- | --- | --- |
| DNS | The resolver you enter (default `9.9.9.9`) | A, AAAA, NS, MX, TXT, CAA, SOA, `_dmarc` TXT, PTR | CyberLab's own RFC 1035 client over UDP with EDNS0 (1,232 bytes) and TCP fallback. A query without an answer is sent once more after half of its three seconds. Random query ID, connected UDP socket and question matching; DNSSEC is validated by CyberLab itself when selected (see below). Use `127.0.0.53` or your own resolver to keep queries local |
| DNSSEC validation | The same resolver, with DO and CD set | DNSKEY and DS from the root down, also for the zone of a CNAME target and of a delegated `_dmarc`; RRSIG, NSEC and NSEC3 for the collected records | On by default. Validation is CyberLab's own; the resolver's verdict is not trusted. See [DNSSEC validation](#dnssec-validation) |
| ASN (Team Cymru) | Team Cymru IP-to-ASN DNS zones (`origin.asn.cymru.com`, `origin6.asn.cymru.com`, `asn.cymru.com`) through the same resolver | Origin AS, routed prefix, registry, country, AS name | Routing view of Team Cymru, not a BGP feed of your own |
| RDAP | `data.iana.org` bootstrap registries (RFC 9224), then the RDAP server they list (RFC 9082/9083) | Domain registrar, status, events, name servers, DNSSEC delegation; IP network, CIDR, holder; AS holder | Bootstrap files are cached for 24 hours per process. Registrar RDAP servers referenced by `related` links are **not** followed because they are not in the IANA allowlist |
| Certificate Transparency | `crt.sh` JSON search for the exact domain | Certificates (deduplicated pre-certificate/certificate), issuer, validity, subject alternative names | One request per run; at most 200 certificates and 1,000 related names. Wildcard names are kept in the certificate's record, see [below](#graph-model-and-history) |
| RIPEstat | `stat.ripe.net` Data API `announced-prefixes`, with `sourceapp=networkluki-cyberlab` | Prefixes announced by an AS seed | Used for AS seeds only; at most 500 prefixes |
| Live TLS handshake | The investigated host, TCP 443 | Presented certificate and SHA-256 fingerprint; address, server name and TLS version of each handshake in the run's history record | Off by default. Verified handshake with SNI; a failed verification is recorded as an error without certificate data |

Rate limits are applied per host: 1 request per second by default and 1 per 5 seconds for crt.sh. HTTP 429/503 responses are recorded with their `Retry-After` value and are not retried within the run. Each run is limited to 40 HTTPS requests and 120 DNS queries. An HTTPS request has 20 seconds in all (45 for crt.sh), from name lookup to the last byte, and a live TLS handshake has 8 seconds. **Cancel** interrupts a pending connection, handshake or answer, DNS over UDP and TCP included, within a fraction of a second. Each source's terms of use and fair-use expectations apply to your use. Review them before scheduling frequent collection, and do not use the watchlist to bulk-enumerate third-party infrastructure.

## What a run collects

A seed is a domain, a public IP address or an AS number. Private, loopback, documentation, multicast, reserved and other non-global addresses are rejected. An IPv4-mapped address (`::ffff:a.b.c.d`) is treated as the IPv4 address, and a NAT64 address (`64:ff9b::/96`) is accepted when the IPv4 address inside it is public.

Internationalized names are converted to their `xn--` form. The versions of IDNA encode the characters ß and ς and the zero-width joiners differently, so `faß.de` could mean two different domains. CyberLab rejects such a name and asks for the `xn--` form, for example `xn--fa-hia.de`.

- **Domain:** DNS records, PTR and origin AS for up to 16 addresses, RDAP for the domain, up to 4 addresses and up to 4 AS numbers, Certificate Transparency and, optionally, live TLS for up to 2 addresses.
- **IP address:** PTR, origin AS, RDAP for the address and its AS numbers, and optionally live TLS without SNI.
- **AS number:** AS name, RDAP and announced prefixes.

Related names discovered through name servers, mail exchangers, SPF includes, PTR records or certificate SANs become graph entities but are **not** collected recursively. To expand the graph, collect them as new seeds.

RDAP contact data is minimized before storage. Only name/organization, kind, country, roles, registrar IDs and abuse-role e-mail addresses are kept. Postal addresses, telephone numbers and non-abuse e-mail addresses are dropped, and organizations whose names indicate redaction (for example "REDACTED FOR PRIVACY") are not linked.

### Failed and incomplete sources

A run continues when a source fails, and reports the failure as a source error. What a source reports is recorded completely or not at all: an answer with an unexpected structure records nothing from that source and does not affect the others. A RIPEstat answer without a list of prefixes, for example an error page, is a failure and not an empty list.

In DNS, only NOERROR and NXDOMAIN say what exists. A timeout or another response code (SERVFAIL, REFUSED) means that nothing is known about that record type in this run. The stored record then keeps the previous values of that type, and its DNSSEC status, and a change entry lists those types under `kept`. A type that has never been answered is listed under `unanswered`. Version 0.3.0 stored a failed `_dmarc` query as an empty list, so an empty list from that version is not kept as an answer. The run reports a source error for it. Its own DNSSEC result says indeterminate if there was a response; a query without a usable response has no verdict and is not part of the overall one. If nothing else changed, `confirmed_at` is not updated.

CyberLab looks at no more than 500 records of a DNS answer, and reads at most 100 of those that the queried name leads to. Records can be missing from a larger answer, so it never ends relations and its DNSSEC status is never secure. Very large record sets are also shortened to fit in one stored observation. They were read and validated as a whole, so this does not affect their status or relations. In both cases, `truncated` lists the record types concerned.

A single value that cannot be stored, for example an oversized one, is skipped. The run's history record lists it under `graph_update.skipped`.

## DNSSEC validation

When **DNSSEC validation** is selected, every record query for the seed domain is sent with the DO bit (return signatures and denial records) and the CD bit (do not let the resolver withhold data it considers bogus). CyberLab then validates independently of the resolver:

1. **Chain of trust.** The root DNSKEY RRset must be signed by a key that matches a built-in IANA root trust anchor: KSK-2017 (key tag 20326) or KSK-2024 (key tag 38696). The anchors were cross-checked against Ubuntu's `dns-root-data` package. Then, label by label, each delegation's DS RRset is validated with the parent's keys, and the child's DNSKEY RRset must be signed by a DS-matched key (RFC 4035). When both are present, SHA-1 DS digests are ignored in favor of SHA-256/384 (RFC 4509).
2. **Unsigned or missing DS.** Absence of a DS record is accepted only with a validated NSEC or NSEC3 proof: an unsigned delegation (insecure), NSEC3 opt-out (insecure), a name that is not a zone cut (including a validated CNAME), an empty non-terminal, or wildcard NODATA. Without such a proof the result is **bogus**, because stripping DS records is a downgrade attack.
3. **Records.** A, AAAA, NS, MX, TXT, CAA, SOA and `_dmarc` TXT are checked against the keys of the zone that holds them. `_dmarc` can be a zone of its own, so its delegation is checked too; an unsigned `_dmarc` zone under a signed domain makes the DMARC record, and therefore the run, insecure.
4. **Aliases.** Every CNAME on the way to the data is validated, and so is the data at the target, through the chain of the target's own zone. A CNAME that a DNAME produces is accepted when the DNAME is signed and the CNAME follows from it. The verdict of a record set is that of the first link, or target, that is not secure. A CNAME beside other data at the same name is **bogus**.
5. **Absence and wildcards.** Absent types and names need NSEC/NSEC3 NODATA or NXDOMAIN proofs, including the wildcard check. A wildcard-expanded answer needs proof that neither the queried name nor a closer name or wildcard exists. The denial record of a wildcard counts only under the wildcard's own name, the parent side of a delegation speaks only for the DS record, and neither a delegation nor a DNAME denies names below it. An NSEC3 opt-out span leaves room for unsigned names, so an absence that rests on it is insecure.

A verdict covers only records that the queried name leads to. CyberLab ignores other owner names in the answers for the seed domain, with or without DNSSEC validation. An answer that exceeds a limit was not read completely: it is indeterminate instead of secure, even if everything in it is validly signed. The DNS response code is not signed and is not covered.

| Status | Meaning |
| --- | --- |
| secure | Every collected RRset or denial validated through an unbroken chain from the root anchor |
| insecure | A chain, including that of a CNAME target or a delegated `_dmarc`, ends at a proven unsigned delegation, an unsupported algorithm or NSEC3 with more than 100 iterations (RFC 9276), or an absence rests on NSEC3 opt-out |
| bogus | A signature, chain link or required denial proof failed: data may be forged, expired or misconfigured. The records are still stored and shown, and the run reports a `dnssec` error |
| indeterminate | Validation could not complete (timeout, server failure, malformed response or a resource limit), or the answer was not read completely |

Supported algorithms are RSASHA256 (8), RSASHA512 (10), ECDSAP256SHA256 (13), ECDSAP384SHA384 (14) and ED25519 (15). RSASHA1 (5, 7), ED448 (16) and others are treated as unsupported, which makes such zones **insecure** rather than secure, in line with RFC 8624's deprecation path. BIND 9.18 still validates RSASHA1. RSA keys must be 1,024 to 4,096 bits, with a public exponent of at most 64 bits.

Signature verification is implemented with the Python standard library: RSA PKCS#1 v1.5 compares the complete expected encoding, ECDSA checks the public point and range of r and s, and Ed25519 follows RFC 8032 and rejects non-canonical S. Only public data is processed. Limits: 8 signature checks per RRset and 200 per validation (KeyTrap, CVE-2023-50387), 32 signatures per RRset, 500 records per section of a response, 40 DNSSEC queries per validation, a depth of 16 labels, 16 aliases per record set, 32 keys per DNSKEY set, and NSEC3 hashing only up to 100 iterations (CVE-2023-50868). An RRset with more than 32 signatures is indeterminate; that is several times what a zone needs, even during an algorithm rollover. Key tags are computed once per key, NSEC3 hashes once per name in a proof, and the denial records of a response are verified once, however many aliases need them. **Cancel** also takes effect between signatures.

The stored result contains the status, the zone, each chain link with its DNSKEY and DS key tags, algorithms and flags, and a status per RRset with the aliases it followed. Explanations are cut after 500 characters. Signature validity times are not stored, so routine re-signing does not create change-history noise. Key rollovers and status changes do appear as changes.

The root trust anchors are built into this version. A future root KSK rollover requires an application update. Check `dnssec.ROOT_TRUST_ANCHORS` against [IANA's root anchors](https://data.iana.org/root-anchors/) when you update.

## Graph model and history

Entities have one of these kinds: `domain`, `ip`, `prefix`, `netblock`, `asn`, `organization` or `certificate`. Relations: `resolves_to`, `alias_of`, `nameserver`, `mail_exchanger`, `spf_includes`, `reverse_dns`, `in_prefix`, `originated_by`, `in_netblock`, `allocated_to`, `registered_with`, `registrant`, `operated_by`, `covers`, `issued_by`, `presents`. Each relation records its source (provenance), `first_seen`, `last_seen` and, once it disappears, `ended_at`.

History is change-based:

- Every observation, meaning one entity from one source, is hashed. A new snapshot is stored only when the content changes; otherwise the latest snapshot's `confirmed_at` is updated.
- A changed snapshot records a path-level difference (added, removed and changed values).
- A relation that a source reports again is refreshed. A relation that a source **fully re-observed** no longer reports is marked ended, and is restored if it reappears. For DNS this is decided per relation: `mail_exchanger` can end only when the MX query was answered, and `resolves_to` is decided per address family: an IPv4 address can end when A was answered, and an IPv6 address when AAAA was. An alias ends when an answer shows another CNAME, or data, at its name. A failing source never ends relations, because missing data is not evidence of removal. Capped result sets (for example more than 100 DNS answers, 500 announced prefixes or the 1,000-name certificate cap) and SNI-dependent TLS relations are never used to end relations.
- Order is not content. Lists that a server returns in another order, aliases that the queries of a run meet in another order, and the time that an RDAP server reports for its own database, are not changes. When a resolver alternates between several aliases of one name, the data of each record type and the text of its DNSSEC verdict belong to the alias that its own query met, so they can still change.

The graph has no wildcard entities. A certificate for `*.example.com` is linked to `example.com` with `covers`, so that link alone does not show that the certificate is valid for `example.com` itself. The `names` in the certificate's record show exactly which names it contains.

A certificate is identified by its serial number and its issuer's whole name, written as crt.sh writes it, so live TLS and Certificate Transparency describe the same entity. Up to 0.3.1, live TLS used a shorter issuer name, so a certificate could be stored twice when the name has a state, city or unit, or a comma, as in `GoDaddy.com, Inc.`. The next collection in a project joins such pairs, whatever it collects. Snapshots, relations and changes keep their dates, and none of this is recorded as a change. A certificate that is stored only once under its former ID gets the new one when it is collected again. An organization that was read wrongly from the issuer's name is replaced in the same way when its certificate is joined or collected again; a certificate that is never seen again keeps the old name. The run's history record gives the number of renamed or joined certificates as `certificates_joined` under `graph_update`. Changes and results from before still name the former ID in their text; search for the part before the `@`, which is the serial number without leading zeros, to find the certificate. If the issuer's name is longer than 200 characters, nothing that earlier versions stored is matched: a certificate from live TLS gets a second entity, and a wrongly read organization is replaced with a recorded change. An issuer that has only a country, organization and common name, and that only live TLS has seen, cannot be told from a former ID; its certificate is joined with another that has the same serial number if their issuers agree in those three.

`in_netblock` names the block of the RDAP network that contains the address. A network that is not aligned to one CIDR block has several; `cidrs` lists them.

Organizations are matched by exact name. Different organizations can share a name, and one organization can appear under several names.

## Knowledge graph

The graph shows a bounded neighborhood: by default the five most recent seeds, or the entity you focus on, up to depth 3 and 200 entities. Nodes are colored by kind and can be dragged. The mouse wheel zooms, dragging the background pans, and double-clicking a node focuses on it. Ended relations are dashed. Selecting a node shows its latest snapshot per source, version counts, relations with dates and recent changes.

**Shared infrastructure** lists entities used by two or more domains in the view, following explicit relation paths, ranked by signal strength:

| Strength | Shared entity |
| --- | --- |
| strong | certificate covering several domains, named registrant |
| medium | SPF include, IP address, name server, mail exchanger |
| weak | allocation, routed prefix, origin AS, network holder, registrar |

A CA is never treated as a shared organization, and a PTR name is not treated as a domain that uses the address. Shared infrastructure is a lead, not proof of common ownership: CDNs, shared hosting, large DNS providers and registrars connect unrelated parties.

## Export

**Export graph…** on the Knowledge graph tab writes either the **current view** (including node positions as dragged in the graph) or the **whole project** (every entity and relation, current and ended). Choose the format in the save dialog:

- **GraphML** (`.graphml`): standard GraphML 1.0, directed, readable by Gephi, yEd, Cytoscape and NetworkX (`networkx.read_graphml`). Node attributes are `kind`, `value`, `label`, `first_seen`, `last_seen` and, for view exports, `x`/`y` (double). Edge attributes are `relation`, `provenance`, `first_seen`, `last_seen`, `ended_at` (present only for ended relations) and `active` (boolean). Graph attributes are `project`, `scope`, `exported_at` and `application`. Node IDs are `n<entity id>` and edge IDs are `e<relation id>`.
- **JSON** (`.json`): schema `networkluki-cyberlab.intel-graph`, version 1, with `directed: true` and `multigraph: true`, because the same pair can be related by several sources. It also contains `nodes` and `edges` with the same fields (edges use numeric `source`/`target` entity IDs), the ranked `shared_infrastructure` of the exported graph, and the export's limitations. NetworkX can load it with `json_graph.node_link_graph(..., edges="edges")`.

Exports are written atomically, at most 64 MiB, and are refused inside the application data directory or through a symbolic link, and they cannot replace a file that the project's saved results name as analyzed. A whole-project export is refused above 1,000,000 relations; export a focused view instead. Exports contain the same unencrypted intelligence data as the database.

## AI analysis

**Analyze relations with AI**, beside *Shared infrastructure* on the Knowledge graph tab, prepares a brief of the current view (entity counts, ranked shared infrastructure, relations with provenance and dates, recent changes) and a question that asks for clusters, strong versus weak links, notable changes and verification steps, labeled as fact or hypothesis. The existing AI controls apply: you review and edit the text, confirm that Ollama cloud features are disabled, and the answer is stored as unverified.

## Continuous collection

Add a seed to the **Watchlist** with an interval (hourly, every 6 hours, daily or weekly), and with the sources and resolver selected when it was added. There are two ways to run it:

- **While CyberLab is open:** enable *Collect due watchlist items automatically*. The app checks every minute and collects one due item of the current project at a time. A failure is shown in the header and on the Watchlist tab, without a dialog.
- **Headless:** `networkluki-cyberlab --intel-collect-due` collects every due, enabled item in all projects and exits. The exit status is 1 if any item failed. An item has failed when no source answered at all, or when its result could not be stored; single source errors are counted in the output and do not change the exit status. An item that is removed or paused while the run is going on is not a failure. It never starts the GUI or imports Qt.

A run advances the item's schedule even when it fails, so a broken source is not retried every minute.

In the app, the next collection is due one interval after the previous one ended. A headless run treats items as due up to 15 minutes early and counts the interval from its own start, or from the planned time if that is later. Without this, a timer with the same interval as the item would find the item not quite due and skip every other run. Keep the random delay of your timer below 15 minutes. A timer that runs more often than the interval does not collect more often on average.

Example systemd user units on Linux. Adjust the executable path, which is `/usr/bin/networkluki-cyberlab` for the Debian package and `.venv/bin/networkluki-cyberlab` in a source install:

```ini
# ~/.config/systemd/user/cyberlab-intel.service
[Unit]
Description=CyberLab infrastructure intel collection

[Service]
Type=oneshot
ExecStart=/usr/bin/networkluki-cyberlab --intel-collect-due
NoNewPrivileges=yes
```

```ini
# ~/.config/systemd/user/cyberlab-intel.timer
[Unit]
Description=Run CyberLab infrastructure intel collection

[Timer]
OnCalendar=hourly
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now cyberlab-intel.timer
journalctl --user -u cyberlab-intel.service   # per-run output
loginctl enable-linger "$USER"                 # only if it must run while you are logged out
```

On Windows, create a Task Scheduler task that runs `networkluki-cyberlab.exe --intel-collect-due` as your own user.

## Limits and data handling

At most 100,000 entities and 200 watchlist items per project, and 256 KiB per stored observation. The graph view shows up to 200 entities. Graph tables are created additively in the existing results database; existing data is not modified. Intelligence data is stored unencrypted and can contain domain names, addresses, organization names and abuse contacts. Protect the data directory accordingly.
