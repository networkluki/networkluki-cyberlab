# Digital Forensics Intelligence Lab

The **Forensics lab** page is a read-only workstation for digital forensics and incident investigation. It brings evidence integrity, disk and memory image triage, metadata extraction, timeline reconstruction, a hash-chained chain-of-custody log, case reports and optional AI-assisted hypotheses into one project-scoped workflow.

Every analysis opens evidence read-only and never executes, mounts, extracts or modifies it. A result is discarded when the evidence observably changes during analysis. The lab is an analyst aid built from bounded parsers in the Python standard library. It is **not** a validated forensic suite, a write blocker, or a replacement for an organization's evidence-handling procedure.

## Workflow

1. Set the **project** (the case) in the header and enter the **examiner** on the lab page. Lab jobs refuse to start without an examiner, because every job appends a custody entry in that name.
2. **Evidence integrity:** record a SHA-256 baseline of each evidence file. The expected-hash field is filled in automatically.
3. Analyze: **Disk image**, **Memory**, **Metadata**, **Timeline**. Each saved result appends an `analyzed` custody entry linked to the result ID.
4. Re-run **Verify against baseline** after copying, transfer or analysis. A mismatch is shown as a warning and recorded as `verified` with a `MISMATCH` note.
5. **Custody & report:** record transfers and notes, run **Verify chain**, then **Generate case report…** (Markdown).
6. Optional: **Prepare AI hypotheses** fills the AI assistant page with a compact case brief and a hypothesis question. Nothing is sent until you review it and confirm on the AI page.

## Modules and limits

| Tab | What it does | Limits and boundaries |
| --- | --- | --- |
| Evidence integrity | SHA-256 baseline, constant-time verification against a recorded value, signature hint | Regular files up to 1 TiB; symbolic links, FIFOs and directories rejected; changes during hashing discard the result |
| Disk image | MBR (including extended/logical chain) and GPT (header and entry-array CRC32, backup header location, GUID types, names); filesystem identification at each partition: NTFS, FAT12/16/32, exFAT, ext2/3/4 (label, UUID, last mount/write/check, creation time, state), XFS, Btrfs, HFS+/HFSX, APFS, ISO 9660, LUKS, BitLocker, Linux swap, LVM2 | Raw images only; E01/Ex01, qcow2, VMDK, VHD/VHDX and VDI are identified but not parsed; at most 256 GPT entries, 64 logical partitions and 64 filesystem probes; files inside filesystems are not enumerated |
| Memory | Format identification: LiME (range table), ELF core (PT_LOAD/PT_NOTE counts), Windows crash dump, hibernation file, VMware state candidate, raw; indicator scan for URLs (ASCII and UTF-16LE), IPv4 (with scope), e-mail addresses; review signals (encoded PowerShell, Invoke-Expression, Mimikatz names, `/dev/tcp/`, netcat `-e`); private-key marker offsets | First 1 GiB scanned; 200 unique values per indicator type; URL queries, fragments and userinfo redacted; key material never copied; no process, network-connection or kernel-object reconstruction |
| Metadata | SHA-256, filesystem times/mode/owner; EXIF and GPS from JPEG, TIFF and PNG `eXIf`; PNG text and `tIME`; PDF Info dictionary and risk-name counts (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, …); Office Open XML and OpenDocument properties, VBA project, embedded-object and external-link indicators | Files up to 2 GiB; PDF: first and last 1 MiB, compressed object streams and XMP not decoded; XML parts above 512 KiB or with a DTD/entity declaration are not parsed; ZIP archives above 10,000 entries are not inspected |
| Timeline | MACB timeline (M=modified, A=accessed, C=metadata changed on POSIX, B=birth where the OS reports it) from directory metadata, sorted, with busiest days | Up to 1,000 entries and 32 directory levels; files are never opened; symbolic links and junctions are skipped, not followed |
| Custody & report | Hash-chained custody log, chain verification, Markdown case report, AI hypothesis brief | At most 10,000 custody events per project; report includes up to 500 timeline rows; brief capped at the 24,000-byte AI evidence limit |

Untrusted text from evidence (file names, EXIF strings, PDF values, document properties) has control characters and lone surrogates escaped before it is stored or reported, so it cannot forge report lines or table cells.

## Mounting images for the timeline

The timeline reads metadata from a directory. To analyze files inside a raw image, work on a verified copy and mount it read-only. On Linux, for example:

```bash
sudo losetup --read-only --find --show --partscan evidence.raw    # prints /dev/loopN
sudo mount -o ro,noload,noexec,nodev,nosuid /dev/loopNp1 /mnt/evidence  # noload: ext3/ext4 only, skips journal replay
```

`noload` is an ext3/ext4 option; omit it for other filesystems. Verify the image hash before and after. Copy tools often reset timestamps unless they are explicitly preserved, and access times are frequently disabled or coarse (`noatime`/`relatime`).

## Chain of custody

Custody events are stored in the `custody_events` table of the local results database. Each event records project, sequence number, UTC time, action (`acquired`, `verified`, `analyzed`, `transferred`, `note`), examiner, evidence description, optional SHA-256, note, optional result ID, the previous entry's hash and its own entry hash:

```
entry_hash = SHA-256("cyberlab-custody-v1\n" + canonical JSON of all fields including previous_hash)
```

The first event links to 64 zeros. The application only appends events; it has no edit or delete function. **Verify chain** recomputes every hash and link and reports sequence gaps, broken links and modified content.

**Threat model.** The chain detects edits, insertions and deletions *inside* the log. It is not signed: anyone with write access to the database can delete the newest events or rebuild the whole chain. Record the **head hash** shown by Verify chain and in each report outside this computer, for example in a signed case note or ticket. Comparing that external copy with a later head hash is what makes tail deletion or rebuilding detectable.

## Case report

The Markdown report contains: case, examiner, tool version, custody-chain status and head hash; an evidence register (baseline hash, baseline result ID, every verification outcome, with a warning on any mismatch); per-analysis findings; a reconstructed timeline merging filesystem MACB rows, filesystem header times, embedded document/image times, examination times and custody events; the custody log; the five most recent AI drafts, marked unverified; and limitations.

Times are normalized to UTC where the source records a timezone (ISO times, PDF dates with an offset, EXIF times with `OffsetTime*`). Times recorded without a timezone are shown as found and marked `*`; their order relative to UTC times is approximate.

The report is built from the latest 1,000 saved results of the project, within the history loader's 16 MiB limit. It is written atomically; destinations inside the application data directory and symbolic links are rejected.

## AI-assisted hypotheses

**Prepare AI hypotheses** builds a brief from the evidence register, analysis findings and timeline, and asks the model for up to three competing hypotheses, each with supporting and contradicting observations, falsification criteria and next verification steps. All existing AI boundaries apply: explicit review and consent, loopback Ollama only, cloud-tagged models rejected, output stored as unverified. Treat the answer as hypotheses to test against the evidence, never as findings. See [the AI section of the workspace guide](WORKSPACE.md#optional-ai-assistant).

## Data handling

The custody table is created additively (`CREATE TABLE IF NOT EXISTS`) when the application opens an existing database; existing results and tasks are not modified, so no migration backup is created for this step. Results, custody events and reports are **not encrypted**. They can contain evidence paths, file names, indicators, GPS coordinates, author names and other sensitive case data. Handle the data directory and exported reports according to the case's confidentiality requirements.
