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
| Evidence integrity | SHA-256 baseline, constant-time verification against a recorded value, signature hint | Regular files up to 1 TiB; symbolic links, FIFOs and directories rejected; changes during hashing discard the result; the last-access time from before the run is recorded (see [Access times](#access-times)) |
| Disk image | MBR (including extended/logical chain, 512- or 4096-byte sectors) and GPT (header and entry-array CRC32, backup header location, GUID types, names); when both exist, or an old filesystem signature remains, every layout is listed and the one in effect is named; hybrid MBR entries; filesystem identification at each partition: NTFS, FAT12/16/32, exFAT, ext2/3/4 (label, UUID, last mount/write/check, creation time, state including pending journal recovery and recorded errors), XFS, Btrfs, HFS+/HFSX, APFS, ISO 9660, LUKS, BitLocker (including To Go), Linux swap, LVM2 | Raw images only; E01/Ex01, qcow2, VMDK, VHD/VHDX and VDI are identified but not parsed; at most 256 GPT entries, 64 logical partitions and 64 filesystem probes; a GPT entry array over 16 MiB is not checksum-verified and is not reported as valid; an MBR does not record its sector size, so 512 bytes are assumed unless a filesystem and the rest of the layout confirm 4096, and the assumed size is stated; files inside filesystems are not enumerated |
| Memory | Format identification: LiME (range table), ELF core (PT_LOAD/PT_NOTE counts), Windows crash dump, hibernation file, VMware state candidate, raw; indicator scan of ASCII and UTF-16LE text for URLs, IPv4 (with scope) and e-mail addresses; review signals (encoded PowerShell, Invoke-Expression, Mimikatz names, `/dev/tcp/`, netcat `-e`); private-key marker count and the first 50 offsets | First 1 GiB scanned; UTF-16LE text is found only where it consists of ASCII characters; 200 unique values per indicator type; URL queries, fragments and userinfo redacted, and a port or path that cannot be told from a password is redacted too; a password with several unescaped separators can still be partly missed, so review the URLs before sharing a result; addresses inside a URL, joined to one or directly after `http://name:port` are not always listed as e-mail, and an IPv4 address in front of `@` is left out where it can be part of a password; where an ASCII string or binary data ends directly in front of UTF-16LE text, the first character of an address is estimated; it can be wrong, or the address can be missing; key material never copied; no process, network-connection or kernel-object reconstruction |
| Metadata | SHA-256, filesystem times/mode/owner, including the birth time where the OS reports it; EXIF data and GPS position from JPEG, TIFF and PNG `eXIf`; PNG text and `tIME`; PDF Info dictionary and risk-name counts (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, …); Office Open XML and OpenDocument properties, VBA project, embedded-object and external-link indicators | Files up to 2 GiB; JPEG: segments in the first 1 MiB; TIFF: the first image directory with its EXIF and GPS directories, anywhere in the file; PNG: 8 MiB of metadata chunks (1 MiB each, 64 text chunks), image data is skipped; PDF: first and last 1 MiB, compressed object streams, cross-reference streams and XMP not decoded; XML parts above 512 KiB or with a DTD/entity declaration in any encoding are not parsed; ZIP archives above 10,000 entries or with a directory above 4 MiB are not inspected, and only the first 40 properties of a stored or deflated document part are read. The result names reached limits and damage; see [Metadata notes](#metadata-notes) |
| Timeline | MACB timeline (M=modified, A=accessed, C=metadata changed on POSIX, B=birth where the OS reports it) from directory metadata, sorted, with busiest days | Up to 1,000 entries and 32 directory levels, and fewer entries when long paths would make the result too large to save (2 MiB); the result names each limit it reached; files are never opened; symbolic links and junctions are skipped, not followed |
| Custody & report | Hash-chained custody log, chain verification, Markdown case report, AI hypothesis brief | At most 10,000 custody events per project; the report shows up to 500 timeline rows and the brief up to 60, from both ends of the merged timeline and with the number of omitted rows; brief capped at the 24,000-byte AI evidence limit |

Untrusted text from evidence (file names, EXIF strings, PDF values, document properties) has control characters and lone surrogates escaped before it is stored or reported, so it cannot forge report lines or table cells. In the Markdown report it appears as `code`, and other variable text is escaped, so that a file name cannot add a link with another text than its target, a remote image, HTML, an attribute or a false statement to the rendered report. Some renderers turn a bare e-mail address or host name in escaped text into a link that shows its own target. The tool's own hashes, verification outcomes and counts can also appear as `code`; the report says that these are its own results.

### Metadata notes

When a limit is reached or a structure is damaged, the result says so in a field whose name ends in `_note` or `_error`, for example `jpeg_note`, `png_note`, `exif_note`, `pdf_note`, `core_properties_note` or `zip_error`. The case report prints these fields. A document part that was not parsed has a `_rejected` entry with the reason in place of its properties. A value that was cut ends in `[truncated]`.

The following is not reported, and no note says so in the individual result:

- XMP, IPTC, ICC and maker-note data, further pages of a TIFF, and the thumbnail directory of an image
- metadata after the start of the image data in a JPEG or after the `IEND` chunk of a PNG
- PNG checksum errors; values from such chunks are shown as they are
- repeated values: the last of several JPEG comments, EXIF blocks or equal EXIF tags is kept, and the first of several document properties with the same name; text after a NUL character in an EXIF value is left out
- PDF Info entries other than the eight standard ones; text in an encrypted PDF is shown as stored, without being decrypted, and `pdf_signals` then counts `Encrypt`
- embedded metadata of other file types, such as BigTIFF, GIF, WebP, HEIC, video and the older binary Office formats

### PDF Info values

`pdf_info` holds only values from the Info dictionary that the last trailer names, and `pdf_info_object` identifies that object. A PDF is usually revised by appending new versions of its objects, so an older Info dictionary can remain in the file. The lab therefore follows the cross-reference tables from the end of the file and accepts the object only at the place they give. If no table can be read in the first and last 1 MiB, for example because the file uses a cross-reference stream, the last definition of the object is accepted only when everything after it was examined. A newer definition can then still be hidden in a compressed object stream, which is not decoded. `pdf_note` says which of these applies, and also when a later definition follows that the tables do not use, as in a file that is cut inside its newest revision.

In all other cases `pdf_info` stays empty: the dictionary lies only in a compressed object stream or outside the examined regions, the tables place it elsewhere or do not list it, or only an object that a later revision may have replaced was found. Matching names found in the file are then listed as `pdf_unattributed_values`: they can belong to an older revision, a bookmark or an attachment, and they are not used in the timeline. Results saved by version 0.3.0 or earlier did not make this distinction; the case report marks their PDF values, and extracting the metadata again resolves it.

### Access times

Reading a file normally updates its last-access time on a writable mount. On Linux the lab opens evidence files and directories with `O_NOATIME`, which the system allows for the file's owner and for root. Otherwise, and on Windows and macOS, the file is read the ordinary way. Every result for a file records `accessed_utc` as it was before the file was read, and whether the time was left unchanged (`access_time_preserved`). The case report lists the original access time of each baseline for which that is not certain; for other results, only the saved result says so. Baselines saved by version 0.3.0 or earlier have neither value. The report names their record numbers, because access times of those files in the timeline can come from CyberLab itself. A read-only mount or a write blocker remains the reliable protection.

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

The Markdown report contains: case, examiner, tool version, custody-chain status and head hash; an evidence register (file, source path, baseline hash, baseline result IDs, every verification outcome, with a warning on any mismatch); per-analysis findings; a reconstructed timeline merging filesystem MACB rows, filesystem header times, embedded document/image times, examination times and custody events; the custody log; the five most recent AI drafts, marked unverified; and limitations.

The register lists every baselined file on its own row, also when several files have the same content. A verification is counted for the file at the same path; a verification of a file from elsewhere is counted for every baseline with the expected hash, and its path is shown. When more than five files share a hash or more than five such verifications exist for it, the rows give only the number per outcome, and a list below the register names each verification once, mismatches first. Every mismatch is named in the report, whatever their number. The merged timeline is sorted before its 500-row limit applies. A longer one keeps its first and last rows and states how many rows were left out and where. Examination and custody rows take at most a quarter of a full table, so they cannot displace the newest times from the evidence. Shortened lists, such as filesystems, indicators, key markers and AI drafts, say that they are shortened.

Times are normalized to UTC where the source records a timezone (ISO times, PDF dates with an offset, EXIF times with `OffsetTime*`). Times recorded without a timezone are shown as found and marked `*`; their order relative to UTC times is approximate. Values that are not valid times or cannot be converted to UTC are listed separately, as recorded, under **Times that could not be interpreted**. EXIF times of zeros or blanks mean that the clock was not set and are left out of the timeline.

The report and the AI brief are built from the project's saved lab results and AI drafts; results of other pages do not count. Evidence baselines and verifications are loaded first, up to 16 MiB, so later analyses cannot displace them. The latest 1,000 other results follow, up to another 16 MiB. If anything is left out, the report starts with an **INCOMPLETE** notice that gives the number of missing results per type, and the evidence register carries its own warning when a baseline or verification is missing. A report over 8 MiB is refused and not saved; that takes thousands of evidence records. The report is written atomically; destinations inside the application data directory and symbolic links are rejected.

## AI-assisted hypotheses

**Prepare AI hypotheses** builds a brief from the evidence register, analysis findings and timeline, and asks the model for up to three competing hypotheses, each with supporting and contradicting observations, falsification criteria and next verification steps. All existing AI boundaries apply: explicit review and consent, loopback Ollama only, cloud-tagged models rejected, output stored as unverified. Treat the answer as hypotheses to test against the evidence, never as findings. See [the AI section of the workspace guide](WORKSPACE.md#optional-ai-assistant).

## Data handling

The custody table is created additively (`CREATE TABLE IF NOT EXISTS`) when the application opens an existing database; existing results and tasks are not modified, so no migration backup is created for this step. Results, custody events and reports are **not encrypted**. They can contain evidence paths, file names, indicators, GPS coordinates, author names and other sensitive case data. Handle the data directory and exported reports according to the case's confidentiality requirements.
