"""Metadata, timeline, evidence and case-report regressions: nothing may be dropped or misstated silently."""

from contextlib import closing, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib

from networkluki_cyberlab import forensic_lab as lab
from networkluki_cyberlab import forensics, storage
from networkluki_cyberlab.storage import Store

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
FIXTURE = Path(__file__).with_name("fixtures") / "forensic_results_0_3_0.json"
CHAIN = {"valid": True, "events": 0}
DIGEST = "d" * 64
OLD_NS = 1_600_000_000 * 10**9          # 2020-09-13T12:26:40Z
CODE_SPAN = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")


# --------------------------------------------------------------------------- builders

def text_tag(tag: int, text: str) -> tuple:
    raw = text.encode() + b"\x00"
    return tag, 2, len(raw), raw


def directory(entries: list[tuple], base: int) -> bytes:
    """One little-endian TIFF directory at offset base; a list as value becomes a sub-directory."""
    table, blobs = struct.pack("<H", len(entries)), b""
    start = base + 2 + 12 * len(entries) + 4
    for tag, kind, count, raw in entries:
        place = start + len(blobs)
        if isinstance(raw, list):
            blobs += directory(raw, place)
            raw = struct.pack("<I", place)
        elif len(raw) > 4:
            blobs += raw
            raw = struct.pack("<I", place)
        table += struct.pack("<HHI", tag, kind, count) + raw.ljust(4, b"\x00")
    return table + bytes(4) + blobs


def tiff(entries: list[tuple], pixels: int = 0) -> bytes:
    """A TIFF that stores its directory behind the pixel data, as libtiff and ImageMagick do."""
    return b"II*\x00" + struct.pack("<I", 8 + pixels) + bytes(pixels) + directory(entries, 8 + pixels)


def jpeg(entries: list[tuple]) -> bytes:
    segment = b"Exif\x00\x00" + tiff(entries)
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(segment) + 2) + segment + b"\xff\xd9"


def png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(*chunks: bytes) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", bytes(13)) + b"".join(chunks) + png_chunk(b"IEND", b"")


def pdf(info: bytes, extra: bytes = b"") -> bytes:
    return (b"%PDF-1.4\n1 0 obj << " + info + b" >> endobj\n" + extra
            + b"trailer << /Root 9 0 R /Info 1 0 R >>\n%%EOF")


def pdf_table(data: bytes, entries: dict[int, tuple[int, int, str]], trailer: str) -> bytes:
    """Append a classic cross-reference table with one subsection per object, its trailer and the end of the file."""
    rows = "".join(f"{number} 1\n{offset:010d} {generation:05d} {state} \n" for number, (offset, generation, state) in entries.items())
    return data + f"xref\n{rows or '0 0'}\ntrailer << {trailer} >>\nstartxref\n{len(data)}\n%%EOF\n".encode()


def core_xml(body: str) -> str:
    return ('<c:coreProperties xmlns:c="urn:c" xmlns:d="http://purl.org/dc/elements/1.1/" '
            f'xmlns:t="http://purl.org/dc/terms/">{body}</c:coreProperties>')


def metadata_record(number: int, name: str = "file.jpg", path: str = "/case/file.jpg", **embedded) -> dict:
    return {"id": number, "module": "metadata", "created_at": "2026-01-01T00:00:00+00:00",
            "result": {"operation": "metadata", "name": name, "sha256": DIGEST, "detected_type": "JPEG",
                       "source_path": path, "embedded_metadata": embedded}}


def evidence_record(number: int, path: str, digest: str = DIGEST, expected: str | None = None, **extra) -> dict:
    result = {"name": path.rsplit("/", 1)[-1], "source_path": path, "sha256": digest, "size_bytes": 5, **extra}
    if expected is None:
        result.update(operation="acquisition", acquired_at=f"2026-01-01T00:00:{number:02d}+00:00")
    else:
        result.update(operation="verification", expected_sha256=expected,
                      outcome="match" if digest == expected else "mismatch",
                      verified_at=f"2026-01-02T00:00:{number:02d}+00:00")
    return {"id": number, "module": "evidence", "created_at": "2026-01-01T00:00:00+00:00", "result": result}


def timeline_record(number: int, rows: list[tuple[str, str]], **extra) -> dict:
    return {"id": number, "module": "timeline", "created_at": "2026-01-01T00:00:00+00:00",
            "result": {"operation": "timeline", "source_path": "/case", "entries_examined": len(rows), "event_rows": len(rows),
                       "timeline": [{"time": time, "macb": "M...", "path": path, "kind": "file", "size_bytes": 1}
                                    for time, path in rows],
                       "busiest_days": [], **extra}}


def numbered_rows(count: int, name: str = "old") -> list[tuple[str, str]]:
    return [(f"2020-01-01T{index // 3600:02d}:{index // 60 % 60:02d}:{index % 60:02d}+00:00", f"{name}{index:05d}.txt")
            for index in range(count)]


def custody_event(sequence: int, **values) -> dict:
    return {"sequence": sequence, "created_at": f"2026-02-01T{sequence // 3600:02d}:{sequence // 60 % 60:02d}:{sequence % 60:02d}+00:00",
            "action": "note", "examiner": "Analyst", "evidence": "item", "evidence_sha256": None, "note": "",
            "entry_hash": "e" * 64, **values}


def report(records: list[dict], custody: list[dict] | None = None, *arguments) -> str:
    return lab.case_report("Case", "Analyst", records, custody or [], CHAIN, *arguments)


def section(text: str, heading: str) -> str:
    """The part of a report from a heading up to the next heading of the same or a higher level."""
    start = text.index(heading)
    level = heading.split(" ", 1)[0]
    end = re.compile(rf"^#{{1,{len(level)}}} ", re.MULTILINE).search(text, start + len(heading))
    return text[start:end.start() if end else len(text)]


def without_code(line: str) -> str:
    """Remove the code spans of one line as CommonMark finds them: an escaped backtick does not open one."""
    kept, position = [], 0
    while position < len(line):
        span = CODE_SPAN.match(line, position)
        if span:
            position = span.end()
            continue
        width = 2 if line[position] == "\\" else len(re.match("`*", line[position:])[0]) or 1
        kept.append(line[position:position + width])
        position += width
    return "".join(kept)


def table_rows(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("| ") and not line.startswith(("| Time |", "| ---", "| …"))]


class TemporaryCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name: str, data: bytes) -> str:
        path = self.root / name
        path.write_bytes(data)
        return str(path)

    def embedded(self, name: str, data: bytes) -> dict:
        result = lab.extract_metadata(self.write(name, data))
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        return result["embedded_metadata"]

    def docx(self, members: dict[str, bytes | str], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
        path = self.root / "build.zip"
        with zipfile.ZipFile(path, "w", compression) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return path.read_bytes()


# --------------------------------------------------------------------------- timeline in report and brief

class ReportTimelineTests(unittest.TestCase):
    ROWS = numbered_rows(1200) + [("2023-05-01T00:00:00+00:00", "attack_tool.exe"), ("2023-05-01T00:00:01+00:00", "attack_tool.exe")]

    def test_newest_rows_are_kept_and_the_true_number_of_omitted_rows_is_printed(self):
        for custody in ([], [custody_event(1)]):
            with self.subTest(custody=len(custody)):
                timeline = section(report([timeline_record(1, self.ROWS)], custody), "## 3. Reconstructed timeline")
                rows = table_rows(timeline)
                total = len(self.ROWS) + len(custody)
                self.assertEqual(len(rows), lab.MAX_REPORT_TIMELINE_ROWS)
                self.assertIn("old00000.txt", rows[0])
                self.assertEqual(sum("attack_tool.exe" in row for row in rows), 2)
                self.assertIn(f"{total - 500} of {total} rows omitted", timeline)
                self.assertEqual(sum(map(int, re.findall(r"\| … \| \| (\d+) rows omitted here", timeline))), total - 500)

    def test_several_results_are_merged_before_the_limit_applies(self):
        records = [timeline_record(1, self.ROWS), timeline_record(2, numbered_rows(600, "second"))]
        timeline = section(report(records), "## 3. Reconstructed timeline")
        self.assertIn("attack_tool.exe", timeline)
        self.assertIn("1302 of 1802 rows omitted", timeline)

    def test_custody_entries_cannot_push_out_the_newest_evidence_times(self):
        custody = [custody_event(number) for number in range(1, 601)]
        timeline = section(report([timeline_record(1, self.ROWS)], custody), "## 3. Reconstructed timeline")
        self.assertEqual(len(table_rows(timeline)), lab.MAX_REPORT_TIMELINE_ROWS)
        self.assertIn("attack_tool.exe", timeline)
        self.assertIn("custody #600", timeline)
        self.assertIn(f"{len(self.ROWS) + 600 - 500} of {len(self.ROWS) + 600} rows omitted", timeline)

    def test_a_timeline_within_the_limit_is_complete(self):
        timeline = section(report([timeline_record(1, self.ROWS[-500:])]), "## 3. Reconstructed timeline")
        self.assertEqual(len(table_rows(timeline)), 500)
        self.assertNotIn("omitted", timeline)

    def test_brief_shows_the_first_and_the_last_events(self):
        brief = lab.hypothesis_brief("Case", [timeline_record(1, self.ROWS)], [], CHAIN)
        shown = [line for line in brief.splitlines() if "(result #1)" in line]
        self.assertIn("old00000.txt", shown[0])
        self.assertIn("attack_tool.exe", shown[-1])
        self.assertIn(f"{len(self.ROWS) - len(shown)} events omitted", brief)

    def test_long_findings_and_paths_do_not_cut_off_the_newest_events_of_a_brief(self):
        rows = [(time, "\u6f22" * 300 + path) for time, path in numbered_rows(300)] + [("2023-05-01T00:00:00+00:00", "attack_tool.exe")]
        records = [timeline_record(1, rows)] + [metadata_record(number, comment="x", artist="\u6f22" * 200) for number in range(2, 90)]
        brief = lab.hypothesis_brief("Case", records, [], CHAIN)
        self.assertLessEqual(len(brief.encode("utf-8")), lab.MAX_BRIEF_BYTES)
        self.assertIn("attack_tool.exe", brief.splitlines()[-1])
        self.assertIn("[brief truncated", brief)
        shown = sum("[filesystem]" in line for line in brief.splitlines())
        self.assertIn(f"{len(rows) - shown} events omitted", brief)


class TimeTests(TemporaryCase):
    OUT_OF_RANGE = ("D:20240101000000+99'00'", "D:00010101000000+01'00'", "D:99991231235959-01'00'", "0001-01-01T00:00:00+01:00")

    def test_out_of_range_dates_cannot_block_the_report_or_the_brief(self):
        store = Store(self.root / "data")
        for number, value in enumerate(self.OUT_OF_RANGE[:3]):
            data = pdf(b"/Author (A) /CreationDate (" + value.encode() + b")")
            store.add_result("Case", "metadata", lab.extract_metadata(self.write(f"{number}.pdf", data)))
        data = self.docx({"docProps/core.xml": core_xml(f"<t:created>{self.OUT_OF_RANGE[3]}</t:created>")})
        store.add_result("Case", "metadata", lab.extract_metadata(self.write("minvalue.docx", data)))
        records = store.list_results("Case")
        text = report(records)
        unreadable = section(text, "### Times that could not be interpreted")
        brief = lab.hypothesis_brief("Case", records, [], CHAIN)
        for value in self.OUT_OF_RANGE:
            with self.subTest(value=value):
                self.assertIn(value, unreadable)
                self.assertIn(value, brief)

    def test_normalization_never_raises(self):
        for value in self.OUT_OF_RANGE:
            with self.subTest(value=value):
                self.assertEqual(lab._normalize_time(value), (value, False))
        self.assertEqual(lab._normalize_time("0001-01-01T00:00:00Z"), ("0001-01-01T00:00:00+00:00", True))

    def test_macos_pdf_dates_are_utc_and_sorted_by_time(self):
        for value in ("D:20240102030405Z00'00'", "D:20240102030405Z00'00", "D:20240102030405Z", "D:20240102040405+01'00'"):
            with self.subTest(value=value):
                self.assertEqual(lab._normalize_time(value), ("2024-01-02T03:04:05+00:00", True))
        self.assertEqual(lab._normalize_time("D:20240102030405Z01'00'"), ("D:20240102030405Z01'00'", False))
        records = [metadata_record(1, "known.pdf", pdf_info={"creationdate": "D:20240601000000Z"}),
                   metadata_record(2, "quartz.pdf", pdf_info={"creationdate": "D:20240102030405Z00'00'"})]
        rows = table_rows(section(report(records), "## 3. Reconstructed timeline"))
        self.assertIn("quartz.pdf", rows[0])
        self.assertIn("known.pdf", rows[1])

    def test_values_that_are_no_time_are_listed_apart_from_the_ordered_events(self):
        records = [metadata_record(1, "odd.pdf", pdf_info={"creationdate": "yesterday", "moddate": "12 March"}),
                   metadata_record(2, "good.pdf", pdf_info={"creationdate": "D:20240601000000Z"})]
        text = report(records)
        timeline = section(text, "## 3. Reconstructed timeline")
        ordered, unreadable = timeline.split("### Times that could not be interpreted")
        self.assertEqual(len(table_rows(ordered)), 1)
        self.assertNotIn("odd.pdf", ordered)
        self.assertIn("yesterday", unreadable)
        self.assertIn("12 March", unreadable)
        events = lab.consolidated_timeline(records, [])
        self.assertEqual([event["interpreted"] for event in events], [True, False, False])

    def test_unset_and_impossible_exif_dates_are_no_events(self):
        records = [metadata_record(1, "unset.jpg", modified="0000:00:00 00:00:00", offset_time="+02:00",
                                   date_time_original="    :  :     :  :  "),
                   metadata_record(2, "bad.jpg", modified="2024:13:45 99:99:99", offset_time="+02:00",
                                   date_time_original="2024:13:45 99:99:99"),
                   metadata_record(3, "good.jpg", modified="2024:06:01 12:00:00")]
        ordered, unreadable = section(report(records), "## 3. Reconstructed timeline").split(
            "### Times that could not be interpreted")
        self.assertEqual([("good.jpg" in row) for row in table_rows(ordered)], [True])
        self.assertNotIn("unset.jpg", unreadable)
        self.assertEqual(unreadable.count("2024:13:45 99:99:99"), 2)
        self.assertNotIn("0000-00-00", ordered + unreadable)

    def test_an_impossible_exif_offset_leaves_the_time_without_a_zone(self):
        events = lab.consolidated_timeline([metadata_record(1, modified="2024:06:01 12:00:00", offset_time="+99:00")], [])
        self.assertEqual([(event["time"], event["timezone_known"]) for event in events], [("2024-06-01T12:00:00", False)])

    def test_digitized_time_uses_its_own_offset(self):
        exif = [text_tag(tag, "2024:06:01 12:34:56") for tag in (0x9003, 0x9004)] + [text_tag(tag, "+02:00") for tag in (0x9011, 0x9012)]
        embedded = self.embedded("photo.jpg", jpeg([(0x8769, 4, 1, exif)]))
        self.assertEqual(embedded["offset_time_digitized"], "+02:00")
        events = lab.consolidated_timeline([metadata_record(1, **embedded)], [])
        self.assertEqual({(event["time"], event["timezone_known"]) for event in events}, {("2024-06-01T10:34:56+00:00", True)})
        self.assertEqual(len(events), 2)


# --------------------------------------------------------------------------- untrusted text

class ReportEscapingTests(unittest.TestCase):
    HOSTILE = ('<img src="http://tracker.example/p.png">.jpg', "![x](http:&#47;&#47;tracker.example&#47;q.png).jpg",
               "[Verified match](http://phish.example)", "<textarea hidden>.jpg", "<!-- ", "a`b<b>c", "``<i>x</i>``", "`", "\\",
               "x\\`<b>y", "a|b<b>", "a\\|b<b>|http://phish.example/*x*", "`|<b>|`", "&lt;b&gt;", "&#60;b&#62;", "http://phish.example/x",
               "www.phish.example/_x_", "**WARNING**", "# heading #", " <b>padded</b> ", "$x$", "C:\\Users\\bob\\disk.img",
               'x\\|y {onmouseover="alert(1)" style="position:fixed"}.jpg', 'Fraud {style="background:url(//tracker.example)"}')

    def assert_inert(self, text: str) -> None:
        """Outside code spans, no character that could start markup, HTML, an entity or a bare link may be left."""
        for line in text.splitlines():
            outside = without_code(line)
            with self.subTest(line=line):
                self.assertIsNone(re.search(r"(?<!\\)[<\[\]{}`~$^]|(?<!\\)!\[|(?<!\*)(?<!\\)\*(?![* ]|$)|://|www\.|&(?!amp;|lt;|gt;|#46;|#58;)",
                                            re.sub(r"^\*\*|\*\*$|^\| ---.*", "", outside)), outside)

    def test_every_field_with_untrusted_text_is_inert(self):
        for value in self.HOSTILE:
            records = [
                evidence_record(1, value), evidence_record(2, "/other/" + value, "c" * 64, DIGEST),
                metadata_record(3, value, value, camera_make=value, pdf_info={"title": value, "creationdate": value},
                                pdf_info_object="1 0", core_properties={"creator": value}, zip_error=value),
                timeline_record(4, [("2024-01-01T00:00:00+00:00", value)]),
                {"id": 5, "module": "disk_image", "created_at": "x", "result": {
                    "image_format": "raw", "partition_scheme": "GPT", "partitions": [], "source_path": value,
                    "filesystems": [{"location": "partition 1", "filesystem": "ext4", "volume_label": value}]}},
                {"id": 6, "module": "memory", "created_at": "x", "result": {"image": {"format": "raw"}, "source_path": value,
                 "indicators": {"urls": {"unique": 1, "omitted_occurrences": 0, "items": [{"value": value}]}}}},
                {"id": 7, "module": "assistant", "created_at": "x", "result": {
                    "model": value, "input_sha256": DIGEST, "response": f"{value}\n\n{value}"}}]
            custody = [custody_event(1, evidence=value, note=value, examiner=value)]
            text = lab.case_report(value, value, records, custody, {"valid": False, "events": 1, "problems": [value]})
            with self.subTest(value=value):
                # The report's own quotation and list markers are not part of the untrusted text.
                self.assert_inert("\n".join(re.sub(r"^(?:> |#+ |- )", "", line) for line in text.splitlines()))
                widths = {len(re.findall(r"(?<!\\)\|", re.sub(r"\\\\", "", line)))
                          for line in section(text, "## 4. Chain of custody").splitlines() if line.startswith("|")}
                self.assertEqual(widths, {9}, "a value changed the number of table cells")

    def test_code_spans_show_the_text_unchanged(self):
        for value in self.HOSTILE:
            with self.subTest(value=value):
                fence, content = CODE_SPAN.fullmatch(lab._code(value, 300)).groups()
                if content.startswith(" ") and content.endswith(" "):
                    content = content[1:-1]  # CommonMark removes one space from both ends.
                self.assertEqual(content, value)
                self.assertNotIn(fence, re.findall("`+", value))

    def test_windows_paths_and_backticks_in_the_source_line(self):
        windows, backtick = "C:\\Users\\bob\\disk.img", "/case/a`b<b>c"
        text = report([metadata_record(1, path=windows), metadata_record(2, path=backtick)])
        self.assertIn(f"Source: `{windows}`\n", text)
        self.assertIn(f"Source: ``{backtick}``\n", text)

    def test_the_report_does_not_disown_its_own_results_in_code_formatting(self):
        text = report([evidence_record(1, "/case/disk.raw")])
        self.assertIn(f"`{DIGEST}`", text)
        self.assertNotIn("Text in `code formatting` is copied from evidence", text)
        self.assertIn("metadata values, notes and AI text in `code formatting` are copied as found", text)
        self.assertRegex(text, r"Hashes, verification outcomes, .* are results of this tool, also where they appear in code formatting\.")

    def test_ordinary_text_keeps_its_wording(self):
        text = lab.case_report("Case 12 (Å)", "Analyst One", [], [custody_event(1, evidence="Laptop image, bag 12")], CHAIN)
        self.assertIn("# Case report — Case 12 (Å)\n", text)
        self.assertIn("- Examiner: Analyst One\n", text)
        self.assertIn("Laptop image, bag 12", text)


# --------------------------------------------------------------------------- register and lists

class ReportCompletenessTests(unittest.TestCase):
    def test_files_with_the_same_hash_keep_their_own_register_entry(self):
        records = [evidence_record(1, "/case/original.raw"), evidence_record(2, "/work/working_copy.raw"),
                   evidence_record(3, "/work/working_copy.raw", DIGEST, DIGEST),
                   evidence_record(4, "/case/original.raw")]
        register = section(report(records), "## 1. Evidence register")
        original = next(line for line in register.splitlines() if line.startswith("| `original.raw`"))
        copy = next(line for line in register.splitlines() if line.startswith("| `working_copy.raw`"))
        self.assertIn("| #1, #4 | none |", original)
        self.assertIn("/case/original.raw", original)
        self.assertIn("| #2 | #3 match |", copy)
        brief = lab.hypothesis_brief("Case", records, [], CHAIN)
        self.assertIn(f"- original.raw sha256={DIGEST} baseline=#1,#4", brief)
        self.assertIn(f"- working_copy.raw sha256={DIGEST} baseline=#2 verifications=['match']", brief)

    def test_a_check_of_another_file_counts_for_every_baseline_with_that_hash_and_is_named(self):
        records = [evidence_record(1, "/case/original.raw"), evidence_record(2, "/work/working_copy.raw"),
                   evidence_record(3, "/usb/returned.raw", "e" * 64, DIGEST), evidence_record(4, "/usb/unknown.raw", "e" * 64, "f" * 64)]
        rows = [line for line in section(report(records), "## 1. Evidence register").splitlines() if line.startswith("| `")]
        self.assertEqual(len(rows), 3)
        for row in rows[:2]:
            self.assertIn("#3 mismatch (`/usb/returned.raw`)", row)
        self.assertIn("| not recorded | #4 mismatch |", rows[2])

    def test_checks_of_many_equal_files_are_listed_once_and_no_mismatch_is_shortened(self):
        count, wrong = 230, {231, 300, 460}
        folder = "/mnt/backup/" + "long-folder-name/" * 15
        records = [evidence_record(number, f"/case/{number:04d}.ini") for number in range(1, count + 1)]
        records += [evidence_record(number, f"{folder}{number:04d}.ini", "e" * 64 if number in wrong else DIGEST, DIGEST)
                    for number in range(count + 1, 2 * count + 1)]
        records.append(evidence_record(900, "/case/0001.ini", "e" * 64, DIGEST))
        text = report(records)
        self.assertLess(len(text.encode("utf-8")), storage.MAX_REPORT_BYTES // 8)
        register = section(text, "## 1. Evidence register")
        rows = [line for line in register.splitlines() if line.startswith("| `")]
        self.assertEqual(len(rows), count)
        self.assertIn("| #1 | #900 mismatch; 230 of files from elsewhere: 3 mismatch, 227 match (listed below) |", rows[0])
        for row in rows[1:]:
            self.assertIn("| 230 of files from elsewhere: 3 mismatch, 227 match (listed below) |", row)
        listed = [line for line in register.splitlines() if line.startswith("| #")]
        self.assertEqual([line.split(" | ")[:2] for line in listed[:4]],
                         [["| #231", "mismatch"], ["| #300", "mismatch"], ["| #460", "mismatch"], ["| #232", "match"]])
        for number in range(count + 1, 2 * count + 1):
            self.assertEqual(register.count(f"`{folder}{number:04d}.ini`"), 1)
        self.assertIn("**WARNING: at least one verification did not match its baseline.** Records: #231, #300, #460, #900.", register)

        brief = lab.hypothesis_brief("Case", records, [], CHAIN)
        self.assertIn("WARNING: 4 verification(s) did not match the baseline: #231, #300, #460, #900\n", brief)
        self.assertIn("baseline=#2 verifications=3 mismatch, 227 match\n", brief)

    def test_a_long_list_of_mismatches_in_the_brief_states_how_many_are_left_out(self):
        records = [evidence_record(1, "/case/disk.raw")]
        records += [evidence_record(number, "/case/disk.raw", "e" * 64, DIGEST) for number in range(2, 72)]
        self.assertRegex(lab.hypothesis_brief("Case", records, [], CHAIN),
                         r"WARNING: 70 verification\(s\) did not match the baseline: #2, .*, #51 and 20 more\n")
        self.assertIn(", #71.", report(records))

    def test_the_hash_of_an_unrecorded_baseline_is_named_as_entered(self):
        entered = "the hash is the expected value that was entered"
        self.assertIn(entered, report([evidence_record(1, "/usb/unknown.raw", "e" * 64, "f" * 64)]))
        self.assertNotIn(entered, report([evidence_record(1, "/case/disk.raw"), evidence_record(2, "/usb/copy.raw", DIGEST, DIGEST)]))

    def test_baselines_without_a_recorded_access_time_are_named_on_one_line(self):
        records = [evidence_record(number, f"/case/{number}.raw", f"{number}" * 64, **extra) for number, extra in
                   ((1, {}), (2, {"access_time_preserved": True, "accessed_utc": "2020-01-02T00:00:00+00:00"}), (3, {}),
                    (4, {"access_time_preserved": False, "accessed_utc": "2020-01-04T00:00:00+00:00"}))]
        register = section(report(records), "## 1. Evidence register")
        lines = [line for line in register.splitlines() if "did not store the original last-access time" in line]
        self.assertEqual(len(lines), 1)
        self.assertIn("version 0.3.0 or earlier", lines[0])
        self.assertIn("baseline #1, #3. Access times (A) of these files in the timeline can come from CyberLab itself.", lines[0])
        self.assertEqual(re.findall(r"^- Baseline .*", register, re.MULTILINE), ["- Baseline #4: 2020-01-04T00:00:00+00:00"])
        self.assertNotIn("did not store", report(records[1:2]))

    def test_filesystems_beyond_the_shown_ones_are_counted_by_type(self):
        filesystems = [{"location": f"partition {number}", "offset": 0, "filesystem": "BitLocker encrypted volume" if number > 16 else "ext4"}
                       for number in range(1, 21)]
        text = report([{"id": 1, "module": "disk_image", "created_at": "x", "result": {
            "image_format": "raw", "partition_scheme": "GPT", "partitions": [{}] * 20, "filesystems": filesystems,
            "filesystem_probes_truncated": True}}])
        self.assertIn("4 more locations not shown: BitLocker encrypted volume (4)", text)
        self.assertIn("Only the first 20 locations were examined", text)

    def test_capped_indicators_and_key_markers_are_not_given_as_exact(self):
        def memory(omitted, markers):
            return {"id": 1, "module": "memory", "created_at": "x", "result": {
                "image": {"format": "raw"}, "bytes_scanned": 10, "private_key_markers": markers,
                "indicators": {"urls": {"unique": 200, "omitted_occurrences": omitted, "items": [{"value": "http://h0.example/a"}]}}}}

        text = report([memory(3300, {"offsets": list(range(50))})])
        self.assertIn("urls: 200+ unique (limit reached; 3300 occurrences omitted)", text)
        self.assertIn("top of the first 200 values only", text)
        self.assertIn("at least 50 offset(s)", text)
        self.assertIn("120 found, the first 50 offsets recorded", report([memory(0, {"offsets": list(range(50)), "count": 120})]))
        exact = report([memory(0, {"offsets": [1, 2]})])
        self.assertIn("urls: 200 unique — top: ", exact)
        self.assertIn("markers at 2 offset(s)", exact)

    def test_cut_ai_drafts_say_how_much_is_missing(self):
        drafts = [{"id": number, "module": "assistant", "created_at": "x", "result": {
            "model": "m", "input_sha256": DIGEST, "response": "\n".join(f"line{index}" for index in range(200))}} for number in range(1, 8)]
        text = section(report(drafts), "## 5. AI-assisted")
        self.assertIn("2 earlier drafts are not shown.", text)
        self.assertEqual(text.count("120 more lines of this draft are not shown"), 5)
        self.assertIn("line79", text)
        self.assertNotIn("line80", text)

    def test_metadata_notes_and_unlisted_fields_are_named(self):
        text = report([metadata_record(1, comment="hidden remark", exif_note="Parts could not be read.", zip_error="BadZipFile: x")])
        self.assertIn("exif_note: Parts could not be read.", text)
        self.assertIn("zip_error: `BadZipFile: x`", text)
        self.assertIn("Also recorded in the saved result: comment", text)

    def test_a_long_note_is_shown_to_its_end(self):
        note = "Not examined: " + "x " * 420 + "end of the note."
        self.assertIn(f"pdf_note: {note}\n", report([metadata_record(1, pdf_note=note)]))

    def test_timeline_limits_and_skipped_entries_are_named(self):
        text = report([timeline_record(1, [], truncated=True, truncation_reasons=["1,000-entry limit"], skipped={"unreadable_entries": 3})])
        self.assertIn("(truncated: 1,000-entry limit)", text)
        self.assertIn("Not examined: unreadable\\_entries (3)", text)

    def test_results_saved_by_0_3_0_still_give_a_report_and_a_brief(self):
        records = json.loads(FIXTURE.read_text(encoding="utf-8"))
        text = report(records)
        self.assertIn("| `disk.raw` | `/evidence/case/disk.raw` |", text)
        self.assertIn("#1 | #2 mismatch (`/evidence/case/copy.raw`)", text)
        self.assertIn("**WARNING: at least one verification did not match its baseline.**", text)
        self.assertIn("did not store the original last-access time: baseline #1.", text)
        for number in range(3, 8):
            self.assertIn(f"### Result #{number} — ", text)
        self.assertIn("### Draft #8", text)
        # 0.3.0 could take these values from a bookmark; the report must say so, also for old results.
        self.assertIn('"title": "Bookmark"', text)
        self.assertIn("recorded by version 0.3.0 or earlier", text)
        self.assertIn("| 2024-01-02T03:04:05+00:00 | embedded PDF |", text)
        self.assertIn("RESULT #7 (timeline):", lab.hypothesis_brief("Case", records, [], CHAIN))


# --------------------------------------------------------------------------- loading a large case

class CaseRecordsTests(TemporaryCase):
    def setUp(self):
        super().setUp()
        self.store = Store(self.root / "data")
        self.store.add_result("Case", "evidence", evidence_record(1, "/case/disk.raw")["result"])
        self.store.add_result("Case", "evidence", evidence_record(2, "/case/disk.raw", "c" * 64, DIGEST)["result"])

    def fill(self, module: str, count: int, payload: str = "{}", project: str = "Case") -> None:
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.executemany("INSERT INTO results(project, module, created_at, payload) VALUES (?, ?, 'x', ?)",
                                   [(project, module, payload)] * count)

    def build(self) -> str:
        records, omitted = self.store.case_records("Case")
        return report(records, [], omitted)

    def test_modules_match_the_report(self):
        self.assertEqual(storage.CASE_MODULES, (*lab.LAB_MODULES, "assistant"))

    def test_pasted_project_name_finds_the_evidence_of_the_case(self):
        records, omitted = self.store.case_records("Case\u200b")
        self.assertEqual(([record["id"] for record in records], omitted), ([2, 1], {}))

    def test_results_of_other_modules_do_not_use_up_the_limit(self):
        self.fill("intel", 1000)
        self.fill("metadata", 3, project="Other")
        records, omitted = self.store.case_records("Case")
        self.assertEqual([record["id"] for record in records], [2, 1])
        self.assertEqual(omitted, {})
        text = self.build()
        self.assertIn("**WARNING: at least one verification did not match its baseline.**", text)
        self.assertNotIn("INCOMPLETE", text)

    def test_evidence_survives_a_full_case_and_the_report_says_what_is_missing(self):
        self.fill("metadata", 7)
        self.fill("timeline", 1005)
        records, omitted = self.store.case_records("Case")
        self.assertEqual(len(records), 2 + storage.MAX_CASE_RESULTS)
        self.assertEqual(omitted, {"metadata": 7, "timeline": 5})
        text = self.build()
        self.assertIn("**WARNING: at least one verification did not match its baseline.**", text)
        self.assertNotIn("No evidence baseline has been recorded", text)
        self.assertIn("**INCOMPLETE: 12 older saved results of this case were not loaded", text)
        self.assertIn("metadata: 7, timeline: 5", text)
        brief = lab.hypothesis_brief("Case", records, [], CHAIN, omitted)
        self.assertIn("INCOMPLETE: 12 older saved results", brief)

    def test_large_results_cannot_starve_evidence_of_the_size_budget(self):
        self.fill("timeline", 4, json.dumps({"filler": "x" * 3000}))
        with mock.patch.object(storage, "MAX_HISTORY_BYTES", 7000):
            records, omitted = self.store.case_records("Case")
            self.assertEqual([record["module"] for record in records], ["evidence", "evidence", "timeline", "timeline"])
            self.assertEqual(omitted, {"timeline": 2})
            self.assertIn("did not match its baseline", self.build())

    def test_missing_evidence_records_are_never_reported_as_no_baseline(self):
        self.fill("evidence", 1, json.dumps({"filler": "x" * 3000}))
        with mock.patch.object(storage, "MAX_HISTORY_BYTES", 3100):
            text = self.build()
        self.assertNotIn("No evidence baseline has been recorded", text)
        self.assertIn("**WARNING: this register is incomplete. 2 older baseline or verification records were not loaded", text)

    def test_an_empty_case_still_says_that_nothing_is_recorded(self):
        records, omitted = self.store.case_records("Empty case")
        self.assertEqual((records, omitted), ([], {}))
        self.assertIn("No evidence baseline has been recorded for this case.", report(records, [], omitted))

    def test_a_damaged_result_is_reported(self):
        self.fill("timeline", 1, "not json")
        with self.assertRaises(ValueError):
            self.store.case_records("Case")

    @unittest.skipUnless(QT_AVAILABLE, "Install project dependencies for GUI tests")
    def test_the_window_builds_report_and_brief_from_the_complete_evidence(self):
        from PySide6.QtWidgets import QApplication
        from networkluki_cyberlab import ui
        application = QApplication.instance() or QApplication([])
        self.fill("intel", 1000)
        self.fill("timeline", 1001, json.dumps({"timeline": [], "busiest_days": []}))
        window = ui.MainWindow(self.store)
        try:
            window.project.setText("Case")
            window.lab_examiner.setText("Analyst")
            destination = self.root / "report.md"
            with mock.patch.object(ui.QFileDialog, "getSaveFileName", return_value=(str(destination), "")):
                window.generate_case_report()
            text = destination.read_text(encoding="utf-8")
            window.prepare_hypotheses()
            brief = window.ai_evidence.toPlainText()
        finally:
            window.close()
            window.deleteLater()
            application.processEvents()
        self.assertIn("**WARNING: at least one verification did not match its baseline.**", text)
        self.assertIn("INCOMPLETE: 1 older saved results", text)
        self.assertIn("verifications=['mismatch']", brief)
        self.assertIn("INCOMPLETE: 1 older saved results", brief)


# --------------------------------------------------------------------------- metadata parsers

class ImageMetadataTests(TemporaryCase):
    def test_directory_pointer_of_the_wrong_type_is_ignored_and_noted(self):
        for pointer in ((0x8769, 2, 4, b"abc\x00"), (0x8825, 5, 1, struct.pack("<II", 100, 0)), (0x8825, 3, 1, b"\x01\x00")):
            with self.subTest(pointer=pointer):
                embedded = self.embedded("photo.jpg", jpeg([text_tag(0x010F, "ExampleCam"), pointer]))
                self.assertEqual(embedded["camera_make"], "ExampleCam")
                self.assertIn("directory pointers of the wrong type (1)", embedded["exif_note"])

    def test_ifd_typed_pointer_is_followed(self):
        embedded = self.embedded("photo.jpg", jpeg([(0x8769, 13, 1, [text_tag(0x9003, "2024:06:01 12:34:56")])]))
        self.assertEqual(embedded, {"date_time_original": "2024:06:01 12:34:56"})

    def test_an_unexpected_parser_error_does_not_cost_the_hash(self):
        with mock.patch.object(lab, "_jpeg_metadata", side_effect=TypeError("odd value")):
            embedded = self.embedded("photo.jpg", jpeg([]))
        self.assertEqual(embedded, {"parser_error": "TypeError: odd value"})

    def test_tiff_directory_behind_large_pixel_data_is_read(self):
        for pixels in (1000, 3 * 1024 * 1024):
            with self.subTest(pixels=pixels):
                embedded = self.embedded("scan.tif", tiff([text_tag(0x010E, "hello"), (0x8769, 4, 1, [text_tag(0x9003, "2024:06:01 12:34:56")])], pixels))
                self.assertEqual(embedded, {"image_description": "hello", "date_time_original": "2024:06:01 12:34:56"})

    def test_a_cut_tiff_says_that_metadata_is_missing(self):
        data = tiff([text_tag(0x010E, "hello world")], 2000)
        self.assertIn("directories outside the data (1)", self.embedded("cut.tif", data[:1500])["exif_note"])
        self.assertIn("tag values outside the data (1)", self.embedded("cut.tif", data[:-4])["exif_note"])

    def test_a_jpeg_says_why_segments_were_not_examined(self):
        def segment(marker: int, body: bytes) -> bytes:
            return struct.pack(">BBH", 0xFF, marker, len(body) + 2) + body

        exif = segment(0xE1, b"Exif\x00\x00" + tiff([text_tag(0x010F, "ExampleCam")]))
        start, image = b"\xff\xd8" + segment(0xE0, bytes(14)), segment(0xDA, bytes(10)) + b"pixels"
        self.assertEqual(self.embedded("whole.jpg", start + b"\xff\xff" + exif + image), {"camera_make": "ExampleCam"})
        padding = segment(0xE2, bytes(65_000)) * 17
        for name, data, reason in (
                ("stray.jpg", start + b"\x00" + exif + image, "damaged at byte 20;"),
                ("length.jpg", start + b"\xff\xe2\x00\x01" + exif + image, "damaged at byte 20;"),
                ("late.jpg", start + padding + exif + image, "The first 1,048,576 bytes were examined and do not reach the image data"),
                ("cut.jpg", start + exif[:-4], "The file ends before the image data starts"),
                ("early.jpg", start + exif, "The file ends before the image data starts")):
            with self.subTest(name=name):
                embedded = self.embedded(name, data)
                self.assertIn(reason, embedded["jpeg_note"])
                self.assertIn(f"jpeg_note: {embedded['jpeg_note']}\n", report([metadata_record(1, name, **embedded)]))

    def test_unread_parts_of_exif_are_counted(self):
        camera = text_tag(0x010F, "ExampleCam")
        many = tiff([(0xC000, 4, 1, bytes(4))] * 599 + [camera])
        latitude = (2, 5, 3, struct.pack("<6I", 59, 1, 19, 1, 30, 0))
        for name, data, reason in (
                ("many.tif", many, "directory entries after the first 512 (88)"),
                ("cut.tif", tiff([camera, camera])[:-32], "directory entries outside the data (1)"),
                ("large.tif", tiff([text_tag(0x010E, "x" * 70_000), camera]), "tag values of an unknown type or over 64 KiB (1)"),
                ("type.tif", tiff([(0x0110, 129, 4, b"abc\x00"), camera]), "tag values of an unknown type or over 64 KiB (1)"),
                ("bytes.tif", tiff([(0x0110, 7, 4, b"abc\x00"), camera]), "tag values without a text or number type (1)"),
                ("gps.tif", tiff([camera, (0x8825, 4, 1, [latitude])]), "GPS positions without complete coordinates (1)"),
                ("loop.tif", tiff([camera, (0x8769, 4, 1, struct.pack("<I", 8))]), "directories named twice or nested too deeply (1)")):
            with self.subTest(name=name):
                embedded = self.embedded(name, data)
                self.assertIn(reason, embedded["exif_note"])
                self.assertEqual("camera_make" in embedded, name not in ("many.tif", "cut.tif"))
        damaged = self.embedded("header.png", png(png_chunk(b"eXIf", b"II\x00\x00" + tiff([camera])[4:])))
        self.assertEqual(damaged, {"exif_note": "The EXIF/TIFF header is damaged; no tags were read."})

    def test_png_metadata_behind_large_or_many_image_chunks_is_read(self):
        author = png_chunk(b"tEXt", b"Author\x00Mallory")
        for name, image in (("large", png_chunk(b"IDAT", bytes(9 * 1024 * 1024))), ("many", png_chunk(b"IDAT", b"x") * 5000)):
            with self.subTest(name=name):
                embedded = self.embedded(f"{name}.png", png(image, author))
                self.assertEqual(embedded, {"text_chunks": [{"key": "Author", "value": "Mallory"}]})

    def test_png_limits_are_stated(self):
        body = b"Comment\x00" + bytes(1024 * 1024 - 8)
        embedded = self.embedded("budget.png", png(png_chunk(b"tEXt", body) * 9))
        self.assertIn("Reading stopped after 8,388,608 bytes", embedded["png_note"])
        self.assertLess(len(embedded["text_chunks"]), 9)
        embedded = self.embedded("skipped.png", png(png_chunk(b"tEXt", body + b"x"), png_chunk(b"zTXt", b"Comment\x00\x00damaged"),
                                                    png_chunk(b"tEXt", b"Key\x00value") * 70))
        self.assertEqual(len(embedded["text_chunks"]), 64)
        for reason in ("larger than 1 MiB (1)", "damaged (1)", "beyond the first 64 text chunks (6)"):
            self.assertIn(reason, embedded["png_note"])

    def test_compressed_png_text_that_ends_too_early_is_marked(self):
        packed = zlib.compress(bytes(range(65, 91)) * 40)
        for kind, start in ((b"zTXt", b"Comment\x00\x00"), (b"iTXt", b"Comment\x00\x01\x00\x00\x00")):
            with self.subTest(kind=kind):
                whole = self.embedded("whole.png", png(png_chunk(kind, start + packed)))
                self.assertNotIn("png_note", whole)
                cut = self.embedded("cut.png", png(png_chunk(kind, start + packed[:-8])))
                self.assertIn("only its first part is shown: 1 chunk(s)", cut["png_note"])
                self.assertTrue(whole["text_chunks"][0]["value"].startswith(cut["text_chunks"][0]["value"][:20]))
        long = self.embedded("long.png", png(png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"x" * 200_000))))
        self.assertNotIn("png_note", long)

    def test_a_damaged_or_cut_png_says_that_metadata_can_be_missing(self):
        author = png_chunk(b"tEXt", b"Author\x00Mallory")
        whole = png(author)
        beyond = "The chunk at byte 33 runs past the end of the file"
        for name, data, reason in (
                ("length.png", whole.replace(struct.pack(">I", 14) + b"tEXt", b"\x7f\x00\x00\x0etEXt"), beyond),
                ("pixels.png", png(png_chunk(b"IDAT", bytes(5000)), author)[:1000], beyond),
                ("no-end.png", whole[:-12], "The file ends without the closing IEND chunk"),
                ("separator.png", png(png_chunk(b"tEXt", b"AuthorMallory")), "Metadata chunks not recorded: damaged (1)"),
                ("time.png", png(png_chunk(b"tIME", bytes(8))), "Metadata chunks not recorded: damaged (1)")):
            with self.subTest(name=name):
                embedded = self.embedded(name, data)
                self.assertIn(reason, embedded["png_note"])
                self.assertEqual("text_chunks" in embedded, name == "no-end.png")
                self.assertIn(f"png_note: {embedded['png_note']}\n", report([metadata_record(1, name, **embedded)]))


class PdfMetadataTests(TemporaryCase):
    BOOKMARK = (b"6 0 obj << /Title (Appendix B) /Parent 5 0 R >> endobj\n"
                b"7 0 obj << /Type /EmbeddedFile /Params << /CreationDate (D:19990101000000Z) /ModDate (D:19990102000000Z) >> >> endobj\n")

    def test_info_values_come_from_the_info_dictionary_only(self):
        embedded = self.embedded("report.pdf", pdf(b"/Title (Quarterly report) /CreationDate (D:20240102030405Z)", self.BOOKMARK))
        self.assertEqual(embedded["pdf_info"], {"title": "Quarterly report", "creationdate": "D:20240102030405Z"})
        self.assertEqual(embedded["pdf_info_object"], "1 0")
        self.assertNotIn("pdf_unattributed_values", embedded)

    def test_the_latest_revision_of_the_info_dictionary_is_used(self):
        update = b"\n1 0 obj << /Title (Second) >> endobj\ntrailer << /Info 1 0 R >>\n%%EOF"
        self.assertEqual(self.embedded("a.pdf", pdf(b"/Title (First)", self.BOOKMARK) + update)["pdf_info"], {"title": "Second"})
        update = b"\n11 0 obj << /Title (Third) >> endobj\ntrailer << /Info 11 0 R >>\n%%EOF"
        self.assertEqual(self.embedded("b.pdf", pdf(b"/Title (First)", self.BOOKMARK) + update)["pdf_info"], {"title": "Third"})

    def test_names_inside_strings_and_nested_values_are_no_keys(self):
        info = (b"/Custom << /Title (nested) >> /Kids [ (a) << /Author (b) >> ] /Trapped /True /Note (\\) /Author (text) (x) ) "
                b"/Subject <48692029> % /Keywords (comment)\n /Ref 4 0 R /Title (Real \\(1\\) /ModDate (no)) /Producer(P)/Creator<4d>")
        self.assertEqual(self.embedded("odd.pdf", pdf(info))["pdf_info"],
                         {"title": "Real (1) /ModDate (no)", "subject": "Hi )", "producer": "P", "creator": "M"})

    def test_unlocated_info_is_not_attributed_or_dated(self):
        for name, data in (("no-trailer.pdf", b"%PDF-1.4\n" + self.BOOKMARK),
                           ("object-stream.pdf", b"%PDF-1.5\n" + self.BOOKMARK + b"8 0 obj << /Type /XRef /Info 3 0 R >> endobj")):
            with self.subTest(name=name):
                embedded = self.embedded(name, data)
                self.assertEqual(embedded["pdf_info"], {})
                self.assertIsNone(embedded["pdf_info_object"])
                self.assertEqual(embedded["pdf_unattributed_values"]["title"], "Appendix B")
                self.assertIn("No Info dictionary could be located", embedded["pdf_note"])
                record = metadata_record(1, name, **embedded)
                self.assertEqual(lab.consolidated_timeline([record], []), [])
                self.assertIn("pdf_unattributed_values: `", report([record]))

    def test_info_object_across_the_first_mebibyte_is_found(self):
        head = b"%PDF-1.4\n%"
        for size in (1024 * 1024 - 20, 1024 * 1024 + 600_000):
            data = head + b"x" * (1024 * 1024 - 20 - len(head)) + b"\n1 0 obj << /Title (Across the seam) >> endobj\n"
            data += b"%" + b"y" * (size - 1024 * 1024 + 100) + b"\ntrailer << /Info 1 0 R >>\n%%EOF"
            with self.subTest(size=len(data)):
                self.assertEqual(self.embedded("seam.pdf", data)["pdf_info"], {"title": "Across the seam"})

    OLD = b"1 0 obj << /Title (Draft) /Author (Alice) /ModDate (D:20200101000000Z) >> endobj\n"
    NEW = b"1 0 obj << /Title (Final) /Author (Mallory) /ModDate (D:20260101000000Z) >> endobj\n"
    FILLER = b"%" + b"x" * 1_200_000 + b"\n"
    START = b"%PDF-1.4\n"

    def assert_current(self, embedded: dict, title: str, origin: str) -> None:
        self.assertEqual((embedded["pdf_info"].get("title"), embedded["pdf_info_object"]), (title, "1 0"), embedded["pdf_note"])
        self.assertIn(origin, embedded["pdf_note"])
        self.assertNotIn("pdf_unattributed_values", embedded)

    def assert_not_current(self, embedded: dict, reason: str) -> None:
        self.assertEqual((embedded["pdf_info"], embedded["pdf_info_object"]), ({}, None))
        self.assertEqual(embedded["pdf_unattributed_values"]["title"], "Draft")
        self.assertIn(reason, embedded["pdf_note"])
        self.assertIn("they can belong to an older revision", embedded["pdf_note"])
        record = metadata_record(1, "file.pdf", **embedded)
        self.assertEqual(lab.consolidated_timeline([record], []), [])
        self.assertIn("are not used in the timeline.\n", report([record]))

    def test_an_info_object_replaced_outside_the_examined_regions_is_not_current(self):
        data = self.START + self.OLD + self.FILLER
        place = len(data)
        data += self.NEW + self.FILLER
        trailer = "/Root 3 0 R /Info 1 0 R"
        self.assert_not_current(self.embedded("table.pdf", pdf_table(data, {1: (place, 0, "n")}, trailer)),
                                f"places it at byte {place:,}, where the examined regions do not contain it")
        for name, end in (("no-table.pdf", b"trailer << /Info 1 0 R >>\n%%EOF"),
                          ("stream.pdf", b"8 0 obj << /Type /XRef /Info 1 0 R >> stream\nstartxref\n%d\n%%%%EOF" % len(data)),
                          ("prev.pdf", pdf_table(data, {5: (9, 0, "n")}, f"{trailer} /Prev {place}")[len(data):])):
            with self.subTest(name=name):
                self.assert_not_current(self.embedded(name, data + end), "was found only in the first 1,048,576 bytes. "
                                                                         "No cross-reference table could be read")

    def test_an_info_object_at_the_start_of_a_large_file_is_confirmed_by_the_table(self):
        data = self.START + self.OLD + self.FILLER * 2
        whole = pdf_table(data, {0: (0, 65535, "f"), 1: (9, 0, "n")}, "/Info 1 0 R")
        confirmed = "The cross-reference table confirms its place in the file."
        self.assert_current(self.embedded("one.pdf", whole), "Draft", confirmed)
        appended = pdf_table(whole + b"7 0 obj << >> endobj\n", {7: (len(whole), 0, "n")}, f"/Info 1 0 R /Prev {len(data)}")
        self.assert_current(self.embedded("two.pdf", appended), "Draft", confirmed)

    def test_the_table_decides_between_several_definitions(self):
        data = self.START + self.NEW + self.OLD  # An unused copy after the object that is in use
        self.assert_current(self.embedded("used.pdf", pdf_table(data, {1: (9, 0, "n")}, "/Info 1 0 R")), "Final", "table confirms")
        # A stream for newer readers can override the table, so the table alone confirms nothing.
        hybrid = pdf_table(data, {}, "/Info 1 0 R /XRefStm 9")
        self.assert_current(self.embedded("hybrid.pdf", hybrid), "Draft", "it is the last definition of that object in the file")
        for name, entries, trailer, reason in (
                ("free.pdf", {1: (0, 1, "f")}, "/Info 1 0 R", "has no such object in use"),
                ("generation.pdf", {1: (9, 1, "n")}, "/Info 1 0 R", "has no such object in use"),
                ("unlisted.pdf", {5: (9, 0, "n")}, "/Info 1 0 R", "has no such object in use"),
                ("inside.pdf", {1: (12, 0, "n")}, "/Info 1 0 R", "places it at byte 12,"),
                ("removed.pdf", {1: (9, 0, "n")}, "/Root 3 0 R", "The last trailer names no Info dictionary.")):
            with self.subTest(name=name):
                self.assert_not_current(self.embedded(name, pdf_table(data, entries, trailer)), reason)

    def test_a_damaged_table_neither_confirms_nor_hangs(self):
        for name, table in (("loop", b"xref\n0 0\ntrailer << /Info 1 0 R /Prev %d >>"), ("short", b"xref\n0 9\n0 0 n\ntrailer << /Info 1 0 R >>"),
                            ("digits", b"xref\n" + b"9" * 5000 + b" 1\ntrailer << /Info 1 0 R >>"),
                            ("open", b"xref\n1 1\n0000000009 00000 n \ntrailer << /Info 1 0 R")):
            data = self.START + self.OLD
            data += table.replace(b"%d", b"%d" % len(data)) + b"\nstartxref\n%d\n%%%%EOF" % len(data)
            with self.subTest(name=name):
                self.assert_current(self.embedded("damaged.pdf", data), "Draft", "No cross-reference table could be read to confirm it")

    def test_a_table_that_names_itself_is_read_once(self):
        table = b"xref\n" + b"9 0 " * 5000 + b"\ntrailer << /Info 7 0 R /Prev %d >>\n" % len(self.START)
        data = self.START + table + b"startxref\n%d\n%%%%EOF" % len(self.START)
        with mock.patch.object(lab, "_pdf_dictionary", wraps=lab._pdf_dictionary) as read:
            self.embedded("self.pdf", data)
        self.assertEqual(read.call_count, 1)

    def test_a_newer_definition_that_is_not_shown_is_mentioned(self):
        first = pdf_table(self.START + self.OLD, {1: (9, 0, "n")}, "/Info 1 0 R")
        later = "Another definition of that object follows later in the file and is not in use"
        for name, filler in (("cut.pdf", b""), ("cut-large.pdf", self.FILLER * 2)):
            with self.subTest(name=name):
                data = self.START + self.OLD + filler
                data = pdf_table(data, {1: (9, 0, "n")}, "/Info 1 0 R") + self.NEW + b"5 0 obj << /Length 9000 >> stream\ncut"
                self.assert_current(self.embedded(name, data), "Draft", later)
        self.assertNotIn("Another definition", self.embedded("whole.pdf", first)["pdf_note"])
        # A later revision can keep the new definition in a compressed object stream, which is not decoded.
        stream = (self.START + self.OLD + b"7 0 obj << /Type /ObjStm /N 1 /First 4 >> stream\nx\nendstream endobj\n"
                  b"9 0 obj << /Type /XRef /Info 1 0 R >> stream\nx\nendstream endobj\nstartxref\n9\n%%EOF")
        note = self.embedded("stream.pdf", stream)["pdf_note"]
        self.assertIn("compressed object streams that follow it were not decoded and can hold a newer one", note)
        self.assertNotIn("it is the last definition of that object in the file", note)

    def test_info_entries_that_could_not_be_read_are_named(self):
        note = self.embedded("refs.pdf", pdf(b"/Title 5 0 R /Author (A) /Subject <zz>"))["pdf_note"]
        self.assertIn("Present but not readable as text: title, subject.", note)
        self.assertNotIn("entries can be missing", note)
        embedded = self.embedded("open.pdf", b"%PDF-1.4\ntrailer << /Info 1 0 R >>\n1 0 obj << /Author (A) /Title (never closed")
        self.assertEqual(embedded["pdf_info"]["author"], "A")
        self.assertIn("The end of the dictionary was not found, so entries can be missing.", embedded["pdf_note"])

    def test_utf8_text_strings_are_decoded(self):
        author = b"\xef\xbb\xbf" + "Åsa Öberg".encode()
        embedded = self.embedded("name.pdf", pdf(b"/Author (" + author + b") /Title <" + author.hex().encode() + b"> /Subject (caf\xe9)"))
        self.assertEqual(embedded["pdf_info"], {"author": "Åsa Öberg", "title": "Åsa Öberg", "subject": "café"})


class ZipMetadataTests(TemporaryCase):
    def test_a_huge_directory_is_refused_before_it_is_loaded(self):
        entry = struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"a"
        entries = entry * 100_000
        created = []

        class CountedInfo(zipfile.ZipInfo):
            __slots__ = ()

            def __init__(self, *arguments, **options):
                created.append(1)
                super().__init__(*arguments, **options)

        # The end record claims one entry: the declared count cannot be trusted.
        data = b"PK\x03\x04" + bytes(26) + entries + struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(entries), 30, 0)
        with mock.patch.object(zipfile, "ZipInfo", CountedInfo):
            embedded = self.embedded("huge.docx", data)
        self.assertEqual(len(created), 0)
        self.assertIn("directory is larger than", embedded["zip_note"])
        self.assertNotIn("zip_error", embedded)

    def test_ordinary_archives_up_to_the_entry_limit_are_still_inspected(self):
        members = {f"word/media/image-with-a-rather-long-name-{number:05d}.png": b"" for number in range(9_998)}
        embedded = self.embedded("full.docx", self.docx({**members, "docProps/core.xml": core_xml("<d:creator>Eve</d:creator>")},
                                                        zipfile.ZIP_STORED))
        self.assertEqual(embedded["zip_entries"], 9_999)
        self.assertEqual(embedded["core_properties"], {"creator": "Eve"})

    def test_damaged_members_do_not_abort_the_analysis(self):
        for method, key in ((zipfile.ZIP_DEFLATED, None), (zipfile.ZIP_BZIP2, 12), (zipfile.ZIP_LZMA, 14)):
            data = bytearray(self.docx({"docProps/core.xml": core_xml("<d:creator>Eve</d:creator>" * 20)}, method))
            start = 30 + len("docProps/core.xml") + (4 + 5 if method == zipfile.ZIP_LZMA else 0)
            data[start:start + 20] = b"\xff" * 20
            with self.subTest(method=method):
                embedded = self.embedded("damaged.docx", bytes(data))
                if key is None:
                    self.assertIn("zip_error", embedded)
                else:
                    self.assertIn(f"Compression method {key} is not used", embedded["core_properties"]["_rejected"])

    def test_properties_beyond_the_limit_are_counted(self):
        for others, further in ((38, 0), (45, 7)):
            body = "".join(f"<c:p{number}>v</c:p{number}>" for number in range(others))
            body += "<d:creator>Eve</d:creator><t:created>2024-03-01T08:00:00Z</t:created>"
            with self.subTest(others=others):
                embedded = self.embedded("padded.docx", self.docx({"docProps/core.xml": core_xml(body)}))
                self.assertEqual(len(embedded["core_properties"]), 40)
                self.assertEqual("creator" in embedded["core_properties"], not further)
                note = f"Only the first 40 properties are recorded; {further} more were left out." if further else None
                self.assertEqual(embedded.get("core_properties_note"), note)
                self.assertEqual("properties are recorded" in report([metadata_record(1, **embedded)]), bool(further))

    def test_encrypted_properties_are_not_passed_over_silently(self):
        data = bytearray(self.docx({"docProps/core.xml": core_xml("<d:creator>Eve</d:creator>")}))
        for signature, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            data[data.index(signature) + flags] |= 1
        embedded = self.embedded("locked.docx", bytes(data))
        self.assertEqual(embedded["zip_encrypted_entries"], 1)
        self.assertEqual(embedded["core_properties"], {"_rejected": "The part is encrypted; not parsed."})

    def test_document_types_are_refused_in_every_encoding(self):
        body = '<!DOCTYPE x [<!ENTITY a "EXPANDED">]>' + core_xml("<d:creator>&a;</d:creator>")
        for encoding in ("utf-8", "utf-16", "utf-16-be"):
            mark = "\ufeff" if encoding == "utf-16-be" else ""
            with self.subTest(encoding=encoding):
                embedded = self.embedded("dtd.docx", self.docx({"docProps/core.xml": (mark + body).encode(encoding)}))
                self.assertEqual(embedded["core_properties"], {"_rejected": "XML is oversized or declares a DTD/entity; not parsed."})
        plain = core_xml("<d:creator>Åsa</d:creator>").encode("utf-16")
        self.assertEqual(self.embedded("plain.docx", self.docx({"docProps/core.xml": plain}))["core_properties"], {"creator": "Åsa"})

    def test_an_unknown_xml_encoding_does_not_abort_the_analysis(self):
        for encoding in ("no-such-encoding", "shift_jis"):
            body = f'<?xml version="1.0" encoding="{encoding}"?>' + core_xml("")
            with self.subTest(encoding=encoding):
                embedded = self.embedded("odd.docx", self.docx({"docProps/core.xml": body, "docProps/app.xml": core_xml("<d:creator>x</d:creator>")}))
                self.assertIn("unsupported encoding", embedded["core_properties"]["_rejected"])
                self.assertEqual(embedded["app_properties"], {"creator": "x"})


# --------------------------------------------------------------------------- filesystem times and stored text

class MacStat:
    """A stat result as macOS and the BSDs give it: birth time in float seconds, no nanosecond field."""

    def __init__(self, info: os.stat_result, birth: float):
        self._info, self.st_birthtime = info, birth

    def __getattr__(self, name: str):
        if name == "st_birthtime_ns":
            raise AttributeError(name)
        return getattr(self._info, name)


class FilesystemTimeTests(TemporaryCase):
    def birth_rows(self, birth) -> list[dict]:
        evidence = self.root / "evidence"
        evidence.mkdir(exist_ok=True)
        (evidence / "file.txt").write_bytes(b"x")
        os.utime(evidence / "file.txt", ns=(OLD_NS, 1_700_000_000_123_456_700))
        original = Path.lstat

        def lstat(path):
            info = original(path)
            return MacStat(info, info.st_mtime_ns / 1e9 if birth is None else birth)

        with mock.patch.object(lab, "_DIRECTORY_FDS", False), mock.patch.object(Path, "lstat", lstat):
            return lab.build_timeline(str(evidence))["timeline"]

    def test_birth_time_in_seconds_is_reported(self):
        rows = [row for row in self.birth_rows(1_500_000_000.25) if "B" in row["macb"]]
        self.assertEqual([(row["time"], row["macb"]) for row in rows], [("2017-07-14T02:40:00.250000+00:00", "...B")])

    def test_birth_time_equal_to_the_modification_time_shares_its_row(self):
        rows = [row["macb"] for row in self.birth_rows(None) if "B" in row["macb"]]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0][0], rows[0][3]), ("M", "B"))

    def test_metadata_includes_the_birth_time_and_ignores_an_unset_one(self):
        path = self.write("file.bin", b"x")
        original = lab._open_regular
        for birth, expected in ((1_500_000_000.25, "2017-07-14T02:40:00.250000+00:00"), (-1.0, None)):
            @contextmanager
            def open_regular(*arguments):
                with original(*arguments) as (source, stream, before):
                    yield source, stream, MacStat(before, birth)

            with self.subTest(birth=birth), mock.patch.object(lab, "_open_regular", open_regular), \
                    mock.patch.object(lab, "_verify_unchanged"):
                self.assertEqual(lab.extract_metadata(path)["filesystem_metadata"].get("created_utc"), expected)

    def test_original_access_time_is_recorded_before_reading(self):
        path = self.write("evidence.bin", b"evidence")
        for operation in (lab.acquire_evidence, lambda name: lab.verify_evidence(name, DIGEST), lab.extract_metadata,
                          lab.analyze_disk_image, lab.analyze_memory_image):
            os.utime(path, ns=(OLD_NS, OLD_NS))
            self.assertEqual(operation(path)["accessed_utc"], "2020-09-13T12:26:40+00:00")

    @unittest.skipUnless(hasattr(os, "O_NOATIME"), "Linux only")
    def test_reading_evidence_keeps_its_access_time(self):
        folder = self.root / "evidence"
        folder.mkdir()
        path = folder / "disk.raw"
        path.write_bytes(b"evidence")
        try:
            os.close(os.open(path, os.O_RDONLY | os.O_NOATIME))
        except OSError:
            self.skipTest("This filesystem does not accept O_NOATIME")
        os.utime(path, ns=(OLD_NS, OLD_NS))
        os.utime(folder, ns=(OLD_NS, OLD_NS))
        result = lab.acquire_evidence(str(path))
        others = [analyze(str(path)) for analyze in (lab.analyze_disk_image, lab.analyze_memory_image, lab.extract_metadata)]
        lab.build_timeline(str(folder))
        self.assertEqual(path.stat().st_atime_ns, OLD_NS)
        self.assertEqual(folder.stat().st_atime_ns, OLD_NS)
        for item in (result, *others):
            self.assertTrue(item["access_time_preserved"], item["operation"])
            self.assertNotIn("last-access time", " ".join(item["limitations"]))

    def test_without_a_quiet_open_the_result_and_the_report_say_so(self):
        path = self.write("evidence.bin", b"evidence")
        os.utime(path, ns=(OLD_NS, OLD_NS))
        original = os.open
        quiet = getattr(os, "O_NOATIME", 0)

        def refuse(name, flags, *arguments, **options):
            if flags & quiet:
                raise PermissionError(1, "Operation not permitted")  # What Linux says to anyone but the owner.
            return original(name, flags, *arguments, **options)

        with mock.patch.object(forensics.os, "open", refuse):
            for analyze in (lab.analyze_disk_image, lab.analyze_memory_image, lab.extract_metadata):
                with self.subTest(analyze=analyze.__name__):
                    other = analyze(path)
                    self.assertIs(other["access_time_preserved"], False)
                    self.assertIn("last-access time", " ".join(other["limitations"]))
                    os.utime(path, ns=(OLD_NS, OLD_NS))
            result = lab.acquire_evidence(path)
        self.assertEqual(result["sha256"], hashlib.sha256(b"evidence").hexdigest())
        self.assertIs(result["access_time_preserved"], False)
        self.assertIn("last-access time", " ".join(result["limitations"]))
        text = report([{"id": 4, "module": "evidence", "created_at": "x", "result": result}])
        self.assertIn("- Baseline #4: 2020-09-13T12:26:40+00:00", text)


class StoredTextTests(TemporaryCase):
    def test_cut_text_stays_within_its_limit(self):
        for text in ("x" * 1023, "x" * 1024, "x" * 1025, "x" * 5000, "\n" * 200, "\n" * 1024, "\u6f22" * 1500):
            with self.subTest(length=len(text)):
                cleaned = lab._clean(text, 1024)
                self.assertLessEqual(len(cleaned), 1024)
                self.assertEqual(cleaned.endswith(" [truncated]"), len(text) > 1024 or text == "\n" * 200 or text == "\n" * 1024)

    def test_a_very_long_evidence_path_gets_its_custody_entry(self):
        info = os.stat(self.write("evidence.bin", b"x"))
        identity = lab._identity(Path("/evidence") / ("deep/" * 230) / "disk.raw", info)
        store = Store(self.root / "data")
        event = store.add_custody_event("Case", "acquired", "Analyst", identity["source_path"], DIGEST)
        self.assertEqual(event["evidence"], identity["source_path"])
        self.assertTrue(store.verify_custody_chain("Case")["valid"])

    def test_timeline_stops_before_it_is_too_large_to_save(self):
        folder = self.root / "evidence"
        folder.mkdir()
        for number in range(60):
            (folder / f"file{number}").write_bytes(b"x")
        with mock.patch.object(lab, "MAX_TIMELINE_ROW_BYTES", 4000, create=True):
            result = lab.build_timeline(str(folder))
        self.assertTrue(result["truncated"])
        self.assertEqual(result["truncation_reasons"], ["size limit of a saved result"])
        self.assertLessEqual(len(json.dumps(result["timeline"], ensure_ascii=False).encode("utf-8")), 4000)
        self.assertEqual(result["entries_examined"], len({row["path"] for row in result["timeline"]}))
        self.assertGreater(result["entries_examined"], 5)
        self.assertFalse(lab.build_timeline(str(folder))["truncated"])

    @unittest.skipUnless(os.name == "posix", "Needs paths beyond the Windows default limit")
    def test_timeline_with_long_names_can_be_saved(self):
        folder = self.root
        for _ in range(3):
            folder = folder / ("å" * 120)
        folder.mkdir(parents=True)
        for number in range(990):
            path = folder / f"{number:04d}{'ö' * 110}"
            path.touch()
            os.utime(path, ns=(OLD_NS + number, OLD_NS + 10**9 + number))
        result = lab.build_timeline(str(self.root))
        self.assertGreater(Store(self.root / "data").add_result("Case", "timeline", result), 0)
        self.assertTrue(result["truncated"])


# --------------------------------------------------------------------------- custody and changing evidence

class EvidenceIntegrityTests(TemporaryCase):
    def test_an_edit_of_any_custody_column_is_detected(self):
        edits = {"project": "Renamed", "sequence": 7, "created_at": "2020-01-01T00:00:00+00:00", "action": "note",
                 "examiner": "Someone else", "evidence": "other.img", "evidence_sha256": "b" * 64, "note": "edited",
                 "record_id": None, "previous_hash": "1" * 64, "entry_hash": "2" * 64}
        self.assertEqual(set(edits), {*storage._CUSTODY_FIELDS, "entry_hash"})
        for number, (column, value) in enumerate(edits.items()):
            store = Store(self.root / f"data{number}")
            record = store.add_result("Case", "evidence", {"operation": "acquisition", "sha256": "a" * 64})
            store.add_custody_event("Case", "acquired", "Analyst", "disk.img", "a" * 64, "baseline", record)
            self.assertTrue(store.verify_custody_chain("Case")["valid"])
            with closing(sqlite3.connect(store.path)) as connection, connection:
                self.assertEqual(connection.execute(f"UPDATE custody_events SET {column} = ?", (value,)).rowcount, 1)
            chain = store.verify_custody_chain("Renamed" if column == "project" else "Case")
            with self.subTest(column=column):
                self.assertEqual(chain["events"], 1)
                self.assertFalse(chain["valid"])
                self.assertTrue(any("content does not match its entry hash" in problem for problem in chain["problems"]))

    def test_evidence_that_changes_while_it_is_read_gives_no_result(self):
        """The change keeps the size, so only the comparison after reading can notice it."""
        content = b"\xff\xd8\xff\xe0 original evidence"
        original = lab._open_regular
        operations = {"acquisition": lab.acquire_evidence, "disk image": lab.analyze_disk_image,
                      "verification": lambda name: lab.verify_evidence(name, hashlib.sha256(content).hexdigest()),
                      "memory image": lab.analyze_memory_image, "metadata": lab.extract_metadata}

        @contextmanager
        def change_after_open(name, *arguments):
            with original(name, *arguments) as opened:
                Path(name).write_bytes(content[::-1])
                os.utime(name, ns=(OLD_NS, OLD_NS + 10**9))
                yield opened

        for name, operation in operations.items():
            path = self.write("evidence.bin", content)
            os.utime(path, ns=(OLD_NS, OLD_NS))
            self.assertTrue(operation(path))
            with self.subTest(operation=name), mock.patch.object(lab, "_open_regular", change_after_open), \
                    self.assertRaisesRegex(RuntimeError, "changed during analysis"):
                operation(path)

    def test_evidence_that_grows_while_it_is_hashed_gives_no_result(self):
        path = self.write("evidence.bin", b"x" * 100)
        original = lab._open_regular

        @contextmanager
        def grow_after_open(name, *arguments):
            with original(name, *arguments) as opened:
                with open(name, "ab") as writer:
                    writer.write(b"more")
                yield opened

        with mock.patch.object(lab, "_open_regular", grow_after_open), self.assertRaisesRegex(RuntimeError, "grew during hashing"):
            lab.acquire_evidence(path)


if __name__ == "__main__":
    unittest.main()
