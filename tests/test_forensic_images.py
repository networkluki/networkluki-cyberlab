"""Disk and memory image tests: competing partition layouts, labels, redaction and UTF-16 text."""

import json
from pathlib import Path
import re
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock
import uuid
import zlib

from networkluki_cyberlab import forensic_lab as lab

SECTOR = 512
PROTECTIVE = (0x00, 0xEE, 1, 8191)
LINUX_GUID = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")


def blank(sectors: int = 8192) -> bytearray:
    return bytearray(sectors * SECTOR)


def put(image: bytearray, offset: int, data: bytes) -> None:
    image[offset:offset + len(data)] = data


def table(image: bytearray, *entries: tuple[int, int, int, int], offset: int = 0) -> None:
    """Write (boot flag, type, start, sectors) entries and the boot signature, and nothing else."""
    for slot, (flag, kind, start, sectors) in enumerate(entries):
        struct.pack_into("<B3xB3xII", image, offset + 446 + slot * 16, flag, kind, start, sectors)
    put(image, offset + 510, b"\x55\xaa")


def ntfs(image: bytearray, offset: int) -> None:
    put(image, offset + 3, b"NTFS    ")
    struct.pack_into("<HB", image, offset + 11, 512, 8)
    put(image, offset + 510, b"\x55\xaa")


def fat32(image: bytearray, offset: int, label: bytes = b"NO NAME    ") -> None:
    put(image, offset + 3, b"MSWIN4.1")
    put(image, offset + 71, label.ljust(11))
    put(image, offset + 82, b"FAT32   ")
    put(image, offset + 510, b"\x55\xaa")


def ext4(image: bytearray, offset: int, label: bytes = b"", state: int = 1, incompat: int = 0x40, path: bytes = b"") -> None:
    superblock = offset + 1024
    struct.pack_into("<HH", image, superblock + 56, 0xEF53, state)
    struct.pack_into("<I", image, superblock + 96, incompat)
    put(image, superblock + 120, label)
    put(image, superblock + 136, path)


def gpt(image: bytearray, partitions=((2048, 4095),), count: int = 128, size: int = 128, table_lba: int = 2) -> None:
    """Write a primary GPT with correct checksums."""
    entries = bytearray(count * size)
    for index, (first, last) in enumerate(partitions):
        put(entries, index * size, LINUX_GUID.bytes_le + uuid.UUID(int=index + 1).bytes_le + struct.pack("<QQQ", first, last, 0))
    put(image, table_lba * SECTOR, entries)
    header = bytearray(92)
    put(header, 0, b"EFI PART")
    struct.pack_into("<IIII", header, 8, 0x10000, 92, 0, 0)
    struct.pack_into("<QQQQ", header, 24, 1, len(image) // SECTOR - 1, 34, len(image) // SECTOR - 34)
    struct.pack_into("<QIII", header, 72, table_lba, count, size, zlib.crc32(entries))
    struct.pack_into("<I", header, 16, zlib.crc32(header))
    put(image, SECTOR, header)


class TemporaryImage(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, data: bytes) -> str:
        path = self.root / "image.raw"
        path.write_bytes(data)
        return str(path)


class DiskLayoutTests(TemporaryImage):
    def analyze(self, image: bytes) -> dict:
        return lab.analyze_disk_image(self.write(image))

    def found(self, result: dict) -> dict:
        return {item["location"]: item["filesystem"] for item in result["filesystems"]}

    def report(self, result: dict) -> str:
        return lab.case_report("Case", "Examiner", [{"id": 1, "module": "disk_image", "result": result}], [], {"valid": True})

    def test_leftover_superblock_does_not_hide_the_mbr(self):
        image = blank()
        ext4(image, 0, b"OLDFS")
        table(image, (0x80, 0x07, 2048, 2048), (0x00, 0x83, 4096, 2048))
        ntfs(image, 2048 * SECTOR)
        result = self.analyze(image)
        self.assertEqual(result["partition_scheme"], "MBR")
        self.assertEqual([(p["first_lba"], p["type_id"]) for p in result["partitions"]], [(2048, "0x07"), (4096, "0x83")])
        self.assertEqual(self.found(result), {"partition 1": "NTFS", "partition 2": "not recognized",
                                              "whole image (leftover or hybrid)": "ext4"})
        self.assertEqual(result["filesystems"][-1]["volume_label"], "OLDFS")
        self.assertIn("leftover", result["filesystems"][-1]["note"])
        report = self.report(result)
        self.assertIn("scheme: MBR; partitions: 2", report)
        self.assertIn("whole image (leftover or hybrid): ext4 (label `OLDFS`)", report)

    def test_hybrid_iso_keeps_its_mbr_partitions(self):
        image = blank()
        put(image, 0x8001, b"CD001")
        put(image, 0x8028, b"LIVE CD".ljust(32))
        table(image, (0x80, 0x17, 0, 8000), (0x00, 0xEF, 4096, 2048))
        fat32(image, 4096 * SECTOR, b"EFIBOOT")
        result = self.analyze(image)
        self.assertEqual(result["partition_scheme"], "MBR")
        self.assertEqual([p["type_id"] for p in result["partitions"]], ["0x17", "0xEF"])
        self.assertEqual(self.found(result)["partition 2"], "FAT32")
        self.assertEqual(self.found(result)["whole image (leftover or hybrid)"], "ISO 9660")

    def test_boot_sector_left_in_front_of_a_partition_table(self):
        # Partitioning tools keep a FAT or NTFS boot sector and write only the table behind it.
        image = blank()
        fat32(image, 0, b"STICK")
        table(image, (0x00, 0x07, 2048, 2048))
        unconfirmed = self.analyze(image)
        self.assertEqual(unconfirmed["partition_scheme"], "none detected")
        self.assertEqual(self.found(unconfirmed), {"whole image": "FAT32", "unconfirmed MBR partition 1": "not recognized"})
        self.assertFalse(unconfirmed["mbr"]["active"])
        self.assertIn("Not confirmed", unconfirmed["mbr"]["problems"][0])
        self.assertIn("- MBR problem: Not confirmed", self.report(unconfirmed))
        ntfs(image, 2048 * SECTOR)
        confirmed = self.analyze(image)
        self.assertEqual(confirmed["partition_scheme"], "MBR")
        self.assertEqual(self.found(confirmed), {"partition 1": "NTFS", "whole image (leftover or hybrid)": "FAT32"})

    def test_volumes_without_partitions_stay_volumes(self):
        for name, write in (("NTFS", ntfs), ("FAT32", fat32), ("ext4", ext4)):
            with self.subTest(name=name):
                image = blank(4096)
                write(image, 0)
                table(image)
                plain = self.analyze(image)
                self.assertEqual((plain["partition_scheme"], plain["partitions"], plain["mbr"]), ("none detected", [], None))
                self.assertEqual(self.found(plain), {"whole image": name})
                put(image, 446, bytes(range(0x31, 0x31 + 64)))         # Boot code where a table would be.
                boot_code = self.analyze(image)
                self.assertEqual((boot_code["partition_scheme"], boot_code["partitions"]), ("none detected", []))
                self.assertEqual(self.found(boot_code), {"whole image": name})
                self.assertIn("Not a plausible partition table", boot_code["mbr"]["problems"][0])

    def test_stale_gpt_does_not_replace_the_active_mbr(self):
        image = blank()
        gpt(image)
        ext4(image, 2048 * SECTOR, b"oldroot")
        table(image, (0x80, 0x07, 5000, 2000))
        ntfs(image, 5000 * SECTOR)
        result = self.analyze(image)
        self.assertEqual(result["partition_scheme"], "MBR")
        self.assertEqual([(p["first_lba"], p["type_id"]) for p in result["partitions"]], [(5000, "0x07")])
        self.assertEqual((result["mbr"]["active"], result["gpt"]["active"]), (True, False))
        self.assertEqual([p["first_lba"] for p in result["gpt"]["partitions"]], [2048])
        self.assertEqual(self.found(result), {"partition 1": "NTFS", "leftover GPT partition 1": "ext4"})
        self.assertIn("Not in effect", result["gpt"]["problems"][0])
        report = self.report(result)
        self.assertIn("scheme: MBR", report)
        self.assertIn(result["gpt"]["problems"][0], report)            # Short enough not to be cut in a report cell.

    def test_hybrid_mbr_entries_are_reported_next_to_the_gpt(self):
        image = blank()
        gpt(image)
        table(image, (0x00, 0xEE, 1, 2047), (0x00, 0x83, 2048, 2048), (0x80, 0x07, 5000, 2000))
        ntfs(image, 5000 * SECTOR)
        result = self.analyze(image)
        self.assertEqual(self.found(result), {"partition 1": "not recognized", "hybrid MBR partition 3": "NTFS"})
        self.assertEqual((result["partition_scheme"], result["gpt"]["valid"], result["gpt"]["active"]), ("GPT", True, True))
        self.assertEqual([p["first_lba"] for p in result["partitions"]], [2048])
        self.assertEqual([p["first_lba"] for p in result["mbr"]["partitions"]], [1, 2048, 5000])
        self.assertIn("Hybrid MBR: slot(s) 2, 3 next to the protective entry; not in the GPT: 3.", result["gpt"]["problems"][0])
        self.assertIn(result["gpt"]["problems"][0], self.report(result))

    def test_gpt_without_a_protective_entry_is_kept_with_a_problem(self):
        image = blank()
        gpt(image)
        for name in ("no boot signature", "empty table"):
            with self.subTest(name=name):
                result = self.analyze(image)
                self.assertIn("No protective MBR entry", " ".join(result["gpt"]["problems"]))
                self.assertEqual((result["partition_scheme"], result["gpt"]["active"]), ("GPT", True))
                self.assertEqual([p["first_lba"] for p in result["partitions"]], [2048])
                self.assertIn(result["gpt"]["problems"][0], self.report(result))
            table(image)

    def test_regular_gpt_disk_has_no_layout_problem(self):
        image = blank()
        gpt(image, ((2048, 4095), (4096, 6143)))
        table(image, PROTECTIVE)
        ext4(image, 2048 * SECTOR)
        result = self.analyze(image)
        self.assertEqual((result["partition_scheme"], result["sector_bytes"]), ("GPT", 512))
        self.assertEqual((result["gpt"]["valid"], result["gpt"]["active"], result["gpt"]["problems"]), (True, True, []))
        self.assertEqual(self.found(result), {"partition 1": "ext4", "partition 2": "not recognized"})
        self.assertFalse(result["partitions_truncated"])

    def test_ext_state_reports_recovery_and_errors(self):
        for state, incompat, expected in ((1, 0x40, "clean"), (0, 0x40, "not cleanly unmounted"),
                                          (1, 0x44, "not cleanly unmounted (journal recovery needed)"),
                                          (3, 0x40, "errors recorded (unmounted normally)"),
                                          (2, 0x40, "not cleanly unmounted; errors recorded"),
                                          (3, 0x44, "not cleanly unmounted (journal recovery needed); errors recorded")):
            with self.subTest(state=state, incompat=incompat):
                image = blank(64)
                ext4(image, 0, state=state, incompat=incompat)
                self.assertEqual(self.analyze(image)["filesystems"][0]["state"], expected)

    def test_bitlocker_to_go_is_not_reported_as_fat32(self):
        for identifier in ("4967d63b-2e29-4ad8-8399-f6a339e3d001", "92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8"):
            with self.subTest(identifier=identifier):
                image = blank(64)
                fat32(image, 0)
                put(image, 424, uuid.UUID(identifier).bytes_le)
                volume = self.analyze(image)["filesystems"][0]
                self.assertEqual(volume["filesystem"], "BitLocker encrypted volume")
                self.assertIn("encrypted", volume["note"])
        image = blank(64)
        fat32(image, 0)
        self.assertEqual(self.analyze(image)["filesystems"][0]["filesystem"], "FAT32")

    def test_corrupt_gpt_entry_array_is_never_valid(self):
        for count in (128, 256, 257, 1024):
            with self.subTest(count=count):
                image = blank()
                gpt(image, count=count)
                table(image, PROTECTIVE)
                intact = self.analyze(image)
                self.assertEqual((intact["gpt"]["valid"], intact["gpt"]["problems"]), (True, []))
                self.assertEqual(intact["gpt"]["entries_truncated"], count > lab.MAX_GPT_ENTRIES)
                image[2 * SECTOR + count * 128 - 1] ^= 1              # The last byte of the last entry.
                corrupt = self.analyze(image)
                self.assertFalse(corrupt["gpt"]["valid"])
                self.assertEqual(corrupt["gpt"]["problems"], ["GPT partition entry array CRC32 does not match."])

    def test_unverified_gpt_entry_array_is_not_valid(self):
        image = blank()
        gpt(image, count=1024)
        table(image, PROTECTIVE)
        cut = self.analyze(image[:40 * SECTOR])
        self.assertFalse(cut["gpt"]["valid"])
        with mock.patch.object(lab, "MAX_GPT_TABLE_BYTES", 1024 * 128 - 1):
            oversized = self.analyze(image)
        for result in (oversized, cut):
            self.assertFalse(result["gpt"]["valid"])
            self.assertIn("CRC32 was not verified", result["gpt"]["problems"][0])
            self.assertEqual([p["first_lba"] for p in result["partitions"]], [2048])

    def test_logical_partitions_beyond_the_limit_are_flagged(self):
        def chain(length: int) -> bytearray:
            image = blank()
            table(image, (0x00, 0x05, 64, 8000))
            for index in range(length):
                link = ((0x00, 0x05, (index + 1) * 4, 4),) if index + 1 < length else ()
                table(image, (0x00, 0x83, 1, 2), *link, offset=(64 + index * 4) * SECTOR)
            return image

        for length, listed, truncated in ((100, 64, True), (65, 64, True), (64, 64, False)):
            with self.subTest(length=length):
                result = self.analyze(chain(length))
                self.assertEqual(sum(p["logical"] for p in result["partitions"]), listed)
                self.assertIs(result.get("partitions_truncated"), truncated)
                self.assertEqual(bool(result["mbr"]["problems"]), truncated)

    def test_labels_keep_non_ascii_characters_and_raw_bytes(self):
        def btrfs(image: bytearray, label: bytes) -> None:
            put(image, 0x10040, b"_BHRfS_M")
            put(image, 0x1012B, label)

        def xfs(image: bytearray, label: bytes) -> None:
            put(image, 0, b"XFSB")
            put(image, 108, label)

        writers = {"ext4": lambda image, label: ext4(image, 0, label), "Btrfs": btrfs, "XFS": xfs}
        for name, write in writers.items():
            for raw, expected in (("Säkerhet".encode(), "Säkerhet"), ("Säk".encode("latin-1"), "S\\xe4k")):
                with self.subTest(name=name, expected=expected):
                    image = blank(256)
                    write(image, raw)
                    volume = self.analyze(image)["filesystems"][0]
                    self.assertEqual((volume["filesystem"], volume["volume_label"]), (name, expected))
        image = blank(64)
        fat32(image, 0, "SÄKER".encode("cp850"))
        self.assertEqual(self.analyze(image)["filesystems"][0]["volume_label"], "S\\x8eKER")
        image = blank(64)
        ext4(image, 0, path="/srv/ärenden".encode())
        self.assertEqual(self.analyze(image)["filesystems"][0]["last_mounted_path"], "/srv/ärenden")

    def test_vhd_type_is_read_from_the_footer(self):
        for kind, expected in ((2, "fixed"), (3, "dynamic"), (4, "differencing"), (9, "unknown type")):
            with self.subTest(kind=kind):
                footer = bytearray(512)
                put(footer, 0, b"conectix")
                struct.pack_into(">I", footer, 60, kind)
                result = self.analyze(bytes(2048) + footer)
                self.assertEqual(result["image_format"], f"Microsoft VHD ({expected})")
                self.assertEqual("parent VHD" in result["note"], kind == 4)

    def test_mbr_with_4096_byte_sectors(self):
        image = bytearray(4096 * 1024)
        table(image, (0x00, 0x07, 256, 128), (0x00, 0x0F, 512, 1024))
        ntfs(image, 256 * 4096)
        table(image, (0x00, 0x0C, 64, 128), offset=512 * 4096)
        fat32(image, (512 + 64) * 4096, b"LOGICAL")
        result = self.analyze(image)
        self.assertEqual([(p["slot"], p["start_offset"], p["size_bytes"], p["beyond_image_end"]) for p in result["partitions"]],
                         [(1, 256 * 4096, 128 * 4096, False), (2, 512 * 4096, 1024 * 4096, True),
                          ("logical 1", 576 * 4096, 128 * 4096, False)])
        self.assertEqual(self.found(result), {"partition 1": "NTFS", "partition logical 1": "FAT32"})
        self.assertEqual((result["partition_scheme"], result["sector_bytes"]), ("MBR", 4096))
        self.assertIn("4096-byte", result["mbr"]["problems"][0])
        self.assertIn("assume 4096-byte sectors", " ".join(result["limitations"]))

    def sized(self, name: str, unit: int, count: int) -> bytearray:
        """The first bytes of a filesystem that records its sector or block size and its length."""
        block = blank(136)
        text, unit_field, count_field = {
            "NTFS": ((3, b"NTFS    "), ("<H", 11), ("<Q", 40)), "FAT32": ((82, b"FAT32   "), ("<H", 11), ("<I", 32)),
            "ext4": ((1080, b"\x53\xef"), None, ("<I", 1028)), "Linux swap": ((4086, b"SWAPSPACE2"), None, ("<I", 1028)),
            "exFAT": ((3, b"EXFAT   "), None, ("<Q", 72)), "XFS": ((0, b"XFSB"), (">H", 102), (">Q", 8)),
            "Btrfs": ((0x10040, b"_BHRfS_M"), ("<I", 0x10090), ("<Q", 0x100D1)), "HFS+": ((1024, b"H+"), (">I", 1064), (">I", 1068)),
            "APFS container": ((32, b"NXSB"), ("<I", 36), ("<Q", 40)),
            "LVM2 physical volume": ((512, b"LABELONE"), None, ("<Q", 576)),
            "BitLocker encrypted volume": ((3, b"-FVE-FS-"), ("<H", 11), None)}[name]
        put(block, *text)
        if unit_field:
            struct.pack_into(unit_field[0], block, unit_field[1], unit)
        if count_field:
            value = {"Btrfs": unit * count, "LVM2 physical volume": unit * count, "Linux swap": count - 1}.get(name, count)
            struct.pack_into(count_field[0], block, count_field[1], value)
        if name == "ext4":
            struct.pack_into("<II", block, 1048, (unit // 1024).bit_length() - 1, 0)
            struct.pack_into("<I", block, 1024 + 96, 0x40)
        elif name == "exFAT":
            block[108] = unit.bit_length() - 1
        elif name == "XFS":
            struct.pack_into(">I", block, 4, unit)
        elif name == "LVM2 physical volume":
            put(block, 536, b"LVM2 001")
        return block

    def test_leftover_filesystem_does_not_change_the_sector_size(self):
        # 512-byte sectors, nothing recognized in partition 1, and an old signature at 8 times its offset.
        one, chained = ((0x00, 0x83, 64, 64),), ((0x00, 0x83, 64, 64), (0x00, 0x05, 700, 64))
        fitting = self.sized("ext4", 4096, 64)
        for name, entries, stale in (
            ("it would lose a logical partition", chained, fitting),
            ("it would put a partition behind the end", ((0x00, 0x83, 64, 4096),), self.sized("ext4", 4096, 4096)),
            ("block size of a 512-byte disk", one, self.sized("ext4", 1024, 256)),
            ("sector size of a 512-byte disk", one, self.sized("NTFS", 512, 511)),
            ("larger than the partition", one, self.sized("ext4", 4096, 65)),
            ("much smaller than the partition", one, self.sized("Btrfs", 4096, 32)),
            ("only a planted name", one, b"\0\0\0EXFAT   "),
            ("no size to compare", one, b"LUKS\xba\xbe\0\2"),
        ):
            with self.subTest(name=name):
                image = blank()
                table(image, *entries)
                if entries is chained:
                    table(image, (0x00, 0x83, 8, 32), offset=700 * SECTOR)
                put(image, 64 * 4096, stale)
                result = self.analyze(image)
                self.assertEqual(result["sector_bytes"], 512)
                self.assertEqual([(p["slot"], p["start_offset"], p["beyond_image_end"]) for p in result["partitions"]],
                                 [(1, 64 * 512, False), (2, 700 * 512, False), ("logical 1", 708 * 512, False)][:3 if entries is chained else 1])
                self.assertEqual(self.found(result)["partition 1"], "not recognized")
                self.assertIn("at offset 262144 would fit 4096-byte sectors; not confirmed", result["mbr"]["problems"][0])
                self.assertIn(result["mbr"]["problems"][0], self.report(result))

    def test_leftover_gpt_with_4096_byte_sectors_does_not_change_the_mbr(self):
        # A disk from an enclosure that emulates 4096-byte sectors, partitioned again with 512-byte sectors.
        ext, other = self.sized("ext4", 1024, 256), self.sized("ext4", 4096, 64)
        for name, blocks in (("LUKS", {2048: b"LUKS\xba\xbe\0\2"}), ("small ext4", {2048: ext}), ("unknown content", {2048: b"\x5a" * 512}),
                             ("a filesystem at 8 times the offset too", {128: ext, 1024: other})):
            with self.subTest(name=name):
                image, old = blank(), blank()
                gpt(old, ((256, 511),))
                put(image, 4096, old[SECTOR:2 * SECTOR])
                put(image, 2 * 4096, old[2 * SECTOR:34 * SECTOR])
                start = min(blocks)
                table(image, (0x00, 0x83, start, 8192 - start))
                for sector, block in blocks.items():
                    put(image, sector * SECTOR, block)
                result = self.analyze(image)
                self.assertEqual(result["gpt"]["sector_bytes"], 4096)
                self.assertEqual((result["partition_scheme"], result["sector_bytes"]), ("MBR", 512))
                self.assertEqual([(p["start_offset"], p["size_bytes"], p["beyond_image_end"]) for p in result["partitions"]],
                                 [(start * SECTOR, (8192 - start) * SECTOR, False)])
                self.assertEqual(self.found(result)["partition 1"], {"LUKS": "LUKS encrypted container", "unknown content": "not recognized"}
                                 .get(name, "ext4"))

    def test_filesystem_headers_confirm_4096_byte_sectors(self):
        for name in ("NTFS", "FAT32", "exFAT", "ext4", "XFS", "Btrfs", "HFS+", "APFS container", "Linux swap", "LVM2 physical volume",
                     "BitLocker encrypted volume"):
            with self.subTest(name=name):
                image = blank()
                table(image, (0x00, 0x83, 64, 128))
                put(image, 64 * 4096, self.sized(name, 4096, 127))
                result = self.analyze(image)
                self.assertEqual((result["sector_bytes"], self.found(result)), (4096, {"partition 1": name}))

    def test_leftover_filesystem_does_not_confirm_an_uncertain_mbr(self):
        image = blank()
        fat32(image, 0)
        table(image, (0x00, 0x07, 64, 64))
        put(image, 64 * 4096, self.sized("NTFS", 512, 511))
        result = self.analyze(image)
        self.assertEqual((result["partition_scheme"], result["mbr"]["active"]), ("none detected", False))
        self.assertIn("Not confirmed", " ".join(result["mbr"]["problems"]))

    def test_mbr_states_the_assumed_sector_size(self):
        image = blank()
        table(image, (0x00, 0x83, 2048, 2048))
        result = self.analyze(image)
        self.assertIn("assume 512-byte sectors", " ".join(result["limitations"]))
        self.assertEqual((result["sector_bytes"], result["partitions"][0]["start_offset"]), (512, 2048 * 512))
        self.assertEqual(result["mbr"]["problems"], [])


class MemoryScanTests(TemporaryImage):
    def scan(self, data: bytes) -> dict:
        return lab.analyze_memory_image(self.write(data))

    def test_report_states_how_many_key_markers_were_found(self):
        result = self.scan(b"-----BEGIN RSA PRIVATE KEY-----\n" * 60)
        self.assertEqual((result["private_key_markers"]["count"], len(result["private_key_markers"]["offsets"])), (60, 50))
        report = lab.case_report("Case", "Examiner", [{"id": 1, "module": "memory", "result": result}], [], {"valid": True})
        self.assertIn("Private key markers: 60 found, the first 50 offsets recorded", report)

    def values(self, result: dict, name: str) -> list[str]:
        return [item["value"] for item in result["indicators"][name]["items"]]

    def summary(self, result: dict) -> dict:
        """Everything that must not depend on where the scan buffers begin."""
        found = {name: {(i["value"], i["count"], i["first_offset"]) for i in group["items"]}
                 for name, group in result["indicators"].items()}
        found["signals"] = {(s["signal"], s["count"], s["first_offset"]) for s in result["review_signals"]}
        found["keys"] = result["private_key_markers"]["offsets"]
        return found

    # Every ASCII character that can separate two parts of a password, and some that are not ASCII.
    SEPARATORS = tuple(chr(code) for code in range(0x20, 0x7F) if not chr(code).isalnum()) + (
        "\t", "ö", "€", "漢", "\U0001f600", '\\"', "''", "//", "/@", "@/", "?@", "#@", ":@", "@@", "@x.")

    def test_no_part_of_a_url_password_is_stored(self):
        cases = {}
        for separator in self.SEPARATORS:
            for start in ("pw{}a", "77pw{}a"):
                for scheme in ("https://", "https:\\/\\/", "postgres://", "https://web.example/2020/https://"):
                    for user in ("admin", "john.doe", "CORP\\john", "bob@mail.example"):
                        case = f"{len(cases):05d}"
                        cases[case] = f"{scheme}{user}:{start.format(case)}{separator}pw{case}b@corp.example/x"
        for wrap in ("\0{}\0", 'x="{}",', "\n({})\n"):
            for encoding in ("utf-8", "utf-16-le"):
                with self.subTest(wrap=wrap, encoding=encoding), mock.patch.object(lab, "MAX_INDICATORS_PER_TYPE", 10**6):
                    result = self.scan("\n".join(wrap.format(url) for url in cases.values()).encode(encoding))
                    leaks = {case: cases[case] for case in re.findall(r"pw(\d{5})[ab]", json.dumps(result))}
                    self.assertEqual(leaks, {})

    def test_numeric_password_start_is_not_shown_as_a_port(self):
        for separator in "/?#^!$&*=@,;|\\~%+ \t\"'":
            for encoding in ("utf-8", "utf-16-le"):
                with self.subTest(separator=separator, encoding=encoding):
                    result = self.scan(f"\0https://admin:7391{separator}5pwd@corp.example/x\0".encode(encoding))
                    stored = json.dumps(result["indicators"])
                    self.assertNotIn("7391", stored)
                    self.assertNotIn("5pwd", stored)

    def test_redacted_urls_keep_the_host_when_it_is_known(self):
        for url, expected in (
            ("https://admin:Hunter2@corp.example:8443/x?q=1#f", "https://[credentials redacted]@corp.example:8443/x?[query redacted]"),
            ("https://admin:Hunter2$ecret@corp.example/x", "https://[credentials redacted]@corp.example/x"),
            ("https://admin:Hunter2^xyz@corp.example/x", "https://[credentials redacted]@corp.example/x"),
            ("https://admin:Hunter2/xyz@corp.example/x", "https://[possible credentials redacted]@corp.example"),
            ("https://admin:Hunter2", "https://[possible credentials redacted]"),
            ("https://web.example/2020/https://admin:Hunter2^x@corp.example/y",
             "https://web.example/2020/https://[credentials redacted]@corp.example/y"),
            ("https://web.example/https%3A%2F%2Fadmin%3AHunter2%40corp.example/y",
             "https://web.example/https[possible credentials redacted]corp.example/y"),
            ("http://c2.example:8080/login/bob@victim.example", "http://c2.example:[port, path or credentials redacted]"),
            ("https://user:token@nexus.example/npm/@babel/core", "https://[credentials redacted]@nexus.example/npm/@babel/core"),
        ):
            with self.subTest(url=url):
                self.assertEqual(self.values(self.scan(f"\0{url}\0".encode()), "urls"), [expected])

    def test_ordinary_urls_are_not_redacted(self):
        for url in ("http://dc01:8080/x", "http://127.0.0.1:8080.", "http://example.com:8080)", "http://[2001:db8::1]:80/x",
                    "https://registry.example/@babel/core", "https://maps.example/@59.3,18.0,12z/data=!3m1:4", "http://%s:%d/x",
                    "https://web.example/web/2020/http://inner.example/page", "https://example.com/wiki/Talk:Page"):
            for encoding in ("ascii", "utf-16-le"):
                with self.subTest(url=url, encoding=encoding):
                    self.assertEqual(self.values(self.scan(f"\0{url}\0".encode(encoding)), "urls"), [url])

    def test_addresses_next_to_a_url_are_still_found(self):
        for text in ('{"url":"https://example.com:8443/a","email":"bob@example.org"}',
                     '{\\"url\\":\\"https://example.com/a\\",\\"email\\":\\"bob@example.org\\"}',
                     "'https://example.com/a','bob@example.org'", '<a href="https://example.com:80/x">bob@example.org</a>',
                     "https://example.com:8080 bob@example.org", "https://admin:pw@example.com bob@example.org",
                     "http://dc01:8081/repo as bob@example.org", "https://admin:pw\nbob@example.org"):
            for encoding in ("ascii", "utf-16-le"):
                with self.subTest(text=text, encoding=encoding):
                    self.assertEqual(self.values(self.scan(text.encode(encoding)), "emails"), ["bob@example.org"])
        self.assertEqual(self.values(self.scan(b"https://example.com/?email=bob@example.org&x=1"), "emails"), [])

    def test_utf16_text_is_searched_like_ascii(self):
        text = "powershell.exe -NoP -enc SQBFAFgA mimikatz Invoke-Expression from 8.8.4.4 by Bob@corp.example https://c2.example/a"
        for padding in (0, 1):                                        # UTF-16 text can start at an odd offset.
            with self.subTest(padding=padding):
                prefix = b"\xff" * (100 + padding)
                result = self.scan(prefix + text.encode("utf-16-le") + b"\xff\xff")
                offset = {word: len(prefix) + 2 * text.index(word) for word in
                          ("powershell", "mimikatz", "Invoke", "8.8.4.4", "Bob", "https")}
                self.assertEqual(self.summary(result), {
                    "signals": {("powershell_encoded_command", 1, offset["powershell"]), ("mimikatz", 1, offset["mimikatz"]),
                                ("invoke_expression", 1, offset["Invoke"])},
                    "ipv4": {("8.8.4.4", 1, offset["8.8.4.4"])}, "emails": {("bob@corp.example", 1, offset["Bob"])},
                    "urls": {("https://c2.example/a", 1, offset["https"])}, "keys": []})
                self.assertEqual({tuple(signal["encodings"]) for signal in result["review_signals"]}, {("utf-16le",)})
                self.assertEqual(result["indicators"]["ipv4"]["items"][0]["encoding"], "utf-16le")

    def test_both_encodings_count_once_and_keep_the_lowest_offset(self):
        wide = "mimikatz 8.8.4.4 ".encode("utf-16-le")
        result = self.scan(wide + b"\0\0mimikatz 8.8.4.4 ")
        self.assertEqual(result["review_signals"], [
            {"signal": "mimikatz", "count": 2, "first_offset": 0, "encodings": ["ascii", "utf-16le"]}])
        address = result["indicators"]["ipv4"]["items"][0]
        self.assertEqual((address["count"], address["first_offset"], address["encoding"]), (2, 18, "utf-16le"))

    def test_results_do_not_depend_on_buffer_boundaries(self):
        ascii_units = [b"https://web.example/web/2020/http://inner.example/page", b"https://admin:Hunter2$x^y@corp.example/z",
                       b"10.20.30.40.", b"bob@mail.example", b"mimikatz", b"powershell -nop -enc AAA ", b"nc 1.2.3.4 -e sh",
                       b"-----BEGIN RSA PRIVATE KEY-----", b"1.2.3.4.5"]
        units = ascii_units + [unit.decode().encode("utf-16-le") for unit in ascii_units]
        data = b"".join(unit + b"\0" * (1 + index % 4) + b"\n" * (index % 3)
                        for index, unit in enumerate(units[(7 * step) % len(units)] for step in range(400)))
        whole = self.summary(self.scan(data))
        self.assertNotIn("Hunter2", str(whole))
        self.assertEqual(len(whole["signals"]), 3)
        for chunk in (311, 1024, 1777):
            with self.subTest(chunk=chunk), mock.patch.object(lab, "CHUNK_BYTES", chunk):
                self.assertEqual(self.summary(self.scan(data)), whole)

    def test_nested_url_is_counted_once_across_a_buffer_boundary(self):
        url = b"https://web.archive.org/web/2020/http://inner.example/page"
        with mock.patch.object(lab, "CHUNK_BYTES", 16 * 1024):
            boundary = 4 * 16 * 1024 - lab.SCAN_OVERLAP
            for distance in (0, 1, 20, 34, 57):
                with self.subTest(distance=distance):
                    data = bytearray(boundary + 80 * 1024)
                    put(data, boundary - distance, url)
                    items = self.scan(data)["indicators"]["urls"]["items"]
                    self.assertEqual([(item["value"], item["count"]) for item in items], [(url.decode(), 1)])

    def test_text_directly_in_front_of_utf16_text_is_not_joined_to_it(self):
        texts = {"10.20.30.40": ("ipv4", "10.20.30.40"), "192.168.4.20": ("ipv4", "192.168.4.20"),
                 "bob@corp.example": ("emails", "bob@corp.example"), "mimikatz.exe": ("signals", "mimikatz")}
        # The last character of an ASCII string and its NUL look like one more UTF-16 character. In Chinese and
        # Japanese text, the bytes in front of the same place can be printable too.
        strings = [text.encode() + b"\0" for text in (
            "port1", "tcp/22", "node7", "eth1", "USERNAME", "Mailbox", "setup", "tool", "arg", "cmd", "MessageBoxW", "Copy file 2")]
        wide = [text.encode("utf-16-le") for text in (
            "服务器地址", "工具", "邮箱", "清单", "伺服器位址", "帳戶", "全", "请使用", "アドレスは", "ください", "設定値", "「", "：", "™", "IP地址")]
        for before in strings + wide:
            for text, (name, value) in texts.items():
                for start in (b"\0\0", b"\xff\0"):
                    with self.subTest(before=before, text=text, start=start):
                        data = start + before + text.encode("utf-16-le") + b"\0\0"
                        offset = len(start + before)
                        found = self.summary(self.scan(data))
                        self.assertEqual(found.pop(name), {(value, 1, offset)})
                        self.assertFalse(any(found.values()))
        data = b"".join(b"\0" * (step % 3) + before + text.encode("utf-16-le") + b"\0\0"
                        for step, before in enumerate(strings + wide) for text in texts)
        whole = self.summary(self.scan(data))
        with mock.patch.object(lab, "CHUNK_BYTES", 311):
            self.assertEqual(self.summary(self.scan(data)), whole)
        self.assertIn("directly in front of UTF-16LE text", " ".join(self.scan(data)["limitations"]))

    def test_a_few_printable_bytes_of_binary_data_are_no_ascii_string(self):
        for before in (b"\x03\x02Ob", b"\x07\x01Us3", b"\xff\xfe7z", b"\x80\x90q8Z"):
            for text, name in (("192.168.4.20", "ipv4"), ("8.8.8.8", "ipv4"), ("bob@corp.example", "emails")):
                with self.subTest(before=before, text=text):
                    found = self.summary(self.scan(b"\0\0" + before + text.encode("utf-16-le") + b"\0\0"))
                    self.assertEqual({value for value, _, _ in found[name]}, {text})
        self.assertIn("binary data", " ".join(self.scan(b"x")["limitations"]))

    def test_keyword_after_an_unclear_character_is_reported(self):
        # Two letters are too few to tell an ASCII string from an ideograph, so both readings count.
        result = self.scan(b"\0\0v1\0" + "powershell -enc AAAA".encode("utf-16-le") + b"\0\0")
        self.assertEqual([signal["signal"] for signal in result["review_signals"]], ["powershell_encoded_command"])
        result = self.scan("xmimikatz, 1mimikatz".encode("utf-16-le"))
        self.assertEqual(result["review_signals"], [])

    def test_user_name_in_front_of_a_password_still_hides_it(self):
        for user in ("浏", "數", "用户", "admin"):          # The first two look like ASCII letters.
            with self.subTest(user=user):
                result = self.scan(f"\0{user}:Hunter2@corp.example\0".encode("utf-16-le"))
                self.assertNotIn("hunter2", json.dumps(result["indicators"]).lower())

    def test_ipv4_address_in_front_of_an_at_sign(self):
        for encoding in ("ascii", "utf-16-le"):
            for text in ("cifs/10.0.0.5@CORP.EXAMPLE", "forward-addr: 10.0.0.5@853#one.one.one.one", "10.0.0.5@tcp:/lustre",
                         '{"forward":"10.0.0.5@853"}', "http://web.example/a 10.0.0.5@tcp", "http://u:p@web.example/\n10.0.0.5@tcp"):
                with self.subTest(text=text, encoding=encoding):
                    self.assertEqual(self.values(self.scan(f"\0{text}\0".encode(encoding)), "ipv4"), ["10.0.0.5"])
            for text in ("http://10.0.0.5@evil.example/x", "https://admin:10.0.0.5@corp.example/", "https://admin:a/b 10.0.0.5@corp.example/",
                         "https://john.doe:77 10.0.0.5@corp.example/", "https://john.doe:77 a b 10.0.0.5@corp.example/", "admin:x10.0.0.5@db01",
                         "https:\\/\\/john.doe:77 10.0.0.5@corp.example/", "https://admin:77://x 10.0.0.5@corp.example/",
                         'https://to"ken10.0.0.5@corp.example/'):
                with self.subTest(text=text, encoding=encoding):
                    self.assertEqual(self.values(self.scan(f"\0{text}\0".encode(encoding)), "ipv4"), [])

    def test_address_after_a_url_that_ends_in_a_port(self):
        # "proxy:3128 bob@" can be a user name and a password with a blank, so nothing of it is shown.
        for separator in (" ", "\t", ", "):
            with self.subTest(separator=separator):
                result = self.scan(f"\0http://proxy:3128{separator}bob@corp.example\0".encode())
                self.assertEqual(self.values(result, "urls"), ["http://[possible credentials redacted]"])
                self.assertEqual(self.values(result, "emails"), [])
                self.assertIn("directly after http://name:port is not always listed as e-mail", " ".join(result["limitations"]))

    def test_hostile_text_is_scanned_in_linear_time(self):
        # With backtracking patterns, each of these takes between one and several seconds.
        cases = {"separators in a URL": (b"http://u@" + b"-." * 505 + b"^b\0\0") * 300, "blanks after nc": b"nc" + b" " * (3 << 19)}
        for name, data in cases.items():
            with self.subTest(name=name):
                path = self.write(data)
                started = time.process_time()
                lab.analyze_memory_image(path)
                self.assertLess(time.process_time() - started, 0.75)

    def test_cancel_works_inside_a_scan_buffer(self):
        for name, unit in (("_redact_url", b"http://u:p@h.example/ "), ("_belongs_to_url", b"bob@h.example "), ("_ipv4", b"1.1.1.1 ")):
            with self.subTest(name=name):
                path, cancel, handled = self.write(unit * 4000), threading.Event(), []
                original = getattr(lab, name)

                def handle(*args):
                    handled.append(args)
                    cancel.set()
                    return original(*args)

                with mock.patch.object(lab, name, handle), self.assertRaisesRegex(RuntimeError, "cancelled"):
                    lab.analyze_memory_image(path, cancel)
                self.assertLess(len(handled), 1000)

    def test_ipv4_scopes(self):
        scopes = {"100.64.1.2": "shared (CGNAT)", "100.127.255.254": "shared (CGNAT)", "100.128.0.1": "public",
                  "240.0.0.1": "reserved", "255.255.255.255": "reserved", "192.0.2.1": "documentation",
                  "203.0.113.9": "documentation", "169.254.1.1": "link-local", "224.0.0.5": "multicast", "127.0.0.1": "loopback",
                  "10.1.2.3": "private", "8.8.8.8": "public"}
        result = self.scan(" ".join(scopes).encode())
        self.assertEqual({item["value"]: item["scope"] for item in result["indicators"]["ipv4"]["items"]}, scopes)

    def test_ipv4_address_at_the_end_of_a_sentence(self):
        result = self.scan(b"Connection from 203.0.114.5. Next 8.8.8.8, done. ip 9.9.9.9.\n version 1.2.3.4.5 and 1.2.3.45.6, "
                           b"4.3.2.1.in-addr.arpa")
        self.assertEqual(set(self.values(result, "ipv4")), {"203.0.114.5", "8.8.8.8", "9.9.9.9"})


if __name__ == "__main__":
    unittest.main()
