"""Disk image tests: competing partition layouts, damaged tables, labels and container types."""

from pathlib import Path
import struct
import tempfile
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
        self.assertIn("whole image (leftover or hybrid): ext4 (label OLDFS)", report)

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
        self.assertIn("assume 4096-byte sectors", result["limitations"][-1])

    def test_mbr_states_the_assumed_sector_size(self):
        image = blank()
        table(image, (0x00, 0x83, 2048, 2048))
        result = self.analyze(image)
        self.assertIn("assume 512-byte sectors", result["limitations"][-1])
        self.assertEqual((result["sector_bytes"], result["partitions"][0]["start_offset"]), (512, 2048 * 512))
        self.assertEqual(result["mbr"]["problems"], [])


if __name__ == "__main__":
    unittest.main()
