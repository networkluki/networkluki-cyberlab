"""Digital Forensics Intelligence Lab: bounded, read-only evidence analysis.

Every function opens evidence read-only, never executes or mounts it, and
discards a result when the evidence observably changes during analysis.
Results are analyst aids. They do not replace a write blocker, a validated
forensic suite, or an organization's evidence-handling procedure.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import struct
import threading
import uuid
import zipfile
import zlib
from typing import Callable
import xml.etree.ElementTree as ElementTree

from . import __version__
from .development import _DIRECTORY_FDS, _is_link
from .forensics import (CHUNK_BYTES, _access_time_kept, _check_cancel, _open_quietly, _open_regular,
                        _verify_unchanged, detect_type)

MAX_EVIDENCE_BYTES = 1 << 40            # 1 TiB per hashed evidence file
MAX_IMAGE_BYTES = 16 << 40              # Disk images: only headers are read
MAX_MEMORY_SCAN_BYTES = 1 << 30         # Indicator scan stops after 1 GiB
MAX_METADATA_FILE_BYTES = 2 << 30
MAX_GPT_ENTRIES = 256
MAX_GPT_TABLE_BYTES = 16 << 20          # Largest entry array whose CRC32 is verified
MAX_LOGICAL_PARTITIONS = 64
MAX_FILESYSTEM_PROBES = 64
MAX_LIME_RANGES = 4096
MAX_INDICATORS_PER_TYPE = 200
MAX_KEY_OFFSETS = 50
MAX_TIMELINE_ENTRIES = 1000
MAX_TIMELINE_DEPTH = 32
MAX_TEXT_CHARS = 240
MAX_XML_BYTES = 512 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_DIRECTORY_BYTES = 4 * 1024 * 1024  # zipfile loads the whole directory before entries can be counted
MAX_PNG_CHUNKS = 1 << 18                # Covers a 2 GiB PNG written with the usual 8 KiB data chunks
MAX_PNG_READ_BYTES = 8 * 1024 * 1024
MAX_PDF_INFO_BYTES = 64 * 1024
MAX_PDF_TRAILER_BYTES = 8 * 1024
MAX_PDF_REVISIONS = 64                  # Cross-reference tables followed back from the end of the file
MAX_XML_PROPERTIES = 40
MAX_TIMELINE_ROW_BYTES = 1_900_000      # Leaves room for the rest of a result within the 2 MiB storage limit
MAX_REPORT_TIMELINE_ROWS = 500
MAX_REPORT_UNREADABLE_TIMES = 50
MAX_REPORT_INLINE_CHECKS = 5            # Checks of files from elsewhere shown in the register row itself
MAX_REPORT_FILESYSTEMS = 16
MAX_REPORT_DRAFTS = 5
MAX_REPORT_DRAFT_LINES = 80
MAX_BRIEF_TIMELINE_ROWS = 60
MAX_BRIEF_MISMATCHES = 50
MAX_BRIEF_BYTES = 24_000
SCAN_OVERLAP = 4096                     # Longest match plus URL_WINDOW, both as UTF-16
FS_PROBE_BYTES = 0x10000 + 0x1000
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
LAB_MODULES = ("evidence", "disk_image", "memory", "metadata", "timeline")
CUSTODY_ACTIONS = ("acquired", "verified", "analyzed", "transferred", "note")

MBR_TYPES = {
    0x01: "FAT12", 0x04: "FAT16 (<32 MiB)", 0x05: "Extended (CHS)", 0x06: "FAT16",
    0x07: "NTFS / exFAT / HPFS", 0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)",
    0x0F: "Extended (LBA)", 0x17: "Hidden NTFS", 0x27: "Windows recovery (hidden)",
    0x82: "Linux swap / Solaris", 0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM",
    0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xAF: "Apple HFS/HFS+", 0xEE: "GPT protective",
    0xEF: "EFI system", 0xFD: "Linux RAID autodetect",
}
EXTENDED_TYPES = frozenset({0x05, 0x0F, 0x85})
PROTECTIVE_TYPE = 0xEE
GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709": "Linux root (x86-64)",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux /home",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "ca7d7ccb-63ed-4c53-861c-1742536059cc": "Linux LUKS",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
}
# BitLocker To Go keeps a FAT32-looking boot sector and marks the volume with one of these
# identifiers (whole volume or used space only).
BITLOCKER_TO_GO_IDS = tuple(uuid.UUID(value).bytes_le for value in (
    "4967d63b-2e29-4ad8-8399-f6a339e3d001", "92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8"))
VHD_TYPES = {2: "fixed", 3: "dynamic", 4: "differencing"}
CONTAINER_SIGNATURES = (
    (b"EVF\x09\x0d\x0a\xff\x00", "EnCase E01 (EWF)"),
    (b"EVF2\x0d\x0a\x81\x00", "EnCase Ex01 (EWF2)"),
    (b"QFI\xfb", "QEMU qcow/qcow2"),
    (b"KDMV", "VMware VMDK (sparse)"),
    (b"# Disk DescriptorFile", "VMware VMDK descriptor"),
    (b"vhdxfile", "Hyper-V VHDX"),
    (b"<<< Oracle VM VirtualBox Disk Image >>>", "VirtualBox VDI"),
)
# Patterns start with a literal so the regex engine can skip ahead quickly; keyword
# patterns run against a lower-cased copy, and boundary checks are done in Python.
MEMORY_KEYWORDS = {
    "powershell_encoded_command": (re.compile(rb"powershell(?:\.exe)?[^\x00\r\n]{0,64}?\s-(?:e|enc|encodedcommand)\s"),),
    "invoke_expression": (re.compile(rb"invoke-expression"), re.compile(rb"iex\s{0,8}\(")),
    "mimikatz": (re.compile(rb"mimikatz"), re.compile(rb"sekurlsa::")),
    "bash_dev_tcp": (re.compile(rb"/dev/tcp/[0-9a-z.-]{1,253}/\d{1,5}"),),
    "netcat_exec": (re.compile(rb"nc(?:at)?(?:\.exe)?\s++[^\x00\r\n]{0,64}?-e\s"),),
}
# (signal, leading literal, pattern): a plain search for the literal is much faster when it is absent.
_KEYWORD_SEARCHES = tuple((name, re.match(rb"[a-z:/-]+", pattern.pattern).group(), pattern)
                          for name, patterns in MEMORY_KEYWORDS.items() for pattern in patterns)
_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,500}")
# Anchored on the second octet's dot; the first octet is read backwards in Python. A sentence may end
# with an address; ".in-addr" marks a reversed name, which is not an address.
_IPV4_TAIL = re.compile(rb"\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![0-9]|\.[0-9]|\.(?i:in-addr\.))")
# Anchored on "@"; the local part is read backwards. ":" and "/" before it mark URL
# userinfo (user:password@host), which must not be reported as an e-mail address.
_EMAIL_DOMAIN = re.compile(rb"@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![A-Za-z])")
_DIGITS = frozenset(b"0123456789")
_WORD = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_EMAIL_LOCAL = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
_USERINFO_MARKS = frozenset(b":/")
URL_WINDOW = 1024                       # Characters searched around a match for the rest of a URL
SCAN_CONTEXT = 2 * URL_WINDOW + 128     # The same window as UTF-16, plus the scheme
MAX_NESTED_URLS = 4
CANCEL_INTERVAL = 256                   # Matches handled between two looks at the cancel flag
_PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
# UTF-16LE text is found in a copy that maps text bytes to 1, NUL to 0 and the rest to 2.
_TEXT_CLASSES = bytes(0 if value == 0 else 1 if 9 <= value <= 13 or 32 <= value <= 126 else 2 for value in range(256))
_UTF16_SEED = b"\x01\x00" * 6           # Shorter runs are mostly binary data
# Unrolled and possessive: a run can fill the whole buffer and is never matched backwards.
_UTF16_RUN = re.compile(rb"(?:" + rb"\x01\x00" * 16 + rb")*+(?:\x01\x00)*+")
# Printable text directly in front of such a run, with the NUL before it: an ASCII string or more UTF-16 text.
_TEXT_END = re.compile(rb"\x00?[\x20-\x7e]+\Z")
_LOWERCASE_STRING = re.compile(rb"\x00[a-z]{2,}")
# Double-byte character sets and the last lead byte of their symbols, kana and everyday ideographs.
_EVERYDAY_CJK = (("gb2312", 0xD7), ("euc_jp", 0xCF), ("big5", 0xC6))
# A host name and path only: nothing in it can be userinfo, a query or a fragment.
_PLAIN_URL = re.compile(rb"https?://(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?:/[A-Za-z0-9._~/!$&'()*+,;=-]{0,200})?")
# URL text, once a match has been decoded.
_URL_TEXT = re.compile(r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*")
_URL_AUTHORITY = re.compile(r"[^/?#]*")
_URL_HOST_PORT = re.compile(r"(\[[^\]]*\]|[^:]*)(?::(.*))?", re.DOTALL)
_SCHEME_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
_HOST_NAME = re.compile(r"localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.%]+\]"
                        r"|(?:[A-Za-z0-9_-]{1,63}\.){1,10}(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59})\.?", re.IGNORECASE | re.ASCII)
_HOST_WORD = re.compile(r"(?:\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]++)[^A-Za-z0-9]*")
# A port, one with punctuation after it, or the placeholder of a format string.
_PORT = re.compile(r"[0-9]{0,5}|[0-9]{1,5}[^A-Za-z0-9]+(?:https?:)?|%h?[dsu]")
_BLANK = re.compile(r"[\x00-\x20\x7f]")
_LINE_END = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_WORD_BREAK = re.compile(r"[\x00-\x20\x7f\"'`<>]")
# What was opened right before a URL closes it. A quote followed by a letter or digit is part of the text.
_URL_CLOSERS = {'"': re.compile(r'(?<!\\)"(?![A-Za-z0-9])'), "'": re.compile(r"(?<!\\)'(?!['A-Za-z0-9])"),
                "`": re.compile("`(?![A-Za-z0-9])"), "<": re.compile(">"), ">": re.compile("<")}
_ESCAPED_QUOTE = re.compile(r'\\"(?![A-Za-z0-9])')
_SHARED_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_DOCUMENTATION_NETWORKS = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
_CREDENTIALS, _POSSIBLE_CREDENTIALS = "[credentials redacted]", "[possible credentials redacted]"
_PORT_OR_CREDENTIALS = "[port, path or credentials redacted]"


# --------------------------------------------------------------------------- helpers

def _clean(value: object, limit: int = MAX_TEXT_CHARS) -> str:
    """Escape controls and lone surrogates so untrusted text cannot forge report lines.

    The returned text, including the marker that says it was cut, never exceeds the limit.
    """
    text = value if isinstance(value, str) else str(value)
    if len(text) <= limit and text.isprintable():
        return text
    escaped = "".join(
        char if char.isprintable() and not 0xD800 <= ord(char) <= 0xDFFF else f"\\u{ord(char):04x}"
        for char in text[:limit * 2]
    )
    if len(escaped) <= limit and len(text) <= limit * 2:
        return escaped
    marker = " [truncated]"
    return escaped[:max(0, limit - len(marker))] + marker


def _iso(seconds: float | int | None) -> str | None:
    if seconds is None or seconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _iso_ns(nanoseconds: int | None) -> str | None:
    if nanoseconds is None:
        return None
    try:
        moment = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=nanoseconds // 1000)
    except OverflowError:
        return None
    return moment.isoformat()


def _birth_ns(info: os.stat_result) -> int | None:
    """Birth time where the OS reports one: exact on Windows, float seconds on macOS and the BSDs."""
    exact = getattr(info, "st_birthtime_ns", None)
    if exact is not None:
        return exact or None
    seconds = getattr(info, "st_birthtime", None)
    return round(seconds * 1_000_000) * 1000 if seconds is not None and seconds > 0 else None


def _identity(source: Path, info: os.stat_result) -> dict:
    """Describe an evidence file; ``info`` is read before its content, so its access time is the original one."""
    return {"source_path": _clean(str(source), 1024), "name": _clean(source.name, 255),
            "size_bytes": info.st_size, "modified_utc": _iso_ns(info.st_mtime_ns),
            "accessed_utc": _iso_ns(info.st_atime_ns)}


def _read_at(stream, offset: int, size: int, total: int) -> bytes:
    if offset < 0 or size <= 0 or offset >= total:
        return b""
    stream.seek(offset)
    return stream.read(min(size, total - offset))


def _hash_stream(stream, size: int, cancel: threading.Event | None) -> tuple[str, bytes]:
    digest = hashlib.sha256()
    count = 0
    prefix = b""
    while True:
        _check_cancel(cancel)
        chunk = stream.read(CHUNK_BYTES)
        if not chunk:
            break
        count += len(chunk)
        if count > size:
            raise RuntimeError("Evidence grew during hashing; result discarded.")
        if not prefix:
            prefix = chunk[:4096]
        digest.update(chunk)
    if count != size:
        raise RuntimeError("Evidence size changed during hashing; result discarded.")
    return digest.hexdigest(), prefix


def normalize_sha256(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Enter the expected SHA-256 value as 64 hexadecimal characters.")
    candidate = value.strip().lower()
    if SHA256_PATTERN.fullmatch(candidate) is None:
        raise ValueError("Enter the expected SHA-256 value as 64 hexadecimal characters.")
    return candidate


# --------------------------------------------------------------------------- evidence

_ACCESS_TIME_LIMITATION = (
    "Reading may have updated the file's last-access time, because this system or the file's owner does not allow "
    "reading without that. accessed_utc is the value from before this run.")


def acquire_evidence(path: str, cancel: threading.Event | None = None) -> dict:
    """Record a SHA-256 baseline of an evidence file without modifying it."""
    _check_cancel(cancel)
    with _open_regular(path, MAX_EVIDENCE_BYTES) as (source, stream, before):
        sha256, prefix = _hash_stream(stream, before.st_size, cancel)
        _check_cancel(cancel)
        _verify_unchanged(source, stream, before)
        access_time_kept = _access_time_kept(stream, before)
    result = _identity(source, before)
    result.update({
        "operation": "acquisition", "sha256": sha256, "bytes_hashed": before.st_size,
        "access_time_preserved": access_time_kept,
        "detected_type": detect_type(prefix), "acquired_at": datetime.now(timezone.utc).isoformat(),
        "limitations": ["The baseline describes this file as read now; it does not prove how the file was "
                        "collected or that it matches the original source medium.",
                        "Use a hardware or software write blocker when imaging original media."],
    })
    if not access_time_kept:
        result["limitations"].append(_ACCESS_TIME_LIMITATION)
    return result


def verify_evidence(path: str, expected_sha256: str, cancel: threading.Event | None = None) -> dict:
    """Recompute SHA-256 and compare it with a recorded baseline in constant time."""
    expected = normalize_sha256(expected_sha256)
    _check_cancel(cancel)
    with _open_regular(path, MAX_EVIDENCE_BYTES) as (source, stream, before):
        actual, prefix = _hash_stream(stream, before.st_size, cancel)
        _check_cancel(cancel)
        _verify_unchanged(source, stream, before)
        access_time_kept = _access_time_kept(stream, before)
    matched = hmac.compare_digest(actual, expected)
    result = _identity(source, before)
    result.update({
        "operation": "verification", "sha256": actual, "expected_sha256": expected,
        "outcome": "match" if matched else "mismatch", "bytes_hashed": before.st_size,
        "access_time_preserved": access_time_kept,
        "detected_type": detect_type(prefix), "verified_at": datetime.now(timezone.utc).isoformat(),
        "interpretation": ("The file content is bit-identical to the recorded baseline." if matched else
                           "MISMATCH: the content differs from the recorded baseline. Preserve both and investigate "
                           "before relying on this evidence."),
    })
    if not access_time_kept:
        result["limitations"] = [_ACCESS_TIME_LIMITATION]
    return result


# --------------------------------------------------------------------------- disk images

def _label(raw: bytes, encoding: str = "ascii") -> str:
    """Decode an on-disk string; bytes outside the encoding stay visible as \\xNN escapes."""
    return _clean(raw.split(b"\x00", 1)[0].decode(encoding, "backslashreplace").strip(), 256)


def _ext_state(state: int, incompat: int) -> str:
    """Describe s_state; a journaled volume in use keeps the valid bit and sets RECOVER instead."""
    if incompat & 0x4:
        text = "not cleanly unmounted (journal recovery needed)"
    elif not state & 0x1:
        text = "not cleanly unmounted"
    elif state & 0x2:
        return "errors recorded (unmounted normally)"
    else:
        return "clean"
    return text + ("; errors recorded" if state & 0x2 else "")


def _probe_filesystem(block: bytes) -> dict | None:
    """Identify a filesystem from boot sector/superblock signatures."""
    def u16(offset, order="<"):
        return struct.unpack_from(order + "H", block, offset)[0] if len(block) >= offset + 2 else None

    def u32(offset, order="<"):
        return struct.unpack_from(order + "I", block, offset)[0] if len(block) >= offset + 4 else None

    if block[3:11] == b"NTFS    " and len(block) >= 80:
        bytes_per_sector, per_cluster = u16(11), block[13]
        return {"filesystem": "NTFS", "bytes_per_sector": bytes_per_sector,
                "cluster_bytes": bytes_per_sector * per_cluster if per_cluster < 0x80 else bytes_per_sector << (256 - per_cluster),
                "total_sectors": struct.unpack_from("<Q", block, 40)[0],
                "mft_cluster": struct.unpack_from("<Q", block, 48)[0],
                "volume_serial": f"{struct.unpack_from('<Q', block, 72)[0]:016X}"}
    if block[3:11] == b"-FVE-FS-" or block[424:440] in BITLOCKER_TO_GO_IDS:
        return {"filesystem": "BitLocker encrypted volume", "note": "Content is encrypted; analysis requires lawful key recovery."}
    if block[3:11] == b"EXFAT   ":
        return {"filesystem": "exFAT", "volume_serial": f"{u32(100):08X}" if u32(100) is not None else None}
    if block[82:90] == b"FAT32   ":
        return {"filesystem": "FAT32", "oem_name": _label(block[3:11]), "volume_label": _label(block[71:82]),
                "volume_serial": f"{u32(67):08X}"}
    if block[54:62] in (b"FAT12   ", b"FAT16   ", b"FAT     "):
        return {"filesystem": _label(block[54:62]) or "FAT", "oem_name": _label(block[3:11]),
                "volume_label": _label(block[43:54]), "volume_serial": f"{u32(39):08X}"}
    if block[0:6] == b"LUKS\xba\xbe":
        return {"filesystem": "LUKS encrypted container", "version": u16(6, ">"),
                "note": "Content is encrypted; analysis requires lawful key recovery."}
    if block[0:4] == b"XFSB" and len(block) >= 120:
        return {"filesystem": "XFS", "block_bytes": u32(4, ">"), "uuid": str(uuid.UUID(bytes=bytes(block[32:48]))),
                "volume_label": _label(block[108:120], "utf-8")}
    if len(block) >= 1024 + 264 and u16(1024 + 56) == 0xEF53:
        sb = block[1024:2048]
        compat, incompat = struct.unpack_from("<I", sb, 92)[0], struct.unpack_from("<I", sb, 96)[0]
        variant = "ext4" if incompat & (0x40 | 0x80 | 0x200) else "ext3" if compat & 0x4 else "ext2"
        log_block = struct.unpack_from("<I", sb, 24)[0]
        return {"filesystem": variant, "block_bytes": 1024 << log_block if log_block <= 16 else None,
                "inodes": struct.unpack_from("<I", sb, 0)[0], "blocks": struct.unpack_from("<I", sb, 4)[0],
                "uuid": str(uuid.UUID(bytes=bytes(sb[104:120]))), "volume_label": _label(sb[120:136], "utf-8"),
                "last_mounted_path": _label(sb[136:200], "utf-8"),
                "last_mount_utc": _iso(struct.unpack_from("<I", sb, 44)[0]),
                "last_write_utc": _iso(struct.unpack_from("<I", sb, 48)[0]),
                "last_check_utc": _iso(struct.unpack_from("<I", sb, 64)[0]),
                "created_utc": _iso(struct.unpack_from("<I", sb, 264)[0]) if len(sb) >= 268 else None,
                "mount_count": struct.unpack_from("<H", sb, 52)[0],
                "state": _ext_state(struct.unpack_from("<H", sb, 58)[0], incompat)}
    if block[1024:1026] in (b"H+", b"HX"):
        return {"filesystem": "HFS+" if block[1024:1026] == b"H+" else "HFSX"}
    if block[32:36] == b"NXSB":
        return {"filesystem": "APFS container"}
    if len(block) > 0x8006 and block[0x8001:0x8006] == b"CD001":
        return {"filesystem": "ISO 9660", "volume_label": _label(block[0x8028:0x8048])}
    if len(block) >= 0x10048 and block[0x10040:0x10048] == b"_BHRfS_M":
        return {"filesystem": "Btrfs", "uuid": str(uuid.UUID(bytes=bytes(block[0x10020:0x10030]))),
                "volume_label": _label(block[0x1012B:0x1022B], "utf-8")}
    if block[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE"):
        return {"filesystem": "Linux swap"}
    if block[512:520] == b"LABELONE" and block[536:544] == b"LVM2 001":
        return {"filesystem": "LVM2 physical volume"}
    return None


def _filesystem_extent(block: bytes, filesystem: str) -> tuple[int, int | None]:
    """Smallest unit (sector or block; 0 if unknown) and total size (None if unknown) in bytes that a header records."""
    def number(layout: str, offset: int) -> int:
        return struct.unpack_from(layout, block, offset)[0] if len(block) >= offset + struct.calcsize(layout) else 0

    if filesystem == "Btrfs":
        return number("<I", 0x10090), number("<Q", 0x100D1)
    if filesystem == "XFS":
        return number(">H", 102), number(">I", 4) * number(">Q", 8)
    if filesystem == "LVM2 physical volume":
        return number("<Q", 576), number("<Q", 576)             # Records no unit; the size is a whole number of sectors.
    if filesystem.startswith("BitLocker"):
        return number("<H", 11), None                           # The size is stored in the encrypted part.
    if filesystem == "NTFS":
        unit, count = number("<H", 11), number("<Q", 40)
    elif filesystem.startswith("FAT"):
        unit, count = number("<H", 11), number("<H", 19) or number("<I", 32)
    elif filesystem == "exFAT":
        unit, count = 1 << min(number("<B", 108), 16), number("<Q", 72)
    elif filesystem.startswith("ext"):
        unit, count = 1024 << min(number("<I", 1048), 16), number("<I", 1028)
    elif filesystem.startswith("HFS"):
        unit, count = number(">I", 1064), number(">I", 1068)
    elif filesystem == "APFS container":
        unit, count = number("<I", 36), number("<Q", 40)
    elif filesystem == "ISO 9660":
        unit, count = 2048, number("<I", 0x8050)
    elif filesystem == "Linux swap":
        unit, count = 4096, number("<I", 1028) + 1
    else:
        return 0, None
    return unit, unit * count


def _parse_gpt(stream, total: int, sector: int, cancel) -> dict | None:
    header = _read_at(stream, sector, sector, total)
    if len(header) < 92 or header[:8] != b"EFI PART":
        return None
    header_size = struct.unpack_from("<I", header, 12)[0]
    problems = []
    if not 92 <= header_size <= sector:
        return {"sector_bytes": sector, "valid": False, "problems": ["GPT header size is out of range."], "partitions": []}
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    computed = zlib.crc32(header[:16] + b"\x00\x00\x00\x00" + header[20:header_size]) & 0xFFFFFFFF
    if computed != stored_crc:
        problems.append("GPT header CRC32 does not match.")
    entries_lba, count, entry_size = struct.unpack_from("<QII", header, 72)
    entries_crc = struct.unpack_from("<I", header, 88)[0]
    if entry_size < 128 or entry_size > 4096 or entry_size % 8:
        return {"sector_bytes": sector, "valid": False, "problems": problems + ["GPT entry size is invalid."], "partitions": []}
    truncated = count > MAX_GPT_ENTRIES
    table_offset, table_bytes = entries_lba * sector, count * entry_size
    table = _read_at(stream, table_offset, min(count, MAX_GPT_ENTRIES) * entry_size, total)
    if table_bytes > MAX_GPT_TABLE_BYTES:
        problems.append(f"GPT partition entry array is larger than {MAX_GPT_TABLE_BYTES >> 20} MiB; its CRC32 was not verified.")
    elif table_offset + table_bytes > total:
        problems.append("GPT partition entry array is cut off by the end of the image; its CRC32 was not verified.")
    else:
        crc = 0
        for start in range(table_offset, table_offset + table_bytes, CHUNK_BYTES):
            _check_cancel(cancel)
            crc = zlib.crc32(_read_at(stream, start, min(CHUNK_BYTES, table_offset + table_bytes - start), total), crc)
        if crc != entries_crc:
            problems.append("GPT partition entry array CRC32 does not match.")
    partitions = []
    for index in range(len(table) // entry_size):
        _check_cancel(cancel)
        entry = table[index * entry_size:(index + 1) * entry_size]
        if entry[:16] == b"\x00" * 16:
            continue
        type_guid = str(uuid.UUID(bytes_le=bytes(entry[:16])))
        first, last, attributes = struct.unpack_from("<QQQ", entry, 32)
        name = entry[56:128].decode("utf-16-le", "replace").split("\x00", 1)[0]
        partitions.append({"index": index + 1, "type_guid": type_guid, "type": GPT_TYPES.get(type_guid, "Unknown"),
                           "unique_guid": str(uuid.UUID(bytes_le=bytes(entry[16:32]))), "name": _clean(name, 72),
                           "first_lba": first, "last_lba": last, "start_offset": first * sector,
                           "size_bytes": max(0, last - first + 1) * sector, "attributes": f"0x{attributes:016x}",
                           "beyond_image_end": (last + 1) * sector > total})
    disk_guid = str(uuid.UUID(bytes_le=bytes(header[56:72])))
    backup_lba = struct.unpack_from("<Q", header, 32)[0]
    return {"sector_bytes": sector, "valid": not problems, "problems": problems, "disk_guid": disk_guid,
            "backup_header_lba": backup_lba, "backup_header_within_image": (backup_lba + 1) * sector <= total,
            "entries_declared": count, "entries_truncated": truncated, "partitions": partitions}


def _parse_mbr(stream, mbr: bytes, total: int, sector: int, cancel) -> tuple[list[dict], bool, int]:
    """Return primary and logical partitions, whether the logical chain was cut at the limit, and its valid links."""
    partitions, truncated, links = [], False, 0
    for slot in range(4):
        entry = mbr[446 + slot * 16:462 + slot * 16]
        kind = entry[4]
        start, sectors = struct.unpack_from("<II", entry, 8)
        if kind == 0 or sectors == 0:
            continue
        partitions.append({"slot": slot + 1, "bootable": entry[0] == 0x80, "type_id": f"0x{kind:02X}",
                           "type": MBR_TYPES.get(kind, "Unknown"), "first_lba": start, "sectors": sectors,
                           "start_offset": start * sector, "size_bytes": sectors * sector,
                           "beyond_image_end": (start + sectors) * sector > total, "logical": False})
        if kind in EXTENDED_TYPES:
            base, current, visited = start, start, set()
            while current and len(visited) < MAX_LOGICAL_PARTITIONS:
                _check_cancel(cancel)
                if current in visited:
                    break
                visited.add(current)
                ebr = _read_at(stream, current * sector, 512, total)
                if len(ebr) < 512 or ebr[510:512] != b"\x55\xaa":
                    break
                links += 1
                logical = ebr[446:462]
                l_start, l_sectors = struct.unpack_from("<II", logical, 8)
                if logical[4] and l_sectors:
                    absolute = current + l_start
                    partitions.append({"slot": f"logical {len(visited)}", "bootable": logical[0] == 0x80,
                                       "type_id": f"0x{logical[4]:02X}", "type": MBR_TYPES.get(logical[4], "Unknown"),
                                       "first_lba": absolute, "sectors": l_sectors, "start_offset": absolute * sector,
                                       "size_bytes": l_sectors * sector,
                                       "beyond_image_end": (absolute + l_sectors) * sector > total, "logical": True})
                link = ebr[462:478]
                current = base + struct.unpack_from("<I", link, 8)[0] if link[4] in EXTENDED_TYPES else 0
            truncated = truncated or bool(current and current not in visited)
    return partitions, truncated, links


def _volumes(partitions: list[dict]) -> list[dict]:
    """Partitions that can hold a filesystem: no extended containers or protective entries."""
    return [p for p in partitions if "type_id" not in p or p["logical"]
            or int(p["type_id"], 16) not in EXTENDED_TYPES | {PROTECTIVE_TYPE}]


def _other_size_holds(stream, usual: tuple, other: tuple, found: list[dict], probe, sector: int, total: int) -> bool:
    """Decide whether filesystems `found` only with the other sector size confirm it, or can be left over.

    `usual` and `other` are the readings of the partition table with both sizes, as returned by _parse_mbr.
    """
    if other[2] < usual[2]:
        return False                        # It would lose logical partitions.
    if not usual[2] and any(p["logical"] for p in found):
        return True                         # The table, the chain and a filesystem at its end agree.
    inside = {p["slot"] for p in usual[0] if not p["beyond_image_end"]}
    if any(p["beyond_image_end"] and p["slot"] in inside for p in other[0]):
        return False
    for partition in found:
        block = _read_at(stream, partition["start_offset"], FS_PROBE_BYTES, total)
        unit, size = _filesystem_extent(block, probe(partition["start_offset"])["filesystem"])
        # A filesystem normally fills its partition; an older one in the same place seldom does.
        if unit and unit % sector == 0 and (size is None or partition["size_bytes"] < 2 * size <= 2 * partition["size_bytes"]):
            return True
    return False


def _read_mbr(stream, head: bytes, total: int, gpt: dict | None, protective: bool, probe, cancel) -> dict | None:
    """Parse the MBR and decide whether its partitions are in effect; None when no entry is used.

    An MBR does not record its sector size. The usual size is used unless a recognized filesystem lies in
    a partition only with the other one, and the rest of the layout agrees.
    """
    sizes = (4096, 512) if gpt is not None and gpt["sector_bytes"] == 4096 else (512, 4096)
    if gpt is not None and protective:
        sizes = sizes[:1]
    mbr, usual, unconfirmed = None, None, ""
    for sector in sizes:
        reading = partitions, truncated, _ = _parse_mbr(stream, head[:512], total, sector, cancel)
        if not partitions:
            return None
        found = [p for p in _volumes(partitions)[:MAX_FILESYSTEM_PROBES] if p["start_offset"] and probe(p["start_offset"])]
        recognized = bool(found)
        # 512 bytes is by far the most common size, so only 4096 needs more than a recognized filesystem.
        if (sector == 4096 and usual is not None and found
                and not _other_size_holds(stream, usual, reading, found, probe, sector, total)):
            offset, recognized = found[0]["start_offset"], False
            unconfirmed = (f"{probe(offset)['filesystem']} at offset {offset} would fit {sector}-byte sectors; not confirmed, "
                           "as it can be left over.")
        usual = usual or reading
        if mbr is None or recognized:
            mbr = {"active": False, "sector_bytes": sector, "partitions": partitions,
                   "partitions_truncated": truncated, "problems": []}
        if recognized:
            break
    problems = mbr["problems"]
    if mbr["sector_bytes"] != sizes[0]:
        problems.append(f"Filesystems were recognized only with {mbr['sector_bytes']}-byte sectors, not with {sizes[0]}-byte "
                        "sectors; offsets and sizes use the former.")
    if unconfirmed:
        problems.append(unconfirmed)
    if mbr["partitions_truncated"]:
        problems.append(f"More than {MAX_LOGICAL_PARTITIONS} logical partitions; the rest are not listed.")
    if gpt is not None and protective:
        return mbr
    flags_valid = all(flag in (0x00, 0x80) for flag in head[446:510:16])
    boot_volume = _probe_filesystem(head[:512])
    if not flags_valid:
        problems.append("Not a plausible partition table: a boot flag is neither 0x00 nor 0x80, as in boot code.")
    elif not any(p["start_offset"] < total for p in mbr["partitions"]):
        problems.append("Every partition starts outside the image.")
    elif not _volumes(mbr["partitions"]) and protective:
        problems.append("Only a protective entry (type 0xEE), but no GPT header was found; the GPT can be damaged or wiped.")
    elif boot_volume is not None and not recognized:
        problems.append(f"Not confirmed: sector 0 is also the start of a {boot_volume['filesystem']} volume, and no filesystem "
                        "was recognized in these partitions. They can be an earlier or a later layout of the same disk.")
    else:
        mbr["active"] = True
        return mbr
    if gpt is None and probe(0) is None:
        mbr["active"] = True                # Nothing else explains the image, so show the table as found.
    elif not flags_valid:
        mbr.update(partitions=[], partitions_truncated=False)
    return mbr


def _disk_layout(stream, head: bytes, total: int, cancel) -> dict:
    """Report the layout in effect, any other layout found next to it, and the filesystems in both."""
    probed = {0: _probe_filesystem(head)}

    def probe(offset: int) -> dict | None:
        if offset not in probed:
            _check_cancel(cancel)
            probed[offset] = _probe_filesystem(_read_at(stream, offset, FS_PROBE_BYTES, total))
        return probed[offset]

    signature = head[510:512] == b"\x55\xaa"
    gpt = _parse_gpt(stream, total, 512, cancel) or _parse_gpt(stream, total, 4096, cancel)
    protective = signature and PROTECTIVE_TYPE in head[450:512:16]
    mbr = _read_mbr(stream, head, total, gpt, protective, probe, cancel) if signature else None
    scheme, active, other, other_label = "none detected", None, None, ""
    if mbr is not None and mbr["active"]:
        scheme, active, other, other_label = "MBR", mbr, gpt, "leftover GPT partition"
    elif gpt is not None:
        scheme, active, other, other_label = "GPT", gpt, mbr, "unconfirmed MBR partition"
    else:
        other, other_label = mbr, "unconfirmed MBR partition"
    if gpt is not None:
        gpt["active"] = active is gpt
        if active is mbr:
            gpt["problems"].append("Not in effect: the MBR lists its own partitions without a protective entry, so this GPT is "
                                   "probably left over.")
        elif not protective:
            gpt["problems"].append("No protective MBR entry (type 0xEE) was found; other tools may ignore this GPT, and it can be "
                                   "left over.")
        elif mbr is not None and (hybrid := _volumes(mbr["partitions"])):
            other_label = "hybrid MBR partition"
            listed = {(p["first_lba"], p["last_lba"]) for p in gpt["partitions"]}
            missing = [p for p in hybrid if (p["first_lba"], p["first_lba"] + p["sectors"] - 1) not in listed]
            slots, extra = (", ".join(str(p["slot"]) for p in group) or "none" for group in (hybrid[:4], missing[:4]))
            gpt["problems"].append(f"Hybrid MBR: slot(s) {slots} next to the protective entry; not in the GPT: {extra}. "
                                   "MBR-only systems use those.")
    partitions = active["partitions"] if active else []
    offsets = [(f"partition {p.get('index', p.get('slot'))}", p["start_offset"]) for p in _volumes(partitions)]
    if active is None:
        offsets.append(("whole image", 0))
    covered = {offset for _, offset in offsets}
    offsets += [(f"{other_label} {p.get('index', p.get('slot'))}", p["start_offset"])
                for p in _volumes(other["partitions"] if other else []) if p["start_offset"] not in covered]
    filesystems = [{"location": label, "offset": offset, **(probe(offset) or {"filesystem": "not recognized"})}
                   for label, offset in offsets[:MAX_FILESYSTEM_PROBES]]
    if active is not None and probe(0) is not None:
        note = ("The image also carries the signature of a single volume: a leftover from an earlier format, or a hybrid "
                "image such as a bootable ISO.")
        filesystems.append({"location": "whole image (leftover or hybrid)", "offset": 0, **probe(0),
                            "note": " ".join(filter(None, (probe(0).get("note"), note)))})
    return {"partition_scheme": scheme, "sector_bytes": active["sector_bytes"] if active else None, "partitions": partitions,
            "partitions_truncated": any(table is not None and bool(table.get("partitions_truncated") or table.get("entries_truncated"))
                                        for table in (gpt, mbr)),
            "gpt": gpt, "mbr": mbr, "mbr_signature": signature, "filesystems": filesystems,
            "filesystem_probes_truncated": len(offsets) > MAX_FILESYSTEM_PROBES}


def analyze_disk_image(path: str, cancel: threading.Event | None = None) -> dict:
    """Parse MBR/GPT layouts and filesystem headers of a raw image; never mount it."""
    _check_cancel(cancel)
    with _open_regular(path, MAX_IMAGE_BYTES) as (source, stream, before):
        total = before.st_size
        head = _read_at(stream, 0, FS_PROBE_BYTES, total)
        container = next((name for magic, name in CONTAINER_SIGNATURES if head.startswith(magic)), None)
        footer = _read_at(stream, total - 512, 512, total)
        if container is None and footer.startswith(b"conectix"):
            container = f"Microsoft VHD ({VHD_TYPES.get(struct.unpack_from('>I', footer, 60)[0], 'unknown type')})"
        result = _identity(source, before)
        result.update({"operation": "disk_image", "image_format": container or "raw (assumed)",
                       "partition_scheme": "none detected", "sector_bytes": None, "partitions": [],
                       "partitions_truncated": False, "gpt": None, "mbr": None, "mbr_signature": False, "filesystems": []})
        if container:
            result["note"] = (f"{container} is a container format. Convert it to a raw image with a validated tool "
                              "(for example ewfexport or qemu-img) and analyze the raw copy.")
            if container == "Microsoft VHD (differencing)":
                result["note"] += " It holds only changes, so the parent VHD file is needed as well."
        else:
            result.update(_disk_layout(stream, head, total, cancel))
        _check_cancel(cancel)
        _verify_unchanged(source, stream, before)
        result["access_time_preserved"] = _access_time_kept(stream, before)
    result["limitations"] = [
        "Only partition tables and filesystem headers were read; files inside filesystems are not enumerated.",
        "To review file-level activity, mount a verified copy read-only (ro,noexec,nodev,nosuid) and run Timeline.",
        "Header timestamps are values recorded by the filesystem and can be wrong or manipulated.",
    ]
    if result["partition_scheme"] == "MBR":
        result["limitations"].append(f"An MBR does not record its sector size; offsets and sizes assume {result['sector_bytes']}-byte sectors.")
    if not result["access_time_preserved"]:
        result["limitations"].append(_ACCESS_TIME_LIMITATION)
    return result


# --------------------------------------------------------------------------- memory images

def _memory_format(stream, head: bytes, total: int, cancel) -> dict:
    if head[:4] == b"EMiL":
        ranges, offset, covered = [], 0, 0
        while offset + 32 <= total and len(ranges) < MAX_LIME_RANGES:
            _check_cancel(cancel)
            header = _read_at(stream, offset, 32, total)
            if len(header) < 32 or header[:4] != b"EMiL":
                break
            version, start, end = struct.unpack_from("<IQQ", header, 4)
            if end < start:
                return {"format": "LiME", "valid": False, "problem": f"Invalid range at offset {offset}."}
            length = end - start + 1
            ranges.append({"physical_start": f"0x{start:x}", "physical_end": f"0x{end:x}", "file_offset": offset + 32})
            covered += length
            offset += 32 + length
        return {"format": "LiME", "version": version if ranges else None, "ranges": ranges[:64],
                "range_count": len(ranges), "ranges_truncated": len(ranges) >= MAX_LIME_RANGES,
                "physical_bytes_described": covered, "valid": offset == total}
    if head[:4] == b"\x7fELF" and len(head) >= 64:
        order = "<" if head[5] == 1 else ">"
        e_type = struct.unpack_from(order + "H", head, 16)[0]
        if head[4] == 2:
            phoff = struct.unpack_from(order + "Q", head, 32)[0]
            phentsize, phnum = struct.unpack_from(order + "HH", head, 54)
        else:
            phoff = struct.unpack_from(order + "I", head, 28)[0]
            phentsize, phnum = struct.unpack_from(order + "HH", head, 42)
        loads = notes = 0
        if phentsize >= 8 and phnum * phentsize <= 4 * 1024 * 1024:
            table = _read_at(stream, phoff, phnum * phentsize, total)
            for index in range(len(table) // phentsize):
                kind = struct.unpack_from(order + "I", table, index * phentsize)[0]
                loads += kind == 1
                notes += kind == 4
        return {"format": "ELF core dump" if e_type == 4 else "ELF (not a core dump)", "class": "64-bit" if head[4] == 2 else "32-bit",
                "byte_order": "little" if order == "<" else "big", "pt_load_segments": loads, "pt_note_segments": notes}
    if head[:8] in (b"PAGEDU64", b"PAGEDUMP"):
        return {"format": "Windows crash dump", "architecture": "64-bit" if head[:8] == b"PAGEDU64" else "32-bit"}
    if head[:4] in (b"hibr", b"HIBR", b"wake", b"WAKE", b"RSTR"):
        return {"format": "Windows hibernation file", "note": "Compressed; requires a dedicated memory framework."}
    if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] in (0xBED2BED0, 0xBAD1BAD1, 0xBED2BED2, 0xBED3BED3):
        return {"format": "VMware suspend/snapshot state candidate"}
    return {"format": "raw or unknown", "note": "No container header recognized; treated as raw physical memory."}


class _IndicatorSet:
    def __init__(self):
        self.values: dict[str, dict] = {}
        self.omitted = 0

    def add(self, value: str, offset: int, **extra) -> None:
        entry = self.values.get(value)
        if entry is not None:
            entry["count"] += 1
            if offset < entry["first_offset"]:
                entry.update(first_offset=offset, **extra)
        elif len(self.values) < MAX_INDICATORS_PER_TYPE:
            self.values[value] = {"value": value, "first_offset": offset, "count": 1, **extra}
        else:
            self.omitted += 1

    def export(self) -> dict:
        items = sorted(self.values.values(), key=lambda item: (-item["count"], item["first_offset"]))
        return {"unique": len(self.values), "omitted_occurrences": self.omitted, "items": items}


def _host_port(authority: str) -> tuple[str, str | None]:
    return _URL_HOST_PORT.fullmatch(authority).groups()


def _is_host(authority: str) -> bool:
    """True for a dotted name, an IP address or localhost; a bare word before ":" can be a user name."""
    host, port = _host_port(authority)
    return _HOST_NAME.fullmatch(host) is not None and (port is None or _PORT.fullmatch(port) is not None)


def _unbroken(text: str, opening: str) -> str:
    """URL text up to a blank, a control or the quote that was opened right before the URL."""
    blank = _BLANK.search(text)
    text = text[:blank.start()] if blank else text
    closer = _ESCAPED_QUOTE if opening.endswith('\\"') else _URL_CLOSERS.get(opening[-1:])
    closed = closer.search(text) if closer else None
    return text[:closed.start()] if closed else text


def _userinfo_was_cut(token: str, after: str) -> bool:
    """True when the "@" that follows `after` can still end userinfo that a blank or quote cut in `token`."""
    authority = _URL_AUTHORITY.match(token).group()
    place = authority.rpartition("@")[2]
    if _is_host(place):
        return False
    port = _host_port(place)[1]
    if port is not None and not _PORT.fullmatch(port):
        return True
    # A bare word can be a host, so only the next word is taken as the rest of the userinfo.
    return ((place != authority or authority == token) and _BLANK.match(after) is not None
            and ":" in token + after and not _BLANK.search(after, 1))


def _belongs_to_url(before: str) -> bool:
    """True when the "@" after this text lies in a URL, so what precedes it can be a password or a query."""
    slashes = max(before.rfind("://"), before.rfind(":\\/\\/"))     # JSON may escape slashes.
    if slashes < 0:
        return False
    text = before[slashes + (3 if before.startswith("://", slashes) else 5):]
    if _LINE_END.search(text):
        return False
    token = _unbroken(text, before[:slashes].rstrip(_SCHEME_CHARS)[-2:])
    return len(token) == len(text) or _userinfo_was_cut(token, text[len(token):])


def _can_be_password(before: str) -> bool:
    """True when an IPv4 address between this text and "@" can be part of `user:password@`, with or without a scheme."""
    colon = before.rfind(":")
    if colon < 0:
        return False
    if not _WORD_BREAK.search(before, colon):
        return True
    scheme = max(before.rfind("://", 0, colon), before.rfind(":\\/\\/", 0, colon))
    return scheme >= 0 and not _LINE_END.search(before, scheme) or _belongs_to_url(before)


def _at_host(text: str) -> str:
    found = re.match(r"(\[[^\]]*\]|[A-Za-z0-9._-]+)(?::\d{1,5})?", text)
    return "@" + found.group() if found and _HOST_NAME.fullmatch(found.group(1)) else ""


def _redact_path(rest: str, token: str, word: str = "") -> str:
    """Host and path without query and fragment; a URL nested in the path is redacted the same way."""
    path = re.match(r"[^?#]*", rest).group()
    nested = path.find("://")
    if nested >= 0:
        start = len(path[:nested].rstrip(_SCHEME_CHARS))
        if path.count("://") > MAX_NESTED_URLS:
            return path[:start] + "[nested URLs redacted]"
        return rest[:start] + _redact_userinfo(rest[start:], token[start:], word)
    colon, at = path.lower().find("%3a"), path.rfind("%40")
    shown = path[:colon] + _POSSIBLE_CREDENTIALS + path[at + 3:] if 0 <= colon < at else path
    return shown + ("?[query redacted]" if rest.startswith("?", len(path)) else "")


def _redact_userinfo(raw: str, token: str, word: str) -> str:
    """Redact one URL; `token` is the URL with any text up to the next blank or closing quote, `word` what follows."""
    scheme, separator, rest = raw.partition("://")
    token = token.partition("://")[2]
    shown = scheme + separator
    authority = _URL_AUTHORITY.match(token).group()
    at = token.rfind("@")
    if "@" in word and _userinfo_was_cut(token, word.rpartition("@")[0]):
        return shown + (_CREDENTIALS if "@" in authority else _POSSIBLE_CREDENTIALS)
    if "@" in authority:
        userinfo, _, place = authority.rpartition("@")
        if "@" not in rest and ":" not in rest and _is_host(_URL_AUTHORITY.match(rest).group()):
            return shown + _redact_path(rest, rest)             # The "@" is in text after a complete URL.
        host, port = _host_port(place)
        later = at > len(userinfo)
        if (not _HOST_WORD.fullmatch(host) or port is not None and not _PORT.fullmatch(port)
                or later and ":" in authority and not _is_host(place)):
            return shown + _CREDENTIALS + (_at_host(token[at + 1:]) if later else "")     # `place` is still userinfo.
        if port is not None and later and ":" not in userinfo:
            return f"{shown}{_CREDENTIALS}@{host}:{_PORT_OR_CREDENTIALS}"
        place = token[len(userinfo) + 1:]
        return shown + _CREDENTIALS + "@" + _redact_path(_URL_TEXT.match(place).group(), place, word)
    host, port = _host_port(authority)
    if port is not None and at >= 0:
        # A port with "@" further on reads as host:port/path, but also as user:password with a raw "/", "?" or "#".
        if _is_host(authority):
            return f"{shown}{host}:{_PORT_OR_CREDENTIALS}"
        return shown + _POSSIBLE_CREDENTIALS + _at_host(token[at + 1:])
    if port is not None and not _PORT.fullmatch(port):
        return shown + _POSSIBLE_CREDENTIALS
    path = re.match(r"[^?#]*", rest).group()
    colon = path.find(":", len(authority))
    if 0 <= colon < at and not path.startswith("://", colon):
        return shown + path[:colon + 1] + _POSSIBLE_CREDENTIALS + _at_host(token[at + 1:])
    return shown + _redact_path(rest, token, word)


def _redact_url(raw: str, after: str = "", opening: str = "") -> str:
    """Drop fragments, queries and userinfo, which commonly carry secrets.

    A raw separator in a password ends the match or the authority too early. The text `after` the match
    and the characters that precede it (`opening`) show whether an "@" further on belongs to this URL.
    """
    start = raw.index("://") + 3
    text = raw + after
    token = raw[:start] + _unbroken(text[start:], opening)
    if len(token) < len(raw):
        token = raw
    rest = text[len(token):]
    shown = _redact_userinfo(raw, token, rest[:1] + _BLANK.split(rest[1:], maxsplit=1)[0])
    return shown if len(shown) <= 300 and shown.isprintable() else _clean(shown, 300)


@lru_cache(maxsize=4096)
def _ipv4(text: bytes) -> tuple[str, str] | None:
    """Return a normalized IPv4 address and its scope; None when it is invalid or 0.0.0.0."""
    try:
        address = ipaddress.IPv4Address(text.decode("ascii"))
    except ValueError:
        return None
    if address.is_unspecified:
        return None
    # is_private also covers most special ranges, so it is tested last.
    scope = ("loopback" if address.is_loopback else "link-local" if address.is_link_local else
             "multicast" if address.is_multicast else "reserved" if address.is_reserved else
             "shared (CGNAT)" if address in _SHARED_NETWORK else
             "documentation" if any(address in network for network in _DOCUMENTATION_NETWORKS) else
             "private" if address.is_private else "public")
    return str(address), scope


@lru_cache(maxsize=4096)
def _is_everyday(char: str) -> bool:
    """True for a symbol, kana or common ideograph; two ASCII letters read as one UTF-16 character are usually none."""
    for encoding, last in _EVERYDAY_CJK:
        try:
            code = char.encode(encoding)
        except UnicodeEncodeError:
            continue
        if len(code) == 2 and code[0] <= last:
            return True
    return char < "\u2800"


def _is_ascii_string(text: bytes) -> bool:
    """True when printable bytes in front of a UTF-16LE run look like an ASCII string, not like Chinese or Japanese text."""
    if text[0] and len(text) < 4:
        return False  # neither the end of the string before it nor its length tells it from binary data
    return (_LOWERCASE_STRING.fullmatch(text) is not None
            or not all(map(_is_everyday, text[len(text) % 2:].decode("utf-16-le"))))


class _AsciiText:
    """The bytes of one scan buffer, with offsets in the image and the text around a match."""
    encoding = "ascii"

    def __init__(self, buffer: bytes, base: int):
        self.data, self.base = buffer, base

    def offset(self, index: int) -> int:
        return self.base + index

    def index(self, offset: int) -> int:
        return offset - self.base

    def first(self, index: int, doubtful: bool = False) -> int:
        """Index of the first character of the text around `index`; a NUL ends it as well."""
        return 0

    def before(self, index: int) -> str:
        return self.data[max(0, index - URL_WINDOW):index].decode("latin-1")

    def after(self, index: int) -> str:
        return self.data[index:index + URL_WINDOW].decode("latin-1")


class _Utf16Text(_AsciiText):
    """The UTF-16LE text of one scan buffer, one byte per character and one NUL between runs."""
    encoding = "utf-16le"

    def __init__(self, buffer: bytes, base: int):
        classes = buffer.translate(_TEXT_CLASSES)
        parts, self.starts, self.raw_starts = [], [], []
        length = 0
        start = classes.find(_UTF16_SEED)
        while start >= 0:
            end = _UTF16_RUN.match(classes, start).end()
            parts.append(buffer[start:end:2])
            self.starts.append(length)
            self.raw_starts.append(start)
            length += len(parts[-1]) + 1
            start = classes.find(_UTF16_SEED, end)
        super().__init__(b"\x00".join(parts), base)
        self.buffer = buffer

    def offset(self, index: int) -> int:
        run = bisect_right(self.starts, index) - 1
        return self.base + self.raw_starts[run] + 2 * (index - self.starts[run])

    def index(self, offset: int) -> int:
        offset -= self.base
        run = bisect_right(self.raw_starts, offset) - 1
        if run < 0:
            return 0
        following = self.starts[run + 1] if run + 1 < len(self.starts) else len(self.data)
        return min(self.starts[run] + (offset - self.raw_starts[run] + 1) // 2, following)

    def first(self, index: int, doubtful: bool = False) -> int:
        """Index of the first character of the run around `index`.

        The last character of an ASCII string and its NUL look like one more character in front of the
        run. It is left out when that is likely, or with `doubtful` when it is possible.
        """
        run = bisect_right(self.starts, index) - 1
        start = self.raw_starts[run]
        found = _TEXT_END.search(self.buffer[max(0, start - 16):start])
        return self.starts[run] + (found is not None and (doubtful or _is_ascii_string(found.group())))

    # The buffer itself is decoded, so characters outside ASCII do not end the text around a match.
    def before(self, index: int) -> str:
        end = self.offset(index) - self.base
        return self.buffer[max(end - 2 * URL_WINDOW, end % 2):end].decode("utf-16-le", "replace")

    def after(self, index: int) -> str:
        start = self.offset(index) - self.base
        return self.buffer[start:start + 2 * URL_WINDOW].decode("utf-16-le", "replace")


def analyze_memory_image(path: str, cancel: threading.Event | None = None) -> dict:
    """Identify a memory image format and extract bounded indicator candidates."""
    _check_cancel(cancel)
    with _open_regular(path, MAX_EVIDENCE_BYTES) as (source, stream, before):
        total = before.st_size
        head = _read_at(stream, 0, 4096, total)
        image = _memory_format(stream, head, total, cancel)
        sets = {name: _IndicatorSet() for name in ("urls", "ipv4", "emails")}
        keywords: dict[str, dict] = {}
        key_markers: list[int] = []
        key_marker_count = 0
        scan_limit = min(total, MAX_MEMORY_SCAN_BYTES)
        stream.seek(0)
        position, carry, owned_from = 0, b"", 0
        searched: dict[tuple[str, re.Pattern], int] = {}
        while position < scan_limit:
            _check_cancel(cancel)
            chunk = stream.read(min(CHUNK_BYTES * 4, scan_limit - position))
            if not chunk:
                raise RuntimeError("Memory image shrank during analysis; result discarded.")
            buffer = carry + chunk
            base = position - len(carry)
            position += len(chunk)
            # Each buffer owns matches whose anchor lies in [owned_from, owned_to). The
            # overlap lets matches that start before owned_to finish inside this buffer,
            # and the extra context lets backward reads see bytes before owned_from.
            owned_to = position if position >= scan_limit else max(owned_from, position - SCAN_OVERLAP)
            for text in (_AsciiText(buffer, base), _Utf16Text(buffer, base)):
                data, encoding, high = text.data, text.encoding, text.index(owned_to)

                def anchors(pattern, data=data, text=text, high=high):
                    # A match can end in the next buffer's range; the text inside it is not searched again there.
                    key = (text.encoding, pattern)
                    last = None
                    for number, match in enumerate(pattern.finditer(data, text.index(max(owned_from, searched.get(key, 0))))):
                        if match.start() >= high:
                            break
                        if not number % CANCEL_INTERVAL:
                            _check_cancel(cancel)
                        last = match
                        yield match
                    if last is not None:
                        searched[key] = text.offset(last.end())

                for match in anchors(_URL):
                    first, url = match.start(), match.group().decode("ascii")
                    if not _PLAIN_URL.fullmatch(match.group()):
                        url = _redact_url(url, text.after(match.end()), text.before(first)[-2:])
                    sets["urls"].add(url, text.offset(first), encoding=encoding)
                for match in anchors(_IPV4_TAIL):
                    first, start = match.start(), text.first(match.start())
                    while first > start and match.start() - first < 3 and data[first - 1] in _DIGITS:
                        first -= 1
                    if first == match.start() or (first > start and (data[first - 1] in _DIGITS or data[first - 1] == 0x2E)):
                        continue
                    if data.startswith(b"@", match.end()) and _can_be_password(text.before(first)):
                        continue
                    address = _ipv4(data[first:match.end()])
                    if address is not None:
                        sets["ipv4"].add(address[0], text.offset(first), scope=address[1], encoding=encoding)
                for match in anchors(_EMAIL_DOMAIN):
                    first, start = match.start(), text.first(match.start())
                    while first > start and match.start() - first < 64 and data[first - 1] in _EMAIL_LOCAL:
                        first -= 1
                    if (first == match.start() or (first > start and data[first - 1] in _EMAIL_LOCAL)
                            or (first > 0 and data[first - 1] in _USERINFO_MARKS)):
                        continue
                    if _belongs_to_url(text.before(match.start())):
                        continue
                    address = data[first:match.end()].decode("ascii").lower()
                    sets["emails"].add(address if len(address) <= 254 else _clean(address, 254), text.offset(first), encoding=encoding)
                lowered = data.lower()
                for name, literal, pattern in _KEYWORD_SEARCHES:
                    for match in anchors(pattern, lowered) if literal in lowered else ():
                        if (match.start() > 0 and lowered[match.start() - 1] in _WORD and name != "bash_dev_tcp"
                                and match.start() > text.first(match.start(), doubtful=True)):
                            continue
                        offset = text.offset(match.start())
                        signal = keywords.setdefault(name, {"signal": name, "count": 0, "first_offset": offset, "encodings": []})
                        signal["count"] += 1
                        signal["first_offset"] = min(signal["first_offset"], offset)
                        if encoding not in signal["encodings"]:
                            signal["encodings"].append(encoding)
                for match in anchors(_PRIVATE_KEY):
                    key_marker_count += 1
                    if len(key_markers) < MAX_KEY_OFFSETS:
                        key_markers.append(text.offset(match.start()))
            owned_from = owned_to
            carry = buffer[max(0, owned_to - base - SCAN_CONTEXT):]
        _check_cancel(cancel)
        _verify_unchanged(source, stream, before)
        access_time_kept = _access_time_kept(stream, before)
    result = _identity(source, before)
    result.update({
        "operation": "memory_image", "access_time_preserved": access_time_kept, "image": image, "bytes_scanned": scan_limit,
        "scan_truncated": total > scan_limit, "indicators": {name: item.export() for name, item in sets.items()},
        "review_signals": [keywords[name] for name in sorted(keywords)],
        "private_key_markers": {"count": key_marker_count, "offsets": sorted(key_markers),
                                "note": "Only offsets are recorded; key material is never copied into results."},
        "limitations": [
            "This is a byte-level indicator scan, not structure-aware memory analysis: no processes, "
            "network connections, handles or kernel objects are reconstructed.",
            "Use a dedicated framework such as Volatility 3 on a verified copy for process-level analysis.",
            "Text is searched as ASCII and as UTF-16LE with ASCII characters; other encodings are not searched. Where an ASCII "
            "string or binary data ends directly in front of UTF-16LE text, the border is estimated, so the first character of an "
            "address can be wrong or the address can be missing.",
            "Indicators are candidates: IPv4 matches include version numbers and stale freed memory.",
            "URL queries, fragments and embedded credentials are redacted in results. Where a password with a raw "
            "separator cannot be told from a port or path, that part is redacted as well, and so is a host that can be a user name.",
            "An address inside a URL, joined to one or directly after http://name:port is not always listed as e-mail. An IPv4 "
            "address in front of \"@\" is left out where it can be part of a password.",
            f"Only the first {MAX_MEMORY_SCAN_BYTES:,} bytes are scanned.",
        ],
    })
    if not access_time_kept:
        result["limitations"].append(_ACCESS_TIME_LIMITATION)
    return result


# --------------------------------------------------------------------------- metadata

_EXIF_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8, 13: 4}
_EXIF_TAGS = {
    0x010E: "image_description", 0x010F: "camera_make", 0x0110: "camera_model", 0x0131: "software",
    0x0132: "modified", 0x013B: "artist", 0x8298: "copyright", 0x9003: "date_time_original",
    0x9004: "date_time_digitized", 0x9010: "offset_time", 0x9011: "offset_time_original",
    0x9012: "offset_time_digitized",
    0xA420: "image_unique_id", 0xA431: "body_serial_number", 0xA434: "lens_model",
}
_GPS_TAGS = {1: "lat_ref", 2: "lat", 3: "lon_ref", 4: "lon", 6: "altitude", 7: "time", 0x1D: "date"}
_EXIF_POINTERS = {0x8769: _EXIF_TAGS, 0x8825: _GPS_TAGS}
_EXIF_VALUE_BYTES = 4096                # More than any shown value needs


def _parse_tiff(data: bytes) -> dict:
    return _read_tiff(lambda offset, size: data[offset:offset + size], len(data))


def _read_tiff(fetch: Callable[[int, int], bytes], total: int) -> dict:
    """Read known tags through bounded reads, because a TIFF may keep its directories behind the pixels."""
    head = fetch(0, 8)
    if len(head) < 8 or head[:4] not in (b"II*\x00", b"MM\x00*"):
        return {"exif_note": "The EXIF/TIFF header is damaged; no tags were read."}
    order = "<" if head[:2] == b"II" else ">"
    found: dict = {}
    gps: dict = {}
    visited: set[int] = set()
    problems: Counter[str] = Counter()

    def value(kind, count, raw):
        if kind == 2:
            return _clean(raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip(), 120)
        if kind == 3:
            return [struct.unpack_from(order + "H", raw, i * 2)[0] for i in range(min(count, 8))]
        if kind in (4, 9, 13):
            return [struct.unpack_from(order + ("i" if kind == 9 else "I"), raw, i * 4)[0] for i in range(min(count, 8))]
        if kind in (5, 10):
            fmt = order + ("II" if kind == 5 else "ii")
            pairs = [struct.unpack_from(fmt, raw, i * 8) for i in range(min(count, 8))]
            return [numerator / denominator if denominator else None for numerator, denominator in pairs]
        return list(raw[:8])

    def walk(offset, tags, target):
        if offset in visited or len(visited) > 16:
            problems["directories named twice or nested too deeply"] += 1
            return
        if not 8 <= offset <= total - 2:
            problems["directories outside the data"] += 1
            return
        visited.add(offset)
        count = struct.unpack(order + "H", fetch(offset, 2))[0]
        table = fetch(offset + 2, min(count, 512) * 12)
        if count > 512:
            problems["directory entries after the first 512"] += count - 512
        if len(table) < min(count, 512) * 12:
            problems["directory entries outside the data"] += min(count, 512) - len(table) // 12
        for entry in range(0, len(table) - 11, 12):
            tag, kind, number = struct.unpack_from(order + "HHI", table, entry)
            pointer = _EXIF_POINTERS.get(tag) if target is found else None
            size = _EXIF_TYPES.get(kind, 0) * number
            if not number or (tag not in tags and pointer is None):
                continue
            if not size or size > 65536:
                problems["tag values of an unknown type or over 64 KiB"] += 1
                continue
            start = offset + 2 + entry + 8 if size <= 4 else struct.unpack_from(order + "I", table, entry + 8)[0]
            if start + size > total:
                problems["tag values outside the data"] += 1
                continue
            raw = fetch(start, min(size, _EXIF_VALUE_BYTES))
            if pointer is None and kind == 7:
                problems["tag values without a text or number type"] += 1
            elif pointer is None:
                target[tags[tag]] = value(kind, number, raw)
            elif kind in (4, 13):
                walk(value(kind, 1, raw)[0], pointer, found if tag == 0x8769 else gps)
            else:
                problems["directory pointers of the wrong type"] += 1

    walk(struct.unpack_from(order + "I", head, 4)[0], _EXIF_TAGS, found)
    coordinates = (gps.get("lat"), gps.get("lon"))
    if all(isinstance(axis, list) and len(axis) == 3 and all(isinstance(part, float) for part in axis)
           for axis in coordinates):
        latitude = gps["lat"][0] + gps["lat"][1] / 60 + gps["lat"][2] / 3600
        longitude = gps["lon"][0] + gps["lon"][1] / 60 + gps["lon"][2] / 3600
        found["gps"] = {"latitude": round(-latitude if gps.get("lat_ref") == "S" else latitude, 6),
                        "longitude": round(-longitude if gps.get("lon_ref") == "W" else longitude, 6),
                        "gps_date": gps.get("date")}
    elif coordinates != (None, None):
        problems["GPS positions without complete coordinates"] += 1
    if problems:
        found["exif_note"] = ("Parts of the EXIF/TIFF structure could not be read: "
                              + ", ".join(f"{name} ({count})" for name, count in problems.items()) + ".")
    return found


def _jpeg_metadata(head: bytes, total: int) -> dict:
    """Read EXIF and comments up to the image data; if parsing stops before that, ``jpeg_note`` says why."""
    result: dict = {}
    position = 2
    while position + 2 <= len(head):
        marker = head[position + 1] if head[position] == 0xFF else None
        if marker in (0xDA, 0xD9):
            return result
        if marker == 0xFF:
            position += 1
            continue
        if marker is not None and (marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7):
            position += 2
            continue
        if position + 4 > len(head):
            break
        length = struct.unpack_from(">H", head, position + 2)[0]
        if marker is None or length < 2:
            result["jpeg_note"] = f"The segment structure is damaged at byte {position:,}; nothing after it was examined."
            return result
        segment = head[position + 4:position + 2 + length]
        if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
            result.update(_parse_tiff(segment[6:]))
        elif marker == 0xFE:
            result["comment"] = _clean(segment.decode("utf-8", "replace"))
        position += 2 + length
    result["jpeg_note"] = (
        f"The first {len(head):,} bytes were examined and do not reach the image data; later segments were not examined."
        if position <= total and len(head) < total else
        "The file ends before the image data starts, so it is cut or damaged and metadata can be missing.")
    return result


def _inflate_start(data: bytes) -> tuple[bytes, bool]:
    """Decompress up to 64 KiB; the second value is False when the stream ends too early."""
    stream = zlib.decompressobj()
    text = stream.decompress(data, 65536)
    return text, stream.eof or len(text) >= 65536


def _png_metadata(stream, total: int, cancel: threading.Event | None = None) -> dict:
    """Read text, EXIF and time chunks; image data is skipped and does not use up the read budget."""
    stream.seek(8)
    text, result, notes = [], {}, []
    position, read, skipped, cut = 8, 8, Counter(), 0
    for _ in range(MAX_PNG_CHUNKS):
        _check_cancel(cancel)
        header = stream.read(8)
        if len(header) < 8:
            notes.append("The file ends without the closing IEND chunk, so it is cut or damaged and metadata can be missing.")
            break
        length, kind = struct.unpack(">I4s", header)
        position += 12 + length
        read += 8
        if position > total:
            notes.append(f"The chunk at byte {position - 12 - length:,} runs past the end of the file, so the file is cut or "
                         "damaged; that chunk and anything after it were not examined.")
            break
        if kind == b"IEND":
            break
        if kind not in (b"tEXt", b"zTXt", b"iTXt", b"tIME", b"eXIf"):
            stream.seek(length + 4, os.SEEK_CUR)
            continue
        if length > 1024 * 1024:
            skipped["larger than 1 MiB"] += 1
            stream.seek(length + 4, os.SEEK_CUR)
            continue
        if read + length > MAX_PNG_READ_BYTES:
            notes.append(f"Reading stopped after {MAX_PNG_READ_BYTES:,} bytes of metadata; later chunks were not examined.")
            break
        data = stream.read(length)
        stream.seek(4, os.SEEK_CUR)
        read += length
        if kind == b"tIME" and length == 7:
            year, month, day, hour, minute, second = struct.unpack(">HBBBBB", data)
            result["png_modified_utc"] = f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}+00:00"
        elif kind == b"eXIf":
            result.update(_parse_tiff(data))
        elif kind != b"tIME" and b"\x00" in data:
            if len(text) >= 64:
                skipped["beyond the first 64 text chunks"] += 1
                continue
            key, body = data.split(b"\x00", 1)
            whole = True
            try:
                if kind == b"zTXt":
                    body, whole = _inflate_start(body[1:])
                elif kind == b"iTXt":
                    compressed, rest = body[0], body[2:]
                    body = rest.split(b"\x00", 2)[-1]
                    if compressed:
                        body, whole = _inflate_start(body)
            except (zlib.error, IndexError):
                skipped["damaged"] += 1
                continue
            cut += not whole
            encoding = "utf-8" if kind == b"iTXt" else "latin-1"
            text.append({"key": _clean(key.decode("latin-1"), 79), "value": _clean(body.decode(encoding, "replace"), 1000)})
        else:
            skipped["damaged"] += 1
    else:
        notes.append(f"Only the first {MAX_PNG_CHUNKS:,} chunks were examined.")
    if skipped:
        notes.append("Metadata chunks not recorded: " + ", ".join(f"{why} ({count})" for why, count in skipped.items()) + ".")
    if cut:
        notes.append(f"Compressed text that ends too early, so only its first part is shown: {cut} chunk(s).")
    if text:
        result["text_chunks"] = text
    if notes:
        result["png_note"] = " ".join(notes)
    return result


def _pdf_string(data: bytes, start: int) -> str | None:
    while start < len(data) and data[start] in b" \t\r\n":
        start += 1
    if start >= len(data):
        return None
    if data[start:start + 1] == b"(":
        depth, out, index = 1, bytearray(), start + 1
        while index < len(data) and len(out) < 1024:
            byte = data[index]
            if byte == 0x5C and index + 1 < len(data):
                nxt = data[index + 1]
                mapping = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}
                if nxt in mapping:
                    out.append(mapping[nxt])
                    index += 2
                elif 0x30 <= nxt <= 0x37:
                    digits = re.match(rb"[0-7]{1,3}", data[index + 1:index + 4]).group()
                    out.append(int(digits, 8) & 0xFF)
                    index += 1 + len(digits)
                else:
                    out.append(nxt)
                    index += 2
                continue
            if byte == 0x28:
                depth += 1
            elif byte == 0x29:
                depth -= 1
                if depth == 0:
                    break
            out.append(byte)
            index += 1
        raw = bytes(out)
    elif data[start:start + 1] == b"<" and data[start:start + 2] != b"<<":
        end = data.find(b">", start)
        if end < 0:
            return None
        digits = re.sub(rb"\s", b"", data[start + 1:end])[:2048]
        try:
            raw = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
        except ValueError:
            return None
    else:
        return None
    if raw.startswith(b"\xfe\xff"):
        return _clean(raw[2:].decode("utf-16-be", "replace"))
    if raw.startswith(b"\xef\xbb\xbf"):  # PDF 2.0
        return _clean(raw[3:].decode("utf-8", "replace"))
    return _clean(raw.decode("latin-1"))


_PDF_KEYS = ("Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate")
_PDF_SIGNALS = ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "AcroForm", "XFA", "ObjStm", "Encrypt")


_PDF_REFERENCE = re.compile(rb"(\d{1,10})\s+(\d{1,5})\s+R(?![A-Za-z0-9])")
_PDF_INFO_REFERENCE = re.compile(rb"/Info\s+" + _PDF_REFERENCE.pattern)
_PDF_STARTXREF = re.compile(rb"startxref\s+(\d{1,15})")
_PDF_XREF_TABLE = re.compile(rb"\s*xref([\s0-9nf]+)trailer")
_PDF_NOT_IN_USE = -1
_PDF_TOKEN = re.compile(rb"[\s\x00]+|%[^\r\n]*|<<|>>|/[^\s\x00()<>\[\]{}/%]*|[^\s\x00()<>\[\]{}/%]+|.", re.DOTALL)
_PDF_PARENTHESIS = re.compile(rb"\\.|[()]", re.DOTALL)


def _pdf_dictionary(data: bytes) -> tuple[dict[str, int], bool]:
    """Map the top-level keys of the dictionary that starts ``data`` to the offsets of their values.

    The second value tells whether the end of the dictionary was found, so that no key can be missing.
    """
    values: dict[str, int] = {}
    position, depth, key = 0, 0, None
    while position < len(data):
        token = _PDF_TOKEN.match(data, position)
        text, begin, position = token.group(), token.start(), token.end()
        if text[:1] in b" \t\r\n\f\v\x00%":
            continue
        if depth == 0:
            if text != b"<<":
                break
            depth = 1
            continue
        if depth == 1:
            if text == b">>":
                return values, True
            if key is None:
                if text[:1] == b"/":
                    key = text[1:].decode("latin-1")
                    continue
            else:
                values[key], key = begin, None
        if text == b"(":
            level = 1
            while level:
                found = _PDF_PARENTHESIS.search(data, position)
                if found is None:
                    return values, False
                level += {b"(": 1, b")": -1}.get(found.group(), 0)
                position = found.end()
        elif text == b"<":
            position = data.find(b">", position) + 1
            if not position:
                break
        elif text in (b"<<", b"["):
            depth += 1
        elif text in (b">>", b"]") and depth > 1:
            depth -= 1
    return values, False


def _pdf_place(regions: list[bytes], total: int, offset: int) -> tuple[bytes, int]:
    """Return the examined region that holds a file offset, and the index in it; empty data if none does."""
    for region, start in ((regions[-1], total - len(regions[-1])), (regions[0], 0)):
        if start <= offset < start + len(region):
            return region, offset - start
    return b"", 0


def _pdf_cross_reference(regions: list[bytes], total: int) -> tuple[tuple[int, int] | None, int | None]:
    """Follow the last ``startxref`` to the Info reference of the newest trailer and the offset of that object.

    The offset is None if a table on the way to the entry cannot be read, and _PDF_NOT_IN_USE if the tables are
    complete but have no such object. Cross-reference streams are not decoded.
    """
    reference = None
    starts = _PDF_STARTXREF.findall(regions[-1])
    start = int(starts[-1]) if starts else -1
    seen = set()  # tables do not overlap, so reading each one once bounds the work
    try:
        for _ in range(MAX_PDF_REVISIONS):
            region, index = _pdf_place(regions, total, start)
            table = _PDF_XREF_TABLE.match(region, index)
            if table is None or (place := (region is regions[0], table.start(1))) in seen:
                break
            seen.add(place)
            trailer = region[table.end():table.end() + MAX_PDF_TRAILER_BYTES]
            keys, complete = _pdf_dictionary(trailer)
            if not complete:
                break
            if reference is None:
                if "Info" not in keys:
                    return None, _PDF_NOT_IN_USE
                named = _PDF_REFERENCE.match(trailer, keys["Info"])
                if named is None:
                    break
                reference = int(named[1]), int(named[2])
            entries, position = table[1].split(), 0
            while position + 1 < len(entries):
                first, count = int(entries[position]), int(entries[position + 1])
                position += 2
                if first <= reference[0] < first + count:
                    offset, generation, state = entries[position + 3 * (reference[0] - first):][:3]
                    if state == b"n":
                        return reference, int(offset) if int(generation) == reference[1] else _PDF_NOT_IN_USE
                    if state != b"f":
                        return reference, None
                    if "XRefStm" not in keys:
                        return reference, _PDF_NOT_IN_USE
                    break
                position += 3 * count
            if "XRefStm" in keys:  # This stream takes precedence over older tables.
                break
            if "Prev" not in keys:
                return reference, _PDF_NOT_IN_USE
            previous = re.match(rb"\d{1,15}(?![\d.])", trailer[keys["Prev"]:])
            start = int(previous[0]) if previous else -1
    except ValueError:
        pass  # A damaged table is an unreadable one.
    return reference, None


def _pdf_info(regions: list[bytes], total: int) -> tuple[str | None, dict, str]:
    """Return the current Info object, its values and a statement on their origin.

    An object that may have been replaced by a later revision of the file is not returned.
    """
    reference, offset = _pdf_cross_reference(regions, total)
    if reference is None and offset is not None:
        return None, {}, "The last trailer names no Info dictionary."
    if reference is None:
        found = next((hits[-1] for hits in map(_PDF_INFO_REFERENCE.findall, reversed(regions)) if hits), None)
        reference = (int(found[0]), int(found[1])) if found else None
    missing = "No Info dictionary could be located in the examined regions."
    if reference is None:
        return None, {}, missing
    name = "%d %d" % reference
    header = re.compile(rb"(?<!\d)0*%d\s+0*%d\s+obj(?![A-Za-z])" % reference)
    if offset is None:
        # Later revisions are appended, so the last definition is the current one if everything after it was examined.
        region, hits = regions[-1], list(header.finditer(regions[-1]))
        if not hits:
            older = len(regions) > 1 and header.search(regions[0])
            return None, {}, missing if not older else (
                f"Object {name}, which the last trailer found names as Info dictionary, was found only in the first "
                f"{len(regions[0]):,} bytes. No cross-reference table could be read to rule out a newer revision in the part "
                "that was not examined, so its values are not given as current.")
        place = hits[-1]
        origin = "No cross-reference table could be read to confirm it; it is the last definition of that object in the file."
        if b"/ObjStm" in region[place.end():]:
            origin = ("No cross-reference table could be read to confirm it. It is the last uncompressed definition of that object; "
                      "compressed object streams that follow it were not decoded and can hold a newer one.")
    else:
        region, index = _pdf_place(regions, total, offset)
        place = header.match(region, re.compile(rb"\s*").match(region, index).end())
        if place is None:
            return None, {}, (f"The last trailer names object {name} as Info dictionary, but the cross-reference table "
                              + ("has no such object in use." if offset == _PDF_NOT_IN_USE else
                                 f"places it at byte {offset:,}, where the examined regions do not contain it."))
        origin = "The cross-reference table confirms its place in the file."
        if header.search(region, place.end()) or region is not regions[-1] and header.search(regions[-1]):
            origin += (" Another definition of that object follows later in the file and is not in use, as in a file that is cut "
                       "inside its newest revision; its values are not shown.")
    data = region[place.end():place.end() + MAX_PDF_INFO_BYTES]
    offsets, complete = _pdf_dictionary(data)
    values = {key.lower(): _pdf_string(data, offsets[key]) for key in _PDF_KEYS if key in offsets}
    note = f"Info values come from object {name}, which the last trailer found names as Info dictionary. {origin}"
    if not complete:
        note += " The end of the dictionary was not found, so entries can be missing."
    unreadable = [key for key, value in values.items() if value is None]
    if unreadable:
        note += f" Present but not readable as text: {', '.join(unreadable)}."
    return name, {key: value for key, value in values.items() if value is not None}, note


def _pdf_metadata(regions: list[bytes], total: int) -> dict:
    info_object, info, origin = _pdf_info(regions, total)
    signals = {}
    for name in _PDF_SIGNALS:
        pattern = re.compile(rb"/" + name.encode() + rb"(?![A-Za-z0-9])")
        count = sum(len(pattern.findall(region)) for region in regions)
        if count:
            signals[name] = count
    result = {"pdf_info": info, "pdf_info_object": info_object, "pdf_signals": signals}
    result["pdf_note"] = (f"{origin} Compressed object streams and XMP packets are not decoded. Signals are name counts in "
                          "examined regions only.")
    if info_object is not None:
        return result
    unattributed = {}
    for key in _PDF_KEYS:
        pattern = re.compile(rb"/" + key.encode() + rb"(?![A-Za-z0-9])")
        for region in reversed(regions):
            hits = list(pattern.finditer(region))
            value = _pdf_string(region, hits[-1].end()) if hits else None
            if value is not None:
                unattributed[key.lower()] = value
                break
    if unattributed:
        result["pdf_unattributed_values"] = unattributed
        result["pdf_note"] += (" The unattributed values are the last matching names found anywhere; they can belong to an "
                               "older revision, a bookmark or an attachment and are not used in the timeline.")
    return result


class _RejectedInput(ValueError):
    """Input that a limit or a safety rule excludes from parsing."""


class _NoDoctypeBuilder(ElementTree.TreeBuilder):
    """Refuse a document type in every encoding, before any entity it declares can be used."""

    def doctype(self, name, pubid, system):
        raise _RejectedInput("XML declares a document type")


def _xml_fields(data: bytes) -> tuple[dict, int]:
    """Return the first properties of a document part and the number of further ones."""
    rejected = {"_rejected": "XML is oversized or declares a DTD/entity; not parsed."}, 0
    if len(data) > MAX_XML_BYTES or re.search(rb"<!(?:DOCTYPE|ENTITY)", data, re.IGNORECASE):
        return rejected
    try:
        root = ElementTree.fromstring(data, ElementTree.XMLParser(target=_NoDoctypeBuilder()))
    except _RejectedInput:
        return rejected
    except (ElementTree.ParseError, LookupError, ValueError):
        return {"_rejected": "XML is malformed or uses an unsupported encoding."}, 0
    fields: dict = {}
    further: set[str] = set()
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1]
        if not element.text or not element.text.strip() or name in fields:
            continue
        if len(fields) < MAX_XML_PROPERTIES:
            fields[name] = _clean(element.text.strip(), 200)
        else:
            further.add(name)
    return fields, len(further)


class _BoundedZipFile:
    """Stop zipfile before its one large read, which loads the complete central directory.

    The size is checked where zipfile uses it, so a false count or a second end record cannot get around it.
    """

    def __init__(self, stream):
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        if size > MAX_ZIP_DIRECTORY_BYTES:
            raise _RejectedInput(f"The ZIP directory is larger than {MAX_ZIP_DIRECTORY_BYTES:,} bytes")
        return self._stream.read(size)

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def _zip_metadata(stream) -> dict:
    result: dict = {}
    try:
        with zipfile.ZipFile(_BoundedZipFile(stream)) as archive:
            entries = archive.infolist()
            result["zip_entries"] = len(entries)
            if len(entries) > MAX_ZIP_ENTRIES:
                result["zip_note"] = "Too many entries; document properties were not parsed."
                return result
            names = {entry.filename: entry for entry in entries}
            result["zip_encrypted_entries"] = sum(bool(entry.flag_bits & 0x1) for entry in entries)
            signals = {}
            if any(name.endswith("vbaProject.bin") for name in names):
                signals["vba_macro_project"] = True
            embedded = sum("/embeddings/" in name or "oleObject" in name for name in names)
            if embedded:
                signals["embedded_objects"] = embedded
            if any("externalLink" in name for name in names):
                signals["external_links"] = True
            if signals:
                result["document_signals"] = signals
            for member, label in (("docProps/core.xml", "core_properties"), ("docProps/app.xml", "app_properties"),
                                  ("meta.xml", "odf_meta")):
                entry = names.get(member)
                if entry is None:
                    continue
                if entry.flag_bits & 0x1:
                    result[label] = {"_rejected": "The part is encrypted; not parsed."}
                    continue
                if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    result[label] = {"_rejected": f"Compression method {entry.compress_type} is not used by Office or "
                                                  "OpenDocument files; not parsed."}
                    continue
                if entry.file_size > MAX_XML_BYTES:
                    result[label] = {"_rejected": "Declared size exceeds the XML limit."}
                    continue
                with archive.open(entry) as member_stream:
                    result[label], further = _xml_fields(member_stream.read(MAX_XML_BYTES + 1))
                if further:
                    result[f"{label}_note"] = f"Only the first {MAX_XML_PROPERTIES} properties are recorded; {further} more were left out."
    except _RejectedInput as exc:
        result["zip_note"] = f"{exc}; the archive was not inspected."
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error,
            OSError, ValueError, struct.error) as exc:
        result["zip_error"] = _clean(f"{type(exc).__name__}: {exc}")
    return result


def _embedded_metadata(kind: str, head: bytes, stream, total: int, cancel: threading.Event | None) -> dict:
    if kind == "JPEG":
        return _jpeg_metadata(head, total)
    if kind == "TIFF":
        return _read_tiff(lambda offset, size: _read_at(stream, offset, size, total), total)
    if kind == "PNG":
        return _png_metadata(stream, total, cancel)
    if kind == "PDF":
        regions = [head]
        if total > len(head):
            start = max(len(head), total - 1024 * 1024)
            tail = _read_at(stream, start, 1024 * 1024, total)
            # Adjacent regions are searched as one, so nothing is lost at the seam.
            regions = [head + tail] if start == len(head) else [head, tail]
        return _pdf_metadata(regions, total)
    if kind == "ZIP container":
        stream.seek(0)
        return _zip_metadata(stream)
    return {}


def extract_metadata(path: str, cancel: threading.Event | None = None) -> dict:
    """Hash a file and extract filesystem and embedded document/image metadata."""
    _check_cancel(cancel)
    with _open_regular(path, MAX_METADATA_FILE_BYTES) as (source, stream, before):
        sha256, _ = _hash_stream(stream, before.st_size, cancel)
        head = _read_at(stream, 0, 1024 * 1024, before.st_size)
        kind = detect_type(head)
        if head[:4] in (b"II*\x00", b"MM\x00*"):
            kind = "TIFF"
        try:
            embedded = _embedded_metadata(kind, head, stream, before.st_size, cancel)
        except (ArithmeticError, EOFError, LookupError, TypeError, ValueError, struct.error, zlib.error) as exc:
            # The file's author controls this content; it must not cost the examiner the hash and the custody entry.
            embedded = {"parser_error": _clean(f"{type(exc).__name__}: {exc}")}
        _check_cancel(cancel)
        _verify_unchanged(source, stream, before)
        access_time_kept = _access_time_kept(stream, before)
    filesystem = {"mode": stat.filemode(before.st_mode), "inode": before.st_ino, "links": before.st_nlink,
                  "modified_utc": _iso_ns(before.st_mtime_ns), "accessed_utc": _iso_ns(before.st_atime_ns)}
    if os.name == "posix":
        filesystem.update(uid=before.st_uid, gid=before.st_gid, metadata_changed_utc=_iso_ns(before.st_ctime_ns))
    birth = _birth_ns(before)
    if birth is not None:
        filesystem["created_utc"] = _iso_ns(birth)
    result = _identity(source, before)
    result.update({"operation": "metadata", "sha256": sha256, "access_time_preserved": access_time_kept, "detected_type": kind,
                   "filesystem_metadata": filesystem, "embedded_metadata": embedded,
                   "limitations": ["Embedded metadata is author-controlled and trivially edited; corroborate it with "
                                   "independent sources.",
                                   "EXIF/PDF times often lack a timezone; they are reported as recorded.",
                                   "Filesystem times describe this copy, which may differ from the original medium."]})
    if not access_time_kept:
        result["limitations"].append(_ACCESS_TIME_LIMITATION)
    return result


# --------------------------------------------------------------------------- timeline

def build_timeline(path: str, cancel: threading.Event | None = None) -> dict:
    """Build a MACB timeline from directory metadata without opening any file."""
    _check_cancel(cancel)
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Choose a valid evidence directory.")
    root = Path(os.path.abspath(os.path.expanduser(path)))
    info = root.lstat()
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Choose an ordinary directory, not a symbolic link or junction.")
    if any(_is_link(parent.lstat()) for parent in root.parents):
        raise ValueError("Evidence directory parents cannot be symbolic links or junctions.")
    rows: list[dict] = []
    skipped: Counter[str] = Counter()
    state = {"entries": 0, "bytes": 0, "full": False}
    limits: dict[str, None] = {}  # Reasons for an incomplete timeline, in the order they were met.

    def record(relative: str, entry: os.stat_result) -> bool:
        """Add all rows of one entry, or none if they would make the result too large to save."""
        stamps: dict[int, list[str]] = {}
        stamps.setdefault(entry.st_mtime_ns, []).append("M")
        stamps.setdefault(entry.st_atime_ns, []).append("A")
        if os.name == "posix":
            stamps.setdefault(entry.st_ctime_ns, []).append("C")
        birth = _birth_ns(entry)
        if birth is not None:
            # Float seconds are rounded, so a birth time equal to another time can differ by a fraction of a microsecond.
            birth = next((other for other in stamps if abs(other - birth) < 1000), birth)
            stamps.setdefault(birth, []).append("B")
        kind = "directory" if stat.S_ISDIR(entry.st_mode) else "file" if stat.S_ISREG(entry.st_mode) else "other"
        found = []
        for nanoseconds, flags in stamps.items():
            iso = _iso_ns(nanoseconds)
            if iso is None:
                continue
            macb = "".join(flag if flag in flags else "." for flag in "MACB")
            found.append({"time": iso, "macb": macb, "path": _clean(relative, 512), "kind": kind,
                          "size_bytes": entry.st_size if kind == "file" else None})
        size = sum(len(json.dumps(row, ensure_ascii=False).encode("utf-8")) + 2 for row in found)
        if state["bytes"] + size > MAX_TIMELINE_ROW_BYTES:
            return False
        state["bytes"] += size
        rows.extend(found)
        return True

    def visit(directory: Path, relative: str, depth: int, descriptor: int | None) -> None:
        _check_cancel(cancel)
        with os.scandir(descriptor if descriptor is not None else directory) as entries:
            for entry in entries:
                _check_cancel(cancel)
                if state["full"]:
                    return
                if state["entries"] >= MAX_TIMELINE_ENTRIES:
                    limits[f"{MAX_TIMELINE_ENTRIES:,}-entry limit"] = None
                    return
                child = directory / entry.name
                try:
                    entry_info = entry.stat(follow_symlinks=False) if descriptor is not None else child.lstat()
                except OSError:
                    skipped["unreadable_entries"] += 1
                    continue
                if _is_link(entry_info):
                    skipped["links_or_junctions"] += 1
                    continue
                item = f"{relative}/{entry.name}" if relative else entry.name
                if not record(item, entry_info):
                    state["full"] = True
                    limits["size limit of a saved result"] = None
                    return
                state["entries"] += 1
                if not stat.S_ISDIR(entry_info.st_mode):
                    continue
                if depth >= MAX_TIMELINE_DEPTH:
                    skipped["depth_limit_directories"] += 1
                    limits[f"{MAX_TIMELINE_DEPTH}-level depth limit"] = None
                    continue
                child_fd = None
                try:
                    if descriptor is not None:
                        child_fd = _open_quietly(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, descriptor)
                        opened = os.fstat(child_fd)
                    else:
                        opened = child.lstat()
                    if (opened.st_dev, opened.st_ino) != (entry_info.st_dev, entry_info.st_ino) or _is_link(opened):
                        skipped["changed_directories"] += 1
                        continue
                    visit(child, item, depth + 1, child_fd)
                except OSError:
                    skipped["unreadable_directories"] += 1
                finally:
                    if child_fd is not None:
                        os.close(child_fd)

    root_fd = None
    try:
        if _DIRECTORY_FDS:
            root_fd = _open_quietly(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            opened = os.fstat(root_fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise RuntimeError("Evidence directory changed before analysis; select it again.")
        visit(root, "", 0, root_fd)
    finally:
        if root_fd is not None:
            os.close(root_fd)
    rows.sort(key=lambda row: (row["time"], row["path"]))
    by_day = Counter(row["time"][:10] for row in rows)
    result = {"operation": "timeline", "source_path": _clean(str(root), 1024), "name": _clean(root.name, 255),
              "entries_examined": state["entries"], "truncated": bool(limits), "truncation_reasons": list(limits),
              "skipped": dict(skipped),
              "event_rows": len(rows), "earliest_utc": rows[0]["time"] if rows else None,
              "latest_utc": rows[-1]["time"] if rows else None,
              "busiest_days": [{"date": day, "rows": count} for day, count in by_day.most_common(15)],
              "timeline": rows,
              "legend": "MACB: M=content modified, A=accessed, C=metadata changed (POSIX), B=created/birth where available.",
              "limitations": ["Only filesystem metadata was read; file contents were not opened.",
                              "Access times are often disabled or coarse (noatime/relatime) and listing directories "
                              "can update them on writable mounts. Mount evidence read-only.",
                              "Times of a copy reflect the copy operation unless the tool preserved them.",
                              f"At most {MAX_TIMELINE_ENTRIES:,} entries and {MAX_TIMELINE_DEPTH} directory levels; fewer "
                              "entries when long paths would make the result too large to save."]}
    _check_cancel(cancel)
    return result


# --------------------------------------------------------------------------- reporting

_MARKDOWN_ESCAPES = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;",
                                    **{char: "\\" + char for char in "\\`*_[]{}!#~^|$"}})
_BARE_LINK = re.compile(r"(?<=www)\.|:(?=//)", re.IGNORECASE)


def _cell(value: object, limit: int = 120) -> str:
    """Escape short text for running Markdown text or a table cell, so that it cannot add markup or HTML."""
    text = "—" if value is None or value == "" else _clean(value, limit)
    # A bare link would swallow the escapes that follow it, so it must not start as one.
    return _BARE_LINK.sub(lambda match: f"&#{ord(match.group())};", text.translate(_MARKDOWN_ESCAPES))


def _code(value: object, limit: int = 120, table: bool = False) -> str:
    """Show text from evidence verbatim in a code span, where markup, HTML, entities and bare links stay inert."""
    if value is None or value == "":
        return "—"
    text = _clean(value, limit)
    if table and "|" in text:
        if "\\|" in text:
            return _cell(text, limit)  # A table cannot express this pair inside a code span.
        text = text.replace("|", "\\|")
    fence = "`" * (max(map(len, re.findall("`+", text)), default=0) + 1)
    padding = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{padding}{text}{padding}{fence}"


_EXIF_TIME = re.compile(r"(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})\Z")
_EXIF_UNSET = re.compile(r"[0 ]*:[0: ]*\Z")  # Zeros or blanks mean that the clock was not set.
_EXIF_OFFSET = re.compile(r"[+-]\d{2}:\d{2}\Z")
# macOS writes both Z and an offset: D:20240102030405Z00'00'
_PDF_TIME = re.compile(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
                       r"(?:(Z)(?:00'?(?:00'?)?)?|([+-])(\d{2})'?(\d{2})?'?)?\Z")


def _parse_time(text: str) -> datetime | None:
    """Return a naive time, or a UTC time if the text names its zone; None if it is no valid, convertible time."""
    exif = _EXIF_TIME.match(text)
    if exif:
        text = "{}-{}-{}T{}:{}:{}".format(*exif.groups())
    pdf = _PDF_TIME.match(text)
    try:
        if pdf:
            year, month, day, hour, minute, second, zulu, sign, off_h, off_m = pdf.groups()
            moment = datetime(int(year), int(month or 1), int(day or 1), int(hour or 0), int(minute or 0), int(second or 0))
            if zulu or sign:
                offset = timedelta(hours=int(off_h or 0), minutes=int(off_m or 0)) * (-1 if sign == "-" else 1)
                moment = moment.replace(tzinfo=timezone(offset))
        else:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return moment if moment.tzinfo is None else moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _normalize_time(value: object, exif_offset: object = None) -> tuple[str, bool] | None:
    """Return a sortable ISO time and whether its zone is known (UTC if so); an invalid time is returned as found."""
    if not isinstance(value, str) or not value.strip() or _EXIF_UNSET.match(value.strip()):
        return None
    text = value.strip()
    moment = None
    if isinstance(exif_offset, str) and _EXIF_OFFSET.match(exif_offset) and _EXIF_TIME.match(text):
        moment = _parse_time(text.replace(":", "-", 2).replace(" ", "T") + exif_offset)
    moment = moment or _parse_time(text)
    return (text, False) if moment is None else (moment.isoformat(), moment.tzinfo is not None)


def consolidated_timeline(records: list[dict], custody: list[dict]) -> list[dict]:
    """Merge times recorded by lab results and custody events into one ordered list.

    Values that are no valid time cannot be ordered; they follow last, with ``interpreted`` set to False.
    """
    events: list[dict] = []

    def add(time: object, source: str, description: str, reference: str, exif_offset: object = None) -> None:
        normalized = _normalize_time(time, exif_offset)
        if normalized:
            events.append({"time": _clean(normalized[0], 60), "source": source, "description": _clean(description, 300),
                           "reference": reference, "timezone_known": normalized[1],
                           "interpreted": _parse_time(normalized[0]) is not None})

    for record in records:
        result, ref = record.get("result", {}), f"result #{record.get('id', '?')}"
        module = record.get("module")
        if module == "timeline":
            for row in result.get("timeline", []):
                add(row.get("time"), "filesystem", f"{row.get('macb')} {row.get('path')}", ref)
        elif module == "disk_image":
            for fs in result.get("filesystems", []):
                for field, text in (("created_utc", "filesystem created"), ("last_mount_utc", "last mounted"),
                                    ("last_write_utc", "last written"), ("last_check_utc", "last checked")):
                    add(fs.get(field), "disk image", f"{fs.get('filesystem')} at {fs.get('location')} {text}", ref)
        elif module == "metadata":
            embedded = result.get("embedded_metadata", {})
            for field, offset_field in (("date_time_original", "offset_time_original"),
                                        ("date_time_digitized", "offset_time_digitized"), ("modified", "offset_time")):
                add(embedded.get(field), "embedded EXIF", f"{result.get('name')} {field}", ref, embedded.get(offset_field))
            for field in ("creationdate", "moddate"):
                add(embedded.get("pdf_info", {}).get(field), "embedded PDF", f"{result.get('name')} {field}", ref)
            for field in ("created", "modified", "lastPrinted", "creation-date", "date"):
                for group in ("core_properties", "odf_meta"):
                    add(embedded.get(group, {}).get(field), "document properties", f"{result.get('name')} {field}", ref)
            add(embedded.get("png_modified_utc"), "embedded PNG", f"{result.get('name')} tIME", ref)
        elif module == "evidence":
            add(result.get("acquired_at") or result.get("verified_at"), "examination",
                f"{result.get('operation')} of {result.get('name')} ({result.get('outcome', 'baseline')})", ref)
    for event in custody:
        add(event.get("created_at"), "custody", f"{event.get('action')} by {event.get('examiner')}: {event.get('evidence')}",
            f"custody #{event.get('sequence')}")
    events.sort(key=lambda item: (not item["interpreted"], item["time"]))
    return events


def _limit_events(events: list[dict], limit: int) -> list[dict | int]:
    """Keep both ends of an ordered list; a number in the result is the count of rows left out at that place.

    Examination and custody rows are always the newest and have their own sections. They get at
    most a quarter of a full list, so they cannot push out the newest times from the evidence.
    """
    if len(events) <= limit:
        return list(events)
    own = [index for index, event in enumerate(events) if event["source"] in ("examination", "custody")]
    evidence = [index for index, event in enumerate(events) if event["source"] not in ("examination", "custody")]
    own_share = max(limit - len(evidence), min(len(own), limit // 4))
    keep: list[int] = []
    for indexes, share in ((evidence, limit - own_share), (own, own_share)):
        keep += indexes if len(indexes) <= share else indexes[:share - share // 2] + indexes[len(indexes) - share // 2:]
    selected: list[dict | int] = []
    previous = -1
    for index in [*sorted(keep), len(events)]:
        if index - previous > 1:
            selected.append(index - previous - 1)
        if index < len(events):
            selected.append(events[index])
        previous = index
    return selected


def _event_table(events: list[dict], limit: int) -> list[str]:
    lines = ["| Time | Source | Event | Reference |", "| --- | --- | --- | --- |"]
    selected = _limit_events(events, limit)
    for event in selected:
        if isinstance(event, int):
            lines.append(f"| … | | {event} rows omitted here | |")
            continue
        time = event["time"] if event["interpreted"] else _code(event["time"], 60, table=True)
        reference = _cell(event["reference"]).replace("\\#", "#")  # "#" only needs escaping at the ends of a line.
        lines.append(f"| {time}{'' if event['timezone_known'] else ' *'} | {_cell(event['source'])} | "
                     f"{_code(event['description'], 200, table=True)} | {reference} |")
    omitted = sum(event for event in selected if isinstance(event, int))
    if omitted:
        lines += ["", f"**{omitted} of {len(events)} rows omitted; the first and last rows are shown. "
                      "See the saved results for the rest.**"]
    return lines


def _evidence_register(records: list[dict]) -> list[dict]:
    """List every baselined file once; files with the same content stay separate entries.

    ``verifications`` are the checks of the file itself. ``elsewhere`` are those of files at paths without a baseline;
    entries with the same hash share that one list, because nothing but the hash ties such a check to a baseline.
    """
    evidence = [record for record in sorted(records, key=lambda item: item.get("id", 0))
                if record.get("module") == "evidence" and isinstance(record.get("result", {}).get("sha256"), str)]
    register: dict[tuple, dict] = {}
    elsewhere: dict[object, list[dict]] = {}

    def entry(digest: object, result: dict) -> dict:
        return register.setdefault((digest, result.get("source_path")), {
            "sha256": digest, "name": result.get("name"), "size_bytes": result.get("size_bytes"),
            "source_path": result.get("source_path"), "baselines": [], "verifications": [],
            "elsewhere": elsewhere.setdefault(digest, [])})

    for record in evidence:
        result = record["result"]
        if result.get("operation") == "acquisition":
            entry(result["sha256"], result)["baselines"].append({
                "record": record.get("id"), "accessed_utc": result.get("accessed_utc"),
                "access_time_preserved": result.get("access_time_preserved")})
    baselined = set(elsewhere)
    for record in evidence:
        result = record["result"]
        if result.get("operation") == "acquisition":
            continue
        digest = result.get("expected_sha256") if result.get("operation") == "verification" else result["sha256"]
        # The recorded hash is all that ties a verification to a baseline. The same path decides
        # between equal files; a file from elsewhere is a check of every baseline with that hash.
        own = (digest, result.get("source_path")) in register or digest not in baselined
        (entry(digest, result)["verifications"] if own else elsewhere[digest]).append({
            "record": record.get("id"), "outcome": result.get("outcome"), "source_path": result.get("source_path")})
    return list(register.values())


def _checks_from_elsewhere(register: list[dict]) -> dict[str, list[dict]]:
    """Return the checks of files from elsewhere once per expected hash; whatever is no match comes first."""
    groups = {item["sha256"]: item["elsewhere"] for item in register if item["elsewhere"]}
    return {digest: sorted(checks, key=lambda check: check["outcome"] == "match") for digest, checks in groups.items()}


def _mismatches(register: list[dict]) -> list[int]:
    groups = [*(item["verifications"] for item in register), *_checks_from_elsewhere(register).values()]
    return sorted(check["record"] for checks in groups for check in checks if check["outcome"] == "mismatch")


def _outcome_text(counts: Counter[str]) -> str:
    return ", ".join(f"{counts[outcome]} {outcome}" for outcome in sorted(counts, key=lambda outcome: outcome == "match"))


def _register_tables(register: list[dict]) -> tuple[list[str], list[str]]:
    """Render the register, and apart from it the checks that would otherwise be repeated in many of its rows."""
    lines = ["| Evidence | Source | Size (bytes) | SHA-256 baseline | Baseline record | Verifications |",
             "| --- | --- | ---: | --- | --- | --- |"]
    elsewhere = _checks_from_elsewhere(register)
    rows = Counter(item["sha256"] for item in register)
    # Many files with the same content and many checks of copies would fill the report with rows times checks.
    listed = {digest: _cell(_outcome_text(Counter(str(check["outcome"]) for check in checks)))
              for digest, checks in elsewhere.items() if max(len(checks), rows[digest]) > MAX_REPORT_INLINE_CHECKS}
    for item in register:
        checks = [f"#{check['record']} {_cell(check['outcome'])}" for check in item["verifications"]]
        others = elsewhere.get(item["sha256"], [])
        if item["sha256"] in listed:
            checks.append(f"{len(others)} of files from elsewhere: {listed[item['sha256']]} (listed below)")
        else:
            checks += [f"#{check['record']} {_cell(check['outcome'])} ({_code(check['source_path'], 300, table=True)})"
                       for check in others]
        baselines = ", ".join(f"#{baseline['record']}" for baseline in item["baselines"]) or "not recorded"
        lines.append(f"| {_code(item['name'], table=True)} | {_code(item['source_path'], 300, table=True)} | "
                     f"{_cell(item['size_bytes'])} | {_digest(item['sha256'])} | {baselines} | {'; '.join(checks) or 'none'} |")
    details = []
    for digest, outcomes in listed.items():
        details += ["", f"Verifications of files from elsewhere against the baseline hash {_digest(digest)}, which count for "
                        f"every file with that hash: {outcomes}.", "",
                    "| Record | Outcome | Verified file |", "| --- | --- | --- |"]
        details += [f"| #{check['record']} | {_cell(check['outcome'])} | {_code(check['source_path'], 300, table=True)} |"
                    for check in elsewhere[digest]]
    return lines, details


def _digest(value: object) -> str:
    text = _clean(value, 64)
    return f"`{text}`" if text.isalnum() and text.isascii() else _cell(text, 64)


_REPORTED_METADATA = ("camera_make", "camera_model", "software", "artist", "date_time_original", "gps", "pdf_info",
                      "pdf_unattributed_values", "pdf_signals", "core_properties", "app_properties", "document_signals",
                      "odf_meta")


def _finding_lines(record: dict) -> list[str]:
    result, module = record.get("result", {}), record.get("module")
    if module == "disk_image":
        lines = [f"Format: {_cell(result.get('image_format'))}; scheme: {_cell(result.get('partition_scheme'))}; "
                 f"partitions: {len(result.get('partitions', []))}"]
        filesystems = result.get("filesystems", [])
        lines += [f"{_cell(fs.get('location'))}: {_cell(fs.get('filesystem'))}"
                  + (f" (label {_code(fs.get('volume_label'))})" if fs.get("volume_label") else "")
                  for fs in filesystems[:MAX_REPORT_FILESYSTEMS]]
        rest = Counter(str(fs.get("filesystem")) for fs in filesystems[MAX_REPORT_FILESYSTEMS:])
        if rest:
            lines.append(f"{sum(rest.values())} more locations not shown: "
                         + ", ".join(f"{_cell(name)} ({count})" for name, count in rest.most_common()))
        if result.get("filesystem_probes_truncated"):
            lines.append(f"Only the first {len(filesystems)} locations were examined for filesystems; the image has more.")
        gpt = result.get("gpt") or {}
        if gpt.get("entries_truncated"):
            lines.append(f"The GPT declares {_cell(gpt.get('entries_declared'))} entries; not all of them were read.")
        lines += [f"GPT problem: {_cell(problem)}" for problem in gpt.get("problems") or []]
        lines += [f"MBR problem: {_cell(problem)}" for problem in (result.get("mbr") or {}).get("problems") or []]
        return lines
    if module == "memory":
        indicators = result.get("indicators", {})
        lines = [f"Format: {_cell(result.get('image', {}).get('format'))}; scanned {result.get('bytes_scanned', 0):,} bytes"
                 + (" (truncated)" if result.get("scan_truncated") else "")]
        for name in ("urls", "ipv4", "emails"):
            group = indicators.get(name, {})
            unique, omitted = group.get("unique", 0), group.get("omitted_occurrences", 0)
            line = f"{name}: {unique} unique"
            if omitted:
                line = f"{name}: {unique}+ unique (limit reached; {omitted} occurrences omitted)"
            top = ", ".join(_code(item.get("value"), 80) for item in group.get("items", [])[:5])
            if top:
                line += f" — top of the first {unique} values only: {top}" if omitted else f" — top: {top}"
            lines.append(line)
        lines += [f"Review signal {_cell(item['signal'])}: {item['count']} (first offset {item['first_offset']})"
                  for item in result.get("review_signals", [])]
        markers = result.get("private_key_markers", {})
        offsets = markers.get("offsets", [])
        total = markers.get("count", len(offsets))
        if total > len(offsets):
            lines.append(f"Private key markers: {total} found, the first {len(offsets)} offsets recorded; key material not copied.")
        elif offsets:
            # Without a total, a full list means that there may be more.
            more = "at least " if "count" not in markers and len(offsets) >= MAX_KEY_OFFSETS else ""
            lines.append(f"Private key markers at {more}{len(offsets)} offset(s); key material not copied.")
        return lines
    if module == "metadata":
        embedded = result.get("embedded_metadata", {})
        lines = [f"{_code(result.get('name'))} ({_cell(result.get('detected_type'))}), SHA-256 {_digest(result.get('sha256'))}"]
        lines += [f"{key}: {_code(json.dumps(embedded[key], ensure_ascii=False, sort_keys=True), 300)}"
                  for key in embedded if key in _REPORTED_METADATA and embedded[key] not in ({}, None)]
        remarks = [key for key in embedded if key.endswith(("_note", "_error"))]
        lines += [f"{key}: {(_cell if key.endswith('_note') else _code)(embedded[key], 1000)}" for key in remarks]
        if embedded.get("pdf_info") and "pdf_info_object" not in embedded:
            lines.append("The pdf_info values were recorded by version 0.3.0 or earlier, which could take them from a bookmark "
                         "or an attachment. Extract the metadata again to confirm them.")
        others = sorted(key for key in embedded if key not in _REPORTED_METADATA and key not in remarks
                        and key != "pdf_info_object")
        if others:
            lines.append("Also recorded in the saved result: " + ", ".join(_cell(key) for key in others))
        return lines
    if module == "timeline":
        reasons = ", ".join(_cell(reason) for reason in result.get("truncation_reasons") or [])
        lines = [f"{result.get('entries_examined', 0)} entries, {result.get('event_rows', 0)} MACB rows, "
                 f"{_cell(result.get('earliest_utc'))} → {_cell(result.get('latest_utc'))}"
                 + (f" (truncated{': ' + reasons if reasons else ''})" if result.get("truncated") else ""),
                 "Busiest days: " + ", ".join(f"{_cell(day['date'])} ({day['rows']})" for day in result.get("busiest_days", [])[:5])]
        if result.get("skipped"):
            lines.append("Not examined: " + ", ".join(f"{_cell(why)} ({count})" for why, count in result["skipped"].items()))
        return lines
    return []


def _omission_notice(omitted: dict[str, int] | None) -> str:
    """Say how many saved results a report does not cover; empty when it covers all."""
    omitted = {module: count for module, count in (omitted or {}).items() if count}
    if not omitted:
        return ""
    return (f"INCOMPLETE: {sum(omitted.values())} older saved results of this case were not loaded, because they exceed the "
            f"report's limits ({', '.join(f'{module}: {count}' for module, count in omitted.items())}).")


def case_report(project: str, examiner: str, records: list[dict], custody: list[dict], chain: dict,
                omitted: dict[str, int] | None = None) -> str:
    """Render a Markdown case report from saved results and the custody log.

    ``omitted`` counts, per module, the saved results the caller had to leave out of ``records``.
    """
    generated = datetime.now(timezone.utc).isoformat()
    lab = [record for record in records if record.get("module") in LAB_MODULES[1:]]
    drafts = sorted((record for record in records if record.get("module") == "assistant"), key=lambda item: item.get("id", 0))
    omitted = omitted or {}
    notice = _omission_notice(omitted)
    lines = [f"# Case report — {_cell(project, 100)}", "",
             f"- Generated (UTC): {generated}",
             f"- Examiner: {_cell(examiner, 100)}",
             f"- Tool: NetworkLuki CyberLab {__version__} — Digital Forensics Intelligence Lab",
             f"- Custody chain: {'VALID' if chain.get('valid') else 'INVALID — see problems below'} "
             f"({chain.get('events', 0)} events)",
             f"- Custody head hash: {_digest(chain.get('head_hash') or 'none')}", ""]
    if notice:
        lines += [f"**{_cell(notice, 600)}**", ""]
    lines += ["> Record the custody head hash outside this computer (for example in a signed case note). "
              "Anyone with write access to the local database can rebuild the chain; the external copy is what makes "
              "later tampering detectable.", "",
              "File names, paths, metadata values, notes and AI text in `code formatting` are copied as found and are not "
              "statements by this tool. Hashes, verification outcomes, counts, decimal coordinates and parser messages are results "
              "of this tool, also where they appear in code formatting.", "",
              "## 1. Evidence register", ""]
    register = _evidence_register(records)
    if omitted.get("evidence"):
        lines += [f"**WARNING: this register is incomplete. {omitted['evidence']} older baseline or verification records "
                  "were not loaded, and a mismatch among them is not shown here.**", ""]
    if register:
        table, details = _register_tables(register)
        lines += table
        mismatches = _mismatches(register)
        if mismatches:
            lines += ["", "**WARNING: at least one verification did not match its baseline.** "
                          f"Records: {', '.join(f'#{number}' for number in mismatches)}."]
        if not all(item["baselines"] for item in register):
            lines += ["", "Where no baseline is recorded, the hash is the expected value that was entered for the verification."]
        baselines = sorted((baseline for item in register for baseline in item["baselines"]), key=lambda baseline: baseline["record"])
        changed = [baseline for baseline in baselines if baseline["access_time_preserved"] is False]
        unknown = [f"#{baseline['record']}" for baseline in baselines if baseline["access_time_preserved"] is None]
        if changed:
            lines += ["", "Hashing may have updated the last-access time of these files. The time from before the baseline was:", ""]
            lines += [f"- Baseline #{baseline['record']}: {_cell(baseline['accessed_utc'])}" for baseline in changed]
        if unknown:
            lines += ["", "Recorded by version 0.3.0 or earlier, which did not store the original last-access time: baseline "
                          f"{', '.join(unknown)}. Access times (A) of these files in the timeline can come from CyberLab itself."]
        lines += details
    elif not omitted.get("evidence"):
        lines.append("No evidence baseline has been recorded for this case.")
    lines += ["", "## 2. Analyses", ""]
    if not lab:
        lines += ["No disk, memory, metadata or timeline analysis has been saved." if not any(map(omitted.get, LAB_MODULES[1:]))
                  else "No disk, memory, metadata or timeline analysis could be loaded within the limits.", ""]
    for record in sorted(lab, key=lambda item: item.get("id", 0)):
        lines += [f"### Result #{record.get('id')} — {_cell(record.get('module'))} — {_cell(record.get('created_at'))}",
                  f"Source: {_code(record.get('result', {}).get('source_path'), 300)}", ""]
        lines += [f"- {line}" for line in _finding_lines(record)] + [""]
    lines += ["## 3. Reconstructed timeline", "",
              "Times marked * were recorded without a timezone and are shown as found.", ""]
    events = consolidated_timeline(records, custody)
    ordered = [event for event in events if event["interpreted"]]
    if ordered:
        lines += _event_table(ordered, MAX_REPORT_TIMELINE_ROWS)
    else:
        lines.append("No timestamped events are available.")
    if len(ordered) < len(events):
        lines += ["", "### Times that could not be interpreted", "",
                  "These values are not valid times or cannot be converted to UTC. They are shown as recorded and have no "
                  "place in the order above.", "", *_event_table(events[len(ordered):], MAX_REPORT_UNREADABLE_TIMES)]
    lines += ["", "## 4. Chain of custody", ""]
    if custody:
        lines += ["| # | Time (UTC) | Action | Examiner | Evidence | SHA-256 | Note | Entry hash |",
                  "| ---: | --- | --- | --- | --- | --- | --- | --- |"]
        for event in custody:
            lines.append(f"| {_cell(event['sequence'])} | {_cell(event['created_at'], 40)} | {_cell(event['action'])} | "
                         f"{_cell(event['examiner'])} | {_code(event['evidence'], 160, table=True)} | "
                         f"{_digest(event['evidence_sha256']) if event.get('evidence_sha256') else '—'} | "
                         f"{_code(event.get('note'), 200, table=True)} | {_digest(event['entry_hash'][:16])}… |")
    else:
        lines.append("No custody events recorded.")
    problems = chain.get("problems", [])
    if problems:
        lines += ["", *(f"- Chain problem: {_cell(problem, 200)}" for problem in problems)]
    lines += ["", "## 5. AI-assisted hypotheses (unverified)", ""]
    earlier = max(0, len(drafts) - MAX_REPORT_DRAFTS) + omitted.get("assistant", 0)
    if earlier:
        lines += [f"{earlier} earlier drafts are not shown.", ""]
    for record in drafts[-MAX_REPORT_DRAFTS:]:
        result = record.get("result", {})
        lines += [f"### Draft #{record.get('id')} — model {_code(result.get('model'))}, input SHA-256 "
                  f"{_digest(result.get('input_sha256'))}", ""]
        response = str(result.get("response", "")).splitlines()
        # Two trailing spaces keep the draft's own line breaks.
        lines += [f"> {_code(line, 400)}  " if line.strip() else ">" for line in response[:MAX_REPORT_DRAFT_LINES]] + [""]
        if len(response) > MAX_REPORT_DRAFT_LINES:
            lines += [f"{len(response) - MAX_REPORT_DRAFT_LINES} more lines of this draft are not shown; see the saved result.", ""]
    if not drafts and not earlier:
        lines.append("No AI drafts are stored for this case.")
    lines += ["", "## 6. Limitations", "",
              "- Results are observations produced by bounded, read-only parsers; they are not a validated forensic suite.",
              "- AI drafts are hypotheses to test, not findings. Verify every claim against the original evidence.",
              "- The custody log is hash-chained but not signed. Preserve the head hash externally.",
              "- Local results are stored unencrypted. Handle this report according to the case's confidentiality.", ""]
    return "\n".join(lines)


def _brief_timeline(events: list[dict], limit: int) -> list[str]:
    ordered = [event for event in events if event["interpreted"]]
    lines = []
    for heading, group, size in (("TIMELINE (first and last events, * = timezone unknown):", ordered, limit),
                                 ("TIMES THAT COULD NOT BE INTERPRETED (not ordered):", events[len(ordered):], limit // 6)):
        if group:
            lines.append(heading)
        for event in _limit_events(group, size):
            lines.append(f"  … {event} events omitted" if isinstance(event, int) else
                         f"  {event['time']}{'' if event['timezone_known'] else '*'} [{event['source']}] "
                         f"{_clean(event['description'], 160)} ({event['reference']})")
    return lines


def hypothesis_brief(project: str, records: list[dict], custody: list[dict], chain: dict,
                     omitted: dict[str, int] | None = None) -> str:
    """Compact, reviewable case summary for the AI assistant's evidence field."""
    sections = [f"CASE: {_clean(project, 100)}",
                f"CUSTODY CHAIN: {'valid' if chain.get('valid') else 'INVALID'}; {chain.get('events', 0)} events"]
    notice = _omission_notice(omitted)
    if notice:
        sections.append(notice)
    register = _evidence_register(records)
    mismatches = _mismatches(register)
    if mismatches:
        # Named first, because a long register is cut at the end.
        rest = len(mismatches) - MAX_BRIEF_MISMATCHES
        sections.append(f"WARNING: {len(mismatches)} verification(s) did not match the baseline: "
                        + ", ".join(f"#{number}" for number in mismatches[:MAX_BRIEF_MISMATCHES])
                        + (f" and {rest} more" if rest > 0 else ""))
    if register:
        sections.append("EVIDENCE:")
        shared = {digest: Counter(str(check["outcome"]) for check in checks)
                  for digest, checks in _checks_from_elsewhere(register).items()}
        for item in register:
            own = [check["outcome"] for check in item["verifications"]]
            if len(own) + len(item["elsewhere"]) <= MAX_REPORT_INLINE_CHECKS:
                outcomes = own + [check["outcome"] for check in item["elsewhere"]]
            else:
                outcomes = _outcome_text(Counter(map(str, own)) + shared.get(item["sha256"], Counter()))
            sections.append(f"- {_clean(item['name'])} sha256={item['sha256']} "
                            f"baseline={','.join('#' + str(baseline['record']) for baseline in item['baselines']) or 'not recorded'} "
                            f"verifications={outcomes}")
    for record in sorted((r for r in records if r.get("module") in LAB_MODULES[1:]), key=lambda r: r.get("id", 0)):
        sections.append(f"RESULT #{record.get('id')} ({record.get('module')}):")
        sections += [f"  {line}" for line in _finding_lines(record)]
    # The timeline is fitted first, so a long list of findings cannot cut off the newest events.
    events = consolidated_timeline(records, custody)
    limit = MAX_BRIEF_TIMELINE_ROWS
    timeline = "\n".join(["", *_brief_timeline(events, limit)]) if events else ""
    while len(timeline.encode("utf-8")) > MAX_BRIEF_BYTES // 2 and limit > 6:
        limit //= 2
        timeline = "\n".join(["", *_brief_timeline(events, limit)])
    encoded = "\n".join(sections).encode("utf-8")
    room = MAX_BRIEF_BYTES - len(timeline.encode("utf-8"))
    if len(encoded) > room:
        marker = "\n[brief truncated here to the AI evidence limit; review saved results for the rest]"
        encoded = encoded[:room - len(marker.encode("utf-8"))].decode("utf-8", "ignore").encode("utf-8") + marker.encode("utf-8")
    return encoded.decode("utf-8") + timeline


HYPOTHESIS_QUESTION = (
    "Propose up to three competing hypotheses for the sequence of events in this case. For each hypothesis, "
    "list supporting observations and contradicting or missing observations with their result IDs, offsets or "
    "timestamps, state what evidence would falsify it, and suggest the next verification steps. Label every "
    "statement as observed fact or hypothesis, and do not treat indicators as confirmed compromise."
)
