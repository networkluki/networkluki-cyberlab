"""DNSSEC validation (RFC 4033-4035, 5155, 6840, 8624, 9276) for infrastructure collection.

Signature verification is implemented with the standard library only. It handles public data:
DNSKEYs, RRSIGs and signed records. No private key is ever processed, so constant-time
arithmetic is not required. Supported algorithms: RSASHA256 (8), RSASHA512 (10),
ECDSAP256SHA256 (13), ECDSAP384SHA384 (14) and ED25519 (15). A zone whose DS set lists no
supported algorithm is treated as insecure, as RFC 4035 section 5.2 requires.

Resource limits address KeyTrap (CVE-2023-50387) and NSEC3 hashing (CVE-2023-50868):
signatures per RRset and signature checks per RRset and per validation are capped, each key tag
is computed once, the denial records of a response are verified once, RSA public exponents are
limited to 64 bits, and NSEC3 with more than 100 iterations is treated as insecure (RFC 9276
section 3.2).

A verdict covers exactly the records reached from the queried name: every CNAME (or DNAME) on the
way is validated in its own zone, and so is the answer or denial at the end of it.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import functools
import hashlib
import hmac
import struct
import time

# IANA root trust anchors (KSK-2017 and KSK-2024). Cross-checked against Ubuntu dns-root-data
# 2024071801 (/usr/share/dns/root.ds) on 2026-12-08.
ROOT_TRUST_ANCHORS = (
    (20326, 8, 2, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
    (38696, 8, 2, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
)
SUPPORTED_ALGORITHMS = {8: "RSASHA256", 10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519"}
ALGORITHM_NAMES = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
                   12: "ECC-GOST", 16: "ED448", **SUPPORTED_ALGORITHMS}
DIGESTS = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}
T_NS, T_CNAME, T_SOA, T_PTR, T_MX, T_DS, T_RRSIG, T_NSEC, T_DNSKEY, T_NSEC3 = 2, 5, 6, 12, 15, 43, 46, 47, 48, 50
T_SRV, T_DNAME = 33, 39
MAX_SIGNATURE_CHECKS_PER_RRSET = 8
MAX_SIGNATURE_CHECKS = 200
MAX_NSEC3_ITERATIONS = 100
MAX_KEYS = 32
MAX_RRSIGS_PER_RRSET = 32  # one for every key that is read, and several times what an algorithm rollover needs
MAX_RECORDS = 500  # per section of a response
MAX_REASON = 500  # characters; reasons quote names and key tags that the other side chooses
MAX_CHAIN_QUERIES = 40
MAX_DEPTH = 16
MAX_ALIASES = 16
MIN_RSA_BITS, MAX_RSA_BITS = 1024, 4096
MAX_RSA_EXPONENT_BITS = 64  # one check with a kilobyte exponent takes seconds and cannot be interrupted

Name = tuple  # tuple of lower-case label bytes, root == ()


class ValidationLimit(RuntimeError):
    """A resource limit was reached; the result is indeterminate."""


class LookupFailed(RuntimeError):
    """A DS or DNSKEY query got no usable answer; the names that need it are indeterminate."""


# --------------------------------------------------------------------------- names and wire format

def name_from_text(text: str) -> Name:
    text = text.strip().rstrip(".")
    return tuple(label.lower().encode("ascii") for label in text.split(".")) if text else ()


def name_to_text(name: Name) -> str:
    """RFC 1035 section 5.1 text; a dot or an unprintable byte inside a label is escaped, so two names never look equal."""
    return ".".join("".join(chr(byte) if 0x21 <= byte <= 0x7E and byte not in b".\\" else f"\\{byte:03d}" for byte in label)
                    for label in name) or "."


def name_wire(name: Name) -> bytes:
    return b"".join(bytes([len(label)]) + label for label in name) + b"\x00"


def canonical_key(name: Name) -> tuple:
    """RFC 4034 section 6.1 order: compare labels right to left as lower-case octets."""
    return tuple(reversed(name))


def is_subdomain(name: Name, parent: Name) -> bool:
    return len(name) >= len(parent) and (not parent or name[-len(parent):] == parent)


def _read_name(message: bytes, offset: int) -> tuple[Name, int]:
    labels, jumps, end, length = [], 0, None, 1
    while True:
        if offset >= len(message):
            raise ValueError("Truncated DNS name")
        size = message[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(message) or jumps >= 32:
                raise ValueError("Invalid DNS name compression")
            end = offset + 2 if end is None else end
            offset = ((size & 0x3F) << 8) | message[offset + 1]
            jumps += 1
            continue
        if size & 0xC0:
            raise ValueError("Unsupported DNS label type")
        offset += 1
        if size == 0:
            break
        label = message[offset:offset + size]
        if len(label) != size:
            raise ValueError("Truncated DNS label")
        length += size + 1
        if length > 255:
            raise ValueError("DNS name exceeds 255 octets")
        labels.append(label.lower())
        offset += size
    return tuple(labels), (end if end is not None else offset)


@dataclass(frozen=True)
class RR:
    name: Name
    rtype: int
    ttl: int
    rdata: bytes  # canonical RDATA: names expanded, lower-cased where RFC 4034/6840 require


def canonical_rdata(message: bytes, rtype: int, start: int, size: int) -> bytes:
    """Expand and lower-case the names in RDATA. ValueError when a name does not end where the RDATA says it does:
    such a record would take part of its value from the records that follow it."""
    end = start + size
    if end > len(message):
        raise ValueError("Truncated RDATA")
    fixed = {T_NS: 0, T_CNAME: 0, T_PTR: 0, T_DNAME: 0, T_MX: 2, T_SRV: 6}.get(rtype)
    if fixed is not None and (size > fixed or not fixed):
        name, offset = _read_name(message, start + fixed)
        if offset != end:
            raise ValueError("RDATA does not end where its name ends")
        return message[start:start + fixed] + name_wire(name)
    if rtype == T_SOA:
        mname, offset = _read_name(message, start)
        rname, offset = _read_name(message, offset)
        if offset + 20 != end:
            raise ValueError("SOA RDATA does not end where its values end")
        return name_wire(mname) + name_wire(rname) + message[offset:end]
    if rtype == T_RRSIG and size >= 19:
        signer, offset = _read_name(message, start + 18)
        if offset > end:
            raise ValueError("Truncated RRSIG")
        return message[start:start + 18] + name_wire(signer) + message[offset:end]
    if rtype == T_NSEC:
        # RFC 6840 section 5.1: the Next Domain Name is not down-cased. It is never compressed.
        offset, labels = start, []
        while True:
            if offset >= end:
                raise ValueError("Truncated NSEC")
            length = message[offset]
            if length & 0xC0:
                raise ValueError("Compressed NSEC next name")
            labels.append(message[offset:offset + 1 + length])
            offset += 1 + length
            if length == 0:
                break
        return b"".join(labels) + message[offset:end]
    return message[start:end]


def parse_message(message: bytes) -> dict:
    """Parse header, question, answer and authority sections into RRs with canonical RDATA.

    ValidationLimit when a section is too large to be read as a whole; a part of it cannot be judged.
    """
    if len(message) < 12:
        raise ValueError("Short DNS message")
    identifier, flags, qdcount, ancount, nscount, _ = struct.unpack(">HHHHHH", message[:12])
    if max(ancount, nscount) > MAX_RECORDS:
        raise ValidationLimit(f"More than {MAX_RECORDS} records in one section of a response.")
    offset = 12
    question = None
    for _ in range(qdcount):
        qname, offset = _read_name(message, offset)
        qtype = struct.unpack(">H", message[offset:offset + 2])[0]
        question = (qname, qtype)
        offset += 4
    sections = []
    for count in (ancount, nscount):
        records = []
        for _ in range(count):
            owner, offset = _read_name(message, offset)
            if offset + 10 > len(message):
                raise ValueError("Truncated RR")
            rtype, rclass, ttl, size = struct.unpack(">HHIH", message[offset:offset + 10])
            offset += 10
            if rclass == 1:
                records.append(RR(owner, rtype, ttl, canonical_rdata(message, rtype, offset, size)))
            offset += size
        sections.append(records)
    return {"id": identifier, "rcode": flags & 0xF, "flags": flags, "question": question,
            "answer": sections[0], "authority": sections[1]}


def type_bitmap(data: bytes) -> set[int]:
    types, offset = set(), 0
    while offset + 2 <= len(data):
        window, length = data[offset], data[offset + 1]
        if not 1 <= length <= 32 or offset + 2 + length > len(data):
            raise ValueError("Invalid type bitmap")
        for index, byte in enumerate(data[offset + 2:offset + 2 + length]):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.add(window * 256 + index * 8 + bit)
        offset += 2 + length
    return types


# --------------------------------------------------------------------------- record structures

@dataclass(frozen=True)
class DNSKEY:
    flags: int
    protocol: int
    algorithm: int
    key: bytes
    rdata: bytes

    @functools.cached_property
    def tag(self) -> int:  # every RRSIG is compared with it, and a key can have kilobytes
        return key_tag(self.rdata)

    @property
    def usable(self) -> bool:
        return self.protocol == 3 and bool(self.flags & 0x0100) and not self.flags & 0x0080


def parse_dnskey(rdata: bytes) -> DNSKEY:
    if len(rdata) < 5:
        raise ValueError("Short DNSKEY")
    flags, protocol, algorithm = struct.unpack(">HBB", rdata[:4])
    return DNSKEY(flags, protocol, algorithm, rdata[4:], rdata)


def key_tag(rdata: bytes) -> int:
    """RFC 4034 appendix B (algorithm 1 is not supported and not special-cased)."""
    total = sum(byte << 8 if index % 2 == 0 else byte for index, byte in enumerate(rdata))
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


@dataclass(frozen=True)
class RRSIG:
    type_covered: int
    algorithm: int
    labels: int
    original_ttl: int
    expiration: int
    inception: int
    key_tag: int
    signer: Name
    signature: bytes
    header: bytes  # RDATA without the signature, signer in canonical wire form


def parse_rrsig(rdata: bytes) -> RRSIG:
    if len(rdata) < 19:
        raise ValueError("Short RRSIG")
    covered, algorithm, labels, ttl, expiration, inception, tag = struct.unpack(">HBBIIIH", rdata[:18])
    signer, offset = _read_name(rdata, 18)
    return RRSIG(covered, algorithm, labels, ttl, expiration, inception, tag, signer, rdata[offset:], rdata[:offset])


def ds_digest(owner: Name, dnskey_rdata: bytes, digest_type: int) -> bytes:
    return DIGESTS[digest_type](name_wire(owner) + dnskey_rdata).digest()


# --------------------------------------------------------------------------- cryptography (verify only)

_DIGEST_INFO = {8: (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
                10: (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440"))}


def rsa_verify(key: bytes, signature: bytes, data: bytes, algorithm: int) -> bool:
    """RFC 3110 key, RSASSA-PKCS1-v1_5 by comparing the full expected encoding (no parsing)."""
    if not key:
        return False
    if key[0]:
        exponent_length, offset = key[0], 1
    else:
        if len(key) < 3:
            return False
        exponent_length, offset = int.from_bytes(key[1:3], "big"), 3
    exponent_bytes, modulus_bytes = key[offset:offset + exponent_length], key[offset + exponent_length:]
    if len(exponent_bytes) != exponent_length or not exponent_length or not modulus_bytes \
            or exponent_bytes[0] == 0 or modulus_bytes[0] == 0:
        return False
    exponent, modulus = int.from_bytes(exponent_bytes, "big"), int.from_bytes(modulus_bytes, "big")
    if not MIN_RSA_BITS <= modulus.bit_length() <= MAX_RSA_BITS or exponent < 3 or exponent % 2 == 0 \
            or exponent.bit_length() > MAX_RSA_EXPONENT_BITS:
        return False
    size = len(modulus_bytes)
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    hash_function, prefix = _DIGEST_INFO[algorithm]
    encoded = prefix + hash_function(data).digest()
    if size < len(encoded) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (size - len(encoded) - 3) + b"\x00" + encoded
    return hmac.compare_digest(pow(value, exponent, modulus).to_bytes(size, "big"), expected)


@dataclass(frozen=True)
class Curve:
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    size: int


P256 = Curve(p=2**256 - 2**224 + 2**192 + 2**96 - 1, a=-3,
             b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
             gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
             n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, size=32)
P384 = Curve(p=2**384 - 2**128 - 2**96 + 2**32 - 1, a=-3,
             b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
             gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
             gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
             n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973, size=48)


def _jacobian_double(point, curve: Curve):
    x, y, z = point
    if z == 0 or y == 0:
        return (0, 1, 0)
    p = curve.p
    yy = y * y % p
    s = 4 * x * yy % p
    m = (3 * x * x + curve.a * pow(z, 4, p)) % p
    nx = (m * m - 2 * s) % p
    return (nx, (m * (s - nx) - 8 * yy * yy) % p, 2 * y * z % p)


def _jacobian_add(first, second, curve: Curve):
    if first[2] == 0:
        return second
    if second[2] == 0:
        return first
    p = curve.p
    x1, y1, z1 = first
    x2, y2, z2 = second
    z1z1, z2z2 = z1 * z1 % p, z2 * z2 % p
    u1, u2 = x1 * z2z2 % p, x2 * z1z1 % p
    s1, s2 = y1 * z2 * z2z2 % p, y2 * z1 * z1z1 % p
    if u1 == u2:
        return _jacobian_double(first, curve) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % p, (s2 - s1) % p
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    nx = (r * r - hhh - 2 * v) % p
    return (nx, (r * (v - nx) - s1 * hhh) % p, h * z1 * z2 % p)


def _scalar_multiply(scalar: int, point, curve: Curve):
    result = (0, 1, 0)
    for bit in bin(scalar)[2:]:
        result = _jacobian_double(result, curve)
        if bit == "1":
            result = _jacobian_add(result, point, curve)
    return result


def ecdsa_verify(key: bytes, signature: bytes, data: bytes, algorithm: int) -> bool:
    """RFC 6605: key is x||y, signature r||s; hash length equals the curve order length."""
    curve, hash_function = (P256, hashlib.sha256) if algorithm == 13 else (P384, hashlib.sha384)
    size = curve.size
    if len(key) != 2 * size or len(signature) != 2 * size:
        return False
    x, y = int.from_bytes(key[:size], "big"), int.from_bytes(key[size:], "big")
    if not (0 <= x < curve.p and 0 <= y < curve.p) or (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p:
        return False
    r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    digest = int.from_bytes(hash_function(data).digest(), "big")
    inverse = pow(s, -1, curve.n)
    point = _jacobian_add(_scalar_multiply(digest * inverse % curve.n, (curve.gx, curve.gy, 1), curve),
                          _scalar_multiply(r * inverse % curve.n, (x, y, 1), curve), curve)
    if point[2] == 0:
        return False
    z_inverse = pow(point[2], -1, curve.p)
    return point[0] * z_inverse * z_inverse % curve.p % curve.n == r


_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P:
        x = x * _ED_SQRT_M1 % _ED_P
    if (x * x - x2) % _ED_P:
        return None
    return _ED_P - x if (x & 1) != sign else x


def _ed_decompress(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _ED_P)


def _ed_add(first, second):
    a = (first[1] - first[0]) * (second[1] - second[0]) % _ED_P
    b = (first[1] + first[0]) * (second[1] + second[0]) % _ED_P
    c = 2 * first[3] * second[3] * _ED_D % _ED_P
    d = 2 * first[2] * second[2] % _ED_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)


def _ed_multiply(scalar: int, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _ed_add(result, point)
        point = _ed_add(point, point)
        scalar >>= 1
    return result


_ED_GY = 4 * pow(5, -1, _ED_P) % _ED_P
_ED_GX = _ed_recover_x(_ED_GY, 0)
_ED_G = (_ED_GX, _ED_GY, 1, _ED_GX * _ED_GY % _ED_P)


def ed25519_verify(key: bytes, signature: bytes, data: bytes, algorithm: int = 15) -> bool:
    """RFC 8032 section 5.1.7 verification (group equation [S]B = R + [k]A)."""
    if len(key) != 32 or len(signature) != 64:
        return False
    public, r_point = _ed_decompress(key), _ed_decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if public is None or r_point is None or s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + data).digest(), "little") % _ED_L
    left, right = _ed_multiply(s, _ED_G), _ed_add(r_point, _ed_multiply(k, public))
    return (left[0] * right[2] - right[0] * left[2]) % _ED_P == 0 and (left[1] * right[2] - right[1] * left[2]) % _ED_P == 0


VERIFIERS = {8: rsa_verify, 10: rsa_verify, 13: ecdsa_verify, 14: ecdsa_verify, 15: ed25519_verify}


# --------------------------------------------------------------------------- RRset verification

def _serial_ge(a: int, b: int) -> bool:
    return (a - b) % 2**32 < 2**31


def _label_count(name: Name) -> int:
    return len(name) - (1 if name and name[0] == b"*" else 0)


def signed_data(rrsig: RRSIG, owner: Name, rtype: int, rdatas: list[bytes]) -> bytes:
    if rrsig.labels < _label_count(owner):
        owner = (b"*",) + owner[len(owner) - rrsig.labels:]
    prefix = name_wire(owner) + struct.pack(">HHI", rtype, 1, rrsig.original_ttl)
    return rrsig.header + b"".join(prefix + struct.pack(">H", len(rdata)) + rdata for rdata in sorted(set(rdatas)))


class Budget:
    def __init__(self, signatures: int | None = None, queries: int | None = None, checkpoint=None):
        self.signatures = MAX_SIGNATURE_CHECKS if signatures is None else signatures
        self.queries = MAX_CHAIN_QUERIES if queries is None else queries
        self.checkpoint = checkpoint  # called for each RRSIG and before each signature check; raises to cancel
        self.denials: dict[tuple, tuple] = {}  # the work of _denial_records in this validation

    def step(self) -> None:
        if self.checkpoint is not None:
            self.checkpoint()

    def signature(self) -> None:
        self.step()
        self.signatures -= 1
        if self.signatures < 0:
            raise ValidationLimit("Signature verification limit reached (KeyTrap protection).")

    def query(self) -> None:
        self.queries -= 1
        if self.queries < 0:
            raise ValidationLimit("DNSSEC query limit reached.")


def _brief(text: str) -> str:
    return text if len(text) <= MAX_REASON else text[:MAX_REASON] + " [truncated]"


def verify_rrset(owner: Name, rtype: int, rdatas: list[bytes], rrsigs: list[RRSIG], zone: Name,
                 keys: list[DNSKEY], now: int, budget: Budget) -> tuple[bool, str, RRSIG | None]:
    """Return (valid, reason, matching signature). Any one valid RRSIG by a zone key suffices.

    An RRset with more signatures than any zone needs is not judged at all: ValidationLimit makes it indeterminate.
    """
    if not rdatas:
        return False, "empty RRset", None
    rrsigs = [rrsig for rrsig in rrsigs if rrsig.type_covered == rtype]
    if len(rrsigs) > MAX_RRSIGS_PER_RRSET:
        raise ValidationLimit(f"More than {MAX_RRSIGS_PER_RRSET} signatures for one RRset (KeyTrap protection).")
    reasons, attempts = [], 0
    now32 = now % 2**32
    for rrsig in rrsigs:
        budget.step()
        if rrsig.signer != zone or not is_subdomain(owner, zone):
            reasons.append(f"signer {name_to_text(rrsig.signer)} is not the zone {name_to_text(zone)}")
            continue
        if rrsig.labels > _label_count(owner):
            reasons.append("RRSIG label count exceeds the owner name")
            continue
        if rrsig.algorithm not in SUPPORTED_ALGORITHMS:
            reasons.append(f"unsupported algorithm {rrsig.algorithm}")
            continue
        if not _serial_ge(now32, rrsig.inception):
            reasons.append("signature not yet valid")
            continue
        if not _serial_ge(rrsig.expiration, now32):
            reasons.append("signature expired")
            continue
        candidates = [key for key in keys if key.usable and key.algorithm == rrsig.algorithm and key.tag == rrsig.key_tag]
        if not candidates:
            reasons.append(f"no zone key with tag {rrsig.key_tag}")
            continue
        data = signed_data(rrsig, owner, rtype, rdatas)
        for key in candidates:
            if attempts >= MAX_SIGNATURE_CHECKS_PER_RRSET:
                return False, "too many signature candidates for one RRset (KeyTrap protection)", None
            attempts += 1
            budget.signature()
            if VERIFIERS[rrsig.algorithm](key.key, rrsig.signature, data, rrsig.algorithm):
                return True, "valid signature", rrsig
        reasons.append(f"signature by key {rrsig.key_tag} does not verify")
    return False, _brief("; ".join(sorted(set(reasons)))) or "no RRSIG covers this RRset", None


def _rrsets(records: list[RR]) -> dict[tuple[Name, int], dict]:
    sets: dict[tuple[Name, int], dict] = {}
    for rr in dict.fromkeys(records):  # a repeated record is one record
        if rr.rtype == T_RRSIG:
            try:
                rrsig = parse_rrsig(rr.rdata)
            except ValueError:
                continue
            sets.setdefault((rr.name, rrsig.type_covered), {"rdatas": [], "rrsigs": []})["rrsigs"].append(rrsig)
        else:
            sets.setdefault((rr.name, rr.rtype), {"rdatas": [], "rrsigs": []})["rdatas"].append(rr.rdata)
    return sets


# --------------------------------------------------------------------------- authenticated denial

def _nsec_records(authority: dict, zone: Name, keys: list[DNSKEY], now: int, budget: Budget) -> tuple[list, list, list]:
    """Return verified NSEC (owner, next, types) and NSEC3 records signed by the zone, plus problems."""
    nsec, nsec3, problems = [], [], []
    for (owner, rtype), item in authority.items():
        if rtype not in (T_NSEC, T_NSEC3) or not item["rdatas"]:
            continue
        valid, reason, rrsig = verify_rrset(owner, rtype, item["rdatas"], item["rrsigs"], zone, keys, now, budget)
        if valid and rrsig.labels != _label_count(owner):
            # The signature is that of a wildcard's own NSEC. Denial records are never expanded from a wildcard, so
            # this owner name was made up (CVE-2017-15105).
            valid, reason = False, "wildcard signature under another owner name"
        if not valid:
            problems.append(f"{'NSEC3' if rtype == T_NSEC3 else 'NSEC'} at {name_to_text(owner)}: {reason}")
            continue
        for rdata in item["rdatas"]:
            try:
                if rtype == T_NSEC:
                    next_name, offset = _read_name(rdata, 0)
                    nsec.append((owner, next_name, type_bitmap(rdata[offset:])))
                else:
                    algorithm, flags, iterations, salt_length = struct.unpack(">BBHB", rdata[:5])
                    salt = rdata[5:5 + salt_length]
                    hash_length = rdata[5 + salt_length]
                    next_hash = rdata[6 + salt_length:6 + salt_length + hash_length]
                    owner_hash = base64.b32hexdecode(owner[0].upper())
                    nsec3.append({"owner": owner, "owner_hash": owner_hash, "next_hash": next_hash,
                                  "algorithm": algorithm, "opt_out": bool(flags & 1), "iterations": iterations,
                                  "salt": salt, "types": type_bitmap(rdata[6 + salt_length + hash_length:])})
            except (ValueError, struct.error, IndexError, base64.binascii.Error):
                problems.append(f"malformed denial record at {name_to_text(owner)}")
    return nsec, nsec3, problems


def _denial_records(records: list[RR], zone: Name, keys: list[DNSKEY], now: int, budget: Budget) -> tuple[list, list, list]:
    """_nsec_records of an authority section, worked out once: every wildcard alias in a chain needs the same proof."""
    key = (zone, tuple(records))  # a zone has one set of keys in a validation
    if key not in budget.denials:
        budget.denials[key] = _nsec_records(_rrsets(records), zone, keys, now, budget)
    return budget.denials[key]


def _covers(owner_key, next_key, key) -> bool:
    if owner_key < next_key:
        return owner_key < key < next_key
    return key > owner_key or key < next_key  # last record wraps to the zone apex


def _is_delegation(types: set[int]) -> bool:
    """The parent side of a zone cut. It speaks for the DS record only (RFC 6840 section 4.1)."""
    return T_NS in types and T_SOA not in types


def _hides_descendants(owner: Name, types: set[int], name: Name) -> bool:
    """Names below a delegation or a DNAME are answered elsewhere, so this owner's record denies none of them."""
    return len(name) > len(owner) and is_subdomain(name, owner) and (T_DNAME in types or _is_delegation(types))


def _nsec3_problem(nsec3: list[dict]) -> tuple[str, str] | None:
    """Return (kind, detail) when a set of verified NSEC3 records cannot be used as one proof."""
    if len({(r["algorithm"], r["iterations"], r["salt"]) for r in nsec3}) != 1:
        return "none", "inconsistent NSEC3 parameters"
    algorithm, iterations = nsec3[0]["algorithm"], nsec3[0]["iterations"]
    if algorithm != 1:
        return "insecure_nsec3", f"unsupported NSEC3 hash algorithm {algorithm}"
    if iterations > MAX_NSEC3_ITERATIONS:
        return "insecure_nsec3", f"NSEC3 iterations {iterations} exceed {MAX_NSEC3_ITERATIONS} (RFC 9276); treated as insecure"
    return None


def nsec3_hash(name: Name, salt: bytes, iterations: int) -> bytes:
    digest = hashlib.sha1(name_wire(name) + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return digest


def denial(qname: Name, qtype: int, zone: Name, authority_records: list[RR], keys: list[DNSKEY],
           now: int, budget: Budget) -> dict:
    """Classify an authenticated negative answer for qname/qtype within a validated zone.

    Returns {"kind": nodata|delegation_insecure|not_delegation|nxdomain|opt_out|insecure_nsec3|none, ...}.
    """
    nsec, nsec3, problems = _denial_records(authority_records, zone, keys, now, budget)
    nsec = [(owner, next_name, types) for owner, next_name, types in nsec if not _hides_descendants(owner, types, qname)]
    for owner, next_name, types in nsec:
        if not is_subdomain(owner, zone):
            continue
        if owner == qname:
            if qtype in types or (T_CNAME in types and qtype not in (T_DS, T_NSEC)):
                return {"kind": "contradiction", "detail": "NSEC lists the queried type", "problems": problems}
            if _is_delegation(types):
                if T_DS in types:
                    return {"kind": "none", "detail": "NSEC is from the parent side of a zone cut", "problems": problems}
                return {"kind": "delegation_insecure", "detail": "NSEC proves an unsigned delegation", "problems": problems}
            return {"kind": "nodata" if qtype != T_DS else "not_delegation", "detail": "NSEC proves the type is absent",
                    "problems": problems}
    for owner, next_name, types in nsec:
        if is_subdomain(owner, zone) and _covers(canonical_key(owner), canonical_key(next_name), canonical_key(qname)):
            if next_name != qname and is_subdomain(next_name, qname):
                # Empty non-terminal: qname exists only because names below it exist (RFC 4035 3.1.3.2).
                return {"kind": "nodata" if qtype != T_DS else "not_delegation",
                        "detail": "NSEC proves an empty non-terminal", "problems": problems}
            encloser = _nsec_closest_encloser(qname, owner, next_name)
            wildcard = (b"*",) + encloser
            wildcard_types = next((t for o, _, t in nsec if o == wildcard), None)
            if wildcard_types is not None:
                # Wildcard NODATA (RFC 4035 3.1.3.4): the matching wildcard lacks the queried type.
                if qtype in wildcard_types or (T_CNAME in wildcard_types and qtype != T_DS):
                    return {"kind": "contradiction", "detail": "wildcard NSEC lists the queried type", "problems": problems}
                if _is_delegation(wildcard_types):
                    return {"kind": "none", "detail": "wildcard NSEC is from a delegation", "problems": problems}
                return {"kind": "nodata" if qtype != T_DS else "not_delegation",
                        "detail": "NSEC proves wildcard NODATA", "problems": problems}
            # NXDOMAIN also needs the wildcard at the closest encloser to be denied.
            if not any(_covers(canonical_key(o), canonical_key(n), canonical_key(wildcard)) for o, n, _ in nsec):
                return {"kind": "none", "detail": "wildcard not denied", "problems": problems}
            return {"kind": "nxdomain", "detail": "NSEC proves the name does not exist", "problems": problems}
    if nsec3:
        if (problem := _nsec3_problem(nsec3)) is not None:
            return {"kind": problem[0], "detail": problem[1], "problems": problems}
        iterations, salt = nsec3[0]["iterations"], nsec3[0]["salt"]
        hashed = functools.cache(lambda name: nsec3_hash(name, salt, iterations))  # once per name, not once per record

        def matches(name: Name) -> dict | None:
            value = hashed(name)
            return next((r for r in nsec3 if r["owner_hash"] == value), None)

        def covers(name: Name) -> dict | None:
            value = hashed(name)
            return next((r for r in nsec3 if _covers(r["owner_hash"], r["next_hash"], value)), None)

        exact = matches(qname)
        if exact is not None:
            if qtype in exact["types"] or (T_CNAME in exact["types"] and qtype != T_DS):
                return {"kind": "contradiction", "detail": "NSEC3 lists the queried type", "problems": problems}
            if _is_delegation(exact["types"]):
                if T_DS in exact["types"]:
                    return {"kind": "none", "detail": "NSEC3 is from the parent side of a zone cut", "problems": problems}
                return {"kind": "delegation_insecure", "detail": "NSEC3 proves an unsigned delegation", "problems": problems}
            return {"kind": "nodata" if qtype != T_DS else "not_delegation", "detail": "NSEC3 proves the type is absent",
                    "problems": problems}
        # Closest encloser proof (RFC 5155 section 7.2.1 and 8.3).
        for index in range(1, len(qname) - len(zone) + 1):
            encloser = qname[index:]
            encloser_record = matches(encloser)
            if encloser_record is None:
                continue
            if _hides_descendants(encloser, encloser_record["types"], qname):
                # RFC 5155 section 8.3: neither a delegation point nor a DNAME owner can be the closest encloser.
                return {"kind": "none", "detail": "closest encloser is a delegation point or a DNAME", "problems": problems}
            next_closer = qname[index - 1:]
            covering = covers(next_closer)
            if covering is None:
                return {"kind": "none", "detail": "next closer name not covered", "problems": problems}
            if covering["opt_out"]:  # whatever the type: the name may exist unsigned (RFC 5155 section 9.2)
                return {"kind": "opt_out", "detail": "NSEC3 opt-out covers a possible unsigned delegation",
                        "problems": problems}
            wildcard_record = matches((b"*",) + encloser)
            if wildcard_record is not None:
                # Wildcard NODATA (RFC 5155 section 8.7).
                if qtype in wildcard_record["types"] or (T_CNAME in wildcard_record["types"] and qtype != T_DS):
                    return {"kind": "contradiction", "detail": "wildcard NSEC3 lists the queried type", "problems": problems}
                if _is_delegation(wildcard_record["types"]):
                    return {"kind": "none", "detail": "wildcard NSEC3 is from a delegation", "problems": problems}
                return {"kind": "nodata" if qtype != T_DS else "not_delegation",
                        "detail": "NSEC3 proves wildcard NODATA", "problems": problems}
            if covers((b"*",) + encloser) is None:
                return {"kind": "none", "detail": "wildcard at the closest encloser not denied", "problems": problems}
            return {"kind": "nxdomain", "detail": "NSEC3 proves the name does not exist", "problems": problems}
    return {"kind": "none", "detail": "no authenticated denial of existence", "problems": problems}


def _nsec_closest_encloser(qname: Name, owner: Name, next_name: Name) -> Name:
    def common(a: Name, b: Name) -> Name:
        length = 0
        while length < min(len(a), len(b)) and a[len(a) - 1 - length] == b[len(b) - 1 - length]:
            length += 1
        return a[len(a) - length:] if length else ()
    first, second = common(qname, owner), common(qname, next_name)
    return first if len(first) >= len(second) else second


def wildcard_proof(qname: Name, rrsig: RRSIG, zone: Name, authority_records: list[RR], keys: list[DNSKEY],
                   now: int, budget: Budget) -> tuple[str, str]:
    """A wildcard-expanded answer needs proof that no closer name exists (RFC 4035 5.3.4, RFC 5155 8.8).

    Returns (kind, detail) with kind proven|opt_out|insecure_nsec3|none.
    """
    nsec, nsec3, _ = _denial_records(authority_records, zone, keys, now, budget)
    for owner, next_name, types in nsec:
        # The closest encloser must be the wildcard's own parent; a longer one means that a closer name or wildcard exists.
        if _covers(canonical_key(owner), canonical_key(next_name), canonical_key(qname)) \
                and not _hides_descendants(owner, types, qname) \
                and len(_nsec_closest_encloser(qname, owner, next_name)) == rrsig.labels:
            return "proven", "NSEC proves that no closer name exists"
    if nsec3:
        if (problem := _nsec3_problem(nsec3)) is not None:
            return problem
        next_closer = qname[len(qname) - rrsig.labels - 1:]
        hashed = nsec3_hash(next_closer, nsec3[0]["salt"], nsec3[0]["iterations"])
        covering = next((r for r in nsec3 if _covers(r["owner_hash"], r["next_hash"], hashed)), None)
        if covering is not None:
            return ("opt_out", "NSEC3 opt-out covers a possible unsigned delegation") if covering["opt_out"] \
                else ("proven", "NSEC3 proves that no closer name exists")
    return "none", "wildcard expansion without proof that the name does not exist"


# --------------------------------------------------------------------------- chain of trust

class Validator:
    """Build the chains of trust for one domain and the names it leads to, and validate the answers.

    ``query(name, rtype_code)`` must return a raw DNS response obtained with DO=1 and CD=1, or raise LookupFailed.
    """

    def __init__(self, query, trust_anchors=ROOT_TRUST_ANCHORS, now: int | None = None, budget: Budget | None = None):
        self.query = query
        self.anchors = [(tag, algorithm, digest_type, bytes.fromhex(digest)) for tag, algorithm, digest_type, digest
                        in trust_anchors]
        self.now = int(time.time()) if now is None else now
        self.budget = budget or Budget()
        self.chain: list[dict] = []
        self._links: dict[Name, dict | Exception] = {}  # per name, so that a second name only costs its own labels

    def _ask(self, name: Name, rtype: int) -> dict:
        self.budget.query()
        message = parse_message(self.query(name, rtype))
        if message["question"] != (name, rtype):
            raise ValueError("DNSSEC response question mismatch")
        return message

    def _trusted_keys(self, zone: Name, ds_set: list[tuple]) -> tuple[list[DNSKEY] | None, str, dict]:
        """Fetch DNSKEY for zone and accept it only if a DS-matched key signs the whole set."""
        message = self._ask(zone, T_DNSKEY)
        item = _rrsets(message["answer"]).get((zone, T_DNSKEY))
        if not item or not item["rdatas"]:
            return None, "no DNSKEY RRset", {}
        keys = [parse_dnskey(rdata) for rdata in item["rdatas"][:MAX_KEYS]]
        info = {"dnskeys": sorted(({"tag": k.tag, "algorithm": k.algorithm, "flags": k.flags} for k in keys),
                                  key=lambda k: (k["tag"], k["algorithm"], k["flags"]))}
        digest_types = {digest_type for _, _, digest_type, _ in ds_set}
        # RFC 4509 section 3: ignore SHA-1 DS records when a SHA-256 or stronger DS is present.
        usable_ds = [ds for ds in ds_set if not (ds[2] == 1 and digest_types & {2, 4})]
        anchored = [key for key in keys if key.usable and any(
            key.tag == tag and key.algorithm == algorithm and hmac.compare_digest(ds_digest(zone, key.rdata, digest_type), digest)
            for tag, algorithm, digest_type, digest in usable_ds)]
        if not anchored:
            return None, "no DNSKEY matches the DS set", info
        valid, reason, _ = verify_rrset(zone, T_DNSKEY, item["rdatas"], item["rrsigs"], zone, anchored, self.now, self.budget)
        if not valid:
            return None, f"DNSKEY RRset not signed by a DS-matched key: {reason}", info
        return [key for key in keys if key.usable], "secure", info

    def build_chain(self, qname: Name) -> dict:
        """Walk from the root to the zone containing qname; return status, zone and its keys."""
        chain = self._link((), None)
        for depth in range(1, min(len(qname), MAX_DEPTH) + 1):
            if chain["status"] != "secure" or chain.get("nonexistent"):
                break
            chain = self._link(qname[len(qname) - depth:], chain)
        return chain

    def _link(self, name: Name, parent: dict | None) -> dict:
        """Return the remembered result for one name, or work it out. A failed lookup is not repeated."""
        if name not in self._links:
            try:
                self._links[name] = self._root() if parent is None else self._descend(name, parent["zone"], parent["keys"])
            except (ValidationLimit, LookupFailed, ValueError, struct.error) as exc:
                self._links[name] = exc
        link = self._links[name]
        if isinstance(link, Exception):
            raise link
        return link

    def _root(self) -> dict:
        supported = [a for a in self.anchors if a[1] in SUPPORTED_ALGORITHMS and a[2] in DIGESTS]
        keys, reason, info = self._trusted_keys((), supported)
        self.chain.append({"zone": ".", "status": "secure" if keys else "bogus", **info,
                           **({} if keys else {"reason": f"root: {reason}"})})
        if keys is None:
            return {"status": "bogus", "reason": f"Root DNSKEY not validated against the trust anchors: {reason}", "zone": ()}
        return {"status": "secure", "zone": (), "keys": keys}

    def _descend(self, candidate: Name, zone: Name, keys: list[DNSKEY]) -> dict:
        """Decide what a name below a validated zone is: a new zone, part of the same zone, or not secure."""
        message = self._ask(candidate, T_DS)
        answer = _rrsets(message["answer"])
        ds_item = answer.get((candidate, T_DS))
        alias = self._alias(candidate, answer, message["authority"], zone, keys)
        if ds_item and ds_item["rdatas"]:
            if alias is not None:
                return self._fail("bogus", candidate, "CNAME beside a DS RRset")
            valid, reason, rrsig = verify_rrset(candidate, T_DS, ds_item["rdatas"], ds_item["rrsigs"], zone, keys,
                                                self.now, self.budget)
            if valid and rrsig.labels != _label_count(candidate):
                valid, reason = False, "a wildcard cannot delegate"
            if not valid:
                return self._fail("bogus", candidate, f"DS RRset not validated: {reason}")
            ds_set = []
            for rdata in ds_item["rdatas"]:
                if len(rdata) >= 5:
                    ds_set.append((struct.unpack(">H", rdata[:2])[0], rdata[2], rdata[3], rdata[4:]))
            supported = [ds for ds in ds_set if ds[1] in SUPPORTED_ALGORITHMS and ds[2] in DIGESTS]
            ds_info = sorted(({"tag": t, "algorithm": a, "digest_type": d} for t, a, d, _ in ds_set),
                             key=lambda item: (item["tag"], item["algorithm"], item["digest_type"]))
            if not supported:
                algorithms = sorted({ALGORITHM_NAMES.get(a, str(a)) for _, a, _, _ in ds_set})
                self.chain.append({"zone": name_to_text(candidate), "status": "insecure", "ds": ds_info,
                                   "reason": f"DS uses only unsupported algorithms or digests ({', '.join(algorithms)})"})
                return {"status": "insecure", "zone": candidate, "reason": "unsupported DNSSEC algorithm in the DS set"}
            new_keys, reason, info = self._trusted_keys(candidate, supported)
            if new_keys is None:
                return self._fail("bogus", candidate, reason, ds=ds_info, **info)
            self.chain.append({"zone": name_to_text(candidate), "status": "secure", "ds": ds_info, **info})
            return {"status": "secure", "zone": candidate, "keys": new_keys}
        if alias is not None:
            # A CNAME excludes every other type (RFC 2181 section 10.1), so an authentic one proves that there is no DS.
            if alias["status"] != "secure":
                return self._fail(alias["status"], candidate, alias["reason"])
            return {"status": "secure", "zone": zone, "keys": keys}
        if message["rcode"] not in (0, 3):
            return self._fail("indeterminate", candidate, f"DS query returned RCODE {message['rcode']}")
        proof = denial(candidate, T_DS, zone, message["authority"], keys, self.now, self.budget)
        kind = proof["kind"]
        if kind == "not_delegation":
            return {"status": "secure", "zone": zone, "keys": keys}
        if kind in ("delegation_insecure", "opt_out", "insecure_nsec3"):
            self.chain.append({"zone": name_to_text(candidate), "status": "insecure", "reason": proof["detail"]})
            return {"status": "insecure", "zone": candidate, "reason": proof["detail"]}
        if kind == "nxdomain":
            return {"status": "secure", "zone": zone, "keys": keys, "nonexistent": True,
                    "reason": f"{name_to_text(candidate)} does not exist ({proof['detail']})"}
        detail = proof["detail"] + ("; " + "; ".join(proof["problems"][:3]) if proof["problems"] else "")
        return self._fail("bogus", candidate, f"missing or invalid proof that no DS exists: {detail}")

    def _fail(self, status: str, name: Name, reason: str, **extra) -> dict:
        reason = _brief(reason)
        self.chain.append({"zone": name_to_text(name), "status": status, "reason": reason, **extra})
        return {"status": status, "zone": name, "reason": reason}

    def _verify(self, name: Name, rtype: int, item: dict, authority: list[RR], zone: Name, keys: list[DNSKEY]) -> dict:
        """Verify an RRset and, when it was expanded from a wildcard, the proof that the expansion was allowed."""
        valid, reason, rrsig = verify_rrset(name, rtype, item["rdatas"], item["rrsigs"], zone, keys, self.now, self.budget)
        if not valid:
            return {"status": "bogus", "reason": reason}
        if rrsig.labels == _label_count(name):
            return {"status": "secure"}
        kind, detail = wildcard_proof(name, rrsig, zone, authority, keys, self.now, self.budget)
        if kind == "proven":
            return {"status": "secure", "detail": "wildcard expansion"}
        return {"status": "bogus" if kind == "none" else "insecure", "reason": detail}

    def _alias(self, name: Name, answer: dict, authority: list[RR], zone: Name, keys: list[DNSKEY]) -> dict | None:
        """Validate the CNAME at name, signed itself or synthesized from a signed DNAME; None when there is no CNAME."""
        item = answer.get((name, T_CNAME))
        if not item or not item["rdatas"]:
            return None
        if len(set(item["rdatas"])) != 1:
            return {"status": "bogus", "reason": "more than one CNAME at the same name"}
        target = _read_name(item["rdatas"][0], 0)[0]
        found = {"status": "secure", "target": target, "detail": f"CNAME to {name_to_text(target)}"}
        owners = (name[index:] for index in range(1, len(name) - len(zone) + 1))
        owner = next((owner for owner in owners if answer.get((owner, T_DNAME), {}).get("rdatas")), None)
        if not item["rrsigs"] and owner is not None:  # RFC 6672 section 5.3.1: the DNAME is signed, the CNAME is not
            dname = answer[(owner, T_DNAME)]
            valid, reason, rrsig = verify_rrset(owner, T_DNAME, dname["rdatas"], dname["rrsigs"], zone, keys,
                                                self.now, self.budget)
            prefix = name_wire(name[:len(name) - len(owner)])[:-1]
            if valid and rrsig.labels != _label_count(owner):
                valid, reason = False, "expanded from a wildcard"
            elif valid and {prefix + rdata for rdata in dname["rdatas"]} != {name_wire(target)}:
                valid, reason = False, "the CNAME does not follow from it"
            return found if valid else {"status": "bogus", "reason": f"DNAME at {name_to_text(owner)}: {reason}"}
        result = self._verify(name, T_CNAME, item, authority, zone, keys)
        if result["status"] != "secure":
            return {**result, "reason": f"CNAME: {result['reason']}"}
        return {**found, "detail": f"{found['detail']} ({result['detail']})"} if "detail" in result else found

    def _denied(self, name: Name, qtype: int, message: dict, zone: Name, keys: list[DNSKEY]) -> dict:
        """Judge a response without data for name: it needs an authenticated denial."""
        if message["rcode"] not in (0, 3):
            return {"status": "indeterminate", "reason": f"RCODE {message['rcode']}"}
        proof = denial(name, qtype, zone, message["authority"], keys, self.now, self.budget)
        if proof["kind"] in ("nodata", "nxdomain"):
            return {"status": "secure", "detail": "authenticated denial: " + proof["detail"]}
        if proof["kind"] in ("insecure_nsec3", "opt_out", "delegation_insecure"):
            return {"status": "insecure", "reason": proof["detail"]}
        detail = proof["detail"] + ("; " + "; ".join(proof["problems"][:3]) if proof["problems"] else "")
        return {"status": "bogus", "reason": f"missing or invalid authenticated denial: {detail}"}

    def validate_rrset(self, qname: Name, qtype: int, raw: bytes) -> dict:
        """Validate one collected response: every alias from qname, then the RRset or the denial at the end.

        The result is secure only if every part is. The first part that is not decides, because whoever can change an
        unsigned alias also chooses where it leads.
        """
        try:
            message = parse_message(raw)
        except (ValueError, struct.error) as exc:
            return {"status": "bogus", "reason": f"unparseable response: {exc}"}
        if message["question"] != (qname, qtype):
            return {"status": "bogus", "reason": "response question mismatch"}
        answer, authority = _rrsets(message["answer"]), message["authority"]
        name, seen, details = qname, {qname}, []
        while True:
            where = "" if name == qname else f"CNAME target {name_to_text(name)}: "
            chain = self.build_chain(name)
            if chain["status"] != "secure":
                return {"status": chain["status"], "reason": where + chain["reason"]}
            zone, keys = chain["zone"], chain["keys"]
            item = answer.get((name, qtype))
            has_data = bool(item and item["rdatas"])
            alias = self._alias(name, answer, authority, zone, keys) if qtype != T_CNAME else None
            if alias is None:
                result = self._verify(name, qtype, item, authority, zone, keys) if has_data \
                    else self._denied(name, qtype, message, zone, keys)
            elif has_data:
                result = {"status": "bogus", "reason": "CNAME beside other data at the same name"}
            else:
                result = alias
            if result["status"] != "secure":
                return {"status": result["status"], "reason": where + result["reason"]}
            details += [result["detail"]] if "detail" in result else []
            if alias is None:
                return {"status": "secure", **({"detail": "; ".join(details)} if details else {})}
            name = alias["target"]
            if name in seen or len(seen) > MAX_ALIASES:
                raise ValidationLimit(f"CNAME loop, or more than {MAX_ALIASES} CNAMEs in a row.")
            seen.add(name)


def validate_domain(domain: str, responses: dict[str, bytes], query, type_codes: dict[str, int],
                    trust_anchors=ROOT_TRUST_ANCHORS, now: int | None = None, checkpoint=None, incomplete=()) -> dict:
    """Validate the chain to ``domain`` and every collected response; returns a JSON-safe summary.

    ``checkpoint`` is called for each signature that is examined and may raise to cancel. ``incomplete`` names the
    responses that the caller did not read completely. None of them is secure, because records can be missing from
    what the caller shows beside the verdict.
    """
    qname = name_from_text(domain)
    validator = Validator(query, trust_anchors, now, Budget(checkpoint=checkpoint))
    try:
        chain = validator.build_chain(qname)
    except (ValidationLimit, LookupFailed) as exc:
        return {"status": "indeterminate", "reason": str(exc), "chain": validator.chain, "rrsets": {}}
    except (ValueError, struct.error) as exc:
        return {"status": "indeterminate", "reason": f"malformed DNSSEC response: {exc}", "chain": validator.chain, "rrsets": {}}
    rrsets = {}
    for label, raw in sorted(responses.items()):
        if chain["status"] != "secure":
            rrsets[label] = {"status": chain["status"]}
            continue
        owner = name_from_text(f"_dmarc.{domain}") if label == "DMARC" else qname
        try:
            rrsets[label] = validator.validate_rrset(owner, type_codes["TXT" if label == "DMARC" else label], raw)
        except (ValidationLimit, LookupFailed) as exc:
            rrsets[label] = {"status": "indeterminate", "reason": str(exc)}
        except (ValueError, struct.error) as exc:
            rrsets[label] = {"status": "indeterminate", "reason": f"malformed DNSSEC response: {exc}"}
        if label in incomplete and rrsets[label]["status"] == "secure":
            rrsets[label] = {"status": "indeterminate", "reason": "the answer was not read completely"}
        rrsets[label] = {key: _brief(value) for key, value in rrsets[label].items()}
    statuses = {item["status"] for item in rrsets.values()} | {chain["status"]}
    overall = next(status for status in ("bogus", "indeterminate", "insecure", "secure") if status in statuses)
    result = {"status": overall, "zone": name_to_text(chain["zone"]), "chain": validator.chain, "rrsets": rrsets,
              "trust_anchors": sorted({tag for tag, _, _, _ in trust_anchors})}
    if chain["status"] == "secure" and overall != "secure":
        result["reason"] = next(f"{label}: {item['reason']}" for label, item in rrsets.items() if item["status"] == overall)
    elif chain.get("reason"):
        result["reason"] = chain["reason"]
    return result
