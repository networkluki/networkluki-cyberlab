"""Infrastructure intelligence: bounded, passive collection about public internet infrastructure.

Sources are fixed and allow-listed: a user-selected DNS resolver (including Team Cymru's
IP-to-ASN DNS zones), RDAP servers listed in IANA's bootstrap registries (RFC 9224),
crt.sh Certificate Transparency search and the RIPEstat data API. An optional live TLS
handshake is the only source that connects to the investigated host itself.

Collection is seed-driven and one level deep: related names discovered through DNS or
certificates become graph entities but are not collected recursively. Every request is
rate limited per host and every run has a request budget. Observations are claims made
by their sources; they are not verified ownership or attribution.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import ipaddress
import json
import math
import random
import re
import secrets
import selectors
import socket
import ssl
import struct
import threading
import time
from urllib.parse import quote, urlsplit
import xml.etree.ElementTree as ElementTree

from . import __version__
from . import dnssec as _dnssec

USER_AGENT = f"NetworkLuki-CyberLab/{__version__} (infrastructure-intel)"
DEFAULT_RESOLVER = "9.9.9.9"
SOURCES = ("dns", "dnssec", "cymru", "rdap", "ct", "ripestat", "tls")
DEFAULT_SOURCES = ("dns", "dnssec", "cymru", "rdap", "ct", "ripestat")
ENTITY_KINDS = ("domain", "ip", "prefix", "netblock", "asn", "organization", "certificate")
RELATIONS = ("resolves_to", "alias_of", "nameserver", "mail_exchanger", "spf_includes", "reverse_dns",
             "in_prefix", "originated_by", "in_netblock", "allocated_to", "registered_with",
             "registrant", "operated_by", "covers", "issued_by", "presents")
PROVENANCES = ("dns", "cymru", "rdap", "ct", "ripestat", "tls")
IANA_HOST = "data.iana.org"
CRTSH_HOST = "crt.sh"
RIPESTAT_HOST = "stat.ripe.net"
DNS_TIMEOUT = 3.0
DNS_PORT = 53
HTTP_TIMEOUT = 20.0
CT_TIMEOUT = 45.0
TLS_TIMEOUT = 8.0
MAX_HTTP_BYTES = 2 * 1024 * 1024
MAX_CT_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_DNS_QUERIES = 120
MAX_DNS_RECORDS = _dnssec.MAX_RECORDS  # looked at per answer, by the collector and by the validator
MAX_DNS_ANSWERS = 100  # read per answer, of those that the queried name leads to
MAX_RECORD_BYTES = 160 * 1024
MAX_HTTP_REQUESTS = 40
MAX_IPS = 16
MAX_RDAP_IPS = 4
MAX_RDAP_ASNS = 4
MAX_RDAP_ENTITIES = 100
MAX_CERTIFICATES = 200
MAX_CERT_NAMES = 50
MAX_DN_LENGTH = 2000  # characters of a distinguished name that are read; real ones have a few hundred
MAX_RELATED_NAMES = 1000
MAX_PREFIXES = 500
MAX_TEXT = 300
HOST_INTERVALS = {CRTSH_HOST: 5.0, RIPESTAT_HOST: 1.0}
DEFAULT_HOST_INTERVAL = 1.0
BOOTSTRAP_TTL = 24 * 3600
MAX_RETRY_AFTER = 60.0
DUE_TOLERANCE = timedelta(minutes=15)  # headless runs only; must exceed the random delay of the documented timer

TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
              "DS": 43, "DNSKEY": 48}
TYPE_NAMES = {code: name for name, code in TYPE_CODES.items()}
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_IDNA_DEVIATIONS = "ßς\u200c\u200d"  # sharp s, final sigma, zero-width non-joiner and joiner
_NAT64 = ipaddress.ip_network("64:ff9b::/96")  # RFC 6052: the last 32 bits are an IPv4 address
_SPF_TARGET = re.compile(r"(?:^|\s)(?:[+?~-]?include:|redirect=)(\S+)", re.IGNORECASE)
_RCODE_NAMES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}


class SourceError(RuntimeError):
    """A source failed; collection continues with other sources."""


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise RuntimeError("Operation cancelled")


def _clean(value: object, limit: int = MAX_TEXT) -> str:
    text = value if isinstance(value, str) else str(value)
    text = "".join(c if c.isprintable() and not 0xD800 <= ord(c) <= 0xDFFF else f"\\u{ord(c):04x}"
                   for c in text[:limit * 2])
    return text if len(text) <= limit else text[:limit] + " [truncated]"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- validation

def normalize_domain(value: str, *, allow_underscore: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 300:
        raise ValueError("Enter a domain name.")
    text = value.strip().rstrip(".").lower()
    if any(ord(c) <= 32 or ord(c) == 127 for c in text) or "/" in text or ":" in text or "@" in text:
        raise ValueError("Enter a bare domain name without a scheme, path, port or user.")
    if any(c in _IDNA_DEVIATIONS for c in text):
        # Python's codec follows IDNA 2003 and would turn "faß.de" into fass.de, which is another domain.
        raise ValueError("IDNA versions encode ß, ς and zero-width joiners differently. Enter the xn-- form of this name.")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain name cannot be encoded as IDNA.") from exc
    labels = text.split(".")
    pattern = _LABEL if allow_underscore else _HOST_LABEL
    if len(text) > 253 or len(labels) < 2 or not all(pattern.fullmatch(label) for label in labels) \
            or labels[-1].isdigit():
        raise ValueError("Enter a valid registered domain or host name, for example example.com.")
    return text


def _public_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(value)
    address = getattr(address, "ipv4_mapped", None) or address  # ::ffff:192.0.2.1 is the IPv4 address itself
    # A NAT64 address reaches the IPv4 address inside it. Python calls the whole prefix reserved, so look inside first.
    target = ipaddress.IPv4Address(address.packed[12:]) if address.version == 6 and address in _NAT64 else address
    if not target.is_global or target.is_multicast or target.is_reserved or getattr(target, "is_site_local", False):
        raise ValueError("Only globally routable public IP addresses are accepted.")
    return address


def _network(value: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not isinstance(value, str) or "%" in value:  # ipaddress accepts any text as an IPv6 zone
        raise ValueError("Invalid IP prefix.")
    return ipaddress.ip_network(value, strict=False)


def normalize_seed(value: str) -> tuple[str, str]:
    """Return (kind, canonical value) for a domain, public IP address or AS number."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a domain, public IP address or AS number.")
    text = value.strip()
    match = re.fullmatch(r"(?:AS)?([0-9]{1,10})", text, re.IGNORECASE)
    if match:
        number = int(match.group(1))
        if not 1 <= number <= 4_294_967_294 or number == 23456:
            raise ValueError("Enter an AS number between 1 and 4294967294 (AS_TRANS 23456 excluded).")
        return "asn", f"AS{number}"
    try:
        return "ip", str(_public_ip(text))
    except ValueError as exc:
        if re.fullmatch(r"[0-9a-fA-F:.]+", text) and (":" in text or text.count(".") == 3):
            raise ValueError(str(exc) if "public" in str(exc) else "Enter a valid public IP address.") from exc
    return "domain", normalize_domain(text)


def validate_resolver(value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Enter the DNS resolver as an IPv4 or IPv6 address.")
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Enter the DNS resolver as an IPv4 or IPv6 address.") from exc
    if address.is_unspecified or address.is_multicast:
        raise ValueError("The DNS resolver cannot be an unspecified or multicast address.")
    return str(address)


# --------------------------------------------------------------------------- DNS (RFC 1035)

def _encode_name(name: str) -> bytes:
    out = bytearray()
    if name in ("", "."):
        return b"\x00"
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 1 <= len(raw) <= 63:
            raise ValueError("Invalid DNS label length.")
        out += bytes([len(raw)]) + raw
    return bytes(out + b"\x00")


def _read_name(message: bytes, offset: int) -> tuple[str, int]:
    labels, jumps, end, length = [], 0, None, 0
    while True:
        if offset >= len(message):
            raise SourceError("Truncated DNS name.")
        size = message[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(message) or jumps >= 32:
                raise SourceError("Invalid DNS name compression.")
            if end is None:
                end = offset + 2
            offset = ((size & 0x3F) << 8) | message[offset + 1]
            jumps += 1
            continue
        if size & 0xC0:
            raise SourceError("Unsupported DNS label type.")
        offset += 1
        if size == 0:
            break
        label = message[offset:offset + size]
        if len(label) != size:
            raise SourceError("Truncated DNS label.")
        length += size + 1
        if length > 255:
            raise SourceError("DNS name exceeds 255 octets.")
        labels.append(label.decode("ascii", "replace").lower())
        offset += size
    return ".".join(labels), (end if end is not None else offset)


def _read_labels(message: bytes, offset: int) -> tuple[tuple, int]:
    """Like _read_name, but returns the labels. Answers are matched to the queried name by them, so the single label
    "www.example" must not read as the two labels "www" and "example"."""
    try:
        return _dnssec._read_name(message, offset)
    except ValueError as exc:
        raise SourceError(f"{exc}.") from exc


def _rdata(message: bytes, rtype: int, start: int, size: int):
    data = message[start:start + size]
    if len(data) != size:
        raise SourceError("Truncated DNS record data.")
    if rtype == 1 and size == 4:
        return str(ipaddress.IPv4Address(data))
    if rtype == 28 and size == 16:
        return str(ipaddress.IPv6Address(data))
    if rtype == 5:
        return _dnssec.name_to_text(_read_labels(message, start)[0])  # the text form that owner names have in the answers
    if rtype in (2, 12):
        return _read_name(message, start)[0]
    if rtype == 15 and size >= 3:
        return {"preference": struct.unpack(">H", data[:2])[0], "exchange": _read_name(message, start + 2)[0]}
    if rtype == 16:
        parts, position = [], 0
        while position < size:
            length = data[position]
            parts.append(data[position + 1:position + 1 + length])
            position += 1 + length
        return _clean(b"".join(parts).decode("utf-8", "replace"), 2048)
    if rtype == 6:
        mname, offset = _read_name(message, start)
        rname, offset = _read_name(message, offset)
        values = struct.unpack(">IIIII", message[offset:offset + 20])
        return {"mname": mname, "rname": rname, **dict(zip(("serial", "refresh", "retry", "expire", "minimum"), values))}
    if rtype == 257 and size >= 2:
        tag_length = data[1]
        return {"flags": data[0], "tag": _clean(data[2:2 + tag_length].decode("ascii", "replace"), 32),
                "value": _clean(data[2 + tag_length:].decode("utf-8", "replace"), 255)}
    return None


def _parse_response(message: bytes, query_id: int, name: str, rtype: int, *, tcp: bool = False) -> dict:
    try:
        return _parse_answers(message, query_id, name, rtype, tcp)
    except struct.error as exc:
        raise SourceError("Truncated DNS response.") from exc


def _parse_answers(message: bytes, query_id: int, name: str, rtype: int, tcp: bool) -> dict:
    if len(message) < 12:
        raise SourceError("Short DNS response.")
    response_id, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", message[:12])
    if response_id != query_id or not flags & 0x8000:
        raise SourceError("DNS response does not match the query.")
    offset = 12
    if qdcount != 1:
        raise SourceError("DNS response question count mismatch.")
    question, offset = _read_name(message, offset)
    qtype, qclass = struct.unpack(">HH", message[offset:offset + 4])
    offset += 4
    if question != name.lower() or qtype != rtype or qclass != 1:
        raise SourceError("DNS response question does not match the query.")
    truncated = bool(flags & 0x0200)
    found: dict[tuple, dict[tuple, tuple]] = defaultdict(dict)  # owner -> records that can be part of the answer, each once
    # What is left of a truncated UDP answer can end inside a record; the caller asks again over TCP.
    for _ in range(min(ancount, MAX_DNS_RECORDS) if tcp or not truncated else 0):
        owner, offset = _read_labels(message, offset)
        if offset + 10 > len(message):
            raise SourceError("Truncated DNS record.")
        answer_type, answer_class, ttl, size = struct.unpack(">HHIH", message[offset:offset + 10])
        offset += 10
        if offset + size > len(message):
            raise SourceError("Truncated DNS record data.")
        if answer_class == 1 and answer_type in (rtype, TYPE_CODES["CNAME"]):
            try:  # records are compared as the validator does, so that both see the same set
                data = _dnssec.canonical_rdata(message, answer_type, offset, size)
            except ValueError as exc:
                raise SourceError(f"{exc}.") from exc
            found[owner].setdefault((answer_type, data), (ttl, offset, size))
        offset += size
    # Only records that the queried name leads to count toward the limit. Others can be added to a signed answer
    # without breaking it, and must not displace the ones that were asked for.
    answers, owners, complete = [], [_dnssec.name_from_text(name)], not truncated and ancount <= MAX_DNS_RECORDS
    for owner in owners:  # grows with every alias
        for (answer_type, _), (ttl, start, size) in found.pop(owner, {}).items():
            value = _rdata(message, answer_type, start, size) if len(answers) < MAX_DNS_ANSWERS else None
            if value is None:
                complete = False
                continue
            answers.append({"name": _dnssec.name_to_text(owner), "type": TYPE_NAMES[answer_type], "ttl": ttl, "data": value})
            if answer_type == TYPE_CODES["CNAME"]:
                owners.append(_read_labels(message, start)[0])
    return {"rcode": flags & 0x000F, "truncated": truncated, "capped": not complete,
            "authenticated_data": bool(flags & 0x0020), "answers": answers}


def dns_query(resolver: str, name: str, rtype: str, cancel: threading.Event | None = None,
              timeout: float = DNS_TIMEOUT, *, dnssec: bool = False) -> dict:
    """One RD query over UDP (EDNS0, 1232 bytes), repeated once at half the timeout, with TCP fallback on truncation.

    "answers" holds the records of the asked type, and the CNAMEs, that name leads to. "capped" means that the answer
    has more records than were read, so some of them can be missing.
    With dnssec=True the query sets DO (return RRSIG/NSEC data) and CD (do not let the resolver
    discard data it considers bogus), and the raw response is returned for CyberLab's own validation.
    """
    resolver = validate_resolver(resolver)
    code = TYPE_CODES[rtype]
    query_id = secrets.randbits(16)
    flags = 0x0110 if dnssec else 0x0100
    packet = (struct.pack(">HHHHHH", query_id, flags, 1, 0, 0, 1) + _encode_name(name)
              + struct.pack(">HH", code, 1) + b"\x00" + struct.pack(">HHIH", 41, 1232, 0x8000 if dnssec else 0, 0))
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.connect((resolver, DNS_PORT))  # connected UDP drops datagrams from other sources
        udp.send(packet)
        resend_at = deadline - timeout / 2  # one lost datagram must not look like a dead resolver
        while True:
            _check_cancel(cancel)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SourceError(f"DNS {rtype} query for {name} timed out.")
            udp.settimeout(min(0.25, remaining))
            try:
                if resend_at is not None and time.monotonic() >= resend_at:
                    resend_at = None
                    udp.send(packet)
                message = udp.recv(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                raise SourceError(f"DNS query failed: {exc}") from exc
            try:
                result = _parse_response(message, query_id, name, code)
            except SourceError:
                continue  # ignore unrelated or spoofed datagrams until the deadline
            break
    if not result["truncated"]:
        if dnssec:
            result["raw"] = message
        return result
    wait = max(0.5, deadline - time.monotonic())  # for the connection, and then for each part of the answer
    with _interruptible(lambda: socket.create_connection((resolver, DNS_PORT), wait), cancel, time.monotonic() + wait,
                        lambda late: late.close()) as tcp:
        tcp.sendall(struct.pack(">H", len(packet)) + packet)
        tcp.settimeout(0.25)
        received, part_deadline = bytearray(), time.monotonic() + wait
        while len(received) < 2 or len(received) < 2 + struct.unpack(">H", received[:2])[0]:
            _check_cancel(cancel)
            if time.monotonic() > min(part_deadline, deadline + DNS_TIMEOUT):
                raise SourceError("DNS TCP query timed out.")
            try:
                part = tcp.recv(65535)
            except socket.timeout:
                continue
            if not part:
                raise SourceError("DNS TCP connection closed early.")
            received += part
            part_deadline = time.monotonic() + wait
            if len(received) > 65537:
                raise SourceError("DNS TCP response too large.")
    length = struct.unpack(">H", received[:2])[0]
    message = bytes(received[2:2 + length])
    result = _parse_response(message, query_id, name, code, tcp=True)
    if dnssec:
        result["raw"] = message
    return result


# --------------------------------------------------------------------------- HTTPS JSON

_rate_lock = threading.Lock()
_last_request: dict[str, float] = {}


def _rate_limit(host: str, cancel: threading.Event | None) -> None:
    interval = HOST_INTERVALS.get(host, DEFAULT_HOST_INTERVAL)
    with _rate_lock:
        wait = _last_request.get(host, 0.0) + interval - time.monotonic()
        _last_request[host] = time.monotonic() + max(0.0, wait)
    while wait > 0:
        _check_cancel(cancel)
        time.sleep(min(0.1, wait))
        wait -= 0.1


def _interruptible(call, cancel: threading.Event | None, deadline: float, discard=None):
    """Return call(), but stop waiting for it on cancel or at the deadline.

    Name lookups and connects cannot be interrupted portably. A daemon thread makes the call; when nobody waits for the
    result any more, the thread passes it to discard.
    """
    lock, finished = threading.Lock(), threading.Event()
    outcome: dict = {}

    def run() -> None:
        try:
            result = {"value": call()}
        except Exception as exc:
            result = {"error": exc}
        with lock:
            abandoned = "abandoned" in outcome
            outcome.update(result)
        if abandoned and discard is not None and "value" in result:
            discard(result["value"])
        finished.set()

    threading.Thread(target=run, name="cyberlab-intel-connect", daemon=True).start()
    while not finished.wait(0.05):
        if (cancel is not None and cancel.is_set()) or time.monotonic() > deadline:
            with lock:
                if not outcome:
                    outcome["abandoned"] = True
                    _check_cancel(cancel)
                    raise TimeoutError("timed out")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


class _DeadlineTLSSocket(ssl.SSLSocket):
    """A TLS socket whose handshake, reads and writes end on cancel or at a deadline.

    The socket does not block; every operation waits in short steps and checks both in between. Shutting a blocked socket
    down from another thread is not enough: Windows does not wake the waiting thread for that.
    """

    cancel: threading.Event | None = None
    deadline = math.inf

    def _in_steps(self, operation, *arguments):
        while True:
            _check_cancel(self.cancel)
            if time.monotonic() > self.deadline:
                raise TimeoutError("timed out")
            try:
                return operation(*arguments)
            except ssl.SSLWantReadError:
                event = selectors.EVENT_READ
            except ssl.SSLWantWriteError:
                event = selectors.EVENT_WRITE
            with selectors.DefaultSelector() as selector:
                selector.register(self, event)
                selector.select(0.05)

    def do_handshake(self, block: bool = False) -> None:
        self._in_steps(super().do_handshake)

    def recv_into(self, buffer, nbytes=None, flags=0) -> int:  # what http.client reads through
        return self._in_steps(super().recv_into, buffer, nbytes, flags)

    def send(self, data, flags=0) -> int:  # what sendall writes through
        return self._in_steps(super().send, data, flags)


def _connect_tls(address: str, server_name: str | None, context: ssl.SSLContext, cancel, deadline: float) -> ssl.SSLSocket:
    """Connect to a validated, pinned address and finish the TLS handshake for server_name."""
    raw = _interruptible(lambda: socket.create_connection((address, 443), max(0.1, deadline - time.monotonic())),
                         cancel, deadline, lambda late: late.close())
    context.sslsocket_class = _DeadlineTLSSocket
    try:
        tls = context.wrap_socket(raw, server_hostname=server_name, do_handshake_on_connect=False)
    except BaseException:
        raw.close()
        raise
    try:
        tls.cancel, tls.deadline = cancel, deadline
        tls.setblocking(False)
        tls.do_handshake()
    except BaseException:
        tls.close()
        raise
    return tls


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection over a socket that connect_tls has pinned and verified."""

    def __init__(self, host: str, timeout: float, context: ssl.SSLContext, connect_tls):
        super().__init__(host, 443, timeout=timeout, context=context)
        self._connect_tls = connect_tls

    def connect(self) -> None:
        self.sock = self._connect_tls()


def _resolve_public(host: str, cancel, deadline: float | None = None) -> str:
    _check_cancel(cancel)
    try:
        infos = _interruptible(lambda: socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM), cancel,
                               deadline if deadline is not None else time.monotonic() + HTTP_TIMEOUT)
    except OSError as exc:
        raise SourceError(f"Could not resolve {host}: {exc}") from exc
    for family, _, _, _, address in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            try:
                return str(_public_ip(address[0]))
            except ValueError:
                continue
    raise SourceError(f"{host} did not resolve to a public address; request refused.")


class Budget:
    def __init__(self, http_requests: int = MAX_HTTP_REQUESTS, dns_queries: int = MAX_DNS_QUERIES):
        self.http, self.dns = http_requests, dns_queries
        self.http_used = self.dns_used = 0

    def take(self, kind: str) -> None:
        if kind == "http":
            if self.http_used >= self.http:
                raise SourceError("HTTP request budget for this run is exhausted.")
            self.http_used += 1
        else:
            if self.dns_used >= self.dns:
                raise SourceError("DNS query budget for this run is exhausted.")
            self.dns_used += 1


def _reject_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def https_json(url: str, allowed_hosts: frozenset[str] | set[str], budget: Budget,
               cancel: threading.Event | None = None, *, max_bytes: int = MAX_HTTP_BYTES,
               timeout: float = HTTP_TIMEOUT, opener=None) -> object:
    """GET JSON over verified HTTPS from an allow-listed host, following bounded redirects."""
    for _ in range(MAX_REDIRECTS + 1):
        try:
            parts = urlsplit(url)
            host, port = (parts.hostname or "").lower(), parts.port
        except ValueError as exc:
            raise SourceError(f"Refused request to a malformed URL: {url[:60]}") from exc
        if parts.scheme != "https" or host not in allowed_hosts or parts.username or parts.password \
                or port not in (None, 443):
            raise SourceError(f"Refused request to a host that is not an allowed source: {host or url[:60]}")
        _check_cancel(cancel)
        budget.take("http")
        _rate_limit(host, cancel)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if opener is not None:  # test seam: returns (status, headers, body)
            status, headers, body = opener(host, target)
        else:
            status, headers, body = _fetch(host, target, cancel, max_bytes, timeout)
        if status in (301, 302, 303, 307, 308):
            location = headers.get("location", "")
            if not location:
                raise SourceError("Redirect without a Location header.")
            url = location if location.startswith("https://") else f"https://{host}{location}" \
                if location.startswith("/") else ""
            if not url:
                raise SourceError("Only HTTPS redirects are followed.")
            continue
        if status in (429, 503):
            retry = headers.get("retry-after", "")
            delay = float(retry) if re.fullmatch(r"[0-9]{1,9}", retry) else None
            raise SourceError(f"{host} asked to slow down (HTTP {status}"
                              + (f", retry after {delay:.0f} s)" if delay is not None else ")") + "; not retried in this run.")
        if status == 404:
            return None
        if status != 200:
            raise SourceError(f"{host} returned HTTP {status}.")
        content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if "json" not in content_type:
            raise SourceError(f"{host} did not return JSON.")
        try:
            return json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise SourceError(f"{host} returned malformed JSON.") from exc
    raise SourceError("Too many redirects.")


def _fetch(host: str, target: str, cancel, max_bytes: int, timeout: float) -> tuple[int, dict, bytes]:
    """One GET request. The timeout covers all of it: name lookup, connection, handshake, headers and body."""
    deadline = time.monotonic() + timeout

    def check_time() -> None:
        _check_cancel(cancel)
        if time.monotonic() > deadline:
            raise SourceError(f"{host} request timed out.")

    address = _resolve_public(host, cancel, deadline)
    context = ssl.create_default_context()
    connection = _PinnedHTTPSConnection(host, timeout, context, lambda: _connect_tls(
        address, host, context, cancel, deadline))
    try:
        connection.request("GET", target, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity",
                                                   "Accept": "application/rdap+json, application/json"})
        with connection.getresponse() as response:
            headers = {name.lower(): value for name, value in response.getheaders()}
            if headers.get("content-encoding", "identity").lower() != "identity":
                raise SourceError(f"{host} returned compressed content.")
            body = bytearray()
            while True:
                part = response.read(65536)
                check_time()
                if not part:
                    break
                body += part
                if len(body) > max_bytes:
                    raise SourceError(f"{host} response exceeds {max_bytes:,} bytes.")
            return response.status, headers, bytes(body)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        check_time()
        raise SourceError(f"{host} request failed: {exc}") from exc
    finally:
        connection.close()


# --------------------------------------------------------------------------- RDAP bootstrap

_bootstrap_cache: dict[str, tuple[float, list]] = {}
_bootstrap_lock = threading.Lock()


def _bootstrap(kind: str, budget: Budget, cancel, opener=None) -> list:
    with _bootstrap_lock:
        cached = _bootstrap_cache.get(kind)
        if cached and time.monotonic() - cached[0] < BOOTSTRAP_TTL:
            return cached[1]
    data = https_json(f"https://{IANA_HOST}/rdap/{kind}.json", {IANA_HOST}, budget, cancel, opener=opener)
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise SourceError(f"IANA RDAP bootstrap {kind}.json is malformed.")
    services = []
    for service in data["services"][:5000]:
        if isinstance(service, list) and len(service) >= 2 and all(isinstance(part, list) for part in service[:2]):
            urls = [u for u in service[1] if isinstance(u, str) and u.startswith("https://")]
            if urls:
                services.append(([str(e).lower() for e in service[0][:20000]], urls[0].rstrip("/") + "/"))
    with _bootstrap_lock:
        _bootstrap_cache[kind] = (time.monotonic(), services)
    return services


def _rdap_base(kind: str, value: str, budget: Budget, cancel, opener=None) -> tuple[str, frozenset[str]]:
    services = _bootstrap(kind, budget, cancel, opener)
    allowed = frozenset((urlsplit(url).hostname or "").lower() for _, url in services)
    best, best_score = None, -1
    if kind == "dns":
        labels = value.split(".")
        for entries, url in services:
            for index in range(len(labels)):
                suffix = ".".join(labels[index:])
                if suffix in entries and len(labels) - index > best_score:
                    best, best_score = url, len(labels) - index
    elif kind in ("ipv4", "ipv6"):
        address = ipaddress.ip_address(value)
        for entries, url in services:
            for entry in entries:
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                if address.version == network.version and address in network and network.prefixlen > best_score:
                    best, best_score = url, network.prefixlen
    else:
        number = int(value[2:])
        for entries, url in services:
            for entry in entries:
                low, _, high = entry.partition("-")
                if low.isdigit() and int(low) <= number <= int(high or low):
                    best = url
    if best is None:
        raise SourceError(f"No RDAP service is registered for {value}.")
    return best, allowed


def _vcard(entity: dict) -> dict:
    """Minimized vCard: name/org/kind, country and only abuse e-mail addresses."""
    result = {}
    array = entity.get("vcardArray")
    if isinstance(array, list) and len(array) == 2 and isinstance(array[1], list):
        for item in array[1][:100]:
            if not isinstance(item, list) or len(item) < 4:
                continue
            name, params, value = item[0], item[1] if isinstance(item[1], dict) else {}, item[3]
            if name in ("fn", "org", "kind") and isinstance(value, (str, list)):
                result[name] = _clean(value if isinstance(value, str) else " ".join(map(str, value)), 200)
            elif name == "adr":
                label = params.get("cc") or (value[-1] if isinstance(value, list) and value else None)
                if isinstance(label, str) and label:
                    result["country"] = _clean(label, 60)
            elif name == "email" and "abuse" in (entity.get("roles") or []) and isinstance(value, str):
                result["email"] = _clean(value, 200)
    return result


def _rdap_entities(data: dict, depth: int = 0) -> list[dict]:
    """Contacts of an RDAP object and of its direct contacts, in an order that does not depend on the server."""
    found = []
    for entity in (data.get("entities") or [])[:50]:
        if not isinstance(entity, dict):
            continue
        roles = sorted({_clean(r, 60) for r in (entity.get("roles") or []) if isinstance(r, str)})[:10]
        card = _vcard(entity)
        registrar_id = next((p.get("identifier") for p in entity.get("publicIds") or []
                             if isinstance(p, dict) and p.get("type") == "IANA Registrar ID"), None)
        redacted = bool(re.search(r"redacted|privacy|withheld", json.dumps(card), re.IGNORECASE))
        found.append({"handle": _clean(entity.get("handle", ""), 100), "roles": roles, **card,
                      **({"iana_registrar_id": _clean(registrar_id, 20)} if registrar_id else {}),
                      "redacted": redacted})
        if depth < 1:
            found += _rdap_entities(entity, depth + 1)
    return sorted(found, key=lambda item: (item["roles"], item["handle"], json.dumps(item, sort_keys=True)))


def _rdap_events(data: dict) -> dict:
    """Events of the object itself. "last update of RDAP database" is about the server and moves with every request."""
    return {_clean(event.get("eventAction"), 40): _clean(event.get("eventDate"), 40)
            for event in (data.get("events") or [])[:20]
            if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate")
            and str(event["eventAction"]).strip().lower() != "last update of rdap database"}


def _rdap_cidrs(data: dict) -> tuple[list[str], bool]:
    """The CIDR blocks of an RDAP network in a fixed order, and whether every entry could be read."""
    items = data.get("cidr0_cidrs") or []
    networks = []
    for item in items[:1000]:
        try:
            networks.append(_network(f"{item.get('v4prefix') or item.get('v6prefix')}/{int(item['length'])}"))
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
            continue
    return [str(network) for network in sorted(networks, key=lambda item: (item.version, item))], len(networks) == len(items)


def _rdap_capped(data: dict) -> bool:
    """Whether the object has more contacts or name servers than are read."""
    contacts = data.get("entities") or []
    levels = [contacts] + [entity.get("entities") or [] for entity in contacts[:50] if isinstance(entity, dict)]
    return any(len(level) > 50 for level in levels) or sum(map(len, levels)) > MAX_RDAP_ENTITIES \
        or len(data.get("nameservers") or []) > 20


def _autnum(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2 ** 32 else None


def _rdap_summary(kind: str, data: dict) -> dict:
    summary = {"handle": _clean(data.get("handle", ""), 100),
               "status": sorted({_clean(s, 60) for s in data.get("status") or []})[:20],
               "events": _rdap_events(data), "entities": _rdap_entities(data)[:MAX_RDAP_ENTITIES],
               "port43": _clean(data.get("port43", ""), 100)}
    if kind == "domain":
        summary["ldh_name"] = _clean(str(data.get("ldhName", "")).lower(), 253)
        summary["nameservers"] = sorted({_clean(str(ns.get("ldhName", "")).lower().rstrip("."), 253)
                                         for ns in data.get("nameservers") or [] if isinstance(ns, dict) and ns.get("ldhName")})[:20]
        secure = data.get("secureDNS")
        signed = secure.get("delegationSigned") if isinstance(secure, dict) else None
        summary["dnssec_delegation_signed"] = signed if isinstance(signed, bool) else None
    elif kind == "ip":
        summary.update(name=_clean(data.get("name", ""), 100), type=_clean(data.get("type", ""), 60),
                       country=_clean(data.get("country", ""), 10), parent_handle=_clean(data.get("parentHandle", ""), 100),
                       start_address=_clean(data.get("startAddress", ""), 60), end_address=_clean(data.get("endAddress", ""), 60),
                       cidrs=_rdap_cidrs(data)[0][:8])
    else:
        summary.update(name=_clean(data.get("name", ""), 100), country=_clean(data.get("country", ""), 10),
                       start_autnum=_autnum(data.get("startAutnum")), end_autnum=_autnum(data.get("endAutnum")))
    return summary


# --------------------------------------------------------------------------- collection

class _Collection:
    def __init__(self, seed_kind: str, seed_value: str):
        self.seed = {"kind": seed_kind, "value": seed_value}
        self.observations: list[dict] = []
        self.edges: list[dict] = []
        self.entities: set[tuple[str, str]] = {(seed_kind, seed_value)}
        self.errors: list[dict] = []
        self.coverage: list[dict] = []
        self.tls: list[dict] = []
        self._edge_keys: set[tuple] = set()

    @contextmanager
    def source(self, name: str, subject: str):
        """Record what one source reports completely or not at all: a failure becomes an error entry.

        Data with an unexpected structure is a failure of that source only; the other sources go on.
        """
        lists = (self.observations, self.edges, self.coverage, self.tls)
        lengths, sets = [len(items) for items in lists], (set(self.entities), set(self._edge_keys))
        try:
            yield
        except (SourceError, OSError, TypeError, ValueError, AttributeError, LookupError, OverflowError) as exc:
            for items, length in zip(lists, lengths):
                del items[length:]
            self.entities, self._edge_keys = sets
            if not isinstance(exc, (SourceError, OSError)):
                exc = SourceError(f"The source returned unexpected data ({type(exc).__name__}: {exc}).")
            self.fail(name, subject, exc)

    def cover(self, kind: str, value: str, provenance: str, direction: str, relations: list[str] | None = None,
              ip_version: int | None = None) -> None:
        """Declare that this run saw the complete current edge set for an entity and source.

        relations limits that to some relations, and ip_version to the addresses of one family at the other end.
        """
        item = {"kind": kind, "value": value, "provenance": provenance, "direction": direction}
        self.coverage.append({**item, **({} if relations is None else {"relations": relations}),
                              **({} if ip_version is None else {"ip_version": ip_version})})

    def observe(self, kind: str, value: str, provenance: str, payload: dict, *, covered: bool = True) -> None:
        self.entities.add((kind, value))
        self.observations.append({"kind": kind, "value": value, "provenance": provenance, "payload": payload})
        if covered:
            self.cover(kind, value, provenance, "out")

    def link(self, source: tuple[str, str], relation: str, target: tuple[str, str], provenance: str) -> None:
        key = (source, relation, target, provenance)
        if key in self._edge_keys or source == target:
            return
        self._edge_keys.add(key)
        self.entities.update((source, target))
        self.edges.append({"source": list(source), "relation": relation, "target": list(target), "provenance": provenance})

    def fail(self, source: str, subject: str, error: Exception) -> None:
        if isinstance(error, RuntimeError) and str(error) == "Operation cancelled":
            raise error
        if len(self.errors) < 100:
            self.errors.append({"source": source, "subject": _clean(subject, 120), "error": _clean(str(error) or type(error).__name__, 300)})


def _organization(name: object) -> tuple[str, str] | None:
    if not isinstance(name, str) or not name.strip():
        return None
    text = re.sub(r"\s+", " ", name).strip()
    if re.search(r"redacted|privacy|withheld|data protected", text, re.IGNORECASE):
        return None
    return ("organization", _clean(text, 200))


def _host(value: str) -> str | None:
    try:
        return normalize_domain(value, allow_underscore=True)
    except ValueError:
        return None


def _follow_answers(answers: list[dict], name: str, rtype: str) -> tuple[list[dict], list]:
    """Return the CNAMEs that lead from name to rtype data, and that data without repeated records.

    Records with any other owner name were not asked for and are ignored: a resolver can add them to a signed answer
    without breaking it. The DNSSEC validator walks the same way, so its verdict covers exactly what is returned here,
    unless the answer was capped: the validator also judges records that were not read here.
    """
    aliases, data, seen, pending = [], [], {name}, [name]
    while pending:
        owner = pending.pop()
        direct = [answer["data"] for answer in answers if answer["type"] == rtype and answer["name"] == owner]
        data += [value for index, value in enumerate(direct) if value not in direct[:index]]
        if direct:
            continue  # a name with data of its own is not an alias
        found = [answer["data"] for answer in answers if answer["type"] == "CNAME" and answer["name"] == owner]
        for target in dict.fromkeys(found):
            aliases.append({"owner": owner, "target": target})
            if target not in seen:
                seen.add(target)
                pending.append(target)
    return aliases, data


def _validate_dnssec(domain: str, raw: dict[str, bytes], incomplete: list[str], options: dict, budget: Budget, cancel) -> dict:
    """Validate the chain of trust and the collected responses; never raises for DNS failures.

    No answer in incomplete is secure: what the collector did not read or use is missing from the stored records.
    """
    def query(name: tuple, code: int) -> bytes:
        _check_cancel(cancel)
        rtype = TYPE_NAMES[code]
        try:
            budget.take("dns")
            return dns_query(options["resolver"], _dnssec.name_to_text(name).rstrip("."), rtype, cancel, dnssec=True)["raw"]
        except SourceError as exc:
            raise _dnssec.LookupFailed(_clean(str(exc))) from exc
        except OSError as exc:
            raise _dnssec.LookupFailed(_clean(f"DNSSEC {rtype} query failed: {exc}")) from exc

    return _dnssec.validate_domain(domain, raw, query, TYPE_CODES, options.get("trust_anchors", _dnssec.ROOT_TRUST_ANCHORS),
                                   checkpoint=lambda: _check_cancel(cancel), incomplete=incomplete)


def _require_answer(response: dict) -> None:
    """Only NOERROR and NXDOMAIN say what exists. Any other response code is a failure, not an empty answer."""
    if response["rcode"] not in (0, 3):
        name = _RCODE_NAMES.get(response["rcode"], f"RCODE {response['rcode']}")
        raise SourceError(f"The resolver answered with {name}.")


def _lookup(resolver: str, name: str, rtype: str, budget: Budget, cancel) -> tuple[list, bool]:
    """Return the data that name leads to, and whether the answer was read completely."""
    budget.take("dns")
    response = dns_query(resolver, name, rtype, cancel)
    _require_answer(response)
    return _follow_answers(response["answers"], name, rtype)[1], not response["capped"]


def _bound_records(records: dict[str, list]) -> dict[str, list]:
    """Cut the largest record lists, so that a seed with huge record sets still fits in one stored observation."""
    sizes = {label: [len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + 1 for item in items]
             for label, items in records.items()}
    left, bounded = MAX_RECORD_BYTES, dict(records)
    for index, label in enumerate(sorted(records, key=lambda key: (sum(sizes[key]), key))):
        share, used, count = left // (len(records) - index), 0, 0
        while count < len(sizes[label]) and used + sizes[label][count] <= share:
            used += sizes[label][count]
            count += 1
        left -= used
        bounded[label] = records[label][:count]
    return bounded


def _collect_dns_domain(state: _Collection, domain: str, options: dict, budget: Budget, cancel) -> list[str]:
    resolver = options["resolver"]
    validate = "dnssec" in options["sources"]
    records: dict[str, list] = {}
    raw: dict[str, bytes] = {}
    rcodes = {}
    unanswered: list[str] = []  # failed queries: nothing is known about these record types in this run
    capped: list[str] = []
    settled: list[str] = []  # names in the answers whose CNAME, or lack of one, this run saw
    for label in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA", "DMARC"):
        name, rtype = (f"_dmarc.{domain}", "TXT") if label == "DMARC" else (domain, label)
        try:
            budget.take("dns")
            response = dns_query(resolver, name, rtype, cancel, dnssec=validate)
            if validate:
                raw[label] = response["raw"]
            _require_answer(response)
        except (SourceError, OSError) as exc:
            state.fail("dns", f"{name} {rtype}", exc)
            unanswered.append(label)
            continue
        aliases, data = _follow_answers(response["answers"], name, rtype)
        records[label] = sorted(data, key=lambda item: json.dumps(item, sort_keys=True))
        if response["capped"]:
            capped.append(label)
        rcodes[label] = response["rcode"]
        if label == "DMARC":
            continue
        for alias in aliases:
            if alias not in records.setdefault("CNAME", []):
                records["CNAME"].append(alias)
        reached = {domain, *(alias["target"] for alias in aliases)}
        settled += [alias["owner"] for alias in aliases] + [answer["name"] for answer in response["answers"]
                                                            if answer["type"] == rtype and answer["name"] in reached]
        if not response["capped"]:
            settled.append(domain)
    if not records:
        return []
    if "CNAME" in records:  # the queries can meet the aliases in another order on every run
        records["CNAME"].sort(key=lambda alias: (alias["owner"], alias["target"]))
    stored = _bound_records(records)
    payload = {"resolver": resolver, "records": stored, "rcodes": rcodes}
    if unanswered:
        payload["unanswered"] = unanswered
    if (truncated := sorted(set(capped) | {label for label in records if len(stored[label]) < len(records[label])})):
        payload["truncated"] = truncated
    if validate:
        validation = payload["dnssec"] = _validate_dnssec(domain, raw, capped + unanswered, options, budget, cancel)
        if validation["status"] == "bogus":
            state.fail("dnssec", domain, SourceError(f"DNSSEC validation failed: {validation['reason']}"))
    state.observe("domain", domain, "dns", payload, covered=False)
    me = ("domain", domain)
    for item in records.get("CNAME", []):
        owner, target = _host(item["owner"]), _host(item["target"])
        if owner and target:
            state.link(("domain", owner), "alias_of", ("domain", target), "dns")
    addresses = []
    for value in records.get("A", []) + records.get("AAAA", []):
        try:
            address = str(_public_ip(value))
        except ValueError:
            continue
        state.link(me, "resolves_to", ("ip", address), "dns")
        if address not in addresses:
            addresses.append(address)
    for value in records.get("NS", []):
        if (target := _host(value)):
            state.link(me, "nameserver", ("domain", target), "dns")
    for value in records.get("MX", []):
        if isinstance(value, dict) and (target := _host(value["exchange"])):
            state.link(me, "mail_exchanger", ("domain", target), "dns")
    all_includes = True
    for value in records.get("TXT", []):
        if isinstance(value, str) and value.lower().startswith("v=spf1"):
            includes = _SPF_TARGET.findall(value)
            all_includes = all_includes and len(includes) <= 20 and not value.endswith("[truncated]")
            for include in includes[:20]:
                if (target := _host(include)):
                    state.link(me, "spf_includes", ("domain", target), "dns")
    # A relation can end only when every record type behind it was answered and read completely.
    complete = set(records) - set(capped)
    relations = [relation for relation, needed in (("nameserver", "NS"), ("mail_exchanger", "MX"), ("spf_includes", "TXT"))
                 if needed in complete and (all_includes or relation != "spf_includes")]
    state.cover("domain", domain, "dns", "out", relations)
    # Per address family: name servers that never answer AAAA must not keep every old IPv4 address current.
    for label, version in (("A", 4), ("AAAA", 6)):
        if label in complete:
            state.cover("domain", domain, "dns", "out", ["resolves_to"], version)
    for name in dict.fromkeys(settled):  # a name has one CNAME at most, so seeing it, or other data, settles the old one
        if (owner := _host(name)):
            state.cover("domain", owner, "dns", "out", ["alias_of"])
    return addresses[:MAX_IPS]


def _reverse_name(address: str) -> tuple[str, str]:
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        reversed_ip = ".".join(reversed(address.split(".")))
        return f"{reversed_ip}.in-addr.arpa", f"{reversed_ip}.origin.asn.cymru.com"
    nibbles = ".".join(reversed(ip.packed.hex()))
    return f"{nibbles}.ip6.arpa", f"{nibbles}.origin6.asn.cymru.com"


def _cymru_origins(texts: list[str]) -> tuple[list[dict], bool]:
    """Routed prefixes with their origin AS numbers in a fixed order, and whether every row was read completely."""
    origins: dict[str, dict] = {}
    complete = True
    for text in sorted(texts):
        fields = [part.strip() for part in text.split("|")]
        if len(fields) < 5 or not fields[1]:
            complete = False
            continue
        network = _network(fields[1])
        row = origins.setdefault(str(network), {"network": network, "asns": set(), "country": _clean(fields[2], 8),
                                                "registry": _clean(fields[3], 20), "allocated": _clean(fields[4], 20)})
        row["asns"].update(int(number) for number in fields[0].split() if re.fullmatch(r"[0-9]{1,10}", number))
    rows = sorted(origins.values(), key=lambda row: (row["network"].version, row["network"]))
    complete = complete and len(rows) <= 8 and all(len(row["asns"]) <= 8 for row in rows)
    return [{"asns": [f"AS{number}" for number in sorted(row["asns"])[:8]], "prefix": str(row["network"]),
             "country": row["country"], "registry": row["registry"], "allocated": row["allocated"]}
            for row in rows[:8]], complete


def _collect_ip(state: _Collection, address: str, options: dict, budget: Budget, cancel) -> list[str]:
    """PTR via DNS and origin AS via Team Cymru; returns origin AS numbers."""
    resolver = options["resolver"]
    ptr_name, cymru_name = _reverse_name(address)
    me = ("ip", address)
    asns: list[str] = []
    if "dns" in options["sources"]:
        with state.source("dns", f"PTR {address}"):
            found, complete = _lookup(resolver, ptr_name, "PTR", budget, cancel)
            names = sorted(found)
            state.observe("ip", address, "dns", {"ptr": names}, covered=complete and len(names) <= 10)
            for name in names[:10]:
                if (target := _host(name)):
                    state.link(me, "reverse_dns", ("domain", target), "dns")
    if "cymru" in options["sources"]:
        with state.source("cymru", address):
            texts, complete = _lookup(resolver, cymru_name, "TXT", budget, cancel)
            rows, whole = _cymru_origins(texts)
            complete = complete and whole
            state.observe("ip", address, "cymru", {"origins": rows}, covered=complete)
            for row in rows:
                prefix = ("prefix", row["prefix"])
                state.link(me, "in_prefix", prefix, "cymru")
                state.observe("prefix", row["prefix"], "cymru", {"origin_asns": row["asns"], "country": row["country"],
                                                                 "registry": row["registry"], "allocated": row["allocated"]},
                              covered=complete)
                for asn in row["asns"]:
                    state.link(prefix, "originated_by", ("asn", asn), "cymru")
            asns = list(dict.fromkeys(asn for row in rows for asn in row["asns"]))
    return asns


def _collect_asn_name(state: _Collection, asn: str, options: dict, budget: Budget, cancel) -> None:
    with state.source("cymru", asn):
        rows = sorted(_lookup(options["resolver"], f"{asn.lower()}.asn.cymru.com", "TXT", budget, cancel)[0])
        fields = [part.strip() for part in rows[0].split("|")] if rows else []
        if len(fields) >= 5:
            state.observe("asn", asn, "cymru", {"country": _clean(fields[1], 8), "registry": _clean(fields[2], 20),
                                               "allocated": _clean(fields[3], 20), "name": _clean(fields[4], 200)})


def _collect_rdap(state: _Collection, kind: str, value: str, budget: Budget, cancel, opener=None) -> None:
    bootstrap = {"domain": "dns", "asn": "asn"}.get(kind) or ("ipv6" if ":" in value else "ipv4")
    with state.source("rdap", value):
        base, allowed = _rdap_base(bootstrap, value, budget, cancel, opener)
        path = {"domain": "domain/", "ip": "ip/", "asn": "autnum/"}[kind] + quote(value[2:] if kind == "asn" else value, safe="")
        data = https_json(base + path, allowed, budget, cancel, opener=opener)
        if data is None:
            raise SourceError("RDAP object not found (HTTP 404).")
        if not isinstance(data, dict):
            raise SourceError("RDAP response is not an object.")
        summary = _rdap_summary(kind, data)
        summary["server"] = urlsplit(base).hostname
        cidrs, complete = _rdap_cidrs(data) if kind == "ip" else ([], True)
        complete = complete and not _rdap_capped(data)
        state.observe(kind, value, "rdap", summary, covered=complete)
        me = holder = (kind, value)
        if kind == "ip":  # a network that is not CIDR-aligned has several blocks; only one of them holds the address
            blocks = [block for block in cidrs if ipaddress.ip_address(value) in ipaddress.ip_network(block)]
            if blocks:
                holder = ("netblock", blocks[0])
                state.link(me, "in_netblock", holder, "rdap")
                state.observe("netblock", blocks[0], "rdap", {"handle": summary["handle"], "name": summary.get("name"),
                                                              "country": summary.get("country"), "server": summary["server"]},
                              covered=complete)
        for entity in summary["entities"]:
            organization = _organization(entity.get("org") or entity.get("fn"))
            if organization is None:
                continue
            roles = set(entity.get("roles", []))
            if kind == "domain" and "registrar" in roles:
                state.link(me, "registered_with", organization, "rdap")
            elif kind == "domain" and "registrant" in roles:
                state.link(me, "registrant", organization, "rdap")
            elif kind == "ip" and roles & {"registrant", "administrative"}:
                state.link(holder, "allocated_to", organization, "rdap")
            elif kind == "asn" and roles & {"registrant", "administrative"}:
                state.link(me, "operated_by", organization, "rdap")
        for nameserver in summary.get("nameservers", []):
            if (target := _host(nameserver)):
                state.link(me, "nameserver", ("domain", target), "rdap")


# OpenSSL's short names, as crt.sh prints them, where the ssl module gives another, longer name.
_DN_SHORT_NAMES = {
    "commonName": "CN", "surname": "SN", "countryName": "C", "localityName": "L", "stateOrProvinceName": "ST",
    "streetAddress": "street", "organizationName": "O", "organizationalUnitName": "OU", "givenName": "GN",
    "domainComponent": "DC", "userId": "UID", "jurisdictionLocalityName": "jurisdictionL",
    "jurisdictionStateOrProvinceName": "jurisdictionST", "jurisdictionCountryName": "jurisdictionC",
    "rfc822Mailbox": "mail", "uniqueIdentifier": "uid", "countryCode3c": "c3", "countryCode3n": "n3"}
_DN_ATTRIBUTE = re.compile(r'(?:^|, | \+ )([^=,+"\\]+)=("(?:[^"\\]|\\.)*"|(?:[^"\\,+]|\\.)*?)(?=, | \+ |\Z)', re.DOTALL)


def _cert_id(serial: str, issuer: str) -> str:
    """The certificate's ID in the graph: RFC 5280 identifies a certificate by its issuer's whole name and its serial."""
    return f"{serial.lower().lstrip('0') or '0'}@{_clean(issuer, 200)}"


def _dn_value(value: str | bytes | None) -> str:
    if not isinstance(value, str):  # a bit string, for which the ssl module gives bytes, or None if it is empty
        content = b"\x00" + (value or b"")
        length = f"{len(content):X}"
        length = length.zfill(len(length) + len(length) % 2)
        prefix = "" if len(content) < 128 else f"{0x80 + len(length) // 2:X}"
        return f"#03{prefix}{length}{content.hex().upper()}"
    text = re.sub(r'(["\\])', r"\\\1", value)
    text = re.sub(r"[\x00-\x1f\x7f]", lambda match: f"\\{ord(match.group()):02X}", text)
    return f'"{text}"' if re.search(r"[,+<>;]|\A(?: |#(?!\Z))| \Z", value) else text


def _issuer_name(parts) -> str:
    """The issuer of an ssl certificate as crt.sh writes it, so that both sources give a certificate the same ID.

    crt.sh prints every attribute with OpenSSL's short names and RFC 2253 escaping, but puts a value with a separator
    in quotation marks and does not reverse the order. A bit string is printed as DER.
    """
    return ", ".join(" + ".join(f"{_DN_SHORT_NAMES.get(key, key)}={_dn_value(value)}" for key, value in rdn)
                     for rdn in parts or ())


def _dn_attributes(name: str) -> list[tuple[str, str]]:
    """The attributes of a name in the format of _issuer_name, also after _clean, which writes some characters as \\uXXXX.

    Reading ends at the first part that is not in that format, and at a length that no real name has.
    """
    found, position, name = [], 0, name[:MAX_DN_LENGTH]
    while (match := _DN_ATTRIBUTE.match(name, position)):
        value = match.group(2)
        found.append((match.group(1), re.sub(
            r"\\(?:([0-9A-F]{2})|u([0-9a-f]{4})|(.))", lambda part: part.group(3) or chr(int(part.group(1) or part.group(2), 16)),
            value[1:-1] if value.startswith('"') else value, flags=re.DOTALL)))
        position = match.end()
    return found


def _issuer_org(issuer: str) -> str | None:
    return next((value for key, value in _dn_attributes(issuer) if key == "O"), None)


def former_certificate(value: str) -> tuple[str, dict[str, str | None], str | None]:
    """What a certificate's ID was with live TLS up to 0.3.1, the organization each source named then, and the one now.

    That ID had only the issuer's C, O and CN, without quotation marks. The organization was read without regard to
    escaping, and with live TLS it ended at the first comma. An ID that was cut for its length tells none of this.
    """
    serial, _, issuer = value.partition("@")
    if issuer.endswith(" [truncated]"):
        return value, {}, None
    name = ", ".join(f"{key}={text}" for key, text in _dn_attributes(issuer) if key in ("C", "O", "CN"))
    former = {source: re.search(r"(?:^|,\s*)O=(\"[^\"]+\"|[^,]+)", text) for source, text in (("tls", name), ("ct", issuer))}

    def stored(text: str | None) -> str | None:
        organization = _organization(text)
        return organization and organization[1]
    return (_cert_id(serial, name), {source: stored(match and match.group(1).strip('"')) for source, match in former.items()},
            stored(_issuer_org(issuer)))


def _linked_names(names) -> list[str]:
    """Domains that certificate names stand for in the graph; a wildcard name is linked to its base name."""
    return sorted({name.removeprefix("*.") for name in names})[:MAX_CERT_NAMES]


def _collect_ct(state: _Collection, domain: str, budget: Budget, cancel, opener=None) -> None:
    with state.source("ct", domain):
        rows = https_json(f"https://{CRTSH_HOST}/?q={quote(domain)}&output=json", {CRTSH_HOST}, budget, cancel,
                          max_bytes=MAX_CT_BYTES, timeout=CT_TIMEOUT, opener=opener)
        if not isinstance(rows, list):
            raise SourceError("crt.sh returned an unexpected structure.")
        certificates: dict[str, dict] = {}
        organizations: dict[str, str | None] = {}
        truncated = False
        for row in sorted((r for r in rows if isinstance(r, dict)), key=lambda r: -int(r.get("id") or 0)):
            serial, issuer = str(row.get("serial_number") or ""), str(row.get("issuer_name") or "")
            if not re.fullmatch(r"[0-9a-fA-F]{1,80}", serial) or not issuer:
                continue
            key = _cert_id(serial, issuer)
            if key not in certificates and len(certificates) >= MAX_CERTIFICATES:
                truncated = True  # go on: later rows can still belong to a certificate that is already listed
                continue
            names = [*str(row.get("name_value") or "").split("\n"), str(row.get("common_name") or "")]
            entry = certificates.setdefault(key, {"crtsh_ids": [], "issuer": _clean(issuer, 300), "names": set(),
                                                  "not_before": _clean(row.get("not_before", ""), 40),
                                                  "not_after": _clean(row.get("not_after", ""), 40),
                                                  "serial": serial.lower()})
            organizations.setdefault(key, _issuer_org(issuer))
            entry["crtsh_ids"].append(int(row.get("id") or 0))
            entry["names"].update(_clean(name.strip().lower(), 255) for name in names if name.strip())
        related = 0
        for key, entry in certificates.items():
            names = entry["names"]
            linked = _linked_names(names)
            entry["names"] = sorted(name for name in names if name.removeprefix("*.") in linked)
            entry["names_truncated"] = len(entry["names"]) < len(names)
            entry["crtsh_ids"] = sorted(entry["crtsh_ids"])[:4]
            cert = ("certificate", key)
            state.observe("certificate", key, "ct", entry, covered=False)
            complete = not entry["names_truncated"]
            for name in linked:
                if related >= MAX_RELATED_NAMES:
                    complete = False  # a capped edge set cannot prove that a name was removed
                    break
                if (target := _host(name)):
                    state.link(cert, "covers", ("domain", target), "ct")
                    related += 1
            if complete:
                state.cover("certificate", key, "ct", "out")
            if (organization := _organization(organizations[key])):
                state.link(cert, "issued_by", organization, "ct")
        state.observe("domain", domain, "ct", {"certificates": len(certificates), "entries": len(rows),
                                               "truncated": truncated})


def _collect_ripestat(state: _Collection, asn: str, budget: Budget, cancel, opener=None) -> None:
    with state.source("ripestat", asn):
        answer = https_json(f"https://{RIPESTAT_HOST}/data/announced-prefixes/data.json?resource={asn}"
                            "&sourceapp=networkluki-cyberlab", {RIPESTAT_HOST}, budget, cancel, opener=opener)
        data = answer.get("data") if isinstance(answer, dict) and answer.get("status") == "ok" else None
        if not isinstance(data, dict) or not isinstance(data.get("prefixes"), list):
            raise SourceError("RIPEstat did not return a list of prefixes.")  # an error page is not "no prefixes"
        found, complete = set(), True
        for item in data["prefixes"]:
            try:
                found.add(str(_network(item["prefix"])))
            except (KeyError, TypeError, ValueError):
                complete = False
        prefixes = sorted(found)
        state.observe("asn", asn, "ripestat", {"announced_prefixes": len(prefixes), "prefixes": prefixes[:MAX_PREFIXES],
                                              "truncated": len(prefixes) > MAX_PREFIXES})
        if complete and len(prefixes) <= MAX_PREFIXES:  # a truncated list cannot prove that a prefix was withdrawn
            state.cover("asn", asn, "ripestat", "in")
        for prefix in prefixes[:MAX_PREFIXES]:
            state.link(("prefix", prefix), "originated_by", ("asn", asn), "ripestat")


def _dn(parts) -> str:
    """The C, O and CN of a name, for the certificate's record; another form would look like a changed certificate."""
    return ", ".join(f"{key}={value}" for rdn in parts or () for key, value in rdn
                     if key in ("countryName", "organizationName", "commonName")).replace(
        "countryName=", "C=").replace("organizationName=", "O=").replace("commonName=", "CN=")


def _collect_tls(state: _Collection, address: str, server_name: str | None, cancel) -> None:
    """The only source that contacts the investigated host: one verified TLS handshake on 443."""
    _check_cancel(cancel)
    context = ssl.create_default_context()
    if server_name is None:
        context.check_hostname = False  # no host name to check for a bare IP; the chain is still verified
    deadline = time.monotonic() + TLS_TIMEOUT
    with state.source("tls", f"{server_name or address}:443"):
        try:
            with _connect_tls(address, server_name, context, cancel, deadline) as tls:
                certificate, der = tls.getpeercert(), tls.getpeercert(binary_form=True)
                version = tls.version()
        except (OSError, ValueError) as exc:
            _check_cancel(cancel)
            if time.monotonic() > deadline:
                raise SourceError("The TLS handshake timed out.") from exc
            raise
        issuer = _issuer_name(certificate.get("issuer"))
        serial = str(certificate.get("serialNumber", ""))
        key = _cert_id(serial, issuer)
        names = {value.lower() for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"}
        linked = _linked_names(names)
        stored = sorted(name for name in names if name.removeprefix("*.") in linked)
        cert = ("certificate", key)
        # The certificate's record holds only what every server presents alike. What belongs to this connection goes to
        # the run record; otherwise two addresses with one certificate would look like a change on every run.
        state.observe("certificate", key, "tls", {
            "sha256": hashlib.sha256(der).hexdigest(), "subject": _dn(certificate.get("subject")),
            "issuer": _dn(certificate.get("issuer")),
            "serial": serial.lower(), "not_before": certificate.get("notBefore"), "not_after": certificate.get("notAfter"),
            "names": stored}, covered=len(stored) == len(names))
        state.tls.append({"address": address, "server_name": server_name, "tls_version": version, "certificate": key})
        # No coverage for ip -> presents: the presented certificate depends on the SNI name.
        state.link(("ip", address), "presents", cert, "tls")
        for name in linked:
            if (target := _host(name)):
                state.link(cert, "covers", ("domain", target), "tls")
        if (organization := _organization(_issuer_org(issuer))):
            state.link(cert, "issued_by", organization, "tls")


def collect(seed: str, options: dict | None = None, cancel: threading.Event | None = None, *, opener=None) -> dict:
    """Collect one seed (domain, public IP or ASN) from the selected allow-listed sources."""
    kind, value = normalize_seed(seed)
    options = dict(options or {})
    sources = set(options.get("sources") or DEFAULT_SOURCES)
    if not sources <= set(SOURCES):
        raise ValueError("Unknown intelligence source selected.")
    options["sources"] = sources
    options["resolver"] = validate_resolver(options.get("resolver") or DEFAULT_RESOLVER)
    budget = Budget()
    state = _Collection(kind, value)
    started = _now()
    asns: list[str] = []
    if kind == "domain":
        addresses = _collect_dns_domain(state, value, options, budget, cancel) \
            if sources & {"dns", "dnssec", "cymru", "tls"} else []
        for address in addresses:
            for asn in _collect_ip(state, address, options, budget, cancel):
                if asn not in asns:
                    asns.append(asn)
        if "rdap" in sources:
            _collect_rdap(state, "domain", value, budget, cancel, opener)
            for address in addresses[:MAX_RDAP_IPS]:
                _collect_rdap(state, "ip", address, budget, cancel, opener)
        if "ct" in sources:
            _collect_ct(state, value, budget, cancel, opener)
        if "tls" in sources:
            for address in addresses[:2]:
                _collect_tls(state, address, value, cancel)
    elif kind == "ip":
        asns = _collect_ip(state, value, options, budget, cancel)
        if "rdap" in sources:
            _collect_rdap(state, "ip", value, budget, cancel, opener)
        if "tls" in sources:
            _collect_tls(state, value, None, cancel)
    else:
        asns = [value]
        if "ripestat" in sources:
            _collect_ripestat(state, value, budget, cancel, opener)
    for asn in asns[:MAX_RDAP_ASNS]:
        _check_cancel(cancel)
        if "cymru" in sources:
            _collect_asn_name(state, asn, options, budget, cancel)
        if "rdap" in sources:
            _collect_rdap(state, "asn", asn, budget, cancel, opener)
    _check_cancel(cancel)
    seed_dns = next((o["payload"] for o in state.observations
                     if o["provenance"] == "dns" and o["kind"] == "domain" and o["value"] == value), {})
    summary = {"dnssec": {"domain": value, "status": seed_dns["dnssec"]["status"]}} if "dnssec" in seed_dns else {}
    if state.tls:
        summary["tls"] = state.tls
    return {"module": "intel", "seed": state.seed, "started_at": started, "finished_at": _now(), **summary,
            "sources": sorted(sources), "resolver": options["resolver"],
            "observations": state.observations, "edges": state.edges, "coverage": state.coverage,
            "errors": state.errors,
            "stats": {"entities": len(state.entities), "observations": len(state.observations), "edges": len(state.edges),
                      "http_requests": budget.http_used, "dns_queries": budget.dns_used, "errors": len(state.errors)},
            "limitations": ["Observations are claims by DNS, RDAP, CT and routing sources; they do not prove ownership "
                            "or control.",
                            "Related names from certificates and DNS are recorded but not collected recursively.",
                            "With DNSSEC validation selected, the seed domain's records are validated from the root "
                            "trust anchor, including the CNAME targets they are reached through; PTR names and "
                            "related names are not.",
                            "Organizations are matched by name; different organizations can share a name."]}


def run_summary(collection: dict, graph_update: dict) -> dict:
    """The compact history record for a collection run; full observations live in the graph tables."""
    summary = {key: collection.get(key) for key in ("module", "seed", "started_at", "finished_at", "sources",
                                                     "resolver", "dnssec", "tls", "stats", "errors", "limitations")
               if key in collection}
    summary["graph_update"] = graph_update
    return summary


def collect_due(store, now: datetime | None = None, log=print) -> int:
    """Collect every due, enabled watchlist item across projects; used by --intel-collect-due. Returns the failures.

    Timers do not fire at exact intervals: the documented one adds up to 10 minutes at random. An item is therefore due
    DUE_TOLERANCE early here. The next time counts from the start of this run, not from its end, so that the next timer
    finds the item due again; after an early run it counts from the planned time, so that early runs do not add up.
    """
    started = now or datetime.now(timezone.utc)
    due_before = (started + DUE_TOLERANCE).isoformat()
    failures = 0
    attempted: set[int] = set()
    while True:
        try:  # read again for every item: the user can remove or pause items while a long run is going on
            watch = next((item for item in store.list_intel_watches(due_before=due_before) if item["id"] not in attempted), None)
        except Exception as exc:
            log(f"Could not read the watchlist: {exc}")
            return failures + 1
        if watch is None:
            return failures
        attempted.add(watch["id"])
        name = f"{watch['project']}: {watch['value']}"
        try:
            collection = collect(watch["value"], watch["options"])
            update = store.ingest_intel(watch["project"], collection)
            store.add_result(watch["project"], "intel", {**run_summary(collection, update), "watchlist_item": watch["id"]})
            errors = collection["errors"]
            if errors and not collection["observations"]:
                failures += 1
                log(f"{name} failed: no source answered; {len(errors)} source error(s), first: {errors[0]['error']}")
            else:
                skipped = f", {update['skipped_total']} value(s) not stored" if update["skipped"] else ""
                log(f"{name} collected; {update['changes']} change(s), {len(errors)} source error(s){skipped}")
        except Exception as exc:  # one failing seed must not stop the others
            failures += 1
            log(f"{name} failed: {exc}")
        try:
            planned = max(datetime.fromisoformat(watch["next_run_at"]), started)
            store.update_intel_watch(watch["project"], watch["id"], ran_at=datetime.now(timezone.utc),
                                     next_run_at=planned + timedelta(minutes=watch["interval_minutes"]))
        except ValueError:
            log(f"{name} was removed from the watchlist during the run")
        except Exception as exc:
            failures += 1
            log(f"{name}: could not update the schedule: {exc}")


# --------------------------------------------------------------------------- analysis

# Relation paths that express "this domain uses that infrastructure". Strength is a triage hint:
# a shared certificate or registrant is specific; a shared AS or registrar is common on the internet.
PIVOT_PATHS = (
    (("covers<",), "shared certificate", "strong"),
    (("registrant",), "shared registrant", "strong"),
    (("spf_includes",), "shared SPF include", "medium"),
    (("resolves_to",), "shared IP address", "medium"),
    (("nameserver",), "shared name server", "medium"),
    (("mail_exchanger",), "shared mail exchanger", "medium"),
    (("resolves_to", "in_netblock"), "shared allocation", "weak"),
    (("resolves_to", "in_prefix"), "shared routed prefix", "weak"),
    (("resolves_to", "in_prefix", "originated_by"), "shared origin AS", "weak"),
    (("resolves_to", "in_netblock", "allocated_to"), "shared network holder", "weak"),
    (("registered_with",), "shared registrar", "weak"),
)
_STRENGTH_ORDER = {"strong": 0, "medium": 1, "weak": 2}


def pivots(graph: dict, limit: int = 30) -> list[dict]:
    """Infrastructure that two or more domains use, following explicit current relation paths."""
    nodes = {node["id"]: node for node in graph["nodes"]}
    outgoing: dict[tuple[int, str], set[int]] = defaultdict(set)
    for edge in graph["edges"]:
        if edge.get("ended_at") or edge["source"] not in nodes or edge["target"] not in nodes:
            continue
        outgoing[(edge["source"], edge["relation"])].add(edge["target"])
        outgoing[(edge["target"], edge["relation"] + "<")].add(edge["source"])
    members: dict[tuple[int, str, str], set[int]] = defaultdict(set)
    for node_id, node in nodes.items():
        if node["kind"] != "domain":
            continue
        for path, label, strength in PIVOT_PATHS:
            frontier = {node_id}
            for relation in path:
                frontier = {target for current in frontier for target in outgoing.get((current, relation), ())}
            for pivot in frontier:
                if pivot != node_id:
                    members[(pivot, label, strength)].add(node_id)
    results = [{"pivot": nodes[pivot]["value"], "kind": nodes[pivot]["kind"], "relation": label, "strength": strength,
                "domains": sorted(nodes[m]["value"] for m in domains)[:20], "count": len(domains)}
               for (pivot, label, strength), domains in members.items() if len(domains) >= 2]
    results.sort(key=lambda item: (_STRENGTH_ORDER[item["strength"]], -item["count"], item["relation"], item["pivot"]))
    return results[:limit]


def layout(graph: dict, focus: int | None = None, iterations: int = 40, seed: int = 7) -> dict[int, tuple[float, float]]:
    """Deterministic radial layout by BFS depth, refined with bounded force iterations."""
    ids = [node["id"] for node in graph["nodes"]]
    if not ids:
        return {}
    neighbours: dict[int, set[int]] = defaultdict(set)
    for edge in graph["edges"]:
        neighbours[edge["source"]].add(edge["target"])
        neighbours[edge["target"]].add(edge["source"])
    root = focus if focus in neighbours or focus in ids else max(ids, key=lambda n: (len(neighbours[n]), -n))
    depth = {root: 0}
    queue = deque([root])
    while queue:
        current = queue.popleft()
        for other in sorted(neighbours[current]):
            if other not in depth:
                depth[other] = depth[current] + 1
                queue.append(other)
    maximum = max(depth.values(), default=0)
    for node_id in ids:
        depth.setdefault(node_id, maximum + 1)
    rings: dict[int, list[int]] = defaultdict(list)
    for node_id in ids:
        rings[depth[node_id]].append(node_id)
    rng = random.Random(seed)
    positions: dict[int, list[float]] = {}
    for ring, members in rings.items():
        radius = 170.0 * ring
        offset = rng.random() * math.tau
        for index, node_id in enumerate(sorted(members)):
            angle = offset + math.tau * index / max(1, len(members))
            positions[node_id] = [radius * math.cos(angle), radius * math.sin(angle)]
    if len(ids) <= 250:
        edges = [(e["source"], e["target"]) for e in graph["edges"] if e["source"] in positions and e["target"] in positions]
        for step in range(iterations):
            temperature = 30.0 * (1 - step / max(1, iterations))
            moves = {node_id: [0.0, 0.0] for node_id in ids}
            for index, a in enumerate(ids):
                ax, ay = positions[a]
                for b in ids[index + 1:]:
                    dx, dy = ax - positions[b][0], ay - positions[b][1]
                    distance = max(1.0, math.hypot(dx, dy))
                    if distance < 160:
                        force = (160 - distance) / distance * 0.5
                        moves[a][0] += dx * force
                        moves[a][1] += dy * force
                        moves[b][0] -= dx * force
                        moves[b][1] -= dy * force
            for a, b in edges:
                dx, dy = positions[b][0] - positions[a][0], positions[b][1] - positions[a][1]
                distance = max(1.0, math.hypot(dx, dy))
                force = (distance - 140) / distance * 0.05
                moves[a][0] += dx * force
                moves[a][1] += dy * force
                moves[b][0] -= dx * force
                moves[b][1] -= dy * force
            for node_id in ids:
                if node_id == root:
                    continue
                mx, my = moves[node_id]
                length = math.hypot(mx, my)
                if length > temperature:
                    mx, my = mx / length * temperature, my / length * temperature
                positions[node_id][0] += mx
                positions[node_id][1] += my
    return {node_id: (round(x, 1), round(y, 1)) for node_id, (x, y) in positions.items()}


# --------------------------------------------------------------------------- export

GRAPHML_NS = "http://graphml.graphdrawing.org/xmlns"
GRAPH_SCHEMA = "networkluki-cyberlab.intel-graph"
EXPORT_LIMITATIONS = [
    "Relations are claims by their sources at the recorded times; they do not prove ownership or control.",
    "ended_at marks a relation that a complete re-observation by its source no longer reported.",
    "Organizations are matched by exact name.",
]
_NODE_KEYS = (("kind", "string"), ("value", "string"), ("label", "string"), ("first_seen", "string"),
              ("last_seen", "string"), ("x", "double"), ("y", "double"))
_EDGE_KEYS = (("relation", "string"), ("provenance", "string"), ("first_seen", "string"), ("last_seen", "string"),
              ("ended_at", "string"), ("active", "boolean"))
_GRAPH_KEYS = (("project", "string"), ("scope", "string"), ("exported_at", "string"), ("application", "string"))
_XML_INVALID = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _xml_text(value: object) -> str:
    return _XML_INVALID.sub(lambda match: f"\\u{ord(match.group()):04x}", str(value))


def _export_nodes(graph: dict, positions: dict | None) -> list[dict]:
    nodes = []
    for node in sorted(graph["nodes"], key=lambda item: item["id"]):
        item = {"id": node["id"], "kind": node["kind"], "value": node["value"],
                "first_seen": node["first_seen"], "last_seen": node["last_seen"]}
        if positions and node["id"] in positions:
            x, y = positions[node["id"]]
            if math.isfinite(x) and math.isfinite(y):
                item.update(x=round(float(x), 2), y=round(float(y), 2))
        nodes.append(item)
    return nodes


def _export_edges(graph: dict) -> list[dict]:
    known = {node["id"] for node in graph["nodes"]}
    return [{"id": edge["id"], "source": edge["source"], "target": edge["target"], "relation": edge["relation"],
             "provenance": edge["provenance"], "first_seen": edge["first_seen"], "last_seen": edge["last_seen"],
             "ended_at": edge.get("ended_at"), "active": not edge.get("ended_at")}
            for edge in sorted(graph["edges"], key=lambda item: item["id"])
            if edge["source"] in known and edge["target"] in known]


def graph_to_json(project: str, graph: dict, scope: str, positions: dict | None = None) -> str:
    """Node/edge JSON with provenance, history fields and the ranked shared infrastructure."""
    document = {"schema": GRAPH_SCHEMA, "schema_version": 1, "application": "NetworkLuki CyberLab",
                "application_version": __version__, "exported_at": _now(), "project": project, "scope": scope,
                "focus": graph.get("focus"), "truncated": bool(graph.get("truncated")), "directed": True,
                "multigraph": True,  # the same pair can be related by several sources or relations
                "nodes": _export_nodes(graph, positions), "edges": _export_edges(graph),
                "shared_infrastructure": pivots(graph, limit=200), "limitations": EXPORT_LIMITATIONS}
    return json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def graph_to_graphml(project: str, graph: dict, scope: str, positions: dict | None = None) -> str:
    """Standard GraphML 1.0 (directed) readable by Gephi, yEd, Cytoscape and NetworkX."""
    ElementTree.register_namespace("", GRAPHML_NS)
    q = lambda tag: f"{{{GRAPHML_NS}}}{tag}"
    root = ElementTree.Element(q("graphml"))
    for scope_name, keys in (("graph", _GRAPH_KEYS), ("node", _NODE_KEYS), ("edge", _EDGE_KEYS)):
        for name, kind in keys:
            ElementTree.SubElement(root, q("key"), {"id": f"{scope_name[0]}_{name}", "for": scope_name,
                                                     "attr.name": name, "attr.type": kind})
    element = ElementTree.SubElement(root, q("graph"), {"id": "intel", "edgedefault": "directed"})
    for name, value in (("project", project), ("scope", scope), ("exported_at", _now()),
                        ("application", f"NetworkLuki CyberLab {__version__}")):
        ElementTree.SubElement(element, q("data"), {"key": f"g_{name}"}).text = _xml_text(value)

    def data(parent, prefix, name, value):
        if value is None:
            return
        text = ("true" if value else "false") if isinstance(value, bool) else value
        ElementTree.SubElement(parent, q("data"), {"key": f"{prefix}_{name}"}).text = _xml_text(text)

    for node in _export_nodes(graph, positions):
        item = ElementTree.SubElement(element, q("node"), {"id": f"n{node['id']}"})
        for name, _ in _NODE_KEYS:
            data(item, "n", name, f"{node['kind']}: {node['value']}" if name == "label" else node.get(name))
    for edge in _export_edges(graph):
        item = ElementTree.SubElement(element, q("edge"), {"id": f"e{edge['id']}", "source": f"n{edge['source']}",
                                                           "target": f"n{edge['target']}"})
        for name, _ in _EDGE_KEYS:
            data(item, "e", name, edge[name])
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


RELATIONSHIP_QUESTION = (
    "Analyze the relationships in this infrastructure graph. Identify clusters of shared infrastructure, "
    "explain which links are strong (exclusive, specific) versus weak (shared hosting, large CDNs, public "
    "resolvers, common CAs), highlight notable historical changes, and propose verification steps. Label each "
    "statement as observed fact or hypothesis and cite entity values, relations and dates. Do not claim that "
    "shared infrastructure proves common ownership."
)


def relationship_brief(project: str, graph: dict, shared: list[dict], changes: list[dict]) -> str:
    nodes = {node["id"]: node for node in graph["nodes"]}
    counts = Counter(node["kind"] for node in graph["nodes"])
    lines = [f"PROJECT: {_clean(project, 100)}",
             f"GRAPH: {len(nodes)} entities ({', '.join(f'{k}={v}' for k, v in sorted(counts.items()))}), "
             f"{len(graph['edges'])} relations" + (" [truncated view]" if graph.get("truncated") else ""),
             "SHARED INFRASTRUCTURE (deterministic pivots):"]
    lines += [f"- [{item['strength']}] {item['relation']}: {item['pivot']} <- {item['count']} domains: "
              f"{', '.join(item['domains'][:8])}"
              for item in shared[:20]] or ["- none found"]
    lines.append("RELATIONS (source -relation [provenance, first..last seen, ended]-> target):")
    for edge in graph["edges"][:250]:
        source, target = nodes.get(edge["source"]), nodes.get(edge["target"])
        if source and target:
            ended = f", ended {edge['ended_at'][:10]}" if edge.get("ended_at") else ""
            lines.append(f"- {source['kind']}:{source['value']} -{edge['relation']} [{edge['provenance']}, "
                         f"{edge['first_seen'][:10]}..{edge['last_seen'][:10]}{ended}]-> {target['kind']}:{target['value']}")
    lines.append("RECENT CHANGES:")
    for change in changes[:40]:
        lines.append(f"- {change['detected_at'][:19]} {change['kind']}:{change['value']} [{change['provenance']}] "
                     f"{_clean(json.dumps(change['change'], ensure_ascii=False, sort_keys=True), 300)}")
    text = "\n".join(_clean(line, 600) for line in lines)
    encoded = text.encode("utf-8")
    if len(encoded) > 24_000:
        marker = "\n[brief truncated to the AI evidence limit]"
        text = encoded[:24_000 - len(marker)].decode("utf-8", "ignore") + marker
    return text


def keep_unanswered(before: dict, payload: dict) -> tuple[dict, list[str]]:
    """Fill the record types that a DNS run got no answer for from the previous snapshot; return the filled types too.

    A failed query says nothing about the records, so it must not look as if they were removed. Types that the previous
    snapshot does not know either stay listed as unanswered.
    """
    codes = before.get("rcodes", {})
    # 0.3.0 did not store the response code of the DMARC query. Its empty list can be the result of a failed query.
    known = [label for label in payload["unanswered"] if label in before.get("records", {})
             and (codes[label] in (0, 3) if label in codes else before["records"][label])]
    if not known:
        return payload, []
    merged = {key: value for key, value in payload.items() if key not in ("unanswered", "truncated")}
    for section in ("records", "rcodes"):
        # Any answer for the seed itself shows its CNAMEs; with none, they are unknown as well.
        labels = known + (["CNAME"] if section == "records" and not set(payload["rcodes"]) - {"DMARC"} else [])
        kept = {label: before[section][label] for label in labels if label in before.get(section, {})}
        merged[section] = {**payload[section], **kept}
    for key, labels in (("unanswered", [label for label in payload["unanswered"] if label not in known]),
                        ("truncated", sorted({*payload.get("truncated", []), *(set(before.get("truncated", [])) & set(known))}))):
        if labels:
            merged[key] = labels
    if payload.get("dnssec", {}).get("rrsets") and before.get("dnssec", {}).get("rrsets"):
        merged["dnssec"] = _keep_verdicts(before["dnssec"], payload["dnssec"], known)
    return merged, known


def _keep_verdicts(before: dict, current: dict, labels: list[str]) -> dict:
    """The DNSSEC verdict of a run, with the previous verdict for the record types that it kept."""
    rrsets = {label: item for label, item in current["rrsets"].items() if label not in labels}
    rrsets.update((label, before["rrsets"][label]) for label in labels if label in before["rrsets"])
    statuses = {item["status"] for item in rrsets.values()}
    status = next((s for s in ("bogus", "indeterminate", "insecure", "secure") if s in statuses), current["status"])
    reasons = [f"{label}: {item['reason']}" for label, item in sorted(rrsets.items())
               if item["status"] == status and "reason" in item]
    reason = reasons[0] if reasons else (current if current["status"] == status else before).get("reason")
    chain = before.get("chain", []) if all(link in before.get("chain", []) for link in current["chain"]) else current["chain"]
    merged = {**current, "status": status, "chain": chain, "rrsets": rrsets}
    merged.pop("reason", None)
    return {**merged, "reason": reason} if reason else merged


def snapshot_changes(before: dict, after: dict) -> dict:
    """diff_payloads for two snapshots of one entity and source.

    Snapshots from 0.3.0 lack the response code of the DMARC query. That it is stored now is not a change of the domain.
    """
    codes, code = before.get("rcodes"), (after.get("rcodes") or {}).get("DMARC")
    if isinstance(codes, dict) and "DMARC" not in codes and "DMARC" in before.get("records", {}) and code is not None:
        before = {**before, "rcodes": {**codes, "DMARC": code}}
    return diff_payloads(before, after)


def diff_payloads(before: object, after: object, limit: int = 50) -> dict:
    """Path-level difference between two JSON payloads, bounded for storage."""
    def flatten(value, prefix="", out=None):
        out = {} if out is None else out
        if len(out) >= 4000:
            return out
        if isinstance(value, dict):
            for key in sorted(value):
                flatten(value[key], f"{prefix}.{key}" if prefix else str(key), out)
        elif isinstance(value, list) and all(not isinstance(item, (dict, list)) for item in value):
            for item in value:
                out[f"{prefix}[]={json.dumps(item, sort_keys=True)}"] = None
        elif isinstance(value, list):
            for index, item in enumerate(value):
                flatten(item, f"{prefix}[{index}]", out)
        else:
            out[prefix] = json.dumps(value, sort_keys=True)
        return out

    old, new = flatten(before), flatten(after)
    added = sorted(k for k in new.keys() - old.keys())
    removed = sorted(k for k in old.keys() - new.keys())
    changed = sorted(k for k in new.keys() & old.keys() if new[k] != old[k])
    return {"added": [_clean(k + ("" if new[k] is None else f" = {new[k]}"), 300) for k in added[:limit]],
            "removed": [_clean(k + ("" if old[k] is None else f" = {old[k]}"), 300) for k in removed[:limit]],
            "changed": [_clean(f"{k}: {old[k]} -> {new[k]}", 300) for k in changed[:limit]],
            "truncated": max(len(added), len(removed), len(changed)) > limit or max(len(old), len(new)) >= 4000}
