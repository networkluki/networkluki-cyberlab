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
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import math
import random
import re
import secrets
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
MAX_HTTP_REQUESTS = 40
MAX_IPS = 16
MAX_RDAP_IPS = 4
MAX_RDAP_ASNS = 4
MAX_CERTIFICATES = 200
MAX_CERT_NAMES = 50
MAX_RELATED_NAMES = 1000
MAX_PREFIXES = 500
MAX_TEXT = 300
HOST_INTERVALS = {CRTSH_HOST: 5.0, RIPESTAT_HOST: 1.0}
DEFAULT_HOST_INTERVAL = 1.0
BOOTSTRAP_TTL = 24 * 3600
MAX_RETRY_AFTER = 60.0

TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
              "DS": 43, "DNSKEY": 48}
TYPE_NAMES = {code: name for name, code in TYPE_CODES.items()}
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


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
    mapped = getattr(address, "ipv4_mapped", None)
    if not (mapped or address).is_global:
        raise ValueError("Only globally routable public IP addresses are accepted.")
    return address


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


def _read_exact_name(message: bytes, offset: int) -> tuple[str, int]:
    """Like _read_name, with dots and unprintable bytes inside a label escaped. Answers are matched to the queried name
    by this text, so the single label "www.example" must not read as the two labels "www" and "example"."""
    try:
        labels, end = _dnssec._read_name(message, offset)
    except ValueError as exc:
        raise SourceError(f"{exc}.") from exc
    return _dnssec.name_to_text(labels), end


def _rdata(message: bytes, rtype: int, start: int, size: int):
    data = message[start:start + size]
    if len(data) != size:
        raise SourceError("Truncated DNS record data.")
    if rtype == 1 and size == 4:
        return str(ipaddress.IPv4Address(data))
    if rtype == 28 and size == 16:
        return str(ipaddress.IPv6Address(data))
    if rtype == 5:
        return _read_exact_name(message, start)[0]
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


def _parse_response(message: bytes, query_id: int, name: str, rtype: int) -> dict:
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
    answers = []
    for _ in range(min(ancount, 100)):
        owner, offset = _read_exact_name(message, offset)
        if offset + 10 > len(message):
            raise SourceError("Truncated DNS record.")
        answer_type, answer_class, ttl, size = struct.unpack(">HHIH", message[offset:offset + 10])
        offset += 10
        value = _rdata(message, answer_type, offset, size) if answer_class == 1 else None
        offset += size
        if value is not None and answer_type in TYPE_NAMES:
            answers.append({"name": owner, "type": TYPE_NAMES[answer_type], "ttl": ttl, "data": value})
    return {"rcode": flags & 0x000F, "truncated": bool(flags & 0x0200),
            "authenticated_data": bool(flags & 0x0020), "answers": answers}


def dns_query(resolver: str, name: str, rtype: str, cancel: threading.Event | None = None,
              timeout: float = DNS_TIMEOUT, *, dnssec: bool = False) -> dict:
    """One RD query over UDP (EDNS0, 1232 bytes) with TCP fallback on truncation.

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
        while True:
            _check_cancel(cancel)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SourceError(f"DNS {rtype} query for {name} timed out.")
            udp.settimeout(min(0.25, remaining))
            try:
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
    with socket.create_connection((resolver, DNS_PORT), timeout=max(0.5, deadline - time.monotonic())) as tcp:
        tcp.sendall(struct.pack(">H", len(packet)) + packet)
        received = bytearray()
        while len(received) < 2 or len(received) < 2 + struct.unpack(">H", received[:2])[0]:
            _check_cancel(cancel)
            if time.monotonic() > deadline + DNS_TIMEOUT:
                raise SourceError("DNS TCP query timed out.")
            part = tcp.recv(65535)
            if not part:
                raise SourceError("DNS TCP connection closed early.")
            received += part
            if len(received) > 65537:
                raise SourceError("DNS TCP response too large.")
    length = struct.unpack(">H", received[:2])[0]
    message = bytes(received[2:2 + length])
    result = _parse_response(message, query_id, name, code)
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


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a validated, pinned address while verifying the certificate for the host name."""

    def __init__(self, host: str, address: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, 443, timeout=timeout, context=context)
        self._address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _resolve_public(host: str, cancel) -> str:
    _check_cancel(cancel)
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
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
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or host not in allowed_hosts or parts.username or parts.password \
                or parts.port not in (None, 443):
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
            delay = float(retry) if retry.isdigit() else None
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
    address = _resolve_public(host, cancel)
    deadline = time.monotonic() + timeout
    connection = _PinnedHTTPSConnection(host, address, timeout, ssl.create_default_context())
    done = threading.Event()

    def watch():
        while not done.wait(0.05):
            if (cancel is not None and cancel.is_set()) or time.monotonic() > deadline:
                sock = connection.sock
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                return

    watcher = threading.Thread(target=watch, name="cyberlab-intel-http", daemon=True)
    watcher.start()
    try:
        connection.request("GET", target, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity",
                                                   "Accept": "application/rdap+json, application/json"})
        response = connection.getresponse()
        headers = {name.lower(): value for name, value in response.getheaders()}
        if headers.get("content-encoding", "identity").lower() != "identity":
            raise SourceError(f"{host} returned compressed content.")
        body = bytearray()
        while True:
            _check_cancel(cancel)
            part = response.read(65536)
            if not part:
                break
            body += part
            if len(body) > max_bytes:
                raise SourceError(f"{host} response exceeds {max_bytes:,} bytes.")
        return response.status, headers, bytes(body)
    except (OSError, http.client.HTTPException) as exc:
        _check_cancel(cancel)
        if time.monotonic() > deadline:
            raise SourceError(f"{host} request timed out.") from exc
        raise SourceError(f"{host} request failed: {exc}") from exc
    finally:
        done.set()
        connection.close()
        watcher.join(0.2)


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
    found = []
    for entity in (data.get("entities") or [])[:50]:
        if not isinstance(entity, dict):
            continue
        roles = [r for r in (entity.get("roles") or []) if isinstance(r, str)][:10]
        card = _vcard(entity)
        registrar_id = next((p.get("identifier") for p in entity.get("publicIds") or []
                             if isinstance(p, dict) and p.get("type") == "IANA Registrar ID"), None)
        redacted = bool(re.search(r"redacted|privacy|withheld", json.dumps(card), re.IGNORECASE))
        found.append({"handle": _clean(entity.get("handle", ""), 100), "roles": roles, **card,
                      **({"iana_registrar_id": _clean(registrar_id, 20)} if registrar_id else {}),
                      "redacted": redacted})
        if depth < 1:
            found += _rdap_entities(entity, depth + 1)
    return found


def _rdap_events(data: dict) -> dict:
    return {_clean(event.get("eventAction"), 40): _clean(event.get("eventDate"), 40)
            for event in (data.get("events") or [])[:20]
            if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate")}


def _rdap_summary(kind: str, data: dict) -> dict:
    summary = {"handle": _clean(data.get("handle", ""), 100), "status": [_clean(s, 60) for s in (data.get("status") or [])[:20]],
               "events": _rdap_events(data), "entities": _rdap_entities(data),
               "port43": _clean(data.get("port43", ""), 100)}
    if kind == "domain":
        summary["ldh_name"] = _clean(str(data.get("ldhName", "")).lower(), 253)
        summary["nameservers"] = sorted({_clean(str(ns.get("ldhName", "")).lower().rstrip("."), 253)
                                         for ns in (data.get("nameservers") or [])[:20] if isinstance(ns, dict) and ns.get("ldhName")})
        secure = data.get("secureDNS")
        summary["dnssec_delegation_signed"] = secure.get("delegationSigned") if isinstance(secure, dict) else None
    elif kind == "ip":
        cidrs = []
        for item in (data.get("cidr0_cidrs") or [])[:8]:
            prefix = item.get("v4prefix") or item.get("v6prefix") if isinstance(item, dict) else None
            if prefix is not None and isinstance(item.get("length"), int):
                cidrs.append(f"{prefix}/{item['length']}")
        summary.update(name=_clean(data.get("name", ""), 100), type=_clean(data.get("type", ""), 60),
                       country=_clean(data.get("country", ""), 10), parent_handle=_clean(data.get("parentHandle", ""), 100),
                       start_address=_clean(data.get("startAddress", ""), 60), end_address=_clean(data.get("endAddress", ""), 60),
                       cidrs=cidrs)
    else:
        summary.update(name=_clean(data.get("name", ""), 100), country=_clean(data.get("country", ""), 10),
                       start_autnum=data.get("startAutnum"), end_autnum=data.get("endAutnum"))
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
        self._edge_keys: set[tuple] = set()

    def cover(self, kind: str, value: str, provenance: str, direction: str) -> None:
        """Declare that this run saw the complete current edge set for an entity and source."""
        self.coverage.append({"kind": kind, "value": value, "provenance": provenance, "direction": direction})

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
    without breaking it. The DNSSEC validator walks the same way, so its verdict covers exactly what is returned here.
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


def _validate_dnssec(domain: str, raw: dict[str, bytes], options: dict, budget: Budget, cancel) -> dict:
    """Validate the chain of trust and the collected responses; never raises for DNS failures."""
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
                                   checkpoint=lambda: _check_cancel(cancel))


def _collect_dns_domain(state: _Collection, domain: str, options: dict, budget: Budget, cancel) -> list[str]:
    resolver = options["resolver"]
    validate = "dnssec" in options["sources"]
    records: dict[str, list] = {}
    raw: dict[str, bytes] = {}
    rcodes = {}
    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA"):
        try:
            budget.take("dns")
            response = dns_query(resolver, domain, rtype, cancel, dnssec=validate)
        except (SourceError, OSError) as exc:
            state.fail("dns", f"{domain} {rtype}", exc)
            continue
        if validate:
            raw[rtype] = response["raw"]
        rcodes[rtype] = response["rcode"]
        aliases, data = _follow_answers(response["answers"], domain, rtype)
        records[rtype] = sorted(data, key=lambda item: json.dumps(item, sort_keys=True))
        for alias in aliases:
            if alias not in records.setdefault("CNAME", []):
                records["CNAME"].append(alias)
    try:
        budget.take("dns")
        dmarc = dns_query(resolver, f"_dmarc.{domain}", "TXT", cancel, dnssec=validate)
        records["DMARC"] = sorted(_follow_answers(dmarc["answers"], f"_dmarc.{domain}", "TXT")[1])
        if validate:
            raw["DMARC"] = dmarc["raw"]
    except (SourceError, OSError) as exc:
        state.fail("dns", f"_dmarc.{domain} TXT", exc)
    if not records:
        return []
    payload = {"resolver": resolver, "records": records, "rcodes": rcodes}
    if validate:
        validation = payload["dnssec"] = _validate_dnssec(domain, raw, options, budget, cancel)
        if validation["status"] == "bogus":
            state.fail("dnssec", domain, SourceError(f"DNSSEC validation failed: {validation['reason']}"))
    state.observe("domain", domain, "dns", payload)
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
    for value in records.get("TXT", []):
        if isinstance(value, str) and value.lower().startswith("v=spf1"):
            for include in re.findall(r"(?:^|\s)(?:include|redirect)[:=]([^\s]+)", value, re.IGNORECASE)[:20]:
                if (target := _host(include)):
                    state.link(me, "spf_includes", ("domain", target), "dns")
    return addresses[:MAX_IPS]


def _reverse_name(address: str) -> tuple[str, str]:
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        reversed_ip = ".".join(reversed(address.split(".")))
        return f"{reversed_ip}.in-addr.arpa", f"{reversed_ip}.origin.asn.cymru.com"
    nibbles = ".".join(reversed(ip.exploded.replace(":", "")))
    return f"{nibbles}.ip6.arpa", f"{nibbles}.origin6.asn.cymru.com"


def _txt(resolver: str, name: str, budget: Budget, cancel) -> list[str]:
    budget.take("dns")
    return [a["data"] for a in dns_query(resolver, name, "TXT", cancel)["answers"] if a["type"] == "TXT"]


def _collect_ip(state: _Collection, address: str, options: dict, budget: Budget, cancel) -> list[str]:
    """PTR via DNS and origin AS via Team Cymru; returns origin AS numbers."""
    resolver = options["resolver"]
    ptr_name, cymru_name = _reverse_name(address)
    me = ("ip", address)
    asns: list[str] = []
    if "dns" in options["sources"]:
        try:
            budget.take("dns")
            names = sorted({a["data"] for a in dns_query(resolver, ptr_name, "PTR", cancel)["answers"] if a["type"] == "PTR"})
            state.observe("ip", address, "dns", {"ptr": names})
            for name in names[:10]:
                if (target := _host(name)):
                    state.link(me, "reverse_dns", ("domain", target), "dns")
        except (SourceError, OSError) as exc:
            state.fail("dns", f"PTR {address}", exc)
    if "cymru" in options["sources"]:
        try:
            rows = []
            for text in _txt(resolver, cymru_name, budget, cancel)[:8]:
                fields = [part.strip() for part in text.split("|")]
                if len(fields) >= 5 and fields[1]:
                    rows.append({"asns": [f"AS{n}" for n in fields[0].split() if n.isdigit()][:8],
                                 "prefix": str(ipaddress.ip_network(fields[1], strict=False)),
                                 "country": _clean(fields[2], 8), "registry": _clean(fields[3], 20),
                                 "allocated": _clean(fields[4], 20)})
            state.observe("ip", address, "cymru", {"origins": rows})
            for row in rows:
                prefix = ("prefix", row["prefix"])
                state.link(me, "in_prefix", prefix, "cymru")
                state.observe("prefix", row["prefix"], "cymru", {"origin_asns": row["asns"], "country": row["country"],
                                                                 "registry": row["registry"], "allocated": row["allocated"]})
                for asn in row["asns"]:
                    state.link(prefix, "originated_by", ("asn", asn), "cymru")
                    if asn not in asns:
                        asns.append(asn)
        except (SourceError, OSError, ValueError) as exc:
            state.fail("cymru", address, exc)
    return asns


def _collect_asn_name(state: _Collection, asn: str, options: dict, budget: Budget, cancel) -> None:
    try:
        rows = _txt(options["resolver"], f"{asn}.asn.cymru.com", budget, cancel)
        fields = [part.strip() for part in rows[0].split("|")] if rows else []
        if len(fields) >= 5:
            state.observe("asn", asn, "cymru", {"country": _clean(fields[1], 8), "registry": _clean(fields[2], 20),
                                               "allocated": _clean(fields[3], 20), "name": _clean(fields[4], 200)})
    except (SourceError, OSError) as exc:
        state.fail("cymru", asn, exc)


def _collect_rdap(state: _Collection, kind: str, value: str, budget: Budget, cancel, opener=None) -> None:
    bootstrap = {"domain": "dns", "asn": "asn"}.get(kind) or ("ipv6" if ":" in value else "ipv4")
    try:
        base, allowed = _rdap_base(bootstrap, value, budget, cancel, opener)
        path = {"domain": "domain/", "ip": "ip/", "asn": "autnum/"}[kind] + quote(value[2:] if kind == "asn" else value, safe="")
        data = https_json(base + path, allowed, budget, cancel, opener=opener)
    except SourceError as exc:
        state.fail("rdap", value, exc)
        return
    if data is None:
        state.fail("rdap", value, SourceError("RDAP object not found (HTTP 404)."))
        return
    if not isinstance(data, dict):
        state.fail("rdap", value, SourceError("RDAP response is not an object."))
        return
    summary = _rdap_summary(kind, data)
    summary["server"] = urlsplit(base).hostname
    state.observe(kind, value, "rdap", summary)
    me = (kind, value)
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
            target = ("netblock", summary["cidrs"][0]) if summary.get("cidrs") else None
            if target:
                state.link(target, "allocated_to", organization, "rdap")
            else:
                state.link(me, "allocated_to", organization, "rdap")
        elif kind == "asn" and roles & {"registrant", "administrative"}:
            state.link(me, "operated_by", organization, "rdap")
    if kind == "domain":
        for nameserver in summary["nameservers"]:
            if (target := _host(nameserver)):
                state.link(me, "nameserver", ("domain", target), "rdap")
    if kind == "ip" and summary.get("cidrs"):
        block = summary["cidrs"][0]
        state.link(me, "in_netblock", ("netblock", block), "rdap")
        state.observe("netblock", block, "rdap", {"handle": summary["handle"], "name": summary.get("name"),
                                                 "country": summary.get("country"), "server": summary["server"]})


def _cert_id(serial: str, issuer: str) -> str:
    return f"{serial.lower().lstrip('0') or '0'}@{_clean(issuer, 200)}"


def _issuer_org(issuer: str) -> str | None:
    match = re.search(r"(?:^|,\s*)O=(\"[^\"]+\"|[^,]+)", issuer)
    return match.group(1).strip('"') if match else None


def _collect_ct(state: _Collection, domain: str, budget: Budget, cancel, opener=None) -> None:
    try:
        rows = https_json(f"https://{CRTSH_HOST}/?q={quote(domain)}&output=json", {CRTSH_HOST}, budget, cancel,
                          max_bytes=MAX_CT_BYTES, timeout=CT_TIMEOUT, opener=opener)
    except SourceError as exc:
        state.fail("ct", domain, exc)
        return
    if not isinstance(rows, list):
        state.fail("ct", domain, SourceError("crt.sh returned an unexpected structure."))
        return
    certificates: dict[str, dict] = {}
    for row in sorted((r for r in rows if isinstance(r, dict)), key=lambda r: -int(r.get("id") or 0)):
        serial, issuer = str(row.get("serial_number") or ""), str(row.get("issuer_name") or "")
        if not re.fullmatch(r"[0-9a-fA-F]{1,80}", serial) or not issuer:
            continue
        key = _cert_id(serial, issuer)
        names = {n.strip().lower().lstrip("*.") for n in str(row.get("name_value") or "").split("\n")} | \
                {str(row.get("common_name") or "").strip().lower().lstrip("*.")}
        entry = certificates.setdefault(key, {"crtsh_ids": [], "issuer": _clean(issuer, 300), "names": set(),
                                              "not_before": _clean(row.get("not_before", ""), 40),
                                              "not_after": _clean(row.get("not_after", ""), 40),
                                              "serial": serial.lower()})
        entry["crtsh_ids"].append(int(row.get("id") or 0))
        entry["names"].update(n for n in names if n)
        if len(certificates) >= MAX_CERTIFICATES:
            break
    related = 0
    for key, entry in certificates.items():
        names = sorted(entry.pop("names"))
        entry["names"] = names[:MAX_CERT_NAMES]
        entry["names_truncated"] = len(names) > MAX_CERT_NAMES
        entry["crtsh_ids"] = sorted(entry["crtsh_ids"])[:4]
        cert = ("certificate", key)
        state.observe("certificate", key, "ct", entry, covered=False)
        complete = True
        for name in entry["names"]:
            if related >= MAX_RELATED_NAMES:
                complete = False  # a capped edge set cannot prove that a name was removed
                break
            if (target := _host(name)):
                state.link(cert, "covers", ("domain", target), "ct")
                related += 1
        if complete:
            state.cover("certificate", key, "ct", "out")
        if (organization := _organization(_issuer_org(entry["issuer"]))):
            state.link(cert, "issued_by", organization, "ct")
    state.observe("domain", domain, "ct", {"certificates": len(certificates), "entries": len(rows),
                                           "truncated": len(certificates) >= MAX_CERTIFICATES})


def _collect_ripestat(state: _Collection, asn: str, budget: Budget, cancel, opener=None) -> None:
    try:
        data = https_json(f"https://{RIPESTAT_HOST}/data/announced-prefixes/data.json?resource={asn}"
                          "&sourceapp=networkluki-cyberlab", {RIPESTAT_HOST}, budget, cancel, opener=opener)
    except SourceError as exc:
        state.fail("ripestat", asn, exc)
        return
    prefixes = []
    for item in ((data or {}).get("data") or {}).get("prefixes") or []:
        try:
            prefixes.append(str(ipaddress.ip_network(item["prefix"], strict=False)))
        except (KeyError, TypeError, ValueError):
            continue
    prefixes = sorted(set(prefixes))
    state.observe("asn", asn, "ripestat", {"announced_prefixes": len(prefixes), "prefixes": prefixes[:MAX_PREFIXES],
                                          "truncated": len(prefixes) > MAX_PREFIXES})
    if len(prefixes) <= MAX_PREFIXES:  # a truncated list cannot prove that a prefix was withdrawn
        state.cover("asn", asn, "ripestat", "in")
    for prefix in prefixes[:MAX_PREFIXES]:
        state.link(("prefix", prefix), "originated_by", ("asn", asn), "ripestat")


def _dn(parts) -> str:
    return ", ".join(f"{key}={value}" for rdn in parts or () for key, value in rdn
                     if key in ("countryName", "organizationName", "commonName")).replace(
        "countryName=", "C=").replace("organizationName=", "O=").replace("commonName=", "CN=")


def _collect_tls(state: _Collection, address: str, server_name: str | None, cancel) -> None:
    """The only source that contacts the investigated host: one verified TLS handshake on 443."""
    _check_cancel(cancel)
    context = ssl.create_default_context()
    if server_name is None:
        context.check_hostname = False  # no host name to check for a bare IP; the chain is still verified
    try:
        with socket.create_connection((address, 443), timeout=TLS_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=server_name) as tls:
                certificate, der = tls.getpeercert(), tls.getpeercert(binary_form=True)
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        state.fail("tls", f"{server_name or address}:443", exc)
        return
    issuer = _dn(certificate.get("issuer"))
    serial = str(certificate.get("serialNumber", ""))
    key = _cert_id(serial, issuer)
    names = sorted({value.lower().lstrip("*.") for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"})
    payload = {"sha256": hashlib.sha256(der).hexdigest(), "subject": _dn(certificate.get("subject")), "issuer": issuer,
               "serial": serial.lower(), "not_before": certificate.get("notBefore"), "not_after": certificate.get("notAfter"),
               "names": names[:MAX_CERT_NAMES], "tls_version": version, "server_name": server_name, "address": address}
    cert = ("certificate", key)
    state.observe("certificate", key, "tls", payload)
    # No coverage for ip -> presents: the presented certificate depends on the SNI name.
    state.link(("ip", address), "presents", cert, "tls")
    for name in names[:MAX_CERT_NAMES]:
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
                                                     "resolver", "dnssec", "stats", "errors", "limitations")
               if key in collection}
    summary["graph_update"] = graph_update
    return summary


def collect_due(store, now: datetime | None = None, limit: int = 50, log=print) -> int:
    """Collect every due, enabled watchlist item across projects; used by --intel-collect-due."""
    now = now or datetime.now(timezone.utc)
    failures = 0
    for watch in store.list_intel_watches(due_before=now.isoformat())[:limit]:
        try:
            collection = collect(watch["value"], watch["options"])
            update = store.ingest_intel(watch["project"], collection)
            store.add_result(watch["project"], "intel", {**run_summary(collection, update), "watchlist_item": watch["id"]})
            log(f"{watch['project']}: {watch['value']} collected; {update['changes']} change(s), "
                f"{len(collection['errors'])} source error(s)")
        except Exception as exc:  # one failing seed must not stop the others
            failures += 1
            log(f"{watch['project']}: {watch['value']} failed: {exc}")
        finally:
            store.update_intel_watch(watch["project"], watch["id"], ran_at=datetime.now(timezone.utc))
    return failures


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
            "truncated": max(len(added), len(removed), len(changed)) > limit}
