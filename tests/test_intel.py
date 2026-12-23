"""Infrastructure intelligence tests with a local DNS server and in-process HTTP fixtures only."""

from datetime import datetime, timedelta, timezone
import http.server
import json
import os
import shutil
import ssl
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ElementTree
from unittest import mock

from networkluki_cyberlab import intel
from networkluki_cyberlab.storage import Store
from tests.loopback import bind_udp_and_tcp


def encode(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".") if part) + b"\x00"


def record(name, rtype, rdata, ttl=300):
    return encode(name) + struct.pack(">HHIH", intel.TYPE_CODES[rtype], 1, ttl, len(rdata)) + rdata


def txt(*parts):
    return b"".join(bytes([len(p)]) + p.encode() for p in parts)


class FakeDNS:
    """UDP/TCP DNS server on loopback answering from a zone dict {(name, type): [rdata, ...]}."""

    def __init__(self, zone, truncate=(), spoof_first=False):
        self.zone, self.truncate, self.spoof_first = zone, set(truncate), spoof_first
        self.udp, self.tcp, self.port = bind_udp_and_tcp()
        self.queries = []
        self.stop = threading.Event()
        for target in (self._serve_udp, self._serve_tcp):
            threading.Thread(target=target, daemon=True).start()

    def answer(self, query, tcp=False):
        query_id = query[:2]
        name, offset = intel._read_name(query, 12)
        qtype = struct.unpack(">H", query[offset:offset + 2])[0]
        rtype = intel.TYPE_NAMES[qtype]
        self.queries.append((name, rtype, "tcp" if tcp else "udp"))
        question = query[12:offset + 4]
        answers = self.zone.get((name, rtype), [])
        rcode = 0 if answers or any(key[0] == name for key in self.zone) else 3
        flags = 0x8180 | rcode
        if not tcp and (name, rtype) in self.truncate:
            return query_id + struct.pack(">HHHHH", flags | 0x0200, 1, 0, 0, 0) + question
        body = b"".join(answers)
        return query_id + struct.pack(">HHHHH", flags, 1, len(answers), 0, 0) + question + body

    def _serve_udp(self):
        self.udp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                query, peer = self.udp.recvfrom(4096)
            except OSError:
                continue
            response = self.answer(query)
            try:
                if self.spoof_first:
                    self.spoof_first = False
                    self.udp.sendto(bytes([response[0] ^ 0xFF]) + response[1:], peer)
                self.udp.sendto(response, peer)
            except OSError:  # the socket is closed when the test ends (Windows raises WinError 10038)
                if self.stop.is_set():
                    return

    def _serve_tcp(self):
        self.tcp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                continue
            with connection:
                try:
                    length = struct.unpack(">H", connection.recv(2))[0]
                    query = connection.recv(length)
                    response = self.answer(query, tcp=True)
                    connection.sendall(struct.pack(">H", len(response)) + response)
                except (OSError, struct.error):  # client gave up or the test is ending
                    continue

    def close(self):
        self.stop.set()
        self.udp.close()
        self.tcp.close()


ZONE = {
    ("example.com", "A"): [record("example.com", "A", bytes([93, 184, 216, 34]))],
    ("example.com", "AAAA"): [],
    ("example.com", "NS"): [record("example.com", "NS", encode("ns1.provider.net")),
                            record("example.com", "NS", encode("ns2.provider.net"))],
    ("example.com", "MX"): [record("example.com", "MX", struct.pack(">H", 10) + encode("mx.mailhost.net"))],
    ("example.com", "TXT"): [record("example.com", "TXT", txt("v=spf1 include:_spf.mailhost.net -all"))],
    ("example.com", "CAA"): [record("example.com", "CAA", b"\x00\x05issueletsencrypt.org")],
    ("example.com", "SOA"): [record("example.com", "SOA", encode("ns1.provider.net") + encode("hostmaster.example.com")
                                    + struct.pack(">IIIII", 2024010101, 7200, 3600, 1209600, 300))],
    ("_dmarc.example.com", "TXT"): [record("_dmarc.example.com", "TXT", txt("v=DMARC1; p=reject"))],
    ("34.216.184.93.in-addr.arpa", "PTR"): [record("34.216.184.93.in-addr.arpa", "PTR", encode("edge.cdn.net"))],
    ("34.216.184.93.origin.asn.cymru.com", "TXT"): [record("34.216.184.93.origin.asn.cymru.com", "TXT",
                                                           txt("15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"))],
    ("as15133.asn.cymru.com", "TXT"): [record("as15133.asn.cymru.com", "TXT",
                                              txt("15133 | US | arin | 2000-03-03 | EDGECAST, US"))],
}

BOOTSTRAP = {
    "dns": {"services": [[["com", "net"], ["https://rdap.registry.test/"]]]},
    "ipv4": {"services": [[["93.0.0.0/8"], ["https://rdap.rir.test/"]], [["0.0.0.0/0"], ["https://rdap.other.test/"]]]},
    "ipv6": {"services": []},
    "asn": {"services": [[["15000-16000"], ["https://rdap.rir.test/"]]]},
}

RDAP_DOMAIN = {
    "objectClassName": "domain", "handle": "2336799_DOMAIN_COM-VRSN", "ldhName": "EXAMPLE.COM",
    "status": ["client delete prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"}],
    "nameservers": [{"objectClassName": "nameserver", "ldhName": "NS1.PROVIDER.NET"}],
    "secureDNS": {"delegationSigned": True},
    "entities": [
        {"objectClassName": "entity", "handle": "376", "roles": ["registrar"],
         "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]],
         "entities": [{"objectClassName": "entity", "roles": ["abuse"],
                       "vcardArray": ["vcard", [["fn", {}, "text", "Abuse desk"],
                                                ["email", {}, "text", "abuse@registrar.test"],
                                                ["tel", {}, "uri", "tel:+1.5555555555"]]]}]},
        {"objectClassName": "entity", "roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"],
                                  ["email", {}, "text", "owner@private.test"]]]},
    ],
}
RDAP_IP = {"objectClassName": "ip network", "handle": "NET-93-184-216-0-1", "startAddress": "93.184.216.0",
           "endAddress": "93.184.216.255", "name": "EDGECAST-NETBLK", "type": "DIRECT ALLOCATION", "country": "US",
           "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
           "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Edgecast Inc."]]]}]}
RDAP_ASN = {"objectClassName": "autnum", "handle": "AS15133", "startAutnum": 15133, "endAutnum": 15133,
            "name": "EDGECAST", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Edgecast Inc."]]]}]}
CRTSH = [
    {"id": 20, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "example.com",
     "name_value": "example.com\nwww.example.com\n*.shop.example.com", "serial_number": "03ab",
     "not_before": "2024-01-01T00:00:00", "not_after": "2024-04-01T00:00:00"},
    {"id": 19, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "example.com",
     "name_value": "example.com\nwww.example.com", "serial_number": "03AB",
     "not_before": "2024-01-01T00:00:00", "not_after": "2024-04-01T00:00:00"},
    {"id": 5, "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1", "common_name": "example.com",
     "name_value": "example.com\nexample.net", "serial_number": "0fbe", "not_before": "2023-01-01T00:00:00",
     "not_after": "2024-02-01T00:00:00"},
]


def opener_for(routes):
    """routes: {(host, path_prefix): (status, headers, json-or-bytes)}"""
    calls = []

    def opener(host, target):
        calls.append((host, target))
        for (route_host, prefix), (status, headers, body) in routes.items():
            if host == route_host and target.startswith(prefix):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                return status, {"content-type": "application/json", **headers}, data
        return 404, {"content-type": "application/json"}, b"{}"
    opener.calls = calls
    return opener


def standard_routes(ripestat=None):
    routes = {("data.iana.org", f"/rdap/{kind}.json"): (200, {}, data) for kind, data in BOOTSTRAP.items()}
    routes.update({("rdap.registry.test", "/domain/example.com"): (200, {"content-type": "application/rdap+json"}, RDAP_DOMAIN),
                   ("rdap.rir.test", "/ip/93.184.216.34"): (200, {"content-type": "application/rdap+json"}, RDAP_IP),
                   ("rdap.rir.test", "/autnum/15133"): (200, {"content-type": "application/rdap+json"}, RDAP_ASN),
                   ("crt.sh", "/?q=example.com"): (200, {}, CRTSH)})
    if ripestat is not None:
        routes[("stat.ripe.net", "/data/announced-prefixes")] = (200, {}, {"status": "ok", "data": {
            "prefixes": [{"prefix": p} for p in ripestat]}})
    return routes


class IntelTestCase(unittest.TestCase):
    def setUp(self):
        intel._bootstrap_cache.clear()
        self.rate = mock.patch.object(intel, "DEFAULT_HOST_INTERVAL", 0.0)
        self.rate.start()
        self.rate_hosts = mock.patch.object(intel, "HOST_INTERVALS", {})
        self.rate_hosts.start()

    def tearDown(self):
        self.rate.stop()
        self.rate_hosts.stop()
        intel._bootstrap_cache.clear()

    def dns(self, zone=ZONE, **kwargs):
        server = FakeDNS(zone, **kwargs)
        self.addCleanup(server.close)
        patcher = mock.patch.object(intel, "DNS_PORT", server.port)
        patcher.start()
        self.addCleanup(patcher.stop)
        return server


class SeedTests(unittest.TestCase):
    def test_normalize_seed(self):
        self.assertEqual(intel.normalize_seed(" Example.COM. "), ("domain", "example.com"))
        self.assertEqual(intel.normalize_seed("bücher.example"), ("domain", "xn--bcher-kva.example"))
        self.assertEqual(intel.normalize_seed("as13335"), ("asn", "AS13335"))
        self.assertEqual(intel.normalize_seed("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(intel.normalize_seed("2606:4700:4700::1111"), ("ip", "2606:4700:4700::1111"))
        for bad in ("", "10.0.0.1", "127.0.0.1", "192.0.2.1", "2001:db8::1", "AS0", "AS23456", "AS4294967295",
                    "https://example.com", "example", "exa mple.com", "a" * 64 + ".com", "999.1.1.1", "user@example.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                intel.normalize_seed(bad)

    def test_resolver_validation(self):
        self.assertEqual(intel.validate_resolver("127.0.0.53"), "127.0.0.53")
        for bad in ("0.0.0.0", "224.0.0.1", "dns.example", "fe80::1%eth0"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                intel.validate_resolver(bad)


class DnsTests(IntelTestCase):
    def test_record_types_compression_and_spoofed_reply_ignored(self):
        self.dns(spoof_first=True)
        answers = intel.dns_query("127.0.0.1", "example.com", "A")["answers"]
        self.assertEqual(answers, [{"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}])
        self.assertEqual(intel.dns_query("127.0.0.1", "example.com", "MX")["answers"][0]["data"],
                         {"preference": 10, "exchange": "mx.mailhost.net"})
        soa = intel.dns_query("127.0.0.1", "example.com", "SOA")["answers"][0]["data"]
        self.assertEqual((soa["mname"], soa["serial"]), ("ns1.provider.net", 2024010101))
        self.assertEqual(intel.dns_query("127.0.0.1", "example.com", "CAA")["answers"][0]["data"]["value"], "letsencrypt.org")
        self.assertEqual(intel.dns_query("127.0.0.1", "missing.example.com", "A")["rcode"], 3)

    def test_truncated_udp_falls_back_to_tcp(self):
        server = self.dns(truncate={("example.com", "TXT")})
        answers = intel.dns_query("127.0.0.1", "example.com", "TXT")["answers"]
        self.assertEqual(answers[0]["data"], "v=spf1 include:_spf.mailhost.net -all")
        self.assertIn(("example.com", "TXT", "tcp"), server.queries)

    def test_malformed_names_are_rejected(self):
        loop = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + b"\xc0\x0c"
        with self.assertRaises(intel.SourceError):
            intel._read_name(loop, 12)
        with self.assertRaises(intel.SourceError):
            intel._parse_response(loop, 0x1234, "example.com", 1)

    def test_timeout_and_cancellation(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        with mock.patch.object(intel, "DNS_PORT", silent.getsockname()[1]):
            with self.assertRaisesRegex(intel.SourceError, "timed out"):
                intel.dns_query("127.0.0.1", "example.com", "A", timeout=0.3)
            cancel = threading.Event()
            cancel.set()
            with self.assertRaisesRegex(RuntimeError, "cancelled"):
                intel.dns_query("127.0.0.1", "example.com", "A", cancel)


class HttpTests(IntelTestCase):
    def test_redirects_only_to_allowed_https_hosts(self):
        budget = intel.Budget()
        opener = opener_for({("a.test", "/start"): (302, {"location": "https://b.test/next"}, b""),
                             ("b.test", "/next"): (200, {}, {"ok": True})})
        self.assertEqual(intel.https_json("https://a.test/start", {"a.test", "b.test"}, budget, opener=opener), {"ok": True})
        for location in ("https://evil.test/x", "http://b.test/next"):
            opener = opener_for({("a.test", "/start"): (302, {"location": location}, b"")})
            with self.subTest(location=location), self.assertRaises(intel.SourceError):
                intel.https_json("https://a.test/start", {"a.test", "b.test"}, intel.Budget(), opener=opener)
        for url in ("http://a.test/", "https://user:pw@a.test/", "https://a.test:8443/", "https://other.test/"):
            with self.subTest(url=url), self.assertRaises(intel.SourceError):
                intel.https_json(url, {"a.test"}, intel.Budget(), opener=opener)

    def test_rate_limit_non_json_and_budget(self):
        opener = opener_for({("a.test", "/slow"): (429, {"retry-after": "30"}, b""),
                             ("a.test", "/html"): (200, {"content-type": "text/html"}, b"<html>"),
                             ("a.test", "/nan"): (200, {}, b'{"x": NaN}')})
        with self.assertRaisesRegex(intel.SourceError, "retry after 30"):
            intel.https_json("https://a.test/slow", {"a.test"}, intel.Budget(), opener=opener)
        for path in ("/html", "/nan"):
            with self.subTest(path=path), self.assertRaises(intel.SourceError):
                intel.https_json(f"https://a.test{path}", {"a.test"}, intel.Budget(), opener=opener)
        budget = intel.Budget(http_requests=1)
        intel.https_json("https://a.test/missing", {"a.test"}, budget, opener=opener)
        with self.assertRaisesRegex(intel.SourceError, "budget"):
            intel.https_json("https://a.test/missing", {"a.test"}, budget, opener=opener)

    def test_source_hosts_must_resolve_publicly(self):
        with mock.patch.object(intel.socket, "getaddrinfo",
                               return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]):
            with self.assertRaisesRegex(intel.SourceError, "public address"):
                intel._resolve_public("rdap.example", None)


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to create a test certificate")
class PinnedHttpsTests(IntelTestCase):
    """Exercise the real HTTPS path: pinned address, SNI, certificate verification and size limits."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.cert, cls.key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=rdap.test",
                        "-addext", "subjectAltName=DNS:rdap.test", "-keyout", str(cls.key), "-out", str(cls.cert)],
                       check=True, capture_output=True, timeout=60)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'{"ok": true, "path": "%s"}' % self.path.encode() if self.path != "/big" else b'"' + b"x" * 5000 + b'"'
                self.send_response(200)
                self.send_header("Content-Type", "application/rdap+json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, cls.key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def fetch(self, host="rdap.test", target="/domain/x", trust=True, max_bytes=intel.MAX_HTTP_BYTES):
        original = ssl.create_default_context
        context = lambda: original(cafile=str(self.cert)) if trust else original()
        connect = socket.create_connection
        with mock.patch.object(intel, "_resolve_public", return_value="127.0.0.1"), \
                mock.patch.object(intel.ssl, "create_default_context", side_effect=context), \
                mock.patch.object(intel.socket, "create_connection",
                                  side_effect=lambda address, timeout=None: connect((address[0], self.port), timeout)):
            return intel._fetch(host, target, None, max_bytes, 5.0)

    def test_verified_pinned_request(self):
        status, headers, body = self.fetch()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["path"], "/domain/x")

    def test_untrusted_certificate_and_wrong_name_are_refused(self):
        with self.assertRaisesRegex(intel.SourceError, "certificate verify failed"):
            self.fetch(trust=False)
        with self.assertRaisesRegex(intel.SourceError, "(?i)hostname mismatch"):
            self.fetch(host="other.test")

    def test_response_size_limit(self):
        with self.assertRaisesRegex(intel.SourceError, "exceeds"):
            self.fetch(target="/big", max_bytes=1000)


class CollectionTests(IntelTestCase):
    def test_domain_collection_builds_relations_with_minimized_rdap(self):
        self.dns()
        opener = opener_for(standard_routes())
        result = intel.collect("example.com", {"resolver": "127.0.0.1", "sources": ["dns", "cymru", "rdap", "ct"]},
                               opener=opener)
        self.assertEqual(result["errors"], [])
        edges = {(tuple(e["source"]), e["relation"], tuple(e["target"])) for e in result["edges"]}
        expected = {
            (("domain", "example.com"), "resolves_to", ("ip", "93.184.216.34")),
            (("domain", "example.com"), "nameserver", ("domain", "ns1.provider.net")),
            (("domain", "example.com"), "mail_exchanger", ("domain", "mx.mailhost.net")),
            (("domain", "example.com"), "spf_includes", ("domain", "_spf.mailhost.net")),
            (("ip", "93.184.216.34"), "reverse_dns", ("domain", "edge.cdn.net")),
            (("ip", "93.184.216.34"), "in_prefix", ("prefix", "93.184.216.0/24")),
            (("prefix", "93.184.216.0/24"), "originated_by", ("asn", "AS15133")),
            (("domain", "example.com"), "registered_with", ("organization", "Example Registrar, Inc.")),
            (("ip", "93.184.216.34"), "in_netblock", ("netblock", "93.184.216.0/24")),
            (("netblock", "93.184.216.0/24"), "allocated_to", ("organization", "Edgecast Inc.")),
            (("asn", "AS15133"), "operated_by", ("organization", "Edgecast Inc.")),
            (("certificate", "3ab@C=US, O=Let's Encrypt, CN=R11"), "covers", ("domain", "shop.example.com")),
            (("certificate", "fbe@C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1"), "covers", ("domain", "example.net")),
            (("certificate", "3ab@C=US, O=Let's Encrypt, CN=R11"), "issued_by", ("organization", "Let's Encrypt")),
        }
        self.assertLessEqual(expected, edges)
        self.assertNotIn(("domain", "example.com"), [tuple(e["target"]) for e in result["edges"] if e["relation"] == "registrant"])
        rdap = next(o["payload"] for o in result["observations"] if o["provenance"] == "rdap" and o["kind"] == "domain")
        serialized = json.dumps(rdap)
        self.assertNotIn("owner@private.test", serialized)
        self.assertNotIn("5555555555", serialized)
        self.assertIn("abuse@registrar.test", serialized)
        self.assertTrue(rdap["dnssec_delegation_signed"])
        self.assertEqual(rdap["events"]["registration"], "1995-08-14T04:00:00Z")
        certificates = [o for o in result["observations"] if o["kind"] == "certificate"]
        self.assertEqual(len(certificates), 2)  # precertificate and certificate deduplicated
        asn = next(o["payload"] for o in result["observations"] if o["kind"] == "asn" and o["provenance"] == "cymru")
        self.assertEqual(asn["name"], "EDGECAST, US")
        self.assertTrue(all(host in {"data.iana.org", "rdap.registry.test", "rdap.rir.test", "crt.sh"}
                            for host, _ in opener.calls))
        self.assertLessEqual(result["stats"]["http_requests"], intel.MAX_HTTP_REQUESTS)

    def test_source_failures_are_reported_and_do_not_abort(self):
        self.dns()
        routes = standard_routes()
        routes[("crt.sh", "/?q=example.com")] = (503, {}, b"")
        result = intel.collect("example.com", {"resolver": "127.0.0.1", "sources": ["dns", "ct"]}, opener=opener_for(routes))
        self.assertEqual([error["source"] for error in result["errors"]], ["ct"])
        self.assertTrue(any(e["relation"] == "resolves_to" for e in result["edges"]))

    def test_cancellation_stops_collection(self):
        self.dns()
        cancel = threading.Event()
        cancel.set()
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            intel.collect("example.com", {"resolver": "127.0.0.1"}, cancel, opener=opener_for(standard_routes()))


class GraphHistoryTests(IntelTestCase):
    def setUp(self):
        super().setUp()
        self.temporary = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temporary.name) / "data")

    def tearDown(self):
        self.temporary.cleanup()
        super().tearDown()

    def collect_asn(self, prefixes):
        self.dns()
        return intel.collect("AS15133", {"resolver": "127.0.0.1", "sources": ["ripestat"]},
                             opener=opener_for(standard_routes(prefixes)))

    def test_withdrawn_prefix_is_recorded_as_ended_and_restored(self):
        self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24", "198.51.100.0/24"]))
        update = self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24"]))
        self.assertEqual(update["edges_ended"], 1)
        graph = self.store.intel_graph("Case")
        ended = [e for e in graph["edges"] if e["ended_at"]]
        self.assertEqual(len(ended), 1)
        changes = self.store.intel_changes("Case")
        self.assertEqual({c["change"]["type"] for c in changes}, {"relation_ended", "observation_changed"})
        update = self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24", "198.51.100.0/24"]))
        self.assertEqual(update["edges_restored"], 1)
        self.assertFalse(any(e["ended_at"] for e in self.store.intel_graph("Case")["edges"]))

    def test_unchanged_collection_adds_no_snapshot(self):
        self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24"]))
        update = self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24"]))
        self.assertEqual((update["snapshots_new"], update["changes"]), (0, 0))
        entity = self.store.intel_find("Case", "as15133")
        self.assertEqual(self.store.intel_entity("Case", entity)["snapshots"]["ripestat"]["versions"], 1)

    def test_full_domain_graph_pivots_and_projects_are_isolated(self):
        self.dns()
        collection = intel.collect("example.com", {"resolver": "127.0.0.1", "sources": ["dns", "cymru", "rdap", "ct"]},
                                   opener=opener_for(standard_routes()))
        self.store.ingest_intel("Case", collection)
        graph = self.store.intel_graph("Case", depth=2)
        self.assertTrue(any(n["value"] == "example.net" for n in graph["nodes"]))
        shared = intel.pivots(graph)
        certificate = next(p for p in shared if p["kind"] == "certificate" and "example.net" in p["domains"])
        self.assertEqual(certificate["strength"], "strong")
        # A CA is not a shared registrar, and a PTR name does not "use" the address it names.
        self.assertFalse(any(p["pivot"] in ("Let's Encrypt", "DigiCert Inc") for p in shared))
        self.assertFalse(any("edge.cdn.net" in p["domains"] for p in shared))
        self.assertEqual([p["strength"] for p in shared], sorted((p["strength"] for p in shared),
                                                                 key=["strong", "medium", "weak"].index))
        self.assertEqual(self.store.intel_graph("Other")["nodes"], [])
        self.assertIsNone(self.store.intel_find("Other", "example.com"))
        positions = intel.layout(graph, graph["focus"])
        self.assertEqual(positions, intel.layout(graph, graph["focus"]))
        self.assertEqual(set(positions), {n["id"] for n in graph["nodes"]})
        brief = intel.relationship_brief("Case", graph, shared, self.store.intel_changes("Case"))
        self.assertLessEqual(len(brief.encode()), 24000)
        self.assertIn("resolves_to", brief)

    def test_project_export_includes_every_seed_and_respects_destination(self):
        self.store.ingest_intel("Case", self.collect_asn(["192.0.2.0/24"]))
        self.dns()
        self.store.ingest_intel("Case", intel.collect("example.com", {"resolver": "127.0.0.1", "sources": ["dns"]}))
        self.store.ingest_intel("Other", self.collect_asn(["198.51.100.0/24"]))
        graph = self.store.intel_export("Case")
        values = {node["value"] for node in graph["nodes"]}
        self.assertTrue({"AS15133", "192.0.2.0/24", "example.com", "93.184.216.34"} <= values)
        self.assertNotIn("198.51.100.0/24", values)
        destination = Path(self.temporary.name) / "graph.graphml"
        self.store.export_text_report(intel.graph_to_graphml("Case", graph, "project"), destination)
        self.assertEqual(len(ElementTree.parse(destination).getroot().findall(f".//{{{intel.GRAPHML_NS}}}node")), len(graph["nodes"]))
        with self.assertRaises(ValueError):
            self.store.export_text_report("{}", Path(self.temporary.name) / "data" / "graph.json")
        with self.assertRaisesRegex(ValueError, "1 MiB"):
            self.store.export_text_report("x" * (2 * 1024 * 1024), destination, max_bytes=1024 * 1024)

    def test_ingest_validation(self):
        good = {"seed": {"kind": "domain", "value": "example.com"}, "observations": [], "edges": []}
        for bad in ({**good, "edges": [{"source": ["domain", "example.com"], "relation": "owns",
                                        "target": ["ip", "192.0.2.1"], "provenance": "dns"}]},
                    {**good, "observations": [{"kind": "person", "value": "x", "provenance": "dns", "payload": {}}]},
                    {**good, "seed": {"kind": "domain", "value": "bad\nvalue"}}):
            with self.subTest(bad=str(bad)[:80]), self.assertRaises(ValueError):
                self.store.ingest_intel("Case", bad)
        self.assertEqual(self.store.intel_graph("Case")["nodes"], [])
        # A value that cannot be stored is a failure of its source only: it is skipped and reported.
        update = self.store.ingest_intel("Case", {**good, "observations": [
            {"kind": "domain", "value": "x", "provenance": "dns", "payload": {"blob": "x" * (300 * 1024)}}]})
        self.assertEqual([(item["source"], item["subject"]) for item in update["skipped"]], [("dns", "x")])
        self.assertEqual([node["value"] for node in self.store.intel_graph("Case")["nodes"]], ["example.com"])

    def test_watchlist_schedule_and_collect_due(self):
        watch = self.store.add_intel_watch("Case", "Example.com", 60, ["dns"], "127.0.0.1")
        with self.assertRaises(ValueError):
            self.store.add_intel_watch("Case", "example.com", 60, ["dns"], "127.0.0.1")
        for interval in (59, 43_201, True):
            with self.subTest(interval=interval), self.assertRaises(ValueError):
                self.store.add_intel_watch("Case", "example.org", interval, ["dns"], "127.0.0.1")
        with self.assertRaises(ValueError):
            self.store.add_intel_watch("Case", "example.org", 60, ["shodan"], "127.0.0.1")
        self.dns()
        lines = []
        failures = intel.collect_due(self.store, log=lines.append)
        self.assertEqual(failures, 0, lines)
        self.assertIn("Case: example.com collected", lines[0])
        entry = self.store.list_intel_watches("Case")[0]
        self.assertGreater(datetime.fromisoformat(entry["next_run_at"]), datetime.now(timezone.utc) + timedelta(minutes=55))
        self.assertEqual(intel.collect_due(self.store, log=lines.append), 0)
        self.assertEqual(len(lines), 1)
        self.assertEqual(self.store.list_results("Case")[0]["module"], "intel")
        self.store.update_intel_watch("Case", watch, enabled=False)
        self.assertEqual(self.store.list_intel_watches(due_before="9999"), [])
        self.store.update_intel_watch("Case", watch, remove=True)
        self.assertEqual(self.store.list_intel_watches("Case"), [])

    def test_collect_due_continues_after_a_failure(self):
        self.store.add_intel_watch("A", "example.com", 60, ["dns"], "127.0.0.1")
        self.store.add_intel_watch("B", "example.org", 60, ["dns"], "127.0.0.1")
        lines = []
        with mock.patch.object(intel, "collect", side_effect=[RuntimeError("boom"),
                                                              {"seed": {"kind": "domain", "value": "example.org"},
                                                               "observations": [], "edges": [], "errors": []}]):
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 1)
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(w["last_run_at"] for w in self.store.list_intel_watches()))


class ExportTests(unittest.TestCase):
    GRAPH = {"focus": 1, "truncated": False, "nodes": [
        {"id": 1, "kind": "domain", "value": "a.example", "first_seen": "2024-01-01T00:00:00+00:00", "last_seen": "2024-02-01T00:00:00+00:00"},
        {"id": 2, "kind": "domain", "value": "b.example", "first_seen": "2024-01-01T00:00:00+00:00", "last_seen": "2024-02-01T00:00:00+00:00"},
        {"id": 3, "kind": "ip", "value": "192.0.2.1", "first_seen": "2024-01-01T00:00:00+00:00", "last_seen": "2024-02-01T00:00:00+00:00"},
        {"id": 4, "kind": "organization", "value": 'R&D <"Org"> \u00e5\u00e4\u00f6', "first_seen": "2024-01-01T00:00:00+00:00",
         "last_seen": "2024-02-01T00:00:00+00:00"}],
        "edges": [
        {"id": 10, "source": 1, "target": 3, "relation": "resolves_to", "provenance": "dns", "first_seen": "2024-01-01T00:00:00+00:00",
         "last_seen": "2024-02-01T00:00:00+00:00", "ended_at": None},
        {"id": 11, "source": 2, "target": 3, "relation": "resolves_to", "provenance": "dns", "first_seen": "2024-01-01T00:00:00+00:00",
         "last_seen": "2024-01-15T00:00:00+00:00", "ended_at": "2024-02-01T00:00:00+00:00"},
        {"id": 12, "source": 1, "target": 4, "relation": "registered_with", "provenance": "rdap", "first_seen": "2024-01-01T00:00:00+00:00",
         "last_seen": "2024-02-01T00:00:00+00:00", "ended_at": None},
        {"id": 13, "source": 1, "target": 99, "relation": "nameserver", "provenance": "dns", "first_seen": "x", "last_seen": "x"}]}

    def test_graphml_structure_escaping_and_history(self):
        text = intel.graph_to_graphml("Case & Co", self.GRAPH, "view", {1: (1.5, -2.25), 3: (float("nan"), 0)})
        root = ElementTree.fromstring(text.encode())
        ns = {"g": intel.GRAPHML_NS}
        self.assertEqual(root.tag, f"{{{intel.GRAPHML_NS}}}graphml")
        keys = {key.get("id"): (key.get("for"), key.get("attr.type")) for key in root.findall("g:key", ns)}
        self.assertEqual(keys["n_x"], ("node", "double"))
        self.assertEqual(keys["e_active"], ("edge", "boolean"))
        graph = root.find("g:graph", ns)
        self.assertEqual(graph.get("edgedefault"), "directed")
        values = lambda element: {d.get("key"): d.text for d in element.findall("g:data", ns)}
        self.assertEqual(values(graph)["g_project"], "Case & Co")
        nodes = {n.get("id"): values(n) for n in graph.findall("g:node", ns)}
        self.assertEqual(nodes["n4"]["n_value"], 'R&D <"Org"> \u00e5\u00e4\u00f6')
        self.assertEqual((nodes["n1"]["n_x"], nodes["n1"]["n_y"]), ("1.5", "-2.25"))
        self.assertNotIn("n_x", nodes["n3"])  # non-finite positions are omitted
        edges = {e.get("id"): (e.get("source"), e.get("target"), values(e)) for e in graph.findall("g:edge", ns)}
        self.assertNotIn("e13", edges)  # dangling relations are not exported
        self.assertEqual(edges["e11"][2]["e_active"], "false")
        self.assertEqual(edges["e11"][2]["e_ended_at"], "2024-02-01T00:00:00+00:00")
        self.assertNotIn("e_ended_at", edges["e10"][2])
        self.assertEqual(edges["e10"][:2], ("n1", "n3"))

    def test_graphml_replaces_characters_invalid_in_xml(self):
        graph = {"nodes": [{**self.GRAPH["nodes"][0], "value": "bad\x01\ud800value"}], "edges": []}
        root = ElementTree.fromstring(intel.graph_to_graphml("Case", graph, "view").encode("utf-8", "surrogatepass"))
        self.assertIn("\\u0001", ElementTree.tostring(root, encoding="unicode"))

    def test_json_document(self):
        document = json.loads(intel.graph_to_json("Case", self.GRAPH, "project"))
        self.assertEqual((document["schema"], document["schema_version"], document["scope"]), (intel.GRAPH_SCHEMA, 1, "project"))
        self.assertTrue(document["directed"] and document["multigraph"])
        self.assertEqual([n["id"] for n in document["nodes"]], [1, 2, 3, 4])
        self.assertEqual([e["id"] for e in document["edges"]], [10, 11, 12])
        self.assertFalse(document["edges"][1]["active"])
        self.assertNotIn("x", document["nodes"][0])
        self.assertEqual(document["shared_infrastructure"], [])  # the shared IP relation of b.example has ended
        self.assertTrue(document["limitations"])


class DiffTests(unittest.TestCase):
    def test_diff_payloads(self):
        diff = intel.diff_payloads({"records": {"A": ["1.1.1.1"], "NS": ["a"]}, "ttl": 1},
                                   {"records": {"A": ["2.2.2.2"], "NS": ["a"]}, "ttl": 2})
        self.assertEqual(diff["added"], ['records.A[]="2.2.2.2"'])
        self.assertEqual(diff["removed"], ['records.A[]="1.1.1.1"'])
        self.assertEqual(diff["changed"], ["ttl: 1 -> 2"])


class CommandTests(unittest.TestCase):
    def test_collect_due_command_is_headless(self):
        with tempfile.TemporaryDirectory() as temporary:
            environment = {**os.environ, "XDG_DATA_HOME": temporary, "QT_QPA_PLATFORM": "deliberately-unavailable"}
            root = Path(__file__).resolve().parents[1]
            completed = subprocess.run([sys.executable, "-S", "-m", "networkluki_cyberlab", "--intel-collect-due"],
                                       cwd=root, env=environment, capture_output=True, timeout=60)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
            self.assertEqual(completed.stdout, b"")


if __name__ == "__main__":
    unittest.main()
