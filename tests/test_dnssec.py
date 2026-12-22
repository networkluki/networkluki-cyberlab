"""DNSSEC validation tests.

Chain tests replay responses recorded from a BIND 9 authoritative/validating pair
(tests/fixtures/record_dnssec_fixture.py) at the recorded time, and compare CyberLab's verdicts
with BIND's. Cryptography is cross-checked against OpenSSL-generated signatures when available.
"""

import base64
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from networkluki_cyberlab import dnssec, intel

FIXTURE = json.loads(Path(__file__).with_name("fixtures").joinpath("dnssec_bind.json").read_text(encoding="utf-8"))
RESPONSES = {key: base64.b64decode(value) for key, value in FIXTURE["responses"].items()}
ANCHORS = (tuple(FIXTURE["trust_anchor"]),)
NOW = FIXTURE["recorded_at"]
# Deliberate policy differences from BIND 9.18: SHA-1 algorithms and NSEC3 iterations above 100.
POLICY = {"legacy.test": "insecure", "iter.test": "insecure"}
TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA")


def replay(overrides=None):
    responses = {**RESPONSES, **(overrides or {})}

    def query(name, code):
        key = f"{dnssec.name_to_text(name).rstrip('.')}|{intel.TYPE_NAMES[code]}"
        if key not in responses:
            raise intel.SourceError(f"no recorded response for {key}")
        return responses[key]
    return query


def collected(domain, responses=RESPONSES):
    found = {rtype: responses[f"{domain}|{rtype}"] for rtype in TYPES if f"{domain}|{rtype}" in responses}
    if f"_dmarc.{domain}|TXT" in responses:
        found["DMARC"] = responses[f"_dmarc.{domain}|TXT"]
    return found


def validate(domain, overrides=None, anchors=ANCHORS, now=NOW):
    responses = {**RESPONSES, **(overrides or {})}
    return dnssec.validate_domain(domain, collected(domain, responses), replay(overrides), intel.TYPE_CODES, anchors, now)


def without_records(raw: bytes) -> bytes:
    """Keep header and question only: an unsigned empty answer, as a stripping attacker would send."""
    message = dnssec.parse_message(raw)
    question_end = 12 + len(dnssec.name_wire(message["question"][0])) + 4
    return raw[:6] + b"\x00\x00\x00\x00\x00\x00" + raw[12:question_end]


class ChainReplayTests(unittest.TestCase):
    def test_verdicts_match_bind_except_documented_policy(self):
        self.assertEqual(len(FIXTURE["bind_verdicts"]), 49)
        for domain, bind in FIXTURE["bind_verdicts"].items():
            with self.subTest(domain=domain):
                result = validate(domain)
                self.assertEqual(result["status"], POLICY.get(domain, bind), result)

    def test_case_details(self):
        secure = validate("secure.test")
        self.assertEqual([(c["zone"], c["status"]) for c in secure["chain"]],
                         [(".", "secure"), ("test", "secure"), ("secure.test", "secure")])
        self.assertEqual(secure["rrsets"]["AAAA"]["status"], "secure")
        self.assertIn("NSEC proves the type is absent", secure["rrsets"]["AAAA"]["detail"])
        self.assertEqual(validate("host.wild.secure.test")["rrsets"]["A"], {"status": "secure", "detail": "wildcard expansion"})
        self.assertIn("opt-out", validate("insecure.test")["reason"])
        self.assertIn("NSEC proves an unsigned delegation", validate("unsigned.secure.test")["reason"])
        self.assertIn("NSEC3 proves an unsigned delegation", validate("child.p384.test")["reason"])
        self.assertIn("no DNSKEY matches the DS set", validate("bogus.test")["reason"])
        self.assertIn("signature expired", validate("expired.test")["reason"])
        tampered = validate("tampered.test")
        self.assertEqual(tampered["rrsets"]["A"]["status"], "bogus")
        self.assertEqual(tampered["rrsets"]["SOA"]["status"], "secure")
        self.assertIn("RFC 9276", validate("iter.test")["rrsets"]["AAAA"]["reason"])
        self.assertIn("RSASHA1", json.dumps(validate("legacy.test")["chain"]))

    def test_key_tag_matches_bind_ds(self):
        root = dnssec.parse_message(RESPONSES["|DNSKEY"])
        tags = {dnssec.parse_dnskey(rr.rdata).tag for rr in root["answer"] if rr.rtype == dnssec.T_DNSKEY}
        self.assertIn(ANCHORS[0][0], tags)

    def test_modified_signature_is_bogus(self):
        raw = bytearray(RESPONSES["secure.test|A"])
        raw[-20] ^= 0x01  # inside the last RRSIG's signature
        result = validate("secure.test", {"secure.test|A": bytes(raw)})
        self.assertEqual(result["rrsets"]["A"]["status"], "bogus")
        self.assertEqual(result["status"], "bogus")

    def test_stripped_ds_without_proof_is_bogus_not_insecure(self):
        result = validate("secure.test", {"secure.test|DS": without_records(RESPONSES["secure.test|DS"])})
        self.assertEqual(result["status"], "bogus")
        self.assertIn("no DS exists", result["reason"])

    def test_stripped_signatures_on_records_are_bogus(self):
        result = validate("secure.test", {"secure.test|AAAA": without_records(RESPONSES["secure.test|AAAA"])})
        self.assertEqual(result["rrsets"]["AAAA"]["status"], "bogus")

    def test_trust_anchor_and_time_are_enforced(self):
        wrong = ((ANCHORS[0][0], 8, 2, "00" * 32),)
        self.assertEqual(validate("secure.test", anchors=wrong)["status"], "bogus")
        self.assertEqual(validate("secure.test", anchors=dnssec.ROOT_TRUST_ANCHORS)["status"], "bogus")
        late = validate("secure.test", now=NOW + 90 * 86400)
        self.assertEqual(late["status"], "bogus")
        self.assertIn("expired", json.dumps(late))
        early = validate("secure.test", now=NOW - 30 * 86400)
        self.assertIn("not yet valid", json.dumps(early))

    def test_mismatched_response_is_rejected(self):
        result = validate("secure.test", {"secure.test|DS": RESPONSES["p384.test|DS"]})
        self.assertEqual(result["status"], "indeterminate")
        self.assertIn("question mismatch", result["reason"])

    def test_resource_limits(self):
        with mock.patch.object(dnssec, "MAX_SIGNATURE_CHECKS", 1):
            result = validate("secure.test")
        self.assertEqual(result["status"], "indeterminate")
        self.assertIn("KeyTrap", result["reason"])
        with mock.patch.object(dnssec, "MAX_CHAIN_QUERIES", 2):
            self.assertIn("query limit", validate("secure.test")["reason"])

    def test_colliding_key_tags_are_bounded(self):
        message = dnssec.parse_message(RESPONSES["secure.test|DNSKEY"])
        sets = dnssec._rrsets(message["answer"])
        item = sets[(dnssec.name_from_text("secure.test"), dnssec.T_DNSKEY)]
        rrsig = item["rrsigs"][0]
        base = next(dnssec.parse_dnskey(r) for r in item["rdatas"] if dnssec.parse_dnskey(r).tag == rrsig.key_tag)
        decoys = []
        for index in range(4, 4 + 30, 2):  # swapping same-parity bytes keeps the checksum-based key tag
            data = bytearray(base.rdata)
            data[index], data[index + 2] = data[index + 2], data[index]
            if bytes(data) != base.rdata:
                decoys.append(dnssec.parse_dnskey(bytes(data)))
        self.assertTrue(decoys and all(key.tag == base.tag for key in decoys))
        budget = dnssec.Budget()
        valid, reason, _ = dnssec.verify_rrset(dnssec.name_from_text("secure.test"), dnssec.T_DNSKEY, item["rdatas"],
                                               [rrsig], dnssec.name_from_text("secure.test"), decoys + [base], NOW, budget)
        self.assertFalse(valid)
        self.assertIn("KeyTrap", reason)
        self.assertGreaterEqual(budget.signatures, dnssec.MAX_SIGNATURE_CHECKS - dnssec.MAX_SIGNATURE_CHECKS_PER_RRSET)


class ParserTests(unittest.TestCase):
    def test_malformed_input(self):
        loop = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c"
        with self.assertRaises(ValueError):
            dnssec.parse_message(loop)
        with self.assertRaises(ValueError):
            dnssec.type_bitmap(b"\x00\x21" + b"\xff" * 33)
        self.assertEqual(dnssec.type_bitmap(b"\x00\x06\x40\x01\x00\x00\x00\x03"), {1, 15, 46, 47})

    def test_canonical_order(self):
        names = ["example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example",
                 "\\001.z.example", "*.z.example", "\\200.z.example"]
        decoded = [tuple(bytes([int(m.group(1))]) if (m := re.fullmatch(r"\\(\d{3})", label)) else label.lower().encode()
                         for label in name.split(".")) for name in names]
        self.assertEqual(sorted(decoded, key=dnssec.canonical_key), decoded)  # RFC 4034 section 6.1 example


class CryptoTests(unittest.TestCase):
    def test_rfc8032_vector_and_malleability(self):
        public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(dnssec.ed25519_verify(public, signature, b""))
        s = int.from_bytes(signature[32:], "little") + dnssec._ED_L
        self.assertFalse(dnssec.ed25519_verify(public, signature[:32] + s.to_bytes(32, "little"), b""))
        self.assertFalse(dnssec.ed25519_verify(public, signature, b"x"))

    def test_curve_constants(self):
        for curve in (dnssec.P256, dnssec.P384):
            self.assertEqual((curve.gy ** 2 - (curve.gx ** 3 + curve.a * curve.gx + curve.b)) % curve.p, 0)
            self.assertEqual(dnssec._scalar_multiply(curve.n, (curve.gx, curve.gy, 1), curve)[2], 0)

    def test_rejects_invalid_parameters(self):
        weak = bytes([3]) + (65537).to_bytes(3, "big") + (2**511 + 1).to_bytes(64, "big")
        self.assertFalse(dnssec.rsa_verify(weak, b"\x01" * 64, b"data", 8))
        modulus = (2**1023 + 1).to_bytes(128, "big")
        key = bytes([3]) + (65537).to_bytes(3, "big") + modulus
        self.assertFalse(dnssec.rsa_verify(key, b"\xff" * 128, b"data", 8))  # signature >= modulus
        self.assertFalse(dnssec.rsa_verify(key, b"\x01" * 127, b"data", 8))  # wrong length
        point = dnssec.P256.gx.to_bytes(32, "big") + dnssec.P256.gy.to_bytes(32, "big")
        self.assertFalse(dnssec.ecdsa_verify(point[:-1] + bytes([point[-1] ^ 1]), b"\x01" * 64, b"d", 13))  # off curve
        self.assertFalse(dnssec.ecdsa_verify(point, b"\x00" * 32 + b"\x01" * 32, b"d", 13))  # r = 0
        self.assertFalse(dnssec.ecdsa_verify(point, b"\x01" * 32 + dnssec.P256.n.to_bytes(32, "big"), b"d", 13))


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed for cross-checks")
class OpenSSLCrossCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def run_openssl(self, *arguments, data=None):
        return subprocess.run(["openssl", *arguments], input=data, capture_output=True, check=True, timeout=60).stdout

    def raw_ecdsa(self, der: bytes, size: int) -> bytes:
        offset, parts = 2, []
        for _ in range(2):
            length = der[offset + 1]
            parts.append(int.from_bytes(der[offset + 2:offset + 2 + length], "big").to_bytes(size, "big"))
            offset += 2 + length
        return b"".join(parts)

    def check(self, verify, key, sign, algorithm, tamper_signature):
        for index in range(5):
            message = os.urandom(17 + index * 31)
            signature = sign(message)
            self.assertTrue(verify(key, signature, message, algorithm))
            self.assertFalse(verify(key, signature, message + b"!", algorithm))
            self.assertFalse(verify(key, tamper_signature(signature), message, algorithm))

    def test_rsa(self):
        for bits, algorithm, digest in ((1024, 8, "-sha256"), (2048, 10, "-sha512")):
            path = self.root / f"rsa{bits}.pem"
            self.run_openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", str(path))
            modulus = re.search(rb"Modulus=([0-9A-F]+)", self.run_openssl("rsa", "-in", str(path), "-noout", "-modulus"))
            key = bytes([3]) + (65537).to_bytes(3, "big") + bytes.fromhex(modulus.group(1).decode())
            self.check(dnssec.rsa_verify, key, lambda m: self.run_openssl("dgst", digest, "-sign", str(path), data=m),
                       algorithm, lambda s: s[:-1] + bytes([s[-1] ^ 1]))

    def test_ecdsa(self):
        for curve, algorithm, digest, size in (("P-256", 13, "-sha256", 32), ("P-384", 14, "-sha384", 48)):
            path = self.root / f"{curve}.pem"
            self.run_openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}", "-out", str(path))
            key = self.run_openssl("pkey", "-in", str(path), "-pubout", "-outform", "DER")[-2 * size:]
            self.check(dnssec.ecdsa_verify, key,
                       lambda m: self.raw_ecdsa(self.run_openssl("dgst", digest, "-sign", str(path), data=m), size),
                       algorithm, lambda s: s[:size] + bytes([s[size] ^ 1]) + s[size + 1:])

    def test_ed25519(self):
        path = self.root / "ed25519.pem"
        self.run_openssl("genpkey", "-algorithm", "ED25519", "-out", str(path))
        key = self.run_openssl("pkey", "-in", str(path), "-pubout", "-outform", "DER")[-32:]
        message_file = self.root / "message"

        def sign(message):
            message_file.write_bytes(message)
            return self.run_openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(path), "-in", str(message_file))
        self.check(dnssec.ed25519_verify, key, sign, 15, lambda s: s[:10] + bytes([s[10] ^ 1]) + s[11:])


class ReplayResolver:
    """UDP/TCP resolver on loopback answering from the recorded responses, with the query's ID."""

    def __init__(self):
        for attempt in range(20):  # the TCP side of a free UDP port can be taken
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
                if attempt == 19:
                    raise
        self.tcp.listen()
        self.flags, self.stop, self.udp_limit, self.tcp_queries = [], threading.Event(), 1232, 0
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def answer(self, query: bytes) -> bytes:
        name, offset = dnssec._read_name(query, 12)
        qtype = struct.unpack(">H", query[offset:offset + 2])[0]
        do_bit = struct.unpack(">I", query[-6:-2])[0] & 0x8000 if len(query) >= offset + 15 else 0
        self.flags.append((struct.unpack(">H", query[2:4])[0], bool(do_bit)))
        key = f"{dnssec.name_to_text(name).rstrip('.')}|{intel.TYPE_NAMES.get(qtype, qtype)}"
        raw = RESPONSES.get(key)
        if raw is None:  # REFUSED for anything not recorded
            return query[:2] + struct.pack(">H", 0x8105) + query[4:]
        return query[:2] + raw[2:]

    def serve_udp(self):
        self.udp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                query, peer = self.udp.recvfrom(4096)
            except OSError:
                continue
            response = self.answer(query)
            if len(response) > self.udp_limit:  # honour the EDNS buffer size: truncated header + question only
                flags = struct.unpack(">H", response[2:4])[0] | 0x0200
                response = response[:2] + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + query[12:len(query) - 11]
            try:
                self.udp.sendto(response, peer)
            except OSError:  # the socket is closed when the test ends (Windows raises WinError 10038)
                if self.stop.is_set():
                    return

    def serve_tcp(self):
        self.tcp.settimeout(0.1)
        while not self.stop.is_set():
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                continue
            with connection:
                try:
                    length = struct.unpack(">H", connection.recv(2))[0]
                    self.tcp_queries += 1
                    response = self.answer(connection.recv(length))
                    connection.sendall(struct.pack(">H", len(response)) + response)
                except (OSError, struct.error):  # client gave up or the test is ending
                    continue

    def close(self):
        self.stop.set()
        self.udp.close()
        self.tcp.close()


class CollectionIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.resolver = ReplayResolver()
        self.addCleanup(self.resolver.close)
        for patcher in (mock.patch.object(intel, "DNS_PORT", self.resolver.port),
                        mock.patch.object(dnssec.time, "time", return_value=NOW)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def collect(self, domain):
        result = intel.collect(domain, {"resolver": "127.0.0.1", "sources": ["dns", "dnssec"], "trust_anchors": ANCHORS})
        payload = next(o["payload"] for o in result["observations"] if o["provenance"] == "dns" and o["value"] == domain)
        return result, payload

    def test_collection_sets_do_and_cd_and_validates(self):
        result, payload = self.collect("secure.test")
        self.assertEqual(payload["dnssec"]["status"], "secure")
        self.assertEqual(payload["records"]["A"], ["192.0.2.10"])
        self.assertTrue(self.resolver.flags and all(flags & 0x0010 and do for flags, do in self.resolver.flags))
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["dnssec"], {"domain": "secure.test", "status": "secure"})

    def test_bogus_domain_is_reported_as_error_and_records_kept(self):
        result, payload = self.collect("tampered.test")
        self.assertEqual(payload["dnssec"]["status"], "bogus")
        self.assertEqual(payload["records"]["A"], ["192.0.2.99"])  # recorded, but flagged as not authentic
        self.assertTrue(any(error["source"] == "dnssec" for error in result["errors"]))

    def test_truncated_responses_are_validated_over_tcp(self):
        self.resolver.udp_limit = 600
        _, payload = self.collect("rsa512.test")
        self.assertEqual(payload["dnssec"]["status"], "secure")
        self.assertGreater(self.resolver.tcp_queries, 0)

    def test_dnssec_is_optional(self):
        result = intel.collect("secure.test", {"resolver": "127.0.0.1", "sources": ["dns"]})
        payload = next(o["payload"] for o in result["observations"] if o["provenance"] == "dns")
        self.assertNotIn("dnssec", payload)
        self.assertTrue(all(not flags & 0x0010 for flags, _ in self.resolver.flags))


if __name__ == "__main__":
    unittest.main()
