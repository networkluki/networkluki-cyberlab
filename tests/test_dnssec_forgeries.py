"""Attacks on the DNSSEC validator that only rearrange genuine records, and the genuine answers next to them.

Every signed record comes from the BIND fixture (tests/fixtures/record_dnssec_fixture.py); no test has a key. An attacker
between CyberLab and its resolver can rename owners, drop or repeat records and add unsigned ones. None of that may give
"secure", or a clean "insecure" where the genuine answer is signed.

A hostile zone owner can also sign. WorkLimitTests and the tests of larger record sets stand in for that with a verifier
that accepts the signature GOOD.
"""

import base64
import functools
import json
from pathlib import Path
import socket
import struct
import threading
import unittest
from unittest import mock

from networkluki_cyberlab import dnssec, intel

FIXTURE = json.loads(Path(__file__).with_name("fixtures").joinpath("dnssec_bind.json").read_text(encoding="utf-8"))
RESPONSES = {key: base64.b64decode(value) for key, value in FIXTURE["responses"].items()}
ANCHORS = (tuple(FIXTURE["trust_anchor"]),)
NOW = FIXTURE["recorded_at"]
TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA")
CODES = {**intel.TYPE_CODES, "RRSIG": 46, "NSEC": 47, "NSEC3": 50, "DNAME": 39}
name_of = dnssec.name_from_text


def setUpModule():
    # The cases repeat the same genuine signatures; checking each of them once keeps the module fast.
    cached = {algorithm: functools.lru_cache(maxsize=None)(verify) for algorithm, verify in dnssec.VERIFIERS.items()}
    patcher = mock.patch.dict(dnssec.VERIFIERS, cached)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def message(question: str, answer=(), authority=(), rcode: int = 0) -> bytes:
    """Encode a response to "name|TYPE" from RRs."""
    def encode(rr):
        return dnssec.name_wire(rr.name) + struct.pack(">HHIH", rr.rtype, 1, rr.ttl, len(rr.rdata)) + rr.rdata
    name, rtype = question.split("|")
    return (struct.pack(">HHHHHH", 1, 0x8190 | rcode, 1, len(answer), len(authority), 0) + dnssec.name_wire(name_of(name))
            + struct.pack(">HH", CODES[rtype], 1) + b"".join(map(encode, answer)) + b"".join(map(encode, authority)))


def changed(question: str, *arguments, **keywords) -> dict[str, bytes]:
    """The recorded responses to replace: one question answered with other records."""
    return {question: message(question, *arguments, **keywords)}


def answer_of(key: str) -> list:
    return dnssec.parse_message(RESPONSES[key])["answer"]


def authority_of(key: str) -> list:
    return dnssec.parse_message(RESPONSES[key])["authority"]


def pick(key: str, rtype: str, owner: str | None = None) -> list:
    """The RRsets of one type in a genuine response, each with its signatures; all owners unless one is given."""
    found = [rr for rr in answer_of(key) + authority_of(key) if owner is None or rr.name == name_of(owner)]
    found = [rr for rr in found if rr.rtype == CODES[rtype]
             or rr.rtype == CODES["RRSIG"] and dnssec.parse_rrsig(rr.rdata).type_covered == CODES[rtype]]
    assert found, (key, rtype, owner)
    return found


def renamed(records: list, owner: str) -> list:
    return [dnssec.RR(name_of(owner), rr.rtype, rr.ttl, rr.rdata) for rr in records]


def address(owner: str, value: str = "8.8.4.4") -> "dnssec.RR":
    packed = socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
    return dnssec.RR(name_of(owner), CODES["AAAA" if ":" in value else "A"], 300, packed)


def text(owner: str, value: str) -> "dnssec.RR":
    return dnssec.RR(name_of(owner), CODES["TXT"], 300, bytes([len(value)]) + value.encode())


def alias(owner: str, target: str) -> "dnssec.RR":
    return dnssec.RR(name_of(owner), CODES["CNAME"], 300, dnssec.name_wire(name_of(target)))


def replies(overrides: dict[str, bytes]):
    """Stand-in for intel.dns_query: the recorded responses with the attacker's changes, through the real parser."""
    responses = {**RESPONSES, **overrides}

    def query(resolver, name, rtype, cancel=None, timeout=intel.DNS_TIMEOUT, *, dnssec=False):
        raw = responses.get(f"{name.lower()}|{rtype}")
        if raw is None:
            raise intel.SourceError(f"no recorded response for {name}|{rtype}")
        result = intel._parse_response(raw, struct.unpack(">H", raw[:2])[0], name, CODES[rtype])
        return {**result, "raw": raw}
    return query


def collect(domain: str, overrides: dict[str, bytes] | None = None, sources=("dns", "dnssec")) -> tuple[dict, dict]:
    with mock.patch.object(intel, "dns_query", replies(overrides or {})), \
            mock.patch.object(dnssec.time, "time", return_value=NOW):
        result = intel.collect(domain, {"resolver": "127.0.0.1", "sources": list(sources), "trust_anchors": ANCHORS})
    payload = next(o["payload"] for o in result["observations"] if o["provenance"] == "dns" and o["value"] == domain)
    return result, payload


def targets(result: dict, relation: str) -> list[str]:
    return sorted(edge["target"][1] for edge in result["edges"] if edge["relation"] == relation)


GOOD = b"good"


def accept_good():
    """Accept the signature GOOD for every key and algorithm, beside the real signatures of the fixture."""
    def accepting(verify):
        return lambda key, signature, data, algorithm: signature == GOOD or verify(key, signature, data, algorithm)
    return mock.patch.dict(dnssec.VERIFIERS, {algorithm: accepting(verify) for algorithm, verify in dnssec.VERIFIERS.items()})


def key_of(zone: str) -> "dnssec.DNSKEY":
    keys = [dnssec.parse_dnskey(rr.rdata) for rr in answer_of(f"{zone}|DNSKEY") if rr.rtype == dnssec.T_DNSKEY]
    return next(key for key in keys if key.usable)


def signature(owner: str, rtype: str, zone: str, key, *, tag=None, labels=None, signed=GOOD) -> "dnssec.RR":
    header = struct.pack(">HBBIIIH", CODES[rtype], key.algorithm, dnssec._label_count(name_of(owner)) if labels is None else labels,
                         300, NOW + 86400, NOW - 86400, key.tag if tag is None else tag)
    return dnssec.RR(name_of(owner), CODES["RRSIG"], 300, header + dnssec.name_wire(name_of(zone)) + signed)


def nsec(owner: str, following: str, *types: str) -> "dnssec.RR":
    bits = bytearray(7)
    for code in (CODES["RRSIG"], CODES["NSEC"], *(CODES[rtype] for rtype in types)):
        bits[code // 8] |= 0x80 >> (code % 8)
    return dnssec.RR(name_of(owner), CODES["NSEC"], 300, dnssec.name_wire(name_of(following)) + bytes([0, len(bits)]) + bytes(bits))


def denied(domain: str, authority: list, types=(*TYPES, "DS")) -> dict[str, bytes]:
    """Every query for the domain (and its _dmarc) answered with NXDOMAIN and the same proof."""
    found = {f"{domain}|{rtype}": message(f"{domain}|{rtype}", authority=authority, rcode=3) for rtype in types}
    return {**found, f"_dmarc.{domain}|TXT": message(f"_dmarc.{domain}|TXT", authority=authority, rcode=3)}


def forgeries() -> dict[str, tuple[str, str, dict[str, bytes], str]]:
    """Name -> (seed, record set under attack, changed responses, the verdict that set must get)."""
    cases = {}

    def case(title, domain, label, responses, verdict="bogus"):
        cases[title] = (domain, label, responses, verdict)

    wild_nsec = pick("foo.acme.test|AAAA", "NSEC", "*.acme.test")
    wild_a = pick("foo.acme.test|A", "A")
    wild_cname = pick("random.corp.test|A", "CNAME", "random.corp.test")
    apps_cname = pick("host.apps.corp.test|A", "CNAME", "host.apps.corp.test")
    www, web = pick("www.corp.test|A", "CNAME"), pick("www.corp.test|A", "A")
    partner = pick("partner.corp.test|A", "CNAME")
    dname = pick("x.old.corp.test|A", "DNAME")
    soa = pick("corp.test|AAAA", "SOA")
    landing = address("landing.vendor.test")
    evil = address("evil.example")

    # Finding 2: the NSEC of a wildcard under another owner name.
    case("wildcard NSEC renamed to hide a record", "acme.test", "DMARC",
         changed("_dmarc.acme.test|TXT", authority=renamed(wild_nsec, "_dmarc.acme.test")))
    case("wildcard NSEC renamed to hide a host", "vpn.acme.test", "A",
         denied("vpn.acme.test", renamed(wild_nsec, "a.acme.test")))
    case("wildcard NSEC renamed to another wildcard", "vpn.acme.test", "A",
         changed("vpn.acme.test|A", authority=renamed(wild_nsec, "*.a.acme.test"), rcode=3))

    # Finding 3: a wildcard CNAME over a name that exists.
    case("wildcard CNAME over an existing host", "vpn.corp.test", "A",
         changed("vpn.corp.test|A", renamed(wild_cname, "vpn.corp.test") + [landing]))
    case("wildcard CNAME over an existing host, with its own proof", "vpn.corp.test", "A",
         changed("vpn.corp.test|A", renamed(wild_cname, "vpn.corp.test") + [landing], authority_of("random.corp.test|A")))
    case("wildcard CNAME over an existing _dmarc", "corp.test", "DMARC",
         changed("_dmarc.corp.test|TXT", renamed(wild_cname, "_dmarc.corp.test")
                 + [text("landing.vendor.test", "v=DMARC1;p=none")]))
    case("wildcard CNAME in the DS answer of an existing host", "vpn.corp.test", "A", {
        **changed("vpn.corp.test|DS", renamed(wild_cname, "vpn.corp.test")),
        **changed("vpn.corp.test|A", [address("vpn.corp.test")])})
    case("outer wildcard CNAME where an inner one exists", "host.apps.corp.test", "A",
         changed("host.apps.corp.test|A", renamed(wild_cname, "host.apps.corp.test") + [landing],
                 authority_of("host.apps.corp.test|A")))
    case("wildcard CNAME outside its wildcard", "web.corp.test", "A",
         changed("web.corp.test|A", renamed(apps_cname, "web.corp.test") + [address("web.corp.test")]))

    # Finding 4: a CNAME beside other data at the same name.
    case("unsigned CNAME beside the signed answer", "corp.test", "A",
         changed("corp.test|A", [alias("corp.test", "evil.example"), evil] + answer_of("corp.test|A")))
    case("signed wildcard CNAME beside the signed answer", "vpn.corp.test", "A",
         changed("vpn.corp.test|A", answer_of("vpn.corp.test|A") + renamed(wild_cname, "vpn.corp.test") + [landing]))
    case("unsigned address beside a signed CNAME", "www.corp.test", "A",
         changed("www.corp.test|A", www + web + [address("www.corp.test")]))
    case("unsigned CNAME beside a DS", "corp.test", "A",
         changed("corp.test|DS", answer_of("corp.test|DS") + [alias("corp.test", "evil.example")]))
    case("unsigned CNAME instead of the answer", "vpn.corp.test", "A",
         changed("vpn.corp.test|A", [alias("vpn.corp.test", "evil.example"), evil]))
    case("second CNAME at the same name", "www.corp.test", "A",
         changed("www.corp.test|A", www + [alias("www.corp.test", "evil.example"), evil]))
    case("CNAME of another host", "web.corp.test", "A",
         changed("web.corp.test|A", renamed(pick("cdn.corp.test|A", "CNAME"), "web.corp.test") + [address("edge.vendor.test")]))

    # Finding 5: the CNAME is genuine and its target is not.
    case("changed address behind a signed CNAME", "www.corp.test", "A",
         changed("www.corp.test|A", www + [address("web.corp.test")]))
    case("changed address with the signature kept", "www.corp.test", "A",
         changed("www.corp.test|A", www + [address("web.corp.test")] + web[1:]))
    case("added address behind a signed CNAME", "www.corp.test", "A",
         changed("www.corp.test|A", www + web + [address("web.corp.test")]))
    case("another host's address behind a signed CNAME", "www.corp.test", "A",
         changed("www.corp.test|A", www + renamed(pick("vpn.corp.test|A", "A"), "web.corp.test")))
    case("changed address in another signed zone", "partner.corp.test", "A",
         changed("partner.corp.test|A", partner + [address("web.corp3.test")]))
    case("target of a signed CNAME removed", "www.corp.test", "A", changed("www.corp.test|A", www))
    case("target of a signed CNAME denied with another name's NSEC", "www.corp.test", "A",
         changed("www.corp.test|A", www, soa + pick("corp.test|AAAA", "NSEC", "corp.test")))
    case("DS of a target zone removed", "partner.corp.test", "A", {
        **changed("corp3.test|DS"), **changed("partner.corp.test|A", partner + [address("web.corp3.test")])})
    case("DS of a target zone denied with another delegation's proof", "partner.corp.test", "A", {
        **changed("corp3.test|DS", authority=authority_of("vendor.test|DS")),
        **changed("partner.corp.test|A", partner + [address("web.corp3.test")])})

    # A DNAME instead of a signed CNAME.
    case("CNAME that does not follow from the DNAME", "x.old.corp.test", "A",
         changed("x.old.corp.test|A", dname + [alias("x.old.corp.test", "evil.example"), evil]))
    case("second CNAME beside the one from the DNAME", "x.old.corp.test", "A",
         changed("x.old.corp.test|A", answer_of("x.old.corp.test|A") + [alias("x.old.corp.test", "evil.example"), evil]))
    case("DNAME without a signature", "x.old.corp.test", "A",
         changed("x.old.corp.test|A", [rr for rr in dname if rr.rtype == CODES["DNAME"]]
                 + pick("x.old.corp.test|A", "CNAME") + pick("x.old.corp.test|A", "A")))
    case("DNAME moved to another owner", "vpn.corp.test", "A",
         changed("vpn.corp.test|A", renamed(dname, "corp.test")
                 + [alias("vpn.corp.test", "vpn.new.corp.test"), address("vpn.new.corp.test")]))

    # Finding 24: a wildcard where a closer name or wildcard exists.
    case("outer wildcard where an inner one exists", "zzz.eu.acme.test", "A",
         changed("zzz.eu.acme.test|A", renamed(wild_a, "zzz.eu.acme.test"), authority_of("zzz.eu.acme.test|A")))
    case("outer wildcard where an inner one exists (NSEC3)", "zzz.eu.corp3.test", "A",
         changed("zzz.eu.corp3.test|A", renamed(pick("foo.corp3.test|A", "A"), "zzz.eu.corp3.test"),
                 authority_of("zzz.eu.corp3.test|A")))
    case("wildcard over an empty non-terminal", "eu.acme.test", "A",
         changed("eu.acme.test|A", renamed(wild_a, "eu.acme.test"), authority_of("eu.acme.test|A")))
    case("wildcard over an existing host", "vpn.acme.test", "A",
         changed("vpn.acme.test|A", renamed(wild_a, "vpn.acme.test"), authority_of("foo.acme.test|A")))

    # Finding 25: the parent side of a delegation denies only the DS, and a DNAME owner denies nothing below it.
    case("delegation NSEC as proof of no DMARC", "dele.test", "DMARC",
         changed("_dmarc.dele.test|TXT", authority=authority_of("_dmarc.dele.test|DS")), "insecure")
    case("delegation NSEC3 as proof of no DMARC", "corp3.test", "DMARC",
         changed("_dmarc.corp3.test|TXT", authority=authority_of("_dmarc.corp3.test|DS")), "insecure")
    case("opt-out NSEC3 as proof of no DMARC", "opt.test", "DMARC",
         changed("_dmarc.opt.test|TXT", authority=authority_of("_dmarc.opt.test|DS"), rcode=3), "insecure")
    case("DNAME owner's NSEC as proof of no host", "x.old.corp.test", "A",
         denied("x.old.corp.test", soa + pick("old.corp.test|A", "NSEC") + authority_of("corp.test|AAAA")
                + pick("random.corp.test|DS", "NSEC")))
    case("DNAME owner's NSEC3 as proof of no host", "x.old.corp3.test", "A",
         denied("x.old.corp3.test", [rr for key in RESPONSES if key.endswith("corp3.test|AAAA")
                                     for rr in authority_of(key) if rr.name[1:] == name_of("corp3.test")]))

    # Finding 26: a signed _dmarc zone cannot be made to look unsigned or absent.
    unsigned_policy = [text("_dmarc.sdele.test", "v=DMARC1;p=none")]
    case("DS of a signed _dmarc zone removed", "sdele.test", "DMARC", {
        **changed("_dmarc.sdele.test|DS"), **changed("_dmarc.sdele.test|TXT", unsigned_policy)})
    case("unsigned data in a signed _dmarc zone", "sdele.test", "DMARC", changed("_dmarc.sdele.test|TXT", unsigned_policy))
    case("signed _dmarc zone denied by the parent", "sdele.test", "DMARC",
         changed("_dmarc.sdele.test|TXT", authority=pick("sdele.test|AAAA", "NSEC"), rcode=3))
    return cases


class ForgeryTests(unittest.TestCase):
    def test_rearranged_genuine_records_are_never_secure(self):
        for title, (domain, label, overrides, expected) in forgeries().items():
            with self.subTest(title):
                result, payload = collect(domain, overrides)
                verdict = payload["dnssec"]
                status = verdict["rrsets"][label]["status"] if label in verdict["rrsets"] else verdict["status"]
                self.assertEqual(status, expected, verdict)
                self.assertNotEqual(result["dnssec"]["status"], "secure")
                self.assertEqual(any(error["source"] == "dnssec" for error in result["errors"]), expected == "bogus")

    def test_the_forged_responses_are_genuine_before_the_change(self):
        # Guards the test above: each seed must be a case whose genuine answer has the verdict that BIND gives.
        for domain in sorted({case[0] for case in forgeries().values()}):
            with self.subTest(domain):
                self.assertEqual(collect(domain)[1]["dnssec"]["status"], FIXTURE["bind_verdicts"][domain])


class GenuineAliasTests(unittest.TestCase):
    """Findings 5 and 26: correct configurations that were called bogus, or were called secure without a check."""

    def test_every_record_set_matches_bind(self):
        policy = {"legacy.test", "iter.test"}  # deliberate differences, see test_dnssec.POLICY
        for domain, verdicts in FIXTURE["bind_rrsets"].items():
            if domain not in policy:
                with self.subTest(domain):
                    _, payload = collect(domain)
                    self.assertEqual({label: item["status"] for label, item in payload["dnssec"]["rrsets"].items()}, verdicts)

    def test_aliases_are_followed_and_explained(self):
        for domain, status, wording in (
                ("www.corp.test", "secure", "CNAME to web.corp.test"),
                ("deep.corp.test", "secure", "CNAME to www.corp.test; CNAME to web.corp.test"),
                ("host.apps.corp.test", "secure", "CNAME to web.corp.test (wildcard expansion)"),
                ("host.apps.corp3.test", "secure", "CNAME to web.corp3.test (wildcard expansion)"),
                ("x.old.corp.test", "secure", "CNAME to x.new.corp.test"),
                ("gone.corp.test", "secure", "CNAME to missing.secure.test; authenticated denial"),
                ("cdn.corp.test", "insecure", "CNAME target edge.vendor.test: NSEC3 opt-out"),
                ("random.corp.test", "insecure", "CNAME target landing.vendor.test: "),
                ("edge.ext.corp.test", "insecure", "CNAME target edge.vendor.test: "),
                ("broken.corp.test", "bogus", "CNAME target tampered.test: signature by key")):
            with self.subTest(domain):
                item = collect(domain)[1]["dnssec"]["rrsets"]["A"]
                self.assertEqual(item["status"], status)
                self.assertIn(wording, item.get("detail", "") + item.get("reason", ""))

    def test_verdict_covers_the_zone_of_the_target(self):
        _, payload = collect("partner.corp.test")
        self.assertEqual(payload["dnssec"]["zone"], "corp.test")
        self.assertEqual([link["zone"] for link in payload["dnssec"]["chain"]], [".", "test", "corp.test", "corp3.test"])

    def test_delegated_dmarc_is_judged_in_its_own_zone(self):
        for domain, status in (("dele.test", "insecure"), ("corp3.test", "insecure"), ("opt.test", "insecure"),
                               ("sdele.test", "secure")):
            with self.subTest(domain):
                result, payload = collect(domain)
                self.assertEqual(payload["records"]["DMARC"], ["v=DMARC1; p=reject"])
                self.assertEqual(payload["dnssec"]["status"], status)
                self.assertEqual(payload["dnssec"]["rrsets"]["DMARC"]["status"], status)
                self.assertEqual({item["status"] for label, item in payload["dnssec"]["rrsets"].items() if label != "DMARC"},
                                 {"secure"})
                self.assertEqual(result["errors"], [])
        self.assertEqual(collect("dele.test")[1]["dnssec"]["reason"], "DMARC: NSEC proves an unsigned delegation")

    def test_failed_lookup_for_a_target_leaves_the_rest_judged(self):
        overrides = {"corp3.test|DS": b""}  # too short to parse: the query fails
        asked = []
        original = replies(overrides)

        def query(resolver, name, rtype, *args, **kwargs):
            asked.append((name, rtype))
            return original(resolver, name, rtype, *args, **kwargs)
        with mock.patch.object(intel, "dns_query", query), mock.patch.object(dnssec.time, "time", return_value=NOW):
            result = intel.collect("partner.corp.test", {"resolver": "127.0.0.1", "sources": ["dns", "dnssec"],
                                                         "trust_anchors": ANCHORS})
        verdict = result["observations"][0]["payload"]["dnssec"]
        self.assertEqual(verdict["status"], "indeterminate")
        self.assertEqual(verdict["rrsets"]["A"]["status"], "indeterminate")
        self.assertIn(verdict["rrsets"]["DMARC"]["status"], ("insecure", "secure"))
        self.assertEqual(asked.count(("corp3.test", "DS")), 1)

    def test_alias_and_query_limits(self):
        with mock.patch.object(dnssec, "MAX_ALIASES", 1):
            verdict = collect("deep.corp.test")[1]["dnssec"]
        self.assertEqual(verdict["rrsets"]["A"]["status"], "indeterminate")
        self.assertIn("CNAMEs in a row", verdict["rrsets"]["A"]["reason"])
        with mock.patch.object(dnssec, "MAX_CHAIN_QUERIES", 6):  # enough for the seed's own zone
            verdict = collect("partner.corp.test")[1]["dnssec"]
        self.assertEqual((verdict["status"], verdict["rrsets"]["A"]["status"]), ("indeterminate", "indeterminate"))


class CollectedDataTests(unittest.TestCase):
    """Finding 4: only data that the verdict covers is stored for the seed."""

    def test_unasked_records_are_ignored(self):
        extra = {
            "A": [address("evil.example")], "AAAA": [address("evil.example", "2001:4860:4860::8844")],
            "NS": [dnssec.RR(name_of("evil.example"), CODES["NS"], 300, dnssec.name_wire(name_of("ns.evil.example")))],
            "TXT": [text("evil.example", "v=spf1 include:evil.example -all")],
            "MX": [dnssec.RR(name_of("evil.example"), CODES["MX"], 300,
                             b"\x00\x05" + dnssec.name_wire(name_of("mx.evil.example")))],
        }
        overrides = changed("_dmarc.corp.test|TXT",
                            [text("evil.example", "v=DMARC1; p=none")] + answer_of("_dmarc.corp.test|TXT"))
        for rtype, records in extra.items():
            key = f"corp.test|{rtype}"
            overrides |= changed(key, records + answer_of(key) + [alias("evil.example", "worse.example")], authority_of(key))
        genuine, forged = collect("corp.test"), collect("corp.test", overrides)
        self.assertEqual(forged[1], genuine[1])
        self.assertEqual(forged[0]["edges"], genuine[0]["edges"])
        self.assertEqual(forged[1]["dnssec"]["status"], "secure")

    def test_same_filter_applies_without_validation(self):
        overrides = changed("corp.test|A", answer_of("corp.test|A") + [
            address("evil.example"), alias("corp.test", "evil.example")])
        result, payload = collect("corp.test", overrides, sources=("dns",))
        self.assertEqual(payload["records"]["A"], ["192.0.2.10"])
        self.assertNotIn("CNAME", payload["records"])
        self.assertEqual(targets(result, "alias_of") + targets(result, "resolves_to"), [])

    def test_repeated_records_are_one_record(self):
        overrides = changed("corp.test|A", answer_of("corp.test|A") * 2)
        self.assertEqual(collect("corp.test", overrides)[1], collect("corp.test")[1])

    def test_label_with_a_dot_is_not_the_seed(self):
        lookalike = dnssec.RR((b"corp.test",), CODES["A"], 300, bytes([8, 8, 4, 4]))
        overrides = changed("corp.test|A", answer_of("corp.test|A") + [lookalike])
        self.assertEqual(collect("corp.test", overrides)[1]["records"]["A"], ["192.0.2.10"])
        self.assertEqual(dnssec.name_to_text((b"corp.test",)), "corp\\046test")

    def test_genuine_aliases_and_target_data_are_kept(self):
        _, payload = collect("deep.corp.test")
        self.assertEqual(payload["records"]["A"], ["192.0.2.11"])
        self.assertEqual(payload["records"]["CNAME"], [{"owner": "deep.corp.test", "target": "www.corp.test"},
                                                       {"owner": "www.corp.test", "target": "web.corp.test"}])

    def test_changed_target_is_stored_only_with_an_error(self):
        overrides = changed("www.corp.test|A", pick("www.corp.test|A", "CNAME") + [address("web.corp.test")])
        result, payload = collect("www.corp.test", overrides)
        self.assertEqual(payload["records"]["A"], ["8.8.4.4"])  # kept for analysis, as for every bogus answer
        self.assertEqual(result["dnssec"]["status"], "bogus")
        self.assertIn("CNAME target web.corp.test", next(e["error"] for e in result["errors"] if e["source"] == "dnssec"))


class IncompleteAnswerTests(unittest.TestCase):
    """A verdict of "secure" never stands beside records that were not read completely."""

    LABELS = (*TYPES, "DMARC")

    def attack(self, domain, change, labels=LABELS, **options):
        """Collect with change(records of the genuine answer) as the answer for each label."""
        overrides = {}
        for label in labels:
            key = f"_dmarc.{domain}|TXT" if label == "DMARC" else f"{domain}|{label}"
            rcode = dnssec.parse_message(RESPONSES[key])["rcode"]
            overrides |= changed(key, change(answer_of(key), label), authority_of(key), rcode)
        return collect(domain, overrides, **options)

    @staticmethod
    def foreign(count, label="TXT"):
        """Unsigned records that nobody asked for: as short as possible, or of the type that was asked for."""
        return [{"A": address("x"), "AAAA": address("x", "2001:4860:4860::8844")}.get(label, text("x", "-"))] * count

    def test_unsigned_records_in_front_hide_nothing(self):
        for domain in ("corp.test", "www.corp.test", "deep.corp.test", "sdele.test"):
            genuine = collect(domain)
            self.assertEqual(genuine[1]["dnssec"]["status"], "secure")
            for title, change in (("in front", lambda records, label: self.foreign(100, label) + records),
                                  ("between", lambda records, label: records[:1] + self.foreign(100, label) + records[1:])):
                with self.subTest(domain, position=title):
                    result, payload = self.attack(domain, change)
                    self.assertEqual(payload, genuine[1])
                    self.assertEqual((result["edges"], result["errors"]), (genuine[0]["edges"], genuine[0]["errors"]))

    def test_names_that_end_outside_their_record_hide_nothing(self):
        """With RDLENGTH 0 the name is read from the next record, so every name server has the same empty RDATA."""
        owner, question = dnssec.name_wire(name_of("corp.test")), message("corp.test|NS")
        servers = [dnssec.RR(name_of("corp.test"), CODES["NS"], 300, dnssec.name_wire(name_of(f"ns{index}.corp.test"))) for index in (1, 2)]
        sign = signature("corp.test", "NS", "corp.test", key_of("corp.test"))
        genuine = message("corp.test|NS", [*servers, sign])
        moved = question[:6] + struct.pack(">HHH", 5, 0, 0) + question[12:] + b"".join(
            owner + struct.pack(">HHIH", rr.rtype, 1, rr.ttl, 0) + rr.rdata + struct.pack(">HHIH", 99, 1, 0, 0) for rr in servers
        ) + message("corp.test|NS", [sign])[len(question):]
        with accept_good():
            result, payload = collect("corp.test", {"corp.test|NS": genuine})
            self.assertEqual((payload["records"]["NS"], payload["dnssec"]["rrsets"]["NS"]["status"]),
                             (["ns1.corp.test", "ns2.corp.test"], "secure"))
            result, payload = collect("corp.test", {"corp.test|NS": moved})
        self.assertNotIn("NS", payload["records"])
        self.assertEqual(payload["unanswered"], ["NS"])
        self.assertIn("RDATA does not end where its name ends.", [error["error"] for error in result["errors"]])
        self.assertNotIn("NS", payload["dnssec"]["rrsets"])
        self.assertNotIn("nameserver", [relation for item in result["coverage"] for relation in item.get("relations") or ()])

    def test_both_parsers_refuse_names_that_do_not_fit_their_record(self):
        name, preference = dnssec.name_wire(name_of("a.test")), b"\0\x0a"
        numbers = struct.pack(">IIIII", 1, 2, 3, 4, 5)
        for label, data in (("NS", name), ("CNAME", name), ("MX", preference + name), ("SOA", name + name + numbers)):
            question = message(f"corp.test|{label}")
            for size in (len(data), len(data) - 1, len(data) + 1, 3):
                raw = (question[:6] + struct.pack(">HHH", 1, 0, 0) + question[12:] + dnssec.name_wire(name_of("corp.test"))
                       + struct.pack(">HHIH", CODES[label], 1, 300, size) + data + bytes(20))
                with self.subTest(label, size=size, right=len(data)):
                    if size == len(data):
                        self.assertEqual(len(intel._parse_response(raw, 1, "corp.test", CODES[label])["answers"]), 1)
                        self.assertEqual(dnssec.parse_message(raw)["answer"][0].rdata, data)
                        continue
                    with self.assertRaises(intel.SourceError):
                        intel._parse_response(raw, 1, "corp.test", CODES[label])
                    with self.assertRaises(ValueError):
                        dnssec.parse_message(raw)

    def test_answer_with_an_error_code_is_never_secure(self):
        key = "_dmarc.corp.test|TXT"
        result, payload = collect("corp.test", changed(key, answer_of(key), authority_of(key), 2))
        self.assertEqual((payload["unanswered"], "DMARC" in payload["records"]), (["DMARC"], False))
        self.assertEqual((payload["dnssec"]["status"], payload["dnssec"]["rrsets"]["DMARC"]["status"]), ("indeterminate",) * 2)

    def test_repeated_genuine_records_hide_nothing(self):
        for domain in ("corp.test", "www.corp.test", "deep.corp.test"):
            with self.subTest(domain):
                payload = self.attack(domain, lambda records, label: records[:1] * 100 + records)[1]
                self.assertEqual(payload, collect(domain)[1])

    def test_repeated_genuine_record_does_not_hide_the_rest_of_its_set(self):
        policy = [text("corp.test", value) for value in ("v=spf1 -all", "token")]
        sign = signature("corp.test", "TXT", "corp.test", key_of("corp.test"))
        with accept_good():
            payload = collect("corp.test", changed("corp.test|TXT", policy[:1] * 100 + policy[1:] + [sign]))[1]
        self.assertEqual((payload["records"]["TXT"], payload["dnssec"]["rrsets"]["TXT"]["status"]),
                         (["token", "v=spf1 -all"], "secure"))

    def test_answer_beyond_the_limit_is_never_secure(self):
        for domain in ("corp.test", "www.corp.test"):
            for title, change in (("behind", lambda records, label: records + self.foreign(501)),
                                  ("in front", lambda records, label: self.foreign(501) + records)):
                for label in self.LABELS:
                    with self.subTest(domain, position=title, label=label):
                        result, payload = self.attack(domain, change, labels=[label])
                        verdict = payload["dnssec"]
                        self.assertEqual((verdict["status"], verdict["rrsets"][label]["status"]), ("indeterminate",) * 2)
                        self.assertEqual(result["dnssec"]["status"], verdict["status"])
                        self.assertEqual(payload["truncated"], [label])

    def test_more_records_than_are_read_are_never_secure(self):
        cases = {"alias and address": ("www.corp.test", {}, "A"),
                 "large set": ("corp.test", changed("corp.test|TXT", [text("corp.test", f"token-{index}") for index in range(3)]
                                                    + [signature("corp.test", "TXT", "corp.test", key_of("corp.test"))]), "TXT"),
                 "large DMARC set": ("corp.test", changed("_dmarc.corp.test|TXT", [
                     text("_dmarc.corp.test", f"token-{index}") for index in range(3)]
                     + [signature("_dmarc.corp.test", "TXT", "corp.test", key_of("corp.test"))]), "DMARC")}
        for title, (domain, overrides, label) in cases.items():
            with self.subTest(title), accept_good():
                complete = collect(domain, overrides)[1]
                self.assertEqual((complete["dnssec"]["status"], "truncated" in complete), ("secure", False))
                with mock.patch.object(intel, "MAX_DNS_ANSWERS", 1):
                    result, payload = collect(domain, overrides)
                verdict = payload["dnssec"]
                self.assertEqual(payload["truncated"], [label])
                self.assertEqual(verdict["rrsets"][label],
                                 {"status": "indeterminate", "reason": "the answer was not read completely"})
                self.assertEqual({key: item for key, item in verdict["rrsets"].items() if key != label},
                                 {key: item for key, item in complete["dnssec"]["rrsets"].items() if key != label})
                self.assertEqual((verdict["status"], verdict["reason"]),
                                 ("indeterminate", f"{label}: the answer was not read completely"))
                self.assertEqual(result["dnssec"], {"domain": domain, "status": "indeterminate"})
                self.assertEqual(result["errors"], [])

    def test_unreadable_record_of_a_signed_set_is_not_ignored(self):
        broken = dnssec.RR(name_of("corp.test"), CODES["A"], 300, b"\x01\x02\x03")
        sign = signature("corp.test", "A", "corp.test", key_of("corp.test"))
        with accept_good():
            payload = collect("corp.test", changed("corp.test|A", [address("corp.test"), broken, sign]))[1]
        self.assertEqual((payload["records"]["A"], payload["truncated"]), (["8.8.4.4"], ["A"]))
        self.assertEqual(payload["dnssec"]["rrsets"]["A"]["status"], "indeterminate")

    def test_incomplete_answers_keep_every_other_verdict(self):
        for domain, label, status in (("tampered.test", "A", "bogus"), ("dele.test", "DMARC", "insecure"),
                                      ("cdn.corp.test", "A", "insecure"), ("secure.test", "A", "indeterminate")):
            with self.subTest(domain):
                responses = {rtype: RESPONSES[f"{domain}|{rtype}"] for rtype in TYPES}
                responses["DMARC"] = RESPONSES[f"_dmarc.{domain}|TXT"]
                query = lambda name, code: RESPONSES[f"{dnssec.name_to_text(name).rstrip('.')}|{intel.TYPE_NAMES[code]}"]
                verdict = dnssec.validate_domain(domain, responses, query, intel.TYPE_CODES, ANCHORS, NOW, incomplete=[label])
                self.assertEqual((verdict["status"], verdict["rrsets"][label]["status"]), (status, status))

    def test_foreign_records_are_harmless_without_validation(self):
        genuine = collect("corp.test", sources=("dns",))[1]
        self.assertEqual(self.attack("corp.test", lambda records, label: self.foreign(100, label) + records,
                                     sources=("dns",))[1], genuine)


class WorkLimitTests(unittest.TestCase):
    """The owner of an investigated zone chooses its keys and signatures, but not how much work they cause.

    The tests count key tags, hashes and signature checks, not seconds.
    """

    ZONE, HOPS, JUNK_KEYS = "evil.test", 3, 10

    def setUp(self):
        self.key = dnssec.parse_dnskey(struct.pack(">HBB", 257, 3, 13) + b"zone key")
        junk = [struct.pack(">HBB", 256, 3, 13) + bytes([index]) * 40 for index in range(self.JUNK_KEYS)]
        self.taken = {dnssec.key_tag(rdata) for rdata in junk} | {self.key.tag}
        digest = struct.pack(">HBB", self.key.tag, 13, 2) + dnssec.ds_digest(name_of(self.ZONE), self.key.rdata, 2)
        zone = name_of(self.ZONE)
        self.responses = {
            **changed(f"{self.ZONE}|DS", [dnssec.RR(zone, CODES["DS"], 300, digest),
                                          signature(self.ZONE, "DS", "test", key_of("test"))]),
            **changed(f"{self.ZONE}|DNSKEY", [dnssec.RR(zone, CODES["DNSKEY"], 300, rdata) for rdata in junk + [self.key.rdata]]
                      + [self.sign(self.ZONE, "DNSKEY")])}
        patcher = accept_good()
        patcher.start()
        self.addCleanup(patcher.stop)

    def sign(self, owner, rtype, **options):
        return signature(owner, rtype, self.ZONE, self.key, **options)

    def junk(self, owner, rtype, count, **options):
        """Signatures whose key tags fit none of the keys."""
        tags = [tag for tag in range(1, count + 100) if tag not in self.taken][:count]
        return [self.sign(owner, rtype, tag=tag, signed=b"junk", **options) for tag in tags]

    def not_delegated(self, *names):
        """The zone's own names: each DS query gets a signed NSEC without NS and DS."""
        for name in names:
            self.responses |= changed(f"{name}|DS", authority=[nsec(name, f"a.{name}"), self.sign(name, "NSEC")])

    def alias_chain(self, junk):
        """A name that three wildcard CNAMEs lead to an address, with junk signatures on each of the denial records."""
        names = [f"x.w{index}.{self.ZONE}" for index in range(self.HOPS)] + [f"end.{self.ZONE}"]
        answer, authority = [], []
        for index, (owner, target) in enumerate(zip(names, names[1:])):
            wildcard = f"*.w{index}.{self.ZONE}"
            answer += [alias(owner, target), self.sign(owner, "CNAME", labels=3)]
            authority += [nsec(wildcard, f"zz.w{index}.{self.ZONE}", "CNAME"), *self.junk(wildcard, "NSEC", junk),
                          self.sign(wildcard, "NSEC")]
        self.not_delegated(*names, *(name.partition(".")[2] for name in names[:-1]))
        return names[0], changed(f"{names[0]}|A", answer + [address(names[-1]), self.sign(names[-1], "A")], authority)

    def verdict(self, domain, overrides, label="A"):
        return collect(domain, {**self.responses, **overrides})[1]["dnssec"]["rrsets"][label]

    def test_each_key_tag_is_computed_once(self):
        domain, answer = self.alias_chain(junk=20)
        with mock.patch.object(dnssec, "key_tag", wraps=dnssec.key_tag) as computed:
            self.assertEqual(self.verdict(domain, answer)["status"], "secure")
        keys = [call.args[0] for call in computed.call_args_list]
        self.assertGreater(len(keys), self.JUNK_KEYS)
        self.assertEqual(len(keys), len(set(keys)))

    def test_denial_records_of_a_response_are_verified_once(self):
        domain, answer = self.alias_chain(junk=0)
        checked = []
        genuine = dnssec.VERIFIERS[13]
        with mock.patch.dict(dnssec.VERIFIERS, {13: lambda *args: checked.append(args[2]) or genuine(*args)}):
            self.assertEqual(self.verdict(domain, answer)["status"], "secure")
        self.assertGreater(len(checked), 2 * self.HOPS)
        self.assertEqual(len(checked), len(set(checked)))

    def test_every_examined_signature_is_a_checkpoint(self):
        name, junk = f"www.{self.ZONE}", 30
        self.not_delegated(name)
        self.responses |= changed(f"{name}|A", [address(name), *self.junk(name, "A", junk), self.sign(name, "A")])
        query = lambda asked, code: {**RESPONSES, **self.responses}[f"{dnssec.name_to_text(asked).rstrip('.')}|{intel.TYPE_NAMES[code]}"]

        def validate(checkpoint):
            return dnssec.validate_domain(name, {"A": self.responses[f"{name}|A"]}, query, intel.TYPE_CODES, ANCHORS, NOW, checkpoint)
        steps = []
        self.assertEqual(validate(lambda: steps.append(1))["status"], "secure")
        self.assertGreater(len(steps), junk)

        def cancel():
            steps.append(1)
            if len(steps) == limit:
                raise RuntimeError("Operation cancelled")
        limit = len(steps) - 10  # among the signatures that fit no key
        steps.clear()
        with self.assertRaisesRegex(RuntimeError, "Operation cancelled"):
            validate(cancel)
        self.assertEqual(len(steps), limit)

    def test_signatures_per_record_set_are_limited(self):
        """With one signature too many a set is indeterminate, wherever it is used, although the first signature is valid."""
        name, limit = f"www.{self.ZONE}", 32
        self.not_delegated(name, f"end.{self.ZONE}")

        def signed(owner, rtype, count):
            return [self.sign(owner, rtype), *self.junk(owner, rtype, count - 1)]
        cut = nsec(name, f"zz.{self.ZONE}", "NS")
        cases = {
            "answer": lambda count: changed(f"{name}|A", [address(name), *signed(name, "A", count)]),
            "alias": lambda count: changed(f"{name}|A", [
                alias(name, f"end.{self.ZONE}"), *signed(name, "CNAME", count), address(f"end.{self.ZONE}"),
                self.sign(f"end.{self.ZONE}", "A")]),
            "denial": lambda count: changed(f"{name}|A", authority=[nsec(name, f"zz.{self.ZONE}"), *signed(name, "NSEC", count)]),
            "unsigned delegation": lambda count: {**changed(f"{name}|DS", authority=[cut, *signed(name, "NSEC", count)]),
                                                  **changed(f"{name}|A", [address(name)])},
        }
        for title, build in cases.items():
            for count in (limit, limit + 1):
                with self.subTest(title, signatures=count):
                    verdict = collect(name, {**self.responses, **build(count)})[1]["dnssec"]
                    expected = "indeterminate" if count > limit else "insecure" if title == "unsigned delegation" else "secure"
                    self.assertEqual(verdict["status"], expected, verdict)
                    self.assertEqual("signatures for one RRset" in verdict.get("reason", ""), count > limit)

    def test_rollover_with_several_signers_is_secure(self):
        """Three signers that each roll a key and the algorithm: twelve signatures, and the last one is the valid one."""
        name, ed448 = f"www.{self.ZONE}", dnssec.DNSKEY(256, 3, 16, b"", b"")
        self.not_delegated(name)
        signatures = [signature(name, "A", self.ZONE, ed448, tag=tag) for tag in range(6)] + self.junk(name, "A", 5)
        self.assertEqual(self.verdict(name, changed(f"{name}|A", [address(name), *signatures, self.sign(name, "A")])),
                         {"status": "secure"})

    def test_repeated_signature_counts_once(self):
        name = f"www.{self.ZONE}"
        self.not_delegated(name)
        records = [address(name)] + [self.sign(name, "A")] * 100
        self.assertEqual(self.verdict(name, changed(f"{name}|A", records)), {"status": "secure"})

    def test_nsec3_name_is_hashed_once(self):
        name = name_of(".".join(["a"] * 40) + ".z.test")
        hashed = lambda value: dnssec.nsec3_hash(value, b"", 0)
        record = lambda owner, following: {"owner_hash": owner, "next_hash": following, "algorithm": 1, "opt_out": False,
                                           "iterations": 0, "salt": b"", "types": {46}}
        fillers = [record(bytes([0, index]) + bytes(18), bytes([0, index]) + bytes(17) + b"\x01") for index in range(100)]
        proof = [record(hashed(name_of("z.test")), hashed(name_of("z.test"))[:-1] + b"\xff"), record(b"", b"\xff" * 21)]
        with mock.patch.object(dnssec, "_nsec_records", return_value=([], fillers + proof, [])), \
                mock.patch.object(dnssec, "nsec3_hash", wraps=dnssec.nsec3_hash) as computed:
            self.assertEqual(dnssec.denial(name, CODES["A"], name_of("z.test"), [], [], NOW, dnssec.Budget())["kind"], "nxdomain")
        names = [call.args[0] for call in computed.call_args_list]
        self.assertEqual(len(names), len(set(names)))

    def test_reasons_stay_short(self):
        name = f"www.{self.ZONE}"
        self.not_delegated(name)
        long_name = ".".join(["\x01" * 60] * 4)
        junk = [signature(name, "A", f"{chr(97 + index)}.{long_name}"[:240], self.key, signed=b"junk") for index in range(20)]
        aliases = [f"{chr(97 + index) * 60}.{self.ZONE}" for index in range(12)]
        self.not_delegated(*aliases)
        chain = [rr for owner, target in zip([name, *aliases], aliases)
                 for rr in (alias(owner, target), self.sign(owner, "CNAME"))]
        for title, answer, key, status in (
                ("reason", [address(name), *junk], "reason", "bogus"),
                ("detail", chain + [address(aliases[-1]), self.sign(aliases[-1], "A")], "detail", "secure")):
            with self.subTest(title):
                item = self.verdict(name, changed(f"{name}|A", answer))
                self.assertEqual(item["status"], status)
                self.assertLess(len(item[key]), 600)
                self.assertTrue(item[key].endswith(" [truncated]"))


class DroppedCheckTests(unittest.TestCase):
    """Finding 50: checks that no test exercised."""

    def verdict(self, domain, overrides, label):
        return collect(domain, overrides)[1]["dnssec"]["rrsets"][label]

    def test_denial_needs_signed_nsec_and_nsec3(self):
        for domain, rtype in (("secure.test", "NSEC"), ("ent.p384.test", "NSEC3")):
            with self.subTest(rtype):
                key = f"{domain}|AAAA"
                unsigned = [rr for rr in authority_of(key) if rr.rtype == CODES[rtype]]
                self.assertTrue(unsigned)
                item = self.verdict(domain, changed(key, authority=unsigned), "AAAA")
                self.assertEqual(item["status"], "bogus")
                self.assertIn("no RRSIG covers this RRset", item["reason"])

    def test_wildcard_answer_needs_its_proof(self):
        for domain in ("host.wild.secure.test", "a.wild.p384.test"):
            with self.subTest(domain):
                item = self.verdict(domain, changed(f"{domain}|A", answer_of(f"{domain}|A")), "A")
                self.assertEqual(item["status"], "bogus")
                self.assertIn("without proof that the name does not exist", item["reason"])

    def test_nxdomain_needs_the_wildcard_denied(self):
        key = "nonexistent.secure.test|A"
        nsec = dnssec._rrsets(authority_of(key))
        covering = next(owner for owner, rtype in nsec if rtype == CODES["NSEC"] and owner != name_of("secure.test"))
        only_covering = changed(key, authority=pick(key, "NSEC", dnssec.name_to_text(covering)), rcode=3)
        item = self.verdict("nonexistent.secure.test", only_covering, "A")
        self.assertEqual(item["status"], "bogus")
        self.assertIn("wildcard not denied", item["reason"])

    def test_nsec3_delegation_is_not_a_closest_encloser(self):
        # child.p384.test is delegated; a name below it must not be denied with the parent's records.
        pool = [rr for key in RESPONSES if key.endswith("p384.test|AAAA") or key == "child.p384.test|DS"
                for rr in authority_of(key) if rr.name[1:] == name_of("p384.test")]
        keys = [dnssec.parse_dnskey(rr.rdata) for rr in answer_of("p384.test|DNSKEY") if rr.rtype == dnssec.T_DNSKEY]
        proof = dnssec.denial(name_of("host.child.p384.test"), CODES["A"], name_of("p384.test"),
                              list(dict.fromkeys(pool)), keys, NOW, dnssec.Budget())
        self.assertEqual(proof["kind"], "none")
        self.assertIn("delegation point", proof["detail"])

    def test_revoked_and_non_zone_keys_are_unusable(self):
        rdata = next(rr.rdata for rr in answer_of("secure.test|DNSKEY") if rr.rtype == dnssec.T_DNSKEY)
        flags = struct.unpack(">H", rdata[:2])[0]
        self.assertTrue(dnssec.parse_dnskey(rdata).usable)
        for changed in (struct.pack(">H", flags | 0x0080) + rdata[2:], struct.pack(">H", flags & ~0x0100) + rdata[2:],
                        rdata[:2] + b"\x02" + rdata[3:]):
            self.assertFalse(dnssec.parse_dnskey(changed).usable)

    def test_sha1_ds_is_ignored_beside_a_stronger_one(self):
        zone = name_of("secure.test")
        key = next(rr.rdata for rr in answer_of("secure.test|DNSKEY") if rr.rtype == dnssec.T_DNSKEY
                   and dnssec.parse_dnskey(rr.rdata).flags & 1)
        parsed = dnssec.parse_dnskey(key)
        sha1 = (parsed.tag, parsed.algorithm, 1, dnssec.ds_digest(zone, key, 1))
        sha256 = (parsed.tag, parsed.algorithm, 2, dnssec.ds_digest(zone, key, 2))
        validator = dnssec.Validator(lambda name, code: RESPONSES["secure.test|DNSKEY"], ANCHORS, NOW)
        self.assertTrue(validator._trusted_keys(zone, [sha1])[0])
        self.assertTrue(validator._trusted_keys(zone, [sha1, sha256])[0])
        keys, reason, _ = validator._trusted_keys(zone, [sha1, sha256[:3] + (bytes(32),)])
        self.assertIsNone(keys)
        self.assertIn("no DNSKEY matches", reason)

    def test_ds_is_never_expanded_from_a_wildcard(self):
        validator = dnssec.Validator(lambda name, code: RESPONSES["secure.test|DS"], ANCHORS, NOW)
        rrsig = mock.Mock(labels=1)
        with mock.patch.object(dnssec, "verify_rrset", return_value=(True, "valid signature", rrsig)):
            link = validator._descend(name_of("secure.test"), name_of("test"), [])
        self.assertEqual(link["status"], "bogus")
        self.assertIn("a wildcard cannot delegate", link["reason"])


class DenialRuleTests(unittest.TestCase):
    """Which verified NSEC and NSEC3 records count as proof; signatures are covered by the cases above."""

    zone = name_of("z.test")
    SIGNED = {46, 47}
    HASHED = {46}
    CUT, SIGNED_CUT, SOA = {dnssec.T_NS}, {dnssec.T_NS, dnssec.T_DS}, {dnssec.T_NS, dnssec.T_SOA}

    def judge(self, function, *arguments, nsec=(), nsec3=()):
        nsec = [(name_of(owner), name_of(following), self.SIGNED | types) for owner, following, types in nsec]
        with mock.patch.object(dnssec, "_nsec_records", return_value=(nsec, list(nsec3), [])):
            return function(*arguments, self.zone, [], [], NOW, dnssec.Budget())

    def denial(self, name, rtype, **records):
        return self.judge(dnssec.denial, name_of(name), CODES[rtype], **records)["kind"]

    def hashed(self, name, types=frozenset(), *, covers=False, opt_out=False, salt=b"", iterations=0):
        """An NSEC3 that matches the name, or one whose span holds only the name's hash."""
        value = int.from_bytes(dnssec.nsec3_hash(name_of(name), salt, iterations), "big")
        owner, following = (value - 1, value + 1) if covers else (value, value + 1)
        return {"owner_hash": owner.to_bytes(20, "big"), "next_hash": following.to_bytes(20, "big"), "algorithm": 1,
                "opt_out": opt_out, "iterations": iterations, "salt": salt, "types": self.HASHED | set(types)}

    def test_parent_side_of_a_zone_cut_speaks_for_ds_only(self):
        for types, expected in ((self.CUT, "delegation_insecure"), (self.SIGNED_CUT, "none"), (self.SOA, "nodata")):
            with self.subTest(types=types):
                self.assertEqual(self.denial("a.z.test", "TXT", nsec=[("a.z.test", "b.z.test", types)]), expected)
                self.assertEqual(self.denial("a.z.test", "TXT", nsec3=[self.hashed("a.z.test", types)]), expected)
        self.assertEqual(self.denial("a.z.test", "DS", nsec=[("a.z.test", "b.z.test", self.CUT)]), "delegation_insecure")

    def test_wildcard_delegation_denies_nothing(self):
        for types, expected in ((self.CUT, "none"), (set(), "nodata")):
            with self.subTest(types=types):
                self.assertEqual(self.denial("a.z.test", "TXT", nsec=[("*.z.test", "b.z.test", types)]), expected)
                self.assertEqual(self.denial("a.z.test", "TXT", nsec3=[
                    self.hashed("z.test", self.SOA), self.hashed("a.z.test", covers=True),
                    self.hashed("*.z.test", types)]), expected)

    def test_names_below_a_delegation_or_dname_are_not_denied(self):
        for types, expected in ((self.CUT, "none"), ({dnssec.T_DNAME}, "none"), (set(), "nxdomain")):
            with self.subTest(types=types):
                self.assertEqual(self.denial("x.a.z.test", "A", nsec=[("a.z.test", "b.z.test", types)]), expected)
                self.assertEqual(self.denial("x.a.z.test", "A", nsec3=[
                    self.hashed("a.z.test", types), self.hashed("x.a.z.test", covers=True),
                    self.hashed("*.a.z.test", covers=True)]), expected)

    def test_opt_out_span_proves_no_absence_for_any_type(self):
        for rtype in ("DS", "TXT"):
            for opt_out, expected in ((True, "opt_out"), (False, "nxdomain")):
                with self.subTest(rtype=rtype, opt_out=opt_out):
                    self.assertEqual(self.denial("a.z.test", rtype, nsec3=[
                        self.hashed("z.test", self.SOA), self.hashed("a.z.test", covers=True, opt_out=opt_out),
                        self.hashed("*.z.test", covers=True)]), expected)

    def test_wildcard_proof(self):
        def proof(name, labels, **records):
            return self.judge(dnssec.wildcard_proof, name_of(name), mock.Mock(labels=labels), **records)[0]
        self.assertEqual(proof("b.z.test", 2, nsec=[("a.z.test", "c.z.test", set())]), "proven")
        self.assertEqual(proof("x.a.z.test", 2, nsec=[("a.z.test", "c.z.test", set())]), "none")  # a.z.test exists
        self.assertEqual(proof("b.z.test", 2, nsec=[("a.z.test", "x.b.z.test", set())]), "none")  # b.z.test exists
        self.assertEqual(proof("x.a.z.test", 3, nsec=[("a.z.test", "c.z.test", self.CUT)]), "none")
        self.assertEqual(proof("b.z.test", 2, nsec3=[self.hashed("b.z.test", covers=True)]), "proven")
        self.assertEqual(proof("b.z.test", 2, nsec3=[self.hashed("b.z.test", covers=True, opt_out=True)]), "opt_out")
        self.assertEqual(proof("b.z.test", 2, nsec3=[self.hashed("b.z.test", covers=True, iterations=101)]), "insecure_nsec3")
        self.assertEqual(proof("b.z.test", 2, nsec3=[self.hashed("b.z.test", covers=True), self.hashed("c.z.test", salt=b"x")]),
                         "none")  # records of two NSEC3 chains do not combine


class RsaExponentTests(unittest.TestCase):
    """Finding 27: a huge public exponent makes one uninterruptible check take seconds."""

    @staticmethod
    def key(exponent: int) -> bytes:
        raw = exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")
        length = bytes([len(raw)]) if len(raw) < 256 else b"\x00" + struct.pack(">H", len(raw))
        return length + raw + (2**4095 + 1).to_bytes(512, "big")

    def test_exponent_size_is_limited(self):
        with mock.patch("builtins.pow", side_effect=pow) as power:
            for exponent in (2**64 + 1, 2**4095 + 1, 2**(8 * 4000 - 1) + 1):
                self.assertFalse(dnssec.rsa_verify(self.key(exponent), b"\x01" * 512, b"data", 8))
            power.assert_not_called()
            for exponent in (3, 65537, 2**32 + 1, 2**64 - 1):  # still checked, and this signature is wrong
                self.assertFalse(dnssec.rsa_verify(self.key(exponent), b"\x01" * 512, b"data", 8))
            self.assertEqual(power.call_count, 4)

    def test_cancel_is_noticed_between_signature_checks(self):
        cancel, checks = threading.Event(), []
        original = dnssec.VERIFIERS[15]

        def verify(*args):
            checks.append(1)
            cancel.set()
            return original(*args)
        with mock.patch.object(intel, "dns_query", replies({})), mock.patch.object(dnssec.time, "time", return_value=NOW), \
                mock.patch.dict(dnssec.VERIFIERS, {15: verify}), self.assertRaisesRegex(RuntimeError, "Operation cancelled"):
            intel.collect("secure.test", {"resolver": "127.0.0.1", "sources": ["dns", "dnssec"],
                                          "trust_anchors": ANCHORS}, cancel)
        self.assertEqual(len(checks), 1)


if __name__ == "__main__":
    unittest.main()
