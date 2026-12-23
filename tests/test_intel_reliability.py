"""Regression tests for infrastructure intel: failed, capped, malformed and slow sources, false changes and scheduling.

Everything runs against loopback servers, in-process HTTP answers and temporary databases.
"""

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import errno
import json
from pathlib import Path
import random
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from networkluki_cyberlab import dnssec, intel, network
from networkluki_cyberlab.storage import Store
from tests import test_dnssec, test_intel
from tests.test_intel import CRTSH, RDAP_DOMAIN, RDAP_IP, ZONE, FakeDNS, encode, opener_for, record, standard_routes, txt

IP, IPV6 = "93.184.216.34", "2606:4700:4700::1111"
PTR = "34.216.184.93.in-addr.arpa"
ORIGIN = "34.216.184.93.origin.asn.cymru.com"
SEED_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA")
SERVFAIL, REFUSED = 2, 5


class FaultyDNS(FakeDNS):
    """FakeDNS that loses datagrams, answers with an error code, or sends prepared bytes for chosen queries.

    faults: {(name, type): "drop" | number of datagrams to lose | {"rcode": n} | function(query, question_end, tcp)}
    """

    def __init__(self, zone, faults=None):
        self.faults = dict(faults or {})
        super().__init__(zone)

    def answer(self, query, tcp=False):
        name, offset = intel._read_name(query, 12)
        key = (name, intel.TYPE_NAMES[struct.unpack(">H", query[offset:offset + 2])[0]])
        fault = self.faults.get(key)
        if fault == "drop":
            return b""  # an empty datagram is ignored by the client, exactly like a lost one
        if isinstance(fault, int):
            self.faults[key] = fault - 1 or None
            return b""
        if isinstance(fault, dict):
            return query[:2] + struct.pack(">HHHHH", 0x8180 | fault["rcode"], 1, 0, 0, 0) + query[12:offset + 4]
        if fault is not None:
            return fault(query, offset + 4, tcp)
        return super().answer(query, tcp)


def rcode(value, *keys):
    return {key: {"rcode": value} for key in keys}


def header(query, end, flags, answers, body=b""):
    return query[:2] + struct.pack(">HHHHH", flags, 1, answers, 0, 0) + query[12:end] + body


class ReliabilityTestCase(test_intel.IntelTestCase):
    def setUp(self):
        super().setUp()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Store(Path(temporary.name) / "data")

    def collect(self, seed="example.com", zone=None, sources=("dns", "cymru"), routes=None, faults=None, timeout=0.3):
        """Collect with the given faults; timeout applies to the faulty queries only, so that a slow machine is no fault."""
        intel._bootstrap_cache.clear()
        dns_query = intel.dns_query

        def query(resolver, name, rtype, cancel=None, **options):
            limit = timeout if (name, rtype) in (faults or {}) else intel.DNS_TIMEOUT
            return dns_query(resolver, name, rtype, cancel, limit, **options)

        with closing(FaultyDNS(zone or ZONE, faults)) as server, mock.patch.object(intel, "DNS_PORT", server.port), \
                mock.patch.object(intel, "dns_query", query):
            return intel.collect(seed, {"resolver": "127.0.0.1", "sources": list(sources)},
                                 opener=opener_for(standard_routes() if routes is None else routes))

    def run_once(self, **kwargs):
        collection = self.collect(**kwargs)
        return collection, self.store.ingest_intel("Case", collection)

    def relations(self, active=True):
        graph = self.store.intel_export("Case")
        names = {node["id"]: node["value"] for node in graph["nodes"]}
        return {(names[edge["source"]], edge["relation"], names[edge["target"]])
                for edge in graph["edges"] if bool(edge["ended_at"]) != active}

    def snapshot(self, value, provenance):
        return self.store.intel_entity("Case", self.store.intel_find("Case", value))["snapshots"][provenance]


def payload_of(collection, kind, provenance):
    return next(o["payload"] for o in collection["observations"] if (o["kind"], o["provenance"]) == (kind, provenance))


def edges_of(collection, relation):
    return sorted((edge["source"][1], edge["target"][1]) for edge in collection["edges"] if edge["relation"] == relation)


class PartialDnsTests(ReliabilityTestCase):
    """Findings 1, 55 and 86: a run ends only relations whose record type was answered completely."""

    def test_failed_queries_end_nothing_and_change_nothing(self):
        every_type = [("example.com", rtype) for rtype in SEED_TYPES] + [("_dmarc.example.com", "TXT")]
        cases = {
            "lost MX datagrams": ({("example.com", "MX"): "drop"}, ["example.com MX"]),
            "SERVFAIL for A and MX": (rcode(SERVFAIL, ("example.com", "A"), ("example.com", "MX")),
                                      ["example.com A", "example.com MX"]),
            "REFUSED for the seed": (rcode(REFUSED, *every_type), [f"{name} {rtype}" for name, rtype in every_type]),
            "only DMARC answered": (rcode(SERVFAIL, *every_type[:-1]), [f"example.com {rtype}" for rtype in SEED_TYPES]),
            "SERVFAIL for PTR and Team Cymru": (rcode(SERVFAIL, (PTR, "PTR"), (ORIGIN, "TXT")), [f"PTR {IP}", IP]),
            "NOTIMP for DMARC": (rcode(4, ("_dmarc.example.com", "TXT")), ["_dmarc.example.com TXT"]),
        }
        self.run_once()
        before = self.relations()
        self.assertIn(("example.com", "mail_exchanger", "mx.mailhost.net"), before)
        for title, (faults, subjects) in cases.items():
            with self.subTest(title):
                collection, update = self.run_once(faults=faults)
                self.assertEqual([error["subject"] for error in collection["errors"]], subjects)
                self.assertEqual((update["edges_ended"], update["changes"], update["snapshots_new"]), (0, 0, 0))
                self.assertEqual(self.relations(), before)
                _, update = self.run_once()
                self.assertEqual((update["edges_restored"], update["changes"]), (0, 0))

    def test_answered_types_still_end_and_change(self):
        self.run_once()
        zone = {**ZONE, ("example.com", "NS"): [record("example.com", "NS", encode("ns1.provider.net"))]}
        _, update = self.run_once(zone=zone, faults=rcode(SERVFAIL, ("example.com", "MX")))
        self.assertEqual(self.relations(active=False), {("example.com", "nameserver", "ns2.provider.net")})
        self.assertEqual(update["edges_ended"], 1)
        change = next(c["change"] for c in self.store.intel_changes("Case") if c["change"]["type"] == "observation_changed")
        self.assertEqual((change["removed"], change["added"], change["changed"]), (['records.NS[]="ns2.provider.net"'], [], []))
        self.assertEqual(change["kept"], ["MX"])
        # The new snapshot still holds the MX record that nobody disputed, and NXDOMAIN is an answer that ends relations.
        self.assertEqual(self.snapshot("example.com", "dns")["payload"]["records"]["MX"][0]["exchange"], "mx.mailhost.net")
        _, update = self.run_once(faults=rcode(3, ("example.com", "MX")))
        self.assertIn(("example.com", "mail_exchanger", "mx.mailhost.net"), self.relations(active=False))

    def test_unconfirmed_values_do_not_advance_confirmed_at(self):
        self.run_once()
        first = self.snapshot("example.com", "dns")
        self.run_once(faults=rcode(SERVFAIL, ("example.com", "MX")))
        self.assertEqual(self.snapshot("example.com", "dns"), first)
        self.run_once()
        self.assertGreater(self.snapshot("example.com", "dns")["confirmed_at"], first["confirmed_at"])

    def test_first_run_says_which_types_were_not_answered(self):
        self.run_once(faults=rcode(SERVFAIL, ("example.com", "MX")))
        stored = self.snapshot("example.com", "dns")["payload"]
        self.assertEqual(stored["unanswered"], ["MX"])
        self.assertNotIn("MX", stored["records"])
        _, update = self.run_once(faults=rcode(SERVFAIL, ("example.com", "MX")))  # a type that always fails is no news
        self.assertEqual(update["changes"], 0)

    def test_dnssec_verdict_survives_a_failed_type(self):
        server = test_dnssec.ReplayResolver()
        self.addCleanup(server.close)
        genuine, failing = server.answer, set()

        def answer(query):
            name, offset = dnssec._read_name(query, 12)
            if struct.unpack(">H", query[offset:offset + 2])[0] in failing:
                return query[:2] + struct.pack(">HHHHH", 0x8182, 1, 0, 0, 0) + query[12:offset + 4]
            return genuine(query)

        with mock.patch.object(intel, "DNS_PORT", server.port), mock.patch.object(server, "answer", answer), \
                mock.patch.object(dnssec.time, "time", return_value=test_dnssec.NOW):
            for codes in ((), (intel.TYPE_CODES["MX"], intel.TYPE_CODES["A"]), ()):
                failing.clear()
                failing.update(codes)
                collection = intel.collect("secure.test", {"resolver": "127.0.0.1", "sources": ["dns", "dnssec"],
                                                           "trust_anchors": test_dnssec.ANCHORS})
                update = self.store.ingest_intel("Case", collection)
                self.assertEqual((update["edges_ended"], update["changes"]), (0, 0))
                self.assertEqual(collection["dnssec"]["status"], "indeterminate" if codes else "secure")
                stored = self.snapshot("secure.test", "dns")["payload"]
                self.assertEqual((stored["dnssec"]["status"], stored["dnssec"]["rrsets"]["MX"]["status"]), ("secure", "secure"))

    def test_kept_verdicts_never_improve_the_overall_status(self):
        def payload(status, rrsets, **extra):
            return {"resolver": "r", "records": {label: [] for label in rrsets}, "rcodes": {label: 0 for label in rrsets},
                    "dnssec": {"status": status, "zone": "x.", "chain": [{"zone": "."}], "rrsets": rrsets, **extra}}
        bad = {"status": "bogus", "reason": "signature expired"}
        before = payload("bogus", {"A": {"status": "secure"}, "MX": bad}, reason="MX: signature expired")
        current = {**payload("secure", {"A": {"status": "secure"}}), "unanswered": ["MX"]}
        merged, kept = intel.keep_unanswered(before, current)
        self.assertEqual((merged, kept), (before, ["MX"]))
        now_bad = {**payload("bogus", {"A": bad}, reason="A: signature expired"), "unanswered": ["MX"]}
        merged, _ = intel.keep_unanswered(payload("secure", {"A": {"status": "secure"}, "MX": {"status": "secure"}}), now_bad)
        self.assertEqual((merged["dnssec"]["status"], merged["dnssec"]["reason"]), ("bogus", "A: signature expired"))

    def test_one_lost_datagram_is_repeated(self):
        collection = self.collect(faults={("example.com", "MX"): 1}, timeout=2.0)
        self.assertEqual(collection["errors"], [])
        self.assertEqual(edges_of(collection, "mail_exchanger"), [("example.com", "mx.mailhost.net")])

    def test_capped_answers_end_nothing(self):
        spf = record("example.com", "TXT", txt("v=spf1 include:_spf.a.net -all"))
        other = [record("example.com", "TXT", txt(f"token-{index}")) for index in range(120)]
        names = [record(PTR, "PTR", encode(f"h{index:02}.x.net")) for index in range(10)]
        includes = [f"include:s{index:02}.a.net" for index in range(21)]
        spf_of = lambda terms: [record("example.com", "TXT", txt("v=spf1 " + " ".join(terms[:11]), " " + " ".join(terms[11:])))]
        rows = [f"{100 + index} | 93.184.{index}.0/24 | EU | ripencc | 2008-06-02" for index in range(9)]
        cases = {
            "more than 100 TXT records": (("example.com", "TXT"), [spf] + other, other + [spf]),
            "more than 10 PTR names": ((PTR, "PTR"), names, names + [record(PTR, "PTR", encode("a.x.net"))]),
            "more than 20 SPF includes": (("example.com", "TXT"), spf_of(includes[:20]), spf_of(includes[::-1])),
            "more than 8 Team Cymru rows": ((ORIGIN, "TXT"), [record(ORIGIN, "TXT", txt(row)) for row in rows[1:]],
                                            [record(ORIGIN, "TXT", txt(row)) for row in rows]),
        }
        for title, (key, first, second) in cases.items():
            with self.subTest(title):
                self.store.ingest_intel(title, self.collect(zone={**ZONE, key: first}))
                update = self.store.ingest_intel(title, self.collect(zone={**ZONE, key: second}))
                self.assertEqual(update["edges_ended"], 0)

    def test_replaced_alias_hop_is_ended(self):
        def zone(*chain):
            answers = [record(owner, "CNAME", encode(target)) for owner, target in zip(chain, chain[1:])]
            last = record(chain[-1], "A", bytes([93, 184, 216, 34]))
            return {("www.example.com", rtype): answers + ([last] if rtype == "A" else []) for rtype in SEED_TYPES}

        hop = lambda *pair: (pair[0], "alias_of", pair[1])
        # The middle name was collected as a seed of its own; its other relations must stay.
        middle = {("a.cdn.net", "NS"): [record("a.cdn.net", "NS", encode("ns.cdn.net"))],
                  ("a.cdn.net", "A"): []}
        self.run_once(seed="a.cdn.net", zone=middle, sources=["dns"])
        self.run_once(seed="www.example.com", zone=zone("www.example.com", "a.cdn.net", "b.cdn.net"), sources=["dns"])
        self.run_once(seed="www.example.com", zone=zone("www.example.com", "a.cdn.net", "c.cdn.net"), sources=["dns"])
        self.assertEqual(self.relations(active=False), {hop("a.cdn.net", "b.cdn.net")})
        self.assertIn(("a.cdn.net", "nameserver", "ns.cdn.net"), self.relations())
        # The middle name now has an address of its own, and no other type is answered.
        faults = rcode(SERVFAIL, *(("www.example.com", rtype) for rtype in SEED_TYPES[1:]))
        self.run_once(seed="www.example.com", zone=zone("www.example.com", "a.cdn.net"), sources=["dns"], faults=faults)
        self.assertEqual(self.relations(active=False), {hop("a.cdn.net", "b.cdn.net"), hop("a.cdn.net", "c.cdn.net")})
        # A run without any answer about the names keeps the chain.
        every_type = rcode(SERVFAIL, *(("www.example.com", rtype) for rtype in SEED_TYPES))
        self.run_once(seed="www.example.com", zone=zone("www.example.com", "a.cdn.net"), sources=["dns"], faults=every_type)
        self.assertIn(hop("www.example.com", "a.cdn.net"), self.relations())

    def test_coverage_filter(self):
        seed = {"kind": "domain", "value": "example.com"}
        edge = lambda relation: {"source": ["domain", "example.com"], "relation": relation,
                                 "target": ["domain", "a.net"], "provenance": "dns"}
        cover = {**seed, "provenance": "dns", "direction": "out"}
        base = {"seed": seed, "observations": [], "edges": []}
        for relations, ended in ((["mail_exchanger"], {"mail_exchanger"}), ([], set()), (None, {"mail_exchanger", "nameserver"})):
            with self.subTest(relations):
                self.store.ingest_intel("Case", {**base, "edges": [edge("mail_exchanger"), edge("nameserver")]})
                item = cover if relations is None else {**cover, "relations": relations}
                self.store.ingest_intel("Case", {**base, "coverage": [item]})
                self.assertEqual({relation for _, relation, _ in self.relations(active=False)}, ended)
        for bad in ("mail_exchanger", ["owns"], [["nameserver"]]):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.store.ingest_intel("Case", {**base, "coverage": [{**cover, "relations": bad}]})

    def test_coverage_filter_for_an_address_family(self):
        seed = {"kind": "domain", "value": "example.com"}
        targets = {4: ["ip", IP], 6: ["ip", IPV6], None: ["domain", "a.net"]}
        edges = [{"source": ["domain", "example.com"], "relation": "resolves_to" if version else "alias_of",
                  "target": target, "provenance": "dns"} for version, target in targets.items()]
        cover = {**seed, "provenance": "dns", "direction": "out"}
        base = {"seed": seed, "observations": [], "edges": []}
        for version, ended in ((4, {IP}), (6, {IPV6}), (None, {IP, IPV6, "a.net"})):
            with self.subTest(version):
                self.store.ingest_intel("Case", {**base, "edges": edges})
                self.store.ingest_intel("Case", {**base, "coverage": [{**cover, "ip_version": version}]})
                self.assertEqual({target for _, _, target in self.relations(active=False)}, ended)
        for bad in (5, "4", [4]):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.store.ingest_intel("Case", {**base, "coverage": [{**cover, "ip_version": bad}]})

    def test_addresses_end_per_family(self):
        """Name servers that never answer AAAA (or A) must not keep every old address of the other family current."""
        def address(value):
            family, rtype = (socket.AF_INET6, "AAAA") if ":" in value else (socket.AF_INET, "A")
            return {("example.com", rtype): [record("example.com", rtype, socket.inet_pton(family, value))]}

        cases = {"AAAA": (["1.1.1.10", "1.1.1.11", "1.1.1.12"], "2606:4700:4700::1111"),
                 "A": (["2606:4700:4700::10", "2606:4700:4700::11", "2606:4700:4700::12"], "1.1.1.1")}
        for failing, (moves, other) in cases.items():
            with self.subTest(failing=failing):
                ingest = lambda zone, faults=None: self.store.ingest_intel(
                    failing, self.collect(zone={**ZONE, **zone}, sources=["dns"], faults=faults))
                addresses = lambda active: {
                    names[edge["target"]] for edge in graph["edges"]
                    if edge["relation"] == "resolves_to" and bool(edge["ended_at"]) != active}
                ingest(address(moves[0]) | address(other))
                for value in moves[1:]:
                    ingest(address(value), rcode(SERVFAIL, ("example.com", failing)))
                    graph = self.store.intel_export(failing)
                    names = {node["id"]: node["value"] for node in graph["nodes"]}
                    self.assertEqual(addresses(True), {value, other})  # nothing is known about the other family
                self.assertEqual(addresses(False), set(moves[:-1]))

    def test_moved_address_is_no_shared_address(self):
        for first, second in (("1.1.1.10", "1.1.1.11"), ("1.1.1.12", "1.1.1.10")):
            for domain, value in (("example.com", first), ("example.net", second)):
                zone = {(domain, "A"): [record(domain, "A", socket.inet_aton(value))]}
                self.run_once(seed=domain, zone=zone, sources=["dns"], faults=rcode(SERVFAIL, (domain, "AAAA")))
        self.assertEqual(intel.pivots(self.store.intel_export("Case")), [])

    def test_failed_dmarc_query_of_0_3_0_is_not_an_empty_answer(self):
        """0.3.0 stored [] for a failed DMARC query, and no response code for any."""
        failed = rcode(SERVFAIL, ("_dmarc.example.com", "TXT"))
        without = {key: value for key, value in ZONE.items() if key[0] != "_dmarc.example.com"}

        def upgraded(project, zone):
            collection = self.collect(zone=zone, sources=["dns"])
            payload = payload_of(collection, "domain", "dns")
            payload["rcodes"].pop("DMARC", None)
            self.store.ingest_intel(project, collection)

        def run(project, **options):
            update = self.store.ingest_intel(project, self.collect(sources=["dns"], **options))
            entity = self.store.intel_entity(project, self.store.intel_find(project, "example.com"))
            return update["changes"], entity["snapshots"]["dns"]["payload"]

        with self.subTest("empty list, and the query fails"):
            upgraded("Failed", without)
            for changes in (1, 0):
                found, payload = run("Failed", zone=without, faults=failed)
                self.assertEqual((found, payload["unanswered"]), (changes, ["DMARC"]))
                self.assertNotIn("DMARC", payload["records"])
        with self.subTest("record, and the query fails"):
            upgraded("Record", ZONE)
            self.assertEqual(run("Record", faults=failed)[0], 0)
            self.assertEqual(run("Record", faults=failed)[1]["records"]["DMARC"], ["v=DMARC1; p=reject"])
        with self.subTest("no record, and the query is answered"):
            upgraded("Absent", without)
            self.assertEqual(run("Absent", zone=without)[0], 0)  # the new response code is not a change of the domain
            changes, payload = run("Absent", zone=without, faults=failed)
            self.assertEqual((changes, payload["records"]["DMARC"], "unanswered" in payload), (0, [], False))


class OrderTests(ReliabilityTestCase):
    """Finding 56: order is not content."""

    def test_aliases_met_in_another_order(self):
        """A resolver that alternates between two CNAMEs: every run sees both, but not in the same order."""
        def zone(*targets):
            return {("www.example.com", rtype): [record("www.example.com", "CNAME", encode(targets[index % 2]))]
                    for index, rtype in enumerate(SEED_TYPES)}

        first = self.run_once(seed="www.example.com", zone=zone("a.cdn-one.net", "b.cdn-two.net"), sources=["dns"])[0]
        second, update = self.run_once(seed="www.example.com", zone=zone("b.cdn-two.net", "a.cdn-one.net"), sources=["dns"])
        self.assertEqual(payload_of(second, "domain", "dns"), payload_of(first, "domain", "dns"))
        self.assertEqual((update["snapshots_new"], update["changes"], update["edges_ended"]), (0, 0, 0))

    def test_network_blocks_in_another_order(self):
        blocks = [{"v4prefix": "93.184.216.0", "length": 24}, {"v4prefix": "93.184.214.0", "length": 23},
                  {"v6prefix": "2606:2800::", "length": 32}, {"v4prefix": "93.184.128.0", "length": 18}]
        for turn, order in enumerate((blocks, blocks[::-1], blocks[2:] + blocks[:2])):
            routes = {**standard_routes(), ("rdap.rir.test", f"/ip/{IP}"): (200, {}, {**RDAP_IP, "cidr0_cidrs": order})}
            collection, update = self.run_once(seed=IP, sources=["rdap"], routes=routes)
            self.assertEqual(payload_of(collection, "ip", "rdap")["cidrs"],
                             ["93.184.128.0/18", "93.184.214.0/23", "93.184.216.0/24", "2606:2800::/32"])
            self.assertEqual(update["snapshots_new"] == 0, turn > 0)


class DnsClientTests(ReliabilityTestCase):
    def query(self, faults, rtype="MX", timeout=intel.DNS_TIMEOUT):
        with closing(FaultyDNS(ZONE, faults)) as server, mock.patch.object(intel, "DNS_PORT", server.port):
            return intel.dns_query("127.0.0.1", "example.com", rtype, timeout=timeout)

    def test_cut_udp_answer_falls_back_to_tcp(self):
        """Finding 62."""
        mx = ZONE[("example.com", "MX")][0]

        def cut(length):
            def answer(query, end, tcp):
                return header(query, end, 0x8180 if tcp else 0x8380, 1, mx if tcp else mx[:length])
            return answer
        for length in (0, 5, len(mx) - 4):
            with self.subTest(length):
                result = self.query({("example.com", "MX"): cut(length)}, timeout=1.0)
                self.assertEqual(result["answers"][0]["data"]["exchange"], "mx.mailhost.net")

    def test_cancel_interrupts_a_query_over_tcp(self):
        """The UDP answer is cut. The server accepts the TCP connection and stays silent, or nothing accepts it."""
        cancel, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def wait(*_arguments, **_options):
            cancel.set()
            release.wait(5)
            raise TimeoutError("timed out")

        def silent(query, end, tcp):
            return wait() if tcp else header(query, end, 0x8380, 0)
        for title, connect in (("silent server", socket.create_connection), ("no connection", wait)):
            cancel.clear()
            with self.subTest(title), closing(FaultyDNS(ZONE, {("example.com", "MX"): silent})) as server, \
                    mock.patch.object(intel, "DNS_PORT", server.port), \
                    mock.patch.object(intel.socket, "create_connection", connect), \
                    self.assertRaisesRegex(RuntimeError, "Operation cancelled"):
                intel.dns_query("127.0.0.1", "example.com", "MX", cancel)

    def test_silent_tcp_server_ends_at_the_time_limit(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def silent(query, end, tcp):
            if tcp:
                release.wait(8)
            return header(query, end, 0x8380, 0)
        with self.assertRaisesRegex(intel.SourceError, "DNS TCP query timed out"):
            self.query({("example.com", "MX"): silent}, timeout=0.3)

    def test_slow_tcp_answer_is_read(self):
        """Waiting in short steps must not make the client give up earlier."""
        mx = ZONE[("example.com", "MX")][0]

        def slow(query, end, tcp):
            time.sleep(0.6 if tcp else 0)
            return header(query, end, 0x8180, 1, mx) if tcp else header(query, end, 0x8380, 0)
        result = self.query({("example.com", "MX"): slow})
        self.assertEqual(result["answers"][0]["data"]["exchange"], "mx.mailhost.net")

    def test_broken_datagram_is_ignored_like_an_unrelated_one(self):
        """Finding 15: struct.error left dns_query and ended the whole run."""
        soa = record("example.com", "SOA", encode("ns1.provider.net") + encode("hostmaster.example.com") + b"\x00\x00")
        for title, broken in (("SOA cut", lambda q, end, tcp: header(q, end, 0x8180, 1, soa)),
                              ("question cut", lambda q, end, tcp: header(q, end - 4, 0x8180, 1))):
            with self.subTest(title), self.assertRaisesRegex(intel.SourceError, "timed out"):
                self.query({("example.com", "SOA"): broken}, rtype="SOA", timeout=0.3)

    def test_other_owner_names_are_ignored_for_addresses(self):
        """The PTR and Team Cymru answers are read like the seed's: only what the queried name leads to counts."""
        zone = {**ZONE, (PTR, "PTR"): [record("1.1.1.1.in-addr.arpa", "PTR", encode("evil.example")),
                                       record(PTR, "CNAME", encode("34.32-63.216.184.93.in-addr.arpa")),
                                       record("34.32-63.216.184.93.in-addr.arpa", "PTR", encode("edge.cdn.net"))],
                (ORIGIN, "TXT"): ZONE[(ORIGIN, "TXT")] + [
                    record("evil.example", "TXT", txt("666 | 8.8.8.0/24 | US | arin | 2000-01-01"))]}
        collection = self.collect(zone=zone)
        self.assertEqual(edges_of(collection, "reverse_dns"), [(IP, "edge.cdn.net")])
        self.assertEqual(edges_of(collection, "in_prefix"), [(IP, "93.184.216.0/24")])


class AddressTests(ReliabilityTestCase):
    def test_mapped_address_is_the_ipv4_address(self):
        """Finding 14: ::ffff:a.b.c.d aborted the run on Python 3.11 and 3.13."""
        mapped = f"::ffff:{IP}"
        self.assertEqual(intel.normalize_seed(mapped), ("ip", IP))
        zone = {**ZONE, ("example.com", "A"): [],
                ("example.com", "AAAA"): [record("example.com", "AAAA", b"\0" * 10 + b"\xff\xff" + bytes([93, 184, 216, 34]))]}
        for seed in ("example.com", mapped):
            with self.subTest(seed):
                collection = self.collect(seed, zone=zone)
                self.assertEqual(collection["errors"], [])
                self.assertEqual(edges_of(collection, "reverse_dns"), [(IP, "edge.cdn.net")])
        self.assertEqual(intel._reverse_name("2606:4700:4700::1111")[0],
                         "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa")

    def test_only_unicast_public_addresses_are_accepted(self):
        """Finding 61; NAT64 with a public address inside must keep working on IPv6-only networks."""
        refused = ("224.0.1.1", "239.1.2.3", "ff02::1", "ff0e::1", "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::e000:101",
                   "::127.0.0.1", "::8.8.8.8", "fec0::1", "::ffff:10.0.0.1", "::ffff:224.0.1.1", "100.64.0.1", "240.0.0.1",
                   "255.255.255.255", "10.0.0.1", "::1", "fe80::1", "fd00::1")
        for address in refused:
            with self.subTest(address), self.assertRaisesRegex(ValueError, "public IP"):
                intel.normalize_seed(address)
        for address in ("8.8.8.8", "2606:4700:4700::1111", "64:ff9b::808:808"):
            with self.subTest(address):
                self.assertEqual(intel.normalize_seed(address), ("ip", address))

        def resolved(*addresses):
            infos = [(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))
                     for address in addresses]
            with mock.patch.object(intel.socket, "getaddrinfo", return_value=infos):
                return intel._resolve_public("rdap.example", None)
        self.assertEqual(resolved("64:ff9b::a00:1", "239.1.2.3", "64:ff9b::808:808"), "64:ff9b::808:808")
        with self.assertRaises(intel.SourceError):
            resolved("64:ff9b::a00:1", "239.1.2.3")

    def test_names_that_idna_versions_encode_differently(self):
        """Finding 21: faß.de was investigated and probed as fass.de."""
        for name in ("faß.de", "FAẞ.de", "straße.de", "βόλος.com", "a\u200cb.de", "a\u200db.de"):
            with self.subTest(name):
                with self.assertRaisesRegex(ValueError, "xn--"):
                    intel.normalize_seed(name)
                with self.assertRaisesRegex(ValueError, "xn--"):
                    network._parse_url(f"https://{name}/")
        self.assertEqual(intel.normalize_seed("xn--fa-hia.de"), ("domain", "xn--fa-hia.de"))
        self.assertEqual(network._parse_url("https://xn--fa-hia.de/")[1], "xn--fa-hia.de")
        self.assertEqual(intel.normalize_seed("bücher.example"), ("domain", "xn--bcher-kva.example"))
        self.assertEqual(network._parse_url("https://bücher.example/ß")[1], "xn--bcher-kva.example")


class MalformedSourceTests(ReliabilityTestCase):
    """Findings 12, 15 and 16: one broken source costs only its own data."""

    ALL = ("dns", "cymru", "rdap", "ct")

    def test_unexpected_structures_are_source_errors(self):
        rdap, ct = ("rdap.registry.test", "/domain/example.com"), ("crt.sh", "/?q=example.com")
        location = lambda value: (302, {"location": value}, b"")
        cases = {
            "entities object": (rdap, (200, {}, {**RDAP_DOMAIN, "entities": {"a": 1}}), "rdap"),
            "name servers object": (rdap, (200, {}, {**RDAP_DOMAIN, "nameservers": 5}), "rdap"),
            "roles number": (rdap, (200, {}, {**RDAP_DOMAIN, "entities": [{"roles": 7}]}), "rdap"),
            "public IDs number": (rdap, (200, {}, {**RDAP_DOMAIN, "entities": [{"publicIds": 7}]}), "rdap"),
            "redirect with a bad IPv6 host": (rdap, location("https://[bad/"), "rdap"),
            "redirect with a bad port": (rdap, location("https://rdap.registry.test:99999/"), "rdap"),
            "superscript Retry-After": (rdap, (429, {"retry-after": "\u00b2"}, b""), "rdap"),
            "certificate ID text": (ct, (200, {}, [CRTSH[2], {**CRTSH[0], "id": "n/a"}]), "ct"),
            "certificate ID infinite": (ct, (200, {}, b'[{"id": 1e999, "serial_number": "01", "issuer_name": "O=X"}]'), "ct"),
        }
        healthy = {"dns", "cymru", "rdap", "ct"}
        for title, (route, answer, source) in cases.items():
            with self.subTest(title):
                collection = self.collect(sources=self.ALL, routes={**standard_routes(), route: answer})
                self.assertEqual([(e["source"], e["subject"]) for e in collection["errors"]], [(source, "example.com")])
                seed = {o["provenance"] for o in collection["observations"] if o["value"] in ("example.com", IP)}
                self.assertEqual(seed, healthy - ({"ct"} if source == "ct" else set()))
                # Nothing of the failed source is half recorded, and it declares no coverage.
                self.assertFalse([o for o in collection["observations"] if o["provenance"] == source and o["kind"] in
                                  ("domain", "certificate")])
                self.assertFalse([c for c in collection["coverage"] if (c["provenance"], c["kind"]) == (source, "domain")])
                self.assertFalse([e for e in collection["edges"] if (e["provenance"], e["source"][1]) == (source, "example.com")])

    def test_non_ascii_request_target_is_a_source_error(self):
        with mock.patch.object(intel, "_resolve_public", return_value="127.0.0.1"), \
                mock.patch.object(intel.socket, "create_connection", side_effect=ConnectionRefusedError("refused")), \
                self.assertRaises(intel.SourceError):
            intel._fetch("rdap.test", "/\u00e5", None, 1000, 2.0)

    def test_broken_dns_answer_does_not_abort(self):
        soa = record("example.com", "SOA", encode("ns1.provider.net") + encode("hostmaster.example.com") + b"\x00\x00")
        collection = self.collect(faults={("example.com", "SOA"): lambda q, end, tcp: header(q, end, 0x8180, 1, soa)})
        self.assertEqual([error["subject"] for error in collection["errors"]], ["example.com SOA"])
        self.assertEqual(edges_of(collection, "resolves_to"), [("example.com", IP)])

    def test_unicode_digits_are_not_as_numbers(self):
        zone = {**ZONE, (ORIGIN, "TXT"): [record(ORIGIN, "TXT", bytes([49]) + "15133 \u00b2 | 93.184.216.0/24 | EU | ripencc | 2008-06-02".encode())]}
        collection = self.collect(zone=zone)
        self.assertEqual(collection["errors"], [])
        self.assertEqual(edges_of(collection, "originated_by"), [("93.184.216.0/24", "AS15133")])

    def test_ripestat_failure_is_not_an_empty_list(self):
        route = ("stat.ripe.net", "/data/announced-prefixes")
        good = {"status": "ok", "data": {"prefixes": [{"prefix": "93.184.216.0/24"}, {"prefix": "2606:2800::/32"}]}}
        self.run_once(seed="AS15133", sources=["ripestat"], routes={route: (200, {}, good)})
        active = self.relations()
        self.assertEqual(len(active), 2)
        cases = {"404": (404, {}, b"{}"), "error status": (200, {}, {"status": "error", "data": {}}),
                 "maintenance": (200, {}, {"status": "maintenance"}), "data list": (200, {}, {"status": "ok", "data": []}),
                 "data list with content": (200, {}, {"status": "ok", "data": [1]}), "list": (200, {}, [1]),
                 "no prefixes": (200, {}, {"status": "ok", "data": {}}),
                 "status missing": (200, {}, {"data": good["data"] | {"prefixes": []}})}
        for title, answer in cases.items():
            with self.subTest(title):
                collection, update = self.run_once(seed="AS15133", sources=["ripestat"], routes={route: answer})
                self.assertEqual([error["source"] for error in collection["errors"]], ["ripestat"])
                self.assertEqual((update["edges_ended"], update["changes"]), (0, 0))
                self.assertEqual(self.relations(), active)
        with self.subTest("unreadable entry"):  # what was read is recorded, but it does not end anything
            partial = {"status": "ok", "data": {"prefixes": [{"prefix": "93.184.216.0/24"}, {"prefix": "?"}]}}
            _, update = self.run_once(seed="AS15133", sources=["ripestat"], routes={route: (200, {}, partial)})
            self.assertEqual(update["edges_ended"], 0)
        with self.subTest("really empty"):
            _, update = self.run_once(seed="AS15133", sources=["ripestat"],
                                      routes={route: (200, {}, {"status": "ok", "data": {"prefixes": []}})})
            self.assertEqual(update["edges_ended"], 2)

    def test_huge_record_sets_are_cut_and_the_rest_is_kept(self):
        def text(index):
            part = f"{index:03} ".encode() + bytes([index % 9 + 1]) * 251
            return bytes([len(part)]) + part + bytes([255]) + bytes([7]) * 255
        zone = {**ZONE, ("example.com", "TXT"): [record("example.com", "TXT", text(index)) for index in range(100)],
                ("example.com", "MX"): [record("example.com", "MX", struct.pack(">H", index) + encode(".".join(
                    [f"m{index:03}"] + ["\x01" * 60] * 3))) for index in range(100)],
                ("example.com", "NS"): [record("example.com", "NS", encode(".".join(
                    [f"n{index:03}"] + ["\x02" * 60] * 3))) for index in range(100)]}

        class TcpDNS(FaultyDNS):
            def answer(self, query, tcp=False):
                full = super().answer(query, tcp)
                end = intel._read_name(query, 12)[1] + 4
                return full if tcp or len(full) <= 1232 else header(query, end, 0x8380, 0)

        with mock.patch(f"{__name__}.FaultyDNS", TcpDNS):
            collection, update = self.run_once(zone=zone, sources=self.ALL)
            _, again = self.run_once(zone=zone, sources=self.ALL)
        self.assertEqual(update["skipped"], [])
        stored = self.snapshot("example.com", "dns")["payload"]
        self.assertTrue(stored["truncated"])
        self.assertEqual(stored["records"]["A"], [IP])
        self.assertEqual((again["changes"], again["edges_ended"]), (0, 0))
        self.assertIn("rdap", self.store.intel_entity("Case", self.store.intel_find("Case", "example.com"))["snapshots"])
        self.assertEqual(collection["errors"], [])

    def test_unusable_rdap_values_are_left_out(self):
        network_object = {**RDAP_IP, "cidr0_cidrs": [{"v4prefix": "93.184.216.0\n", "length": 24}, {"v6prefix": "2001::%\n", "length": 32},
                                                     {"v4prefix": "93.184.216.0", "length": "x"}, "text"]}
        domain_object = json.dumps({**RDAP_DOMAIN, "secureDNS": {"delegationSigned": 12345}}).replace("12345", "1e999").encode()
        asn_object = b'{"handle": "AS15133", "startAutnum": 1e999, "endAutnum": 15133}'
        collection, update = self.run_once(sources=self.ALL, routes={
            **standard_routes(), ("rdap.rir.test", f"/ip/{IP}"): (200, {}, network_object),
            ("rdap.registry.test", "/domain/example.com"): (200, {}, domain_object),
            ("rdap.rir.test", "/autnum/15133"): (200, {}, asn_object)})
        self.assertEqual((collection["errors"], update["skipped"]), ([], []))
        self.assertIsNone(self.snapshot("example.com", "rdap")["payload"]["dnssec_delegation_signed"])
        self.assertEqual(self.snapshot("as15133", "rdap")["payload"]["end_autnum"], 15133)
        self.assertIsNone(self.snapshot("as15133", "rdap")["payload"]["start_autnum"])
        self.assertIn((IP, "allocated_to", "Edgecast Inc."), self.relations())  # no usable block, so the address itself

    def test_ingest_skips_and_reports_single_values(self):
        seed = {"kind": "domain", "value": "example.com"}
        observation = lambda value, payload: {"kind": "domain", "value": value, "provenance": "rdap", "payload": payload}
        edge = lambda target: {"source": ["domain", "example.com"], "relation": "registrant",
                               "target": ["organization", target], "provenance": "rdap"}
        cover = {**seed, "provenance": "rdap", "direction": "out"}
        self.store.ingest_intel("Case", {"seed": seed, "observations": [], "edges": [edge("Old Inc.")]})
        update = self.store.ingest_intel("Case", {
            "seed": seed, "coverage": [cover], "errors": [],
            "observations": [observation("good.example", {"a": 1}), observation("nan.example", {"a": float("inf")}),
                             observation("huge.example", {"a": "x" * 300_000}), observation("bad\nname", {}),
                             observation("odd.example", {"a": {1, 2}})],
            "edges": [edge("New Inc."), edge("bad\nname")]})
        self.assertEqual(len(update["skipped"]), 5)
        self.assertEqual({item["source"] for item in update["skipped"]}, {"rdap"})
        # The skipped relation might be the stored one under another spelling, so nothing is ended here.
        self.assertEqual(self.relations(), {("example.com", "registrant", "Old Inc."), ("example.com", "registrant", "New Inc.")})
        self.assertIsNotNone(self.store.intel_find("Case", "good.example"))
        with closing(sqlite3.connect(self.store.path)) as connection:
            errors = json.loads(connection.execute("SELECT errors FROM intel_runs ORDER BY id DESC").fetchone()[0])
        self.assertEqual(errors, update["skipped"])


class FalseChangeTests(ReliabilityTestCase):
    """Findings 18, 56, 57, 59, 60 and 20: the same facts give the same snapshot, and the facts are right."""

    def rdap(self, data):
        return self.run_once(sources=["rdap"], routes={**standard_routes(), ("rdap.registry.test", "/domain/example.com"): (200, {}, data)})

    def test_rdap_server_time_and_order_are_not_changes(self):
        def answer(day, turn):
            events = RDAP_DOMAIN["events"] + [{"eventAction": "last update of RDAP database", "eventDate": f"2026-12-{day}T10:00:00Z"}]
            entities = [{**RDAP_DOMAIN["entities"][0], "roles": ["registrar", "technical"][::turn]}, RDAP_DOMAIN["entities"][1]]
            return {**RDAP_DOMAIN, "events": events[::turn], "entities": entities[::turn],
                    "status": ["client delete prohibited", "client transfer prohibited"][::turn]}
        self.rdap(answer(20, 1))
        for day, turn in ((21, 1), (22, -1), (23, 1)):
            with self.subTest(day=day, turn=turn):
                _, update = self.rdap(answer(day, turn))
                self.assertEqual((update["snapshots_new"], update["changes"]), (0, 0))
        payload = self.snapshot("example.com", "rdap")["payload"]
        self.assertEqual(sorted(payload["events"]), ["expiration", "registration"])
        real = {**answer(24, 1), "status": ["client hold"]}
        self.assertEqual(self.rdap(real)[1]["changes"], 1)

    def test_difference_without_content_is_not_a_change(self):
        collection = lambda items: {"seed": {"kind": "domain", "value": "example.com"}, "edges": [], "observations": [
            {"kind": "domain", "value": "example.com", "provenance": "rdap", "payload": {"status": items}}]}
        self.store.ingest_intel("Case", collection(["a", "b"]))
        self.assertEqual(self.store.ingest_intel("Case", collection(["b", "a"]))["changes"], 0)
        self.assertEqual(self.store.intel_changes("Case"), [])
        # A difference beyond the compared part is still reported.
        many = lambda last: collection([{"n": index} for index in range(4100)] + [{"n": last}])
        self.store.ingest_intel("Case", many(1))
        self.assertEqual(self.store.ingest_intel("Case", many(2))["changes"], 1)

    def test_rotated_cymru_rows_are_not_changes(self):
        rows = [record(ORIGIN, "TXT", txt(row)) for row in ("15133 64500 | 93.184.216.0/24 | EU | ripencc | 2008-06-02",
                                                            "174 | 93.0.0.0/8 | EU | ripencc | 2008-06-02")]
        swapped = record(ORIGIN, "TXT", txt("64500 15133 | 93.184.216.0/24 | EU | ripencc | 2008-06-02"))
        self.run_once(zone={**ZONE, (ORIGIN, "TXT"): rows})
        for order in (rows[::-1], rows, [rows[1], swapped]):
            _, update = self.run_once(zone={**ZONE, (ORIGIN, "TXT"): order})
            self.assertEqual((update["changes"], update["snapshots_new"]), (0, 0))
        self.assertEqual([row["prefix"] for row in self.snapshot(IP, "cymru")["payload"]["origins"]], ["93.0.0.0/8", "93.184.216.0/24"])

    def test_new_certificates_do_not_split_pairs_at_the_cap(self):
        def rows(count):
            return [{"id": 1000 + 2 * index + side, "issuer_name": "C=US, O=CA, CN=CA", "common_name": "example.com",
                     "name_value": "example.com", "serial_number": f"{index + 1:04x}", "not_before": "2024", "not_after": "2025"}
                    for index in range(count) for side in (0, 1)]
        routes = lambda count: {**standard_routes(), ("crt.sh", "/?q=example.com"): (200, {}, rows(count))}
        self.run_once(sources=["ct"], routes=routes(210))
        for count in (211, 212):
            before = {change["id"] for change in self.store.intel_changes("Case", limit=1000)}
            collection, _ = self.run_once(sources=["ct"], routes=routes(count))
            changed = [change for change in self.store.intel_changes("Case", limit=1000) if change["id"] not in before]
            self.assertEqual([change["kind"] for change in changed if change["change"]["type"] == "observation_changed"], ["domain"])
            certificates = [o["payload"] for o in collection["observations"] if o["kind"] == "certificate"]
            self.assertEqual({len(item["crtsh_ids"]) for item in certificates}, {2})
            self.assertEqual(payload_of(collection, "domain", "ct"), {"certificates": 200, "entries": 2 * count, "truncated": True})

    def test_wildcard_names_stay_visible(self):
        rows = [{**CRTSH[0], "common_name": "*.example.com", "name_value": "*.example.com"}]
        routes = {**standard_routes(), ("crt.sh", "/?q=example.com"): (200, {}, rows)}
        collection = self.collect(sources=["ct"], routes=routes)
        self.assertEqual(payload_of(collection, "certificate", "ct")["names"], ["*.example.com"])
        self.assertEqual([target for _, target in edges_of(collection, "covers")], ["example.com"])
        # Wildcard and base name together do not use up the name limit twice.
        many = [name for index in range(40) for name in (f"d{index:02}.example.com", f"*.d{index:02}.example.com")]
        rows = [{**CRTSH[0], "common_name": many[0], "name_value": "\n".join(many)}]
        collection = self.collect(sources=["ct"], routes={**standard_routes(), ("crt.sh", "/?q=example.com"): (200, {}, rows)})
        payload = payload_of(collection, "certificate", "ct")
        self.assertEqual((len(payload["names"]), payload["names_truncated"], len(edges_of(collection, "covers"))), (80, False, 40))

    def test_spf_includes_with_a_qualifier(self):
        for term in ("include:", "?include:", "~include:", "+include:", "-include:", "redirect="):
            with self.subTest(term):
                zone = {**ZONE, ("example.com", "TXT"): [record("example.com", "TXT", txt(f"v=spf1 {term}_spf.a.net ~all"))]}
                self.assertEqual(edges_of(self.collect(zone=zone), "spf_includes"), [("example.com", "_spf.a.net")])

    def test_netblock_contains_the_address(self):
        """Finding 20."""
        blocks = [{"v4prefix": "93.184.214.0", "length": 23}, {"v4prefix": "93.184.216.0", "length": 24}]
        routes = {**standard_routes(), ("rdap.rir.test", f"/ip/{IP}"): (200, {}, {**RDAP_IP, "cidr0_cidrs": blocks})}
        collection = self.collect(IP, sources=["rdap"], routes=routes)
        self.assertEqual(edges_of(collection, "in_netblock"), [(IP, "93.184.216.0/24")])
        self.assertEqual(edges_of(collection, "allocated_to"), [("93.184.216.0/24", "Edgecast Inc.")])
        self.assertEqual(payload_of(collection, "ip", "rdap")["cidrs"], ["93.184.214.0/23", "93.184.216.0/24"])
        routes[("rdap.rir.test", f"/ip/{IP}")] = (200, {}, {**RDAP_IP, "cidr0_cidrs": blocks[:1]})
        collection = self.collect(IP, sources=["rdap"], routes=routes)
        self.assertEqual((edges_of(collection, "in_netblock"), edges_of(collection, "allocated_to")), ([], [(IP, "Edgecast Inc.")]))

    def test_capped_rdap_name_servers_end_nothing(self):
        servers = [{"ldhName": f"NS{index:02}.PROVIDER.NET"} for index in range(21)]
        self.rdap({**RDAP_DOMAIN, "nameservers": servers[1:]})
        self.assertEqual(self.rdap({**RDAP_DOMAIN, "nameservers": servers})[1]["edges_ended"], 0)
        self.assertEqual(self.rdap({**RDAP_DOMAIN, "nameservers": servers[:1]})[1]["edges_ended"], 20)


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to create a test certificate")
class TlsServerTests(ReliabilityTestCase):
    """Findings 13, 19 and 44, with real TLS over loopback."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.cert, key = Path(directory.name) / "cert.pem", Path(directory.name) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                        "/C=US/ST=Arizona/O=Test CA, Inc./CN=example.com",
                        "-addext", "subjectAltName=DNS:example.com,DNS:*.example.com", "-keyout", str(key), "-out", str(cls.cert)],
                       check=True, capture_output=True, timeout=60)
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(cls.cert, key)

    def serve(self, handle, tls=True):
        """Accept connections on loopback and pass each one to handle; returns the port."""
        listener = socket.create_server(("127.0.0.1", 0))
        listener.settimeout(0.1)
        stop, threads = threading.Event(), []

        def client(connection):
            with connection:
                try:
                    connection.settimeout(5)
                    if tls:
                        with self.server_context.wrap_socket(connection, server_side=True) as wrapped:
                            handle(wrapped, stop)
                    else:
                        handle(connection, stop)
                except (OSError, ValueError):  # the client gave up
                    pass

        def accept():
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except OSError:
                    continue
                threads.append(threading.Thread(target=client, args=(connection,), daemon=True))
                threads[-1].start()

        acceptor = threading.Thread(target=accept, daemon=True)
        acceptor.start()

        def close():
            stop.set()
            acceptor.join(5)
            listener.close()
            for thread in threads:
                thread.join(5)
        self.addCleanup(close)
        return listener.getsockname()[1]

    @contextmanager
    def connected_to(self, port):
        """Send every connection to the loopback port and trust the test certificate."""
        connect, context = socket.create_connection, ssl.create_default_context
        with mock.patch.object(intel, "_resolve_public", return_value="127.0.0.1"), \
                mock.patch.object(intel.socket, "create_connection", side_effect=lambda address, timeout=None, **kwargs:
                                  connect(("127.0.0.1", port) if address[1] == 443 else address, timeout, **kwargs)), \
                mock.patch.object(intel.ssl, "create_default_context", side_effect=lambda: context(cafile=str(self.cert))):
            yield

    def timed(self, call, cancel_after=None):
        cancel = threading.Event()
        if cancel_after is not None:
            timer = threading.Timer(cancel_after, cancel.set)
            timer.start()
            self.addCleanup(timer.cancel)
        started = time.monotonic()
        try:
            result = call(cancel)
        except RuntimeError as exc:
            result = exc
        return result, time.monotonic() - started

    def test_slow_body_ends_at_the_deadline_and_on_cancel(self):
        def drip(status, extra):
            def handle(connection, stop):
                connection.recv(4096)
                connection.sendall(status + b" 200 OK\r\nContent-Type: application/json\r\n" + extra + b"\r\n")
                end = time.monotonic() + 8
                while time.monotonic() < end and not stop.wait(0.05):
                    connection.sendall(b" ")
            return handle
        variants = {"keep-alive": (b"HTTP/1.1", b"Content-Length: 100000\r\n"),
                    "close": (b"HTTP/1.1", b"Content-Length: 100000\r\nConnection: close\r\n"),
                    "close without length": (b"HTTP/1.1", b"Connection: close\r\n"),
                    "HTTP/1.0": (b"HTTP/1.0", b"")}
        for title, variant in variants.items():
            port = self.serve(drip(*variant))
            for limit, cancel_after, message in ((0.5, None, "timed out"), (20.0, 0.5, "Operation cancelled")):
                with self.subTest(title, message=message), self.connected_to(port):
                    result, elapsed = self.timed(lambda cancel: intel._fetch("example.com", "/x", cancel, 10 ** 6, limit), cancel_after)
                    self.assertIsInstance(result, RuntimeError)
                    self.assertIn(message, str(result))
                    self.assertLess(elapsed, 4)

    def test_silent_server_does_not_hold_up_cancel_or_the_deadline(self):
        def silent(start):
            def handle(connection, stop):
                connection.recv(4096)
                connection.sendall(start)
                stop.wait(8)
            return handle
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n"
        # On Windows, a shutdown from another thread does not wake a waiting read; the code must not rely on it.
        with mock.patch.object(socket.socket, "shutdown", lambda *_arguments: None):
            for title, start in (("no answer", b""), ("part of the headers", head), ("part of the body", head + b"\r\n{")):
                port = self.serve(silent(start))
                for limit, cancel_after, message in ((0.5, None, "timed out"), (7.0, 0.5, "Operation cancelled")):
                    with self.subTest(title, message=message), self.connected_to(port):
                        result, elapsed = self.timed(
                            lambda cancel: intel._fetch("example.com", "/x", cancel, 10 ** 6, limit), cancel_after)
                        self.assertIn(message, str(result))
                        self.assertLess(elapsed, 4)

    def test_stalled_handshake_can_be_cancelled(self):
        def silent(connection, stop):
            stop.wait(8)
        state = intel._Collection("domain", "example.com")
        with self.connected_to(self.serve(silent, tls=False)):
            for call in (lambda cancel: intel._fetch("example.com", "/x", cancel, 1000, 7.0),
                         lambda cancel: intel._collect_tls(state, IP, "example.com", cancel)):
                result, elapsed = self.timed(call, 0.3)
                self.assertEqual((str(result), elapsed < 4), ("Operation cancelled", True))
            with mock.patch.object(intel, "TLS_TIMEOUT", 0.4):
                result, elapsed = self.timed(lambda cancel: intel._collect_tls(state, IP, "example.com", cancel))
        self.assertIsNone(result)
        self.assertLess(elapsed, 4)
        self.assertEqual([error["subject"] for error in state.errors], ["example.com:443"])
        self.assertIn("timed out", state.errors[0]["error"])

    def test_two_addresses_with_one_certificate_are_no_change(self):
        def close_after_handshake(connection, stop):
            connection.unwrap()
        port = self.serve(close_after_handshake)
        second = "93.184.216.35"
        zone = {**ZONE, ("example.com", "A"): [record("example.com", "A", bytes(int(part) for part in address.split(".")))
                                               for address in (IP, second)]}
        for turn in range(3):
            with self.connected_to(port):
                collection, update = self.run_once(zone=zone, sources=["dns", "tls"])
            self.assertEqual(collection["errors"], [])
            self.assertEqual(update["changes"], 0)
            self.assertEqual(update["snapshots_new"] == 0, turn > 0)
        payload = payload_of(collection, "certificate", "tls")
        self.assertEqual(payload["names"], ["*.example.com", "example.com"])
        self.assertFalse({"address", "server_name", "tls_version"} & set(payload))
        self.assertEqual({source for source, _ in edges_of(collection, "presents")}, {IP, second})
        # What belongs to one connection is in the run record.
        runs = intel.run_summary(collection, update)["tls"]
        self.assertEqual([(run["address"], run["server_name"]) for run in runs], [(IP, "example.com"), (second, "example.com")])
        self.assertTrue(all(run["tls_version"].startswith("TLS") for run in runs))

    def test_live_tls_and_certificate_transparency_give_one_certificate(self):
        def close_after_handshake(connection, stop):
            connection.unwrap()

        def printed(*options):
            result = subprocess.run(["openssl", "x509", "-in", str(self.cert), "-noout", *options],
                                    check=True, capture_output=True, text=True, timeout=60)
            return result.stdout.strip().partition("=")[2]
        # The print flags of crt.sh's libx509pq: RFC 2253 escaping with quotation marks, short names, not reversed.
        issuer = printed("-issuer", "-nameopt", "esc_2253,esc_ctrl,utf8,dump_nostr,dump_der,use_quote,sep_comma_plus_space,sname")
        self.assertEqual(issuer, 'C=US, ST=Arizona, O="Test CA, Inc.", CN=example.com')
        rows = [{**CRTSH[0], "issuer_name": issuer, "serial_number": "00" + printed("-serial").lower()}]
        routes = {**standard_routes(), ("crt.sh", "/?q=example.com"): (200, {}, rows)}
        with self.connected_to(self.serve(close_after_handshake)):
            tls = self.collect(sources=["dns", "tls"])
        self.assertEqual(tls["errors"], [])
        # Both sources write the same ID themselves; the graph does not have to join anything.
        self.assertEqual([tls["tls"][0]["certificate"].partition("@")[2],
                          *(item["value"].partition("@")[2] for item in tls["observations"] if item["kind"] == "certificate")], [issuer] * 2)
        updates = [self.store.ingest_intel("Case", tls), self.run_once(sources=["ct"], routes=routes)[1]]
        self.assertEqual([update["certificates_joined"] for update in updates], [0, 0])
        nodes = self.store.intel_export("Case")["nodes"]
        certificates = [node["value"] for node in nodes if node["kind"] == "certificate"]
        self.assertEqual([value.partition("@")[2] for value in certificates], [issuer])
        self.assertEqual(set(self.store.intel_entity("Case", self.store.intel_find("Case", certificates[0]))["snapshots"]), {"ct", "tls"})
        self.assertEqual([node["value"] for node in nodes if node["kind"] == "organization"], ["Test CA, Inc."])
        # The record keeps its form, so that an update of the program is no change of the certificate.
        self.assertEqual(payload_of(tls, "certificate", "tls")["issuer"], "C=US, O=Test CA, Inc., CN=example.com")


class BlockedCallTests(unittest.TestCase):
    """Finding 13: a hanging name lookup or an address that does not answer must not hold up Cancel."""

    def test_blocking_calls_are_abandoned(self):
        release, closed = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        class LateSocket(socket.socket):
            def close(self):
                super().close()
                closed.set()

        def connect(*args, **kwargs):
            release.wait(10)
            return LateSocket()

        def resolve(*args, **kwargs):
            release.wait(10)
            return []

        def check():
            cancel = threading.Event()
            timer = threading.Timer(0.2, cancel.set)
            timer.start()
            self.addCleanup(timer.cancel)
            started = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "cancelled"):
                intel._fetch("example.com", "/", cancel, 1000, 8.0)
            with self.assertRaisesRegex(intel.SourceError, "timed out"):
                intel._fetch("example.com", "/", None, 1000, 0.2)
            self.assertLess(time.monotonic() - started, 4)

        with self.subTest("name lookup"), mock.patch.object(intel.socket, "getaddrinfo", side_effect=resolve):
            check()
        with self.subTest("connect"), mock.patch.object(intel, "_resolve_public", return_value="127.0.0.1"), \
                mock.patch.object(intel.socket, "create_connection", side_effect=connect):
            check()
        release.set()
        self.assertTrue(closed.wait(5))  # a connection that arrives late is closed, not leaked


class Clock(datetime):
    """datetime whose now() the test sets."""

    current = datetime(2026, 1, 5, 0, 37, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        return cls.current


class ScheduleTests(ReliabilityTestCase):
    """Findings 23, 43, 52, 53, 54 and 85: which items a headless run collects, and how it reports."""

    def watch(self, *names, project="Case", minutes=60):
        return [self.store.add_intel_watch(project, name, minutes, ["dns"], "127.0.0.1") for name in names]

    @staticmethod
    def result(value, observations=(), errors=()):
        return {"seed": {"kind": "domain", "value": value}, "observations": list(observations), "edges": [], "errors": list(errors)}

    def simulate(self, activations, minutes=60, seconds=40):
        """Collect at the given times with a simulated clock; returns the start time of every collection."""
        self.watch("example.com", minutes=minutes)
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE intel_watchlist SET next_run_at = ?", (activations[0].isoformat(),))
        starts = []

        def collect(value, options):
            starts.append(Clock.current)
            Clock.current += timedelta(seconds=seconds)
            return self.result(value)

        with mock.patch.object(intel, "datetime", Clock), mock.patch.object(intel, "collect", side_effect=collect), \
                mock.patch.object(Clock, "current", Clock.current):
            for moment in activations:
                Clock.current = max(moment, Clock.current)
                self.assertEqual(intel.collect_due(self.store, log=lambda line: None), 0)
        self.store.update_intel_watch("Case", self.store.list_intel_watches("Case")[0]["id"], remove=True)
        return starts

    def test_every_hourly_timer_collects_an_hourly_item(self):
        """OnCalendar=hourly with RandomizedDelaySec=10m, plus systemd's default accuracy of one minute."""
        first = datetime(2026, 1, 5, 1, tzinfo=timezone.utc)
        for jitter in (0, 660):
            for seed in range(2):
                delay = random.Random(seed)
                times = [first + timedelta(hours=hour, seconds=delay.uniform(0, jitter)) for hour in range(72)]
                with self.subTest(jitter=jitter, seed=seed):
                    self.assertEqual(len(self.simulate(times)), 72)
        delay = random.Random(3)
        times = [first + timedelta(hours=hour, seconds=delay.uniform(0, 660)) for hour in range(72)]
        self.assertEqual(len(self.simulate(times, minutes=360)), 12)
        self.assertEqual(len(self.simulate(times, minutes=1440)), 3)

    def test_worst_case_delays_still_reach_every_timer(self):
        first = datetime(2026, 1, 5, 1, tzinfo=timezone.utc)
        times = [first + timedelta(hours=hour, minutes=11 * (hour % 2 == 0)) for hour in range(48)]
        self.assertEqual(len(self.simulate(times, seconds=600)), 48)

    def test_frequent_timers_keep_the_interval(self):
        first = datetime(2026, 1, 5, 1, tzinfo=timezone.utc)
        starts = self.simulate([first + timedelta(minutes=5 * step) for step in range(24 * 12)])
        self.assertLessEqual(len(starts), 25)
        self.assertGreaterEqual(len(starts), 24)

    def test_app_timer_never_collects_early(self):
        """The app looks every minute without a tolerance, and counts from the end of the collection."""
        self.watch("example.com")
        now = Clock.current
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE intel_watchlist SET next_run_at = ?", (now.isoformat(),))
        ends = []
        for _ in range(12 * 60):
            for item in self.store.list_intel_watches("Case", due_before=now.isoformat()):
                now += timedelta(seconds=40)
                self.store.update_intel_watch("Case", item["id"], ran_at=now)
                ends.append(now)
            now += timedelta(minutes=1)
        self.assertGreaterEqual(min(later - earlier for earlier, later in zip(ends, ends[1:])), timedelta(minutes=60))
        self.assertGreaterEqual(len(ends), 11)

    def test_every_due_item_is_collected(self):
        self.watch(*(f"d{index}.example.com" for index in range(35)), project="A")
        self.watch(*(f"d{index}.example.com" for index in range(35)), project="B")
        lines = []
        with mock.patch.object(intel, "collect", side_effect=lambda value, options: self.result(value)) as collect:
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 0)
        self.assertEqual((collect.call_count, len(lines)), (70, 70))
        self.assertTrue(all(item["last_run_at"] for item in self.store.list_intel_watches()))

    def test_item_fails_when_no_source_answered(self):
        self.watch("example.com", "example.org")
        failed = {"source": "dns", "subject": "example.com A", "error": "timed out"}
        seen = {"kind": "domain", "value": "example.org", "provenance": "dns", "payload": {}}
        lines = []
        with mock.patch.object(intel, "collect", side_effect=[self.result("example.com", errors=[failed]),
                                                              self.result("example.org", [seen], [failed])]):
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 1)
        self.assertRegex(lines[0], r"^Case: example\.com failed: .*1 source error.*timed out")
        self.assertRegex(lines[1], r"^Case: example\.org collected; 0 change\(s\), 1 source error\(s\)$")
        self.assertEqual(len(self.store.list_results("Case")), 2)

    def test_items_removed_or_paused_during_the_run(self):
        first, second, third, _ = self.watch("a.example", "b.example", "c.example", "d.example")
        collected, lines = [], []

        def collect(value, options):
            collected.append(value)
            if value == "a.example":  # as the GUI does it, on its own connection
                self.store.update_intel_watch("Case", first, remove=True)
                self.store.update_intel_watch("Case", second, remove=True)
                self.store.update_intel_watch("Case", third, enabled=False)
            return self.result(value)
        with mock.patch.object(intel, "collect", side_effect=collect):
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 0, lines)
        self.assertEqual(collected, ["a.example", "d.example"])
        self.assertTrue(any("removed from the watchlist" in line for line in lines))

    def test_database_errors_are_reported_and_do_not_stop_the_run(self):
        self.watch("a.example", "b.example")
        locked = sqlite3.OperationalError("database is locked")
        lines = []
        with mock.patch.object(intel, "collect", side_effect=lambda value, options: self.result(value)), \
                mock.patch.object(self.store, "update_intel_watch", side_effect=locked):
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 2)  # and it ends although nothing advanced
        self.assertEqual(sum("database is locked" in line for line in lines), 2)
        lines.clear()
        with mock.patch.object(self.store, "list_intel_watches", side_effect=locked):
            self.assertEqual(intel.collect_due(self.store, log=lines.append), 1)
        self.assertEqual(lines, ["Could not read the watchlist: database is locked"])


class LoopbackServerTests(unittest.TestCase):
    """Finding 108: the TCP side of a random UDP port can be in use."""

    def test_servers_pick_another_port(self):
        class Busy(socket.socket):
            failures = 0

            def bind(self, address):
                if self.type == socket.SOCK_STREAM and Busy.failures < 3:
                    Busy.failures += 1
                    raise OSError(errno.EADDRINUSE, "Address already in use")
                super().bind(address)

        for create in (lambda: FakeDNS(ZONE), test_dnssec.ReplayResolver):
            Busy.failures = 0
            with mock.patch.object(socket, "socket", Busy):
                server = create()
            self.addCleanup(server.close)
            self.assertEqual((Busy.failures, server.udp.getsockname()[1]), (3, server.tcp.getsockname()[1]))

    def test_every_port_that_one_protocol_gets_is_reserved_for_the_other(self):
        for refused in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            class Reserved(socket.socket):
                def bind(self, address):
                    if self.type == refused and address[1]:
                        raise PermissionError(errno.EACCES, "An attempt was made to access a socket in a way forbidden")
                    super().bind(address)

            with self.subTest(refused=refused):
                with mock.patch.object(socket, "socket", Reserved):
                    server = FakeDNS(ZONE)
                self.addCleanup(server.close)
                self.assertEqual(server.udp.getsockname(), server.tcp.getsockname())


if __name__ == "__main__":
    unittest.main()
