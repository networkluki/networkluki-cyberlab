"""One certificate is one entity: the ID that live TLS and Certificate Transparency share, and what 0.3.1 stored.

Names and IDs are written out as OpenSSL printed them and as 0.3.1 stored them, not computed by the code under test.
"""

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

from networkluki_cyberlab import intel
from networkluki_cyberlab.storage import Store

SERIAL = "0faa3b"
WHOLE = 'C=US, ST=Arizona, L=Scottsdale, O="GoDaddy.com, Inc.", OU=http://certs.example/, CN=Test CA - G2'
SHORT = "C=US, O=GoDaddy.com, Inc., CN=Test CA - G2"
CERTIFICATE, FORMER = f"faa3b@{WHOLE}", f"faa3b@{SHORT}"
ISSUER, CUT = "GoDaddy.com, Inc.", "GoDaddy.com"

# (parts from ssl.SSLSocket.getpeercert, the same name from X509_NAME_print_ex with the flags of crt.sh's libx509pq)
NAMES = ((
    ((("countryName", "US"),), (("stateOrProvinceName", "Arizona"),), (("localityName", "Scottsdale"),),
     (("organizationName", "GoDaddy.com, Inc."),), (("organizationalUnitName", "http://certs.example/"),), (("commonName", "Test CA - G2"),)),
    WHOLE), (
    ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),), (("commonName", "R11"),)),
    "C=US, O=Let's Encrypt, CN=R11"), (
    ((("organizationName", 'Foo "Bar" Inc'),), (("commonName", "a\\b"),)), 'O=Foo \\"Bar\\" Inc, CN=a\\\\b'), (
    ((("organizationName", 'Foo "Bar", Inc'),), (("commonName", "a;b<c>d+e=f"),)), 'O="Foo \\"Bar\\", Inc", CN="a;b<c>d+e=f"'), (
    ((("organizationName", " lead"),), (("organizationalUnitName", "trail "),), (("commonName", "#hash"),), (("localityName", "mid#dle"),)),
    'O=" lead", OU="trail ", CN="#hash", L=mid#dle'), (
    ((("countryName", "SE"),), (("organizationName", "Göteborgs Åkeri AB"),), (("commonName", "例え"),)),
    "C=SE, O=Göteborgs Åkeri AB, CN=例え"), (
    ((("organizationName", "tab\there"),), (("commonName", "x"),)), "O=tab\\09here, CN=x"), (
    ((("countryName", "US"),), (("organizationName", "Multi"), ("organizationalUnitName", "Unit")), (("commonName", "x"),)),
    "C=US, O=Multi + OU=Unit, CN=x"), (
    ((("organizationName", "a+b"),), (("organizationalUnitName", "a=b"),), (("commonName", "#"),)), 'O="a+b", OU=a=b, CN=#'), (
    ((("organizationName", "CA \n"),), (("organizationalUnitName", " "),), (("commonName", "a\x7f"),)), 'O=CA \\0A, OU=" ", CN=a\\7F'), (
    ((("rfc822Mailbox", "a@b.example"),), (("uniqueIdentifier", "u"),), (("countryCode3c", "USA"),), (("countryCode3n", "840"),)),
    "mail=a@b.example, uid=u, c3=USA, n3=840"), (
    ((("organizationName", "a;b"),), (("organizationalUnitName", "a<b"),), (("commonName", "a>b"),)), 'O="a;b", OU="a<b", CN="a>b"'), (
    ((("organizationName", "A, B"),), (("x500UniqueIdentifier", b"EXA010101AB\xab"),), (("x500UniqueIdentifier", None),), (("1.2.3.4.5.6", "x, y"),)),
    'O="A, B", x500UniqueIdentifier=#030D004558413031303130314142AB, x500UniqueIdentifier=#030100, 1.2.3.4.5.6="x, y"'), (
    ((("x500UniqueIdentifier", b"a" * 126),), (("x500UniqueIdentifier", b"a" * 127),), (("x500UniqueIdentifier", b"a" * 255),)),
    f"x500UniqueIdentifier=#037F00{'61' * 126}, x500UniqueIdentifier=#03818000{'61' * 127}, x500UniqueIdentifier=#0382010000{'61' * 255}"), (
    ((("domainComponent", "com"),), (("emailAddress", "a@b.example"),), (("streetAddress", "Gatan 1"),),
     (("organizationIdentifier", "VATES-1"),), (("givenName", "g"),), (("surname", "s"),), (("userId", "u"),),
     (("jurisdictionCountryName", "US"),), (("jurisdictionStateOrProvinceName", "DE"),), (("jurisdictionLocalityName", "W"),)),
    "DC=com, emailAddress=a@b.example, street=Gatan 1, organizationIdentifier=VATES-1, GN=g, SN=s, UID=u, "
    "jurisdictionC=US, jurisdictionST=DE, jurisdictionL=W"))


class IssuerNameTests(unittest.TestCase):
    def test_issuer_is_written_as_crt_sh_writes_it(self):
        for parts, name in NAMES:
            with self.subTest(name):
                self.assertEqual(intel._issuer_name(parts), name)
                organization = next((value for rdn in parts for key, value in rdn if key == "organizationName"), None)
                self.assertEqual(intel._issuer_org(name), organization)
                self.assertEqual(len(intel._dn_attributes(name)), sum(len(rdn) for rdn in parts))

    def test_only_an_attribute_is_the_organization(self):
        for name, expected in (('CN="x, O=wrong", O=Right', "Right"), ('CN="a \\", O=wrong", O="R, i"', "R, i"),
                               ("CN=O=x", None), ('C=US, O="cut off [truncated]', None), ("", None), ("O=First, O=Second", "First"),
                               (f"L={'x' * 1500}, O=After a long one", "After a long one")):
            with self.subTest(name):
                self.assertEqual(intel._issuer_org(name), expected)

    def test_former_id_and_organizations(self):
        # What the functions of 0.3.1 gave for the same certificates: the ID, and the organizations from live TLS and crt.sh.
        for name, former, tls, ct, now in (
                (WHOLE, SHORT, CUT, ISSUER, ISSUER),
                ("C=US, O=Let's Encrypt, CN=R11", "C=US, O=Let's Encrypt, CN=R11", *["Let's Encrypt"] * 3),
                ('C=RU, O=OOO \\"Foo\\", CN=x', 'C=RU, O=OOO "Foo", CN=x', 'OOO "Foo', 'OOO \\"Foo\\', 'OOO "Foo"'),
                ("ST=x, O=A  B, CN=x", "O=A  B, CN=x", "A B", "A B", "A B"),
                ("ST=x, O=A\\u00a0B, CN=C\\u00a0D", "O=A\\u00a0B, CN=C\\u00a0D", "A B", "A\\u00a0B", "A B"),
                ("O=A \\\\u00a0, CN=x", "O=A \\u00a0, CN=x", "A \\u00a0", "A \\\\u00a0", "A \\u00a0"),
                ('O="Foo, Privacy Ltd", CN=x', "O=Foo, Privacy Ltd, CN=x", "Foo", None, None),
                ("O=Multi + OU=Unit, CN=x", "O=Multi, CN=x", "Multi", "Multi + OU=Unit", "Multi")):
            with self.subTest(name):
                self.assertEqual(intel.former_certificate(f"3ab@{name}"), (f"3ab@{former}", {"tls": tls, "ct": ct}, now))
        # A longer name is cut, as 0.3.1 cut the IDs from crt.sh, which stay as they are; then nothing former can be told.
        for length, expected in ((200, "O=" + "x" * 198), (201, "O=" + "x" * 198 + " [truncated]")):
            self.assertEqual(intel._cert_id("0" + SERIAL, "O=" + "x" * (length - 2)), f"faa3b@{expected}")
        cut = '3ab@C=US, ST=x, O="A, B", CN=c [truncated]'
        self.assertEqual(intel.former_certificate(cut), (cut, {}, None))

    def test_a_long_name_costs_little_and_keeps_its_organization(self):
        rows = [{"id": 3, "issuer_name": f"L={'x' * 400}, O=After a long one", "name_value": "example.com", "serial_number": "03"},
                {"id": 2, "issuer_name": "CN=" + "a" * 3_000_000, "name_value": "example.com", "serial_number": "01"},
                {"id": 1, "issuer_name": 'O="' + "a, " * 1_000_000, "name_value": "example.com", "serial_number": "02"},
                {"id": 0, "issuer_name": WHOLE, "name_value": "example.com", "serial_number": SERIAL}]
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        self.assertEqual([intel._issuer_org(row["issuer_name"]) for row in rows], ["After a long one", None, None, ISSUER])
        self.assertLess(tracemalloc.get_traced_memory()[1], 1_000_000)
        state = intel._Collection("domain", "example.com")
        with mock.patch.object(intel, "https_json", return_value=rows):
            intel._collect_ct(state, "example.com", None, None)
        self.assertEqual((state.errors, len([item for item in state.observations if item["kind"] == "certificate"])), ([], 4))
        self.assertEqual({edge["target"][1] for edge in state.edges if edge["relation"] == "issued_by"}, {"After a long one", ISSUER})


def run(source, certificate, organization, *, names=("example.com",), address="93.184.216.34", observed=True):
    """The part of a collection that one source reports about one certificate."""
    cert = ["certificate", certificate]
    edges = [(cert, "covers", ["domain", name]) for name in names] + [(cert, "issued_by", ["organization", organization])]
    if source == "tls":
        edges.append((["ip", address], "presents", cert))
    return {"seed": {"kind": "domain", "value": "example.com"},
            "observations": [{"kind": "certificate", "value": certificate, "provenance": source,
                              "payload": {"issuer": SHORT if source == "tls" else WHOLE, "names": list(names)}}] if observed else [],
            "edges": [{"source": edge[0], "relation": edge[1], "target": edge[2], "provenance": source} for edge in edges],
            "coverage": [{"kind": "certificate", "value": certificate, "provenance": source, "direction": "out"}]}


class StoredCertificateTests(unittest.TestCase):
    """Graphs that 0.3.1 or earlier stored."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(Path(directory.name))

    def ingest(self, *arguments, project="Case", **options):
        update = self.store.ingest_intel(project, run(*arguments, **options))
        finished = datetime.now(timezone.utc)
        while datetime.now(timezone.utc) <= finished:  # the next run has a later time, also if the clock advances in steps
            time.sleep(0.001)
        return update

    def ingest_as_before(self, *arguments, **options):
        """Store a run as 0.3.1 did, which never joined certificates."""
        with mock.patch.object(Store, "_join_former_certificates", return_value=0):
            return self.ingest(*arguments, **options)

    def graph(self, project="Case"):
        """Entities by kind, and relations with their dates."""
        graph = self.store.intel_export(project)
        nodes = {node["id"]: node for node in graph["nodes"]}
        return ({kind: sorted(node["value"] for node in nodes.values() if node["kind"] == kind) for kind in ("certificate", "organization")},
                {(nodes[edge["source"]]["value"], edge["relation"], nodes[edge["target"]]["value"], edge["provenance"]):
                 (edge["first_seen"], edge["last_seen"], edge["ended_at"]) for edge in graph["edges"]})

    def detail(self, value, project="Case"):
        return self.store.intel_entity(project, self.store.intel_find(project, value))

    def store_duplicate(self):
        """What two runs of 0.3.1 stored: a TLS entity whose names changed, and its CT twin."""
        self.ingest_as_before("tls", FORMER, CUT, names=("example.com", "old.example.com"))
        self.ingest_as_before("tls", FORMER, CUT)
        self.ingest_as_before("ct", CERTIFICATE, ISSUER)

    def test_first_run_joins_a_duplicate_without_a_change(self):
        self.store_duplicate()
        _, before = self.graph()
        former = self.detail(FORMER)
        for source, joined in (("tls", 1), ("tls", 0), ("ct", 0)):
            update = self.ingest(source, CERTIFICATE, ISSUER)
            self.assertEqual({key: update[key] for key in ("certificates_joined", "changes", "snapshots_new", "edges_new", "edges_ended")},
                             {"certificates_joined": joined, "changes": 0, "snapshots_new": 0, "edges_new": 0, "edges_ended": 0})
        entities, relations = self.graph()
        self.assertEqual(entities, {"certificate": [CERTIFICATE], "organization": [ISSUER]})
        self.assertEqual(set(relations), {
            (CERTIFICATE, "covers", "example.com", "ct"), (CERTIFICATE, "covers", "example.com", "tls"),
            (CERTIFICATE, "covers", "old.example.com", "tls"), (CERTIFICATE, "issued_by", ISSUER, "ct"),
            (CERTIFICATE, "issued_by", ISSUER, "tls"), ("93.184.216.34", "presents", CERTIFICATE, "tls")})
        for (source, relation, target, provenance), dates in relations.items():
            names = {CERTIFICATE: FORMER, ISSUER: CUT} if provenance == "tls" else {}
            stored = before[(names.get(source, source), relation, names.get(target, target), provenance)]
            self.assertEqual((dates[0], dates[2]), (stored[0], stored[2]))  # first seen and ended
        self.assertIsNotNone(relations[(CERTIFICATE, "covers", "old.example.com", "tls")][2])
        detail = self.detail(CERTIFICATE)
        self.assertEqual({source: item["versions"] for source, item in detail["snapshots"].items()}, {"ct": 1, "tls": 2})
        self.assertEqual(detail["first_seen"], former["first_seen"])
        self.assertEqual(self.detail(ISSUER)["first_seen"], former["first_seen"])
        self.assertEqual([change["change"] for change in detail["changes"]], [change["change"] for change in former["changes"]])
        self.assertEqual({change["change"]["type"] for change in detail["changes"]}, {"observation_changed", "relation_ended"})

    def test_a_collection_of_something_else_joins_what_is_stored(self):
        for prefix in ("", "2"):  # two certificates, one seen by crt.sh last and one by live TLS last
            for source, certificate, organization in (("tls", FORMER, CUT), ("ct", CERTIFICATE, ISSUER))[::-1 if prefix else 1]:
                self.ingest_as_before(source, prefix + certificate, organization)
        expected = {value: {key: function(self.detail(value)[key], self.detail(former)[key])
                            for key, function in (("first_seen", min), ("last_seen", max))}
                    for value, former in ((CERTIFICATE, FORMER), ("2" + CERTIFICATE, "2" + FORMER))}
        expected[ISSUER] = {"first_seen": expected[CERTIFICATE]["first_seen"], "last_seen": expected["2" + CERTIFICATE]["last_seen"]}
        update = self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other")
        self.assertEqual((update["certificates_joined"], update["changes"]), (2, 0))
        self.assertEqual(self.graph()[0], {"certificate": ["1@C=US, O=Other, CN=Other", "2" + CERTIFICATE, CERTIFICATE],
                                           "organization": [ISSUER, "Other"]})
        for value, dates in expected.items():  # joining is no observation
            self.assertEqual({key: self.detail(value)[key] for key in dates}, dates)
        summary = intel.run_summary({"module": "intel"}, update)
        self.assertEqual(summary["graph_update"]["certificates_joined"], 2)  # where the guide says it is

    def test_an_organization_keeps_the_later_of_two_dates(self):
        self.store_duplicate()  # crt.sh last
        last = self.detail(ISSUER)["last_seen"]
        self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other")
        self.assertEqual(self.detail(ISSUER)["last_seen"], last)

    def test_a_pair_in_which_both_sources_read_the_organization_wrongly(self):
        name = 'emailAddress=ca@example.com, O=OOO \\"Foo\\", CN=x'
        for project in ("Case", "Second"):
            self.ingest_as_before("tls", '3ab@O=OOO "Foo", CN=x', 'OOO "Foo', project=project)
            self.ingest_as_before("ct", f"3ab@{name}", 'OOO \\"Foo\\', project=project)
        before = self.store.intel_export("Case")
        update = self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other", project="Second")
        self.assertEqual((update["certificates_joined"], update["changes"]), (1, 0))
        self.assertEqual(self.graph("Second")[0],
                         {"certificate": ["1@C=US, O=Other, CN=Other", f"3ab@{name}"], "organization": ['OOO "Foo"', "Other"]})
        self.assertEqual(self.store.intel_export("Case"), before)

    def test_an_older_version_in_between_leaves_no_change(self):
        certificate, wrong, right = '3ab@O=OOO \\"Foo\\", CN=x', 'OOO \\"Foo\\', 'OOO "Foo"'
        self.ingest("ct", certificate, right)
        self.ingest_as_before("ct", certificate, wrong)  # ends the right relation and adds the wrong one at the same time
        self.assertEqual(self.ingest("ct", certificate, right)["changes"], 0)
        entities, relations = self.graph()
        self.assertEqual(entities["organization"], [right])
        self.assertIsNone(relations[(certificate, "issued_by", right, "ct")][2])

    def test_a_value_that_cannot_be_an_id_is_skipped(self):
        self.ingest_as_before("tls", FORMER, CUT)
        # The last three have the same former ID as the certificate, but one is no text line, one too long, and one no certificate.
        for kind, value, skipped in (("certificate", None, 1), ("certificate", 7, 1), ("certificate", CERTIFICATE.replace("OU=", "OU=\n"), 1),
                                     ("certificate", CERTIFICATE.replace("OU=", "OU=" + "x" * 512), 1), ("organization", CERTIFICATE, 0)):
            with self.subTest(kind=kind, value=value):
                collection = run("ct", CERTIFICATE, ISSUER)
                collection["observations"][0].update(kind=kind, value=value)
                collection["edges"], collection["coverage"] = [], []
                update = self.store.ingest_intel("Case", collection)
                self.assertEqual((update["certificates_joined"], update["skipped_total"]), (0, skipped))
        self.assertEqual(self.graph()[0]["certificate"], [FORMER])

    def test_a_certificate_without_a_twin_gets_its_whole_name(self):
        for source in ("tls", "ct"):
            with self.subTest(source):
                self.ingest("tls", FORMER, CUT, project=source)
                former = self.detail(FORMER, source)
                update = self.ingest(source, CERTIFICATE, ISSUER, project=source)
                self.assertEqual((update["certificates_joined"], update["changes"]), (1, 0))
                detail = self.detail(CERTIFICATE, source)
                self.assertEqual((detail["id"], detail["first_seen"]), (former["id"], former["first_seen"]))
                self.assertEqual(self.graph(source)[0], {"certificate": [CERTIFICATE], "organization": [ISSUER]})

    def test_going_back_to_an_older_version_and_forward_again(self):
        both, one = ("example.com", "www.example.com"), ("example.com",)
        now, before = (CERTIFICATE, ISSUER), (FORMER, CUT)
        for title, runs, ended in (("the last run saw the name", ((now, both), (now, one), (before, both)), False),
                                   ("the last run ended the name", ((now, both), (before, both), (now, one)), True)):
            with self.subTest(title):
                for certificate, names in runs:
                    self.ingest_as_before("tls", *certificate, names=names, project=title)
                entities, relations = self.graph(title)
                self.assertEqual(entities["certificate"], sorted((CERTIFICATE, FORMER)))
                first = min(dates[0] for dates in relations.values())
                last = max(dates[1] for dates in relations.values())
                update = self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other", project=title)
                self.assertEqual((update["certificates_joined"], update["changes"]), (1, 0))
                entities, relations = self.graph(title)
                self.assertEqual(entities["certificate"], ["1@C=US, O=Other, CN=Other", CERTIFICATE])
                self.assertEqual(len([key for key in relations if key[0] == CERTIFICATE]), 3)
                self.assertEqual(relations[(CERTIFICATE, "issued_by", ISSUER, "tls")], (first, last, None))
                dates = relations[(CERTIFICATE, "covers", "www.example.com", "tls")]
                self.assertEqual((dates[0], dates[2] is not None), (first, ended))

    def test_only_a_former_tls_id_is_joined(self):
        # crt.sh gave this ID itself, so it is the whole name of another issuer.
        self.ingest("ct", FORMER.replace(", Inc.", ""), CUT)
        self.ingest("tls", FORMER.replace(", Inc.", ""), CUT)
        plain = CERTIFICATE.replace('"GoDaddy.com, Inc."', "GoDaddy.com")
        self.assertEqual(self.ingest("ct", plain, CUT)["certificates_joined"], 0)
        self.assertEqual(self.graph()[0]["certificate"], sorted([FORMER.replace(", Inc.", ""), plain]))
        # Another serial number is another certificate, and another project has its own graph.
        self.ingest("tls", "2" + FORMER, CUT, project="Second")
        self.assertEqual(self.ingest("ct", CERTIFICATE, ISSUER, project="Second")["certificates_joined"], 0)
        self.ingest("tls", FORMER, CUT, project="Third")
        self.assertEqual(self.ingest("ct", CERTIFICATE, ISSUER, project="Second")["certificates_joined"], 0)
        self.assertEqual(self.graph("Third")[0], {"certificate": [FORMER], "organization": [CUT]})
        # Two issuers that differ only in what the former ID left out: it belongs to one of them.
        collection = run("ct", CERTIFICATE, ISSUER)
        collection["observations"].append({**collection["observations"][0], "value": CERTIFICATE.replace("Scottsdale", "Phoenix")})
        self.ingest_as_before("tls", FORMER, CUT, project="Fourth")
        self.assertEqual(self.store.ingest_intel("Fourth", collection)["certificates_joined"], 1)
        self.assertEqual(self.graph("Fourth")[0]["certificate"], sorted(item["value"] for item in collection["observations"]))
        # An ID that did not change is not joined, however often it is seen.
        for _ in range(2):
            self.assertEqual(self.ingest("tls", "3ab@C=US, O=Let's Encrypt, CN=R11", "Let's Encrypt", project="Third")["certificates_joined"], 0)

    def test_an_organization_that_something_else_names_stays(self):
        self.store_duplicate()
        self.ingest_as_before("tls", "2" + FORMER, CUT)  # the whole name of its issuer is not known yet
        before = self.detail(CUT)
        update = self.ingest("ct", CERTIFICATE, ISSUER)
        self.assertEqual((update["certificates_joined"], update["changes"]), (1, 0))
        entities, relations = self.graph()
        self.assertEqual(entities, {"certificate": ["2" + FORMER, CERTIFICATE], "organization": [CUT, ISSUER]})
        self.assertEqual([key[:2] for key in relations if key[2] == CUT], [("2" + FORMER, "issued_by")])
        self.assertEqual((self.detail(CUT)["id"], self.detail(CUT)["first_seen"]), (before["id"], before["first_seen"]))

    def test_organizations_that_were_read_wrongly_are_replaced_without_a_change(self):
        for title, source, before, now, wrong, right in (
                ("quotation marks", "ct", 'C=RU, O=OOO \\"Foo\\", CN=x', None, 'OOO \\"Foo\\', 'OOO "Foo"'),
                ("quotation marks in live TLS", "tls", 'C=RU, O=OOO "Foo", CN=x', 'C=RU, O=OOO \\"Foo\\", CN=x', 'OOO "Foo', 'OOO "Foo"'),
                ("two attributes in one", "ct", "O=Multi + OU=Unit, CN=x", None, "Multi + OU=Unit", "Multi"),
                ("a character that is not printed", "tls", "O=A, CN=C\\u00a0D", "ST=x, O=A, CN=C\\u00a0D", "A", "A"),
                ("a covered domain's name", "tls", "O=example.com, Inc., CN=x", 'O="example.com, Inc.", CN=x', "example.com", "example.com, Inc."),
                ("a name that is not stored", "tls", "O=Foo, Privacy Ltd, CN=x", 'O="Foo, Privacy Ltd", CN=x', "Foo", None)):
            with self.subTest(title):
                self.ingest_as_before(source, f"3ab@{before}", wrong, project=title)
                first = {dates[0] for dates in self.graph(title)[1].values()}
                collection = run(source, f"3ab@{now or before}", right)
                collection["edges"] = [edge for edge in collection["edges"] if edge["target"] != ["organization", None]]
                update = self.store.ingest_intel(title, collection)
                self.assertEqual((update["certificates_joined"], update["changes"]), (int(now is not None), 0))
                entities, relations = self.graph(title)
                self.assertEqual(entities, {"certificate": [f"3ab@{now or before}"], "organization": [right] if right else []})
                self.assertEqual({dates[0] for dates in relations.values()}, first)

    def test_a_rejected_collection_joins_nothing(self):
        self.store_duplicate()
        before = self.store.intel_export("Case")
        collection = run("tls", CERTIFICATE, ISSUER)
        collection["edges"].append({**collection["edges"][0], "relation": "unknown"})
        with self.assertRaisesRegex(ValueError, "Invalid intelligence relation"):
            self.store.ingest_intel("Case", collection)
        self.assertEqual(self.store.intel_export("Case"), before)

    def test_a_view_on_the_joined_entity_shows_the_seeds(self):
        self.store_duplicate()
        former = self.detail(FORMER)["id"]
        self.assertEqual(self.store.intel_graph("Case", former)["focus"], former)
        self.ingest("tls", CERTIFICATE, ISSUER)
        self.assertEqual(self.store.intel_graph("Case", former), self.store.intel_graph("Case"))
        self.assertTrue(self.store.intel_graph("Case", former)["nodes"])
        self.assertEqual(self.store.intel_graph("Other", former)["nodes"], [])
        other = self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other", project="Other")["seed_entity_id"]
        self.assertEqual(self.store.intel_graph("Case", other), self.store.intel_graph("Case"))  # no view into another project


if __name__ == "__main__":
    unittest.main()
