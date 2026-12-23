"""One certificate is one entity: the ID that live TLS and Certificate Transparency share, and what 0.3.1 stored.

Names and IDs are written out as OpenSSL printed them and as 0.3.1 stored them, not computed by the code under test.
"""

from pathlib import Path
import tempfile
import unittest
from unittest import mock

from networkluki_cyberlab import intel
from networkluki_cyberlab.storage import Store

SERIAL = "0faa3b"
WHOLE = 'C=US, ST=Arizona, L=Scottsdale, O="GoDaddy.com, Inc.", OU=http://certs.example/, CN=Test CA - G2'
SHORT = "C=US, O=GoDaddy.com, Inc., CN=Test CA - G2"
CERTIFICATE, FORMER = f"faa3b@{WHOLE}", f"faa3b@{SHORT}"
ISSUER, CUT = "GoDaddy.com, Inc.", "GoDaddy.com"

# (parts from ssl.SSLSocket.getpeercert, the same name from "openssl x509 -issuer" with crt.sh's print flags)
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
                               ("CN=O=x", None), ('C=US, O="cut off [truncated]', None), ("", None)):
            with self.subTest(name):
                self.assertEqual(intel._issuer_org(name), expected)

    def test_former_id(self):
        self.assertEqual(intel.former_certificate(CERTIFICATE), (FORMER, CUT, ISSUER))
        same = "3ab@C=US, O=Let's Encrypt, CN=R11"
        self.assertEqual(intel.former_certificate(same), (same, "Let's Encrypt", "Let's Encrypt"))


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
        return self.store.ingest_intel(project, run(*arguments, **options))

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
        self.store_duplicate()
        update = self.ingest("ct", "1@C=US, O=Other, CN=Other", "Other")
        self.assertEqual((update["certificates_joined"], update["changes"]), (1, 0))
        self.assertEqual(self.graph()[0], {"certificate": ["1@C=US, O=Other, CN=Other", CERTIFICATE], "organization": [ISSUER, "Other"]})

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

    def test_an_organization_that_something_else_names_stays(self):
        self.store_duplicate()
        self.store.ingest_intel("Case", {
            "seed": {"kind": "domain", "value": "example.com"}, "observations": [], "coverage": [],
            "edges": [{"source": ["domain", "example.com"], "relation": "registered_with", "target": ["organization", CUT], "provenance": "rdap"}]})
        entities, relations = self.graph()
        self.assertEqual(entities, {"certificate": [CERTIFICATE], "organization": [CUT, ISSUER]})
        self.assertEqual([key[:2] for key in relations if key[2] == CUT], [("example.com", "registered_with")])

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


if __name__ == "__main__":
    unittest.main()
