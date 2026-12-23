"""Record DNSSEC responses from the BIND test hierarchy into dnssec_bind.json.

Usage (Linux with BIND 9 installed; binds 127.0.0.1:53 and :5353, so run it in a private network
namespace: unshare -rn, then ip link set lo up):
    DNSSEC_FIXTURE_DIR=$(mktemp -d) bash tests/fixtures/dnssec_bind_hierarchy.sh
    DNSSEC_FIXTURE_DIR=... python tests/fixtures/record_dnssec_fixture.py
Each response was obtained with DO=1 and CD=1, so the recorded data is what an unvalidated
recursive answer contains; tests replay it at the recorded time so signatures stay valid.
"""
import base64
import json
import os
from pathlib import Path
import subprocess
import time
from unittest import mock

from networkluki_cyberlab import intel

CASES = ["secure.test", "www.secure.test", "host.wild.secure.test", "nonexistent.secure.test", "p384.test",
         "rsa512.test", "insecure.test", "bogus.test", "expired.test", "legacy.test", "unsigned.secure.test",
         "child.p384.test", "x.ent.p384.test", "ent.p384.test", "a.wild.p384.test", "missing.p384.test",
         "tampered.test", "iter.test",
         # aliases: same zone, two in a row, signed, unsigned, missing and forged targets, wildcard, DNAME
         "corp.test", "web.corp.test", "www.corp.test", "deep.corp.test", "partner.corp.test", "cdn.corp.test",
         "gone.corp.test", "broken.corp.test", "host.apps.corp.test", "random.corp.test", "old.corp.test",
         "x.old.corp.test", "edge.ext.corp.test", "www.corp3.test", "host.apps.corp3.test", "old.corp3.test",
         "x.old.corp3.test", "host.apps.opt.test",
         # existing names beside wildcards, nested wildcards
         "vpn.corp.test", "acme.test", "vpn.acme.test", "foo.acme.test", "zzz.eu.acme.test", "eu.acme.test",
         "foo.corp3.test", "zzz.eu.corp3.test",
         # a delegated _dmarc: unsigned (NSEC, NSEC3, NSEC3 opt-out) and signed; a name in an opt-out span
         "dele.test", "corp3.test", "opt.test", "sdele.test", "missing.opt.test"]


def oracle(name: str) -> dict[str, str]:
    """BIND's verdict for every record set that CyberLab collects for the name."""
    verdicts = {}
    for label in ("A", "AAAA", "CAA", "DMARC", "MX", "NS", "SOA", "TXT"):
        question = [f"_dmarc.{name}", "TXT"] if label == "DMARC" else [name, label]
        out = subprocess.run(["dig", "+dnssec", "+time=3", "+tries=1", "-p", "5353", "@127.0.0.1", *question],
                             capture_output=True, text=True, check=True).stdout
        verdicts[label] = ("bogus" if "status: SERVFAIL" in out else
                           "secure" if " ad" in out.split("flags:")[1].split(";")[0] else "insecure")
    return verdicts


def main() -> None:
    directory = Path(os.environ["DNSSEC_FIXTURE_DIR"])
    tag, algorithm, digest_type, digest = directory.joinpath("root.ds").read_text().split()[3:7]
    responses, original = {}, intel.dns_query

    def recording(resolver, name, rtype, cancel=None, timeout=intel.DNS_TIMEOUT, *, dnssec=False):
        result = original(resolver, name, rtype, cancel, timeout, dnssec=dnssec)
        if dnssec:
            responses[f"{name.lower()}|{rtype}"] = base64.b64encode(result["raw"]).decode()
        return result

    anchors = ((int(tag), int(algorithm), int(digest_type), digest),)
    now = int(time.time())
    with mock.patch.object(intel, "DNS_PORT", 5353), mock.patch.object(intel, "dns_query", recording):
        for name in CASES:
            intel.collect(name, {"resolver": "127.0.0.1", "sources": ["dns", "dnssec"], "trust_anchors": anchors})
    rrsets = {name: oracle(name) for name in CASES}
    verdicts = {name: next(v for v in ("bogus", "insecure", "secure") if v in found.values()) for name, found in rrsets.items()}
    document = {"generated_by": "tests/fixtures/dnssec_bind_hierarchy.sh with " +
                subprocess.run(["named", "-v"], capture_output=True, text=True).stdout.strip(),
                "recorded_at": now, "trust_anchor": [int(tag), int(algorithm), int(digest_type), digest],
                "bind_verdicts": verdicts, "bind_rrsets": rrsets, "responses": dict(sorted(responses.items()))}
    target = Path(__file__).with_name("dnssec_bind.json")
    target.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(f"{len(responses)} responses, {target.stat().st_size:,} bytes -> {target}")


if __name__ == "__main__":
    main()
