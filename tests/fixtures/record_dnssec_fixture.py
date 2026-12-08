"""Record DNSSEC responses from the BIND test hierarchy into dnssec_bind.json.

Usage (Linux with BIND 9 installed; binds 127.0.0.1:53 and :5353):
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
         "tampered.test", "iter.test"]


def oracle(name: str) -> str:
    verdicts = set()
    for rtype in ("A", "AAAA", "MX", "TXT"):
        out = subprocess.run(["dig", "+dnssec", "+time=3", "+tries=1", "-p", "5353", "@127.0.0.1", name, rtype],
                             capture_output=True, text=True, check=True).stdout
        verdicts.add("bogus" if "status: SERVFAIL" in out else
                     "secure" if " ad" in out.split("flags:")[1].split(";")[0] else "insecure")
    return next(v for v in ("bogus", "insecure", "secure") if v in verdicts)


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
    document = {"generated_by": "tests/fixtures/dnssec_bind_hierarchy.sh with " +
                subprocess.run(["named", "-v"], capture_output=True, text=True).stdout.strip(),
                "recorded_at": now, "trust_anchor": [int(tag), int(algorithm), int(digest_type), digest],
                "bind_verdicts": {name: oracle(name) for name in CASES}, "responses": dict(sorted(responses.items()))}
    target = Path(__file__).with_name("dnssec_bind.json")
    target.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(f"{len(responses)} responses, {target.stat().st_size:,} bytes -> {target}")


if __name__ == "__main__":
    main()
