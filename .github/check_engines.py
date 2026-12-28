"""Checks a `scan --json` result from CI's end-to-end engine job.

Every requested engine must have finished, and the engines that have something
to find in testdata/vulnerable must have found it. Gitleaks and Trufflehog are
held only to finishing: the fixture deliberately holds no credentials (see its
README), so zero is their correct answer.

With a third argument, the offline run is compared with the online one: the
same engines must find something, and Trivy and OSV, whose data was prepared
from the same sources, must not lose more than a few findings to it.
"""
import collections
import json
import sys

MUST_FIND = ["semgrep", "trivy", "osv", "checkov"]


def counts(doc):
    c = collections.Counter()
    for f in doc["findings"]:
        c[f["engine"]] += 1
        for e in f.get("also_reported_by", []):
            c[e] += 1
    return c


path, label = sys.argv[1], sys.argv[2]
doc = json.load(open(path))
failed = doc["gate"].get("failed_engines") or []
if failed:
    sys.exit(f"{label}: engines did not finish: {failed}")
got = counts(doc)
print(f"{label}: findings per engine: {dict(got)}")
missing = [e for e in MUST_FIND if got[e] == 0]
if missing:
    sys.exit(f"{label}: ran and found nothing, on a fixture built to be found: {missing}")

if len(sys.argv) > 3:
    online = counts(json.load(open(sys.argv[3])))
    for e in ["trivy", "osv"]:
        if got[e] < online[e] * 0.9:
            sys.exit(f"offline {e} found {got[e]}, online found {online[e]}: offline data is incomplete")
print(f"{label}: ok")
