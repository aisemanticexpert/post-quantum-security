"""check_findings - an agent may only report what is really there.
      python agents/check_findings.py FOLDER findings.jsonl
  Every finding must quote a line. We open the file and look.
"""
import json
import os
import sys

JOBS = {"key exchange", "key transport", "signature", "hash", "bulk encryption", "unknown"}


def check(root, f):
    path = os.path.realpath(os.path.join(root, f.get("file", "")))
    if not path.startswith(os.path.realpath(root) + os.sep): return "outside the folder"
    if not os.path.isfile(path): return "no such file"
    with open(path, encoding="utf-8", errors="replace") as fh: lines = fh.read().splitlines()
    n = f.get("line")
    if not isinstance(n, int) or not 1 <= n <= len(lines): return "no such line"
    if not f.get("quote") or f["quote"].strip() != lines[n - 1].strip(): return "the quote is not what line %d says" % n
    if f.get("job") not in JOBS: return "unknown job"
    if f.get("algorithm", "").lower().split("-")[0] not in lines[n - 1].lower() and f.get("confidence") == "high":
        return "claims high confidence, but the line does not name %s" % f.get("algorithm")
    if f.get("confidence") != "high" and not f.get("question"): return "unsure, and asks no question"
    return None


if __name__ == "__main__":
    root, bad = sys.argv[1], 0
    with open(sys.argv[2], encoding="utf-8") as fh: findings = [json.loads(x) for x in fh if x.strip()]
    for i, f in enumerate(findings, 1):
        why = check(root, f)
        bad += why is not None
        print("%2d %-8s %s:%s %s" % (i, "REJECT" if why else "ok", f.get("file"), f.get("line"), why or f.get("algorithm")))
    print("%d of %d findings accepted" % (len(findings) - bad, len(findings)))
    sys.exit(1 if bad else 0)
