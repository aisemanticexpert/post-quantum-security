"""pqscan - find the cryptography in a folder, write a CBOM, rank the risk, draft the plan.

      python migrate/pqscan.py migrate/estate                 # the report
      python migrate/pqscan.py migrate/estate --cbom out.json # and a CycloneDX 1.6 CBOM
      python migrate/pqscan.py migrate/estate --gate          # exit code 1 if something banned appears

  It reads text files with patterns and certificates with a parser. That finds what is written down. It
  cannot see what a library negotiates at run time, so it is the first pass of an inventory, not the last.
"""
import csv
import json
import os
import re
import sys
import uuid

CRQC_YEARS = 9          # the planning assumption: change it here, in one place, and argue about it

# pattern, name, job, quantum verdict
RULES = [
    (r"X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519|ke1_mlkem\d+|x25519\+mlkem768", "ML-KEM-768 hybrid", "key exchange", "safe"),
    (r"ML[-_]?DSA[-_]?\d\d", "ML-DSA", "signature", "safe"),
    (r"(?<![A-Za-z0-9])(X25519|curve25519-sha256|prime256v1|ecp(256|384|521))(?!MLKEM)", "ECDH", "key exchange", "shor"),
    (r"\bRS(256|384|512)\b|rsa-sha2|\bPS256\b", "RSA signature", "signature", "shor"),
    (r"OAEP|pkeyutl -encrypt", "RSA encryption", "key transport", "shor"),
    (r"SHA\d+withECDSA|ECDSA|ECC_NIST_P\d+|\bES256\b", "ECDSA", "signature", "shor"),
    (r"ssh-ed25519|Ed25519", "Ed25519", "signature", "shor"),
    (r"DESede|3DES|\bRC4\b", "3DES or RC4", "bulk encryption", "broken today"),
    (r"crypto/sha1|hashlib\.(sha1|md5)|getInstance\(\"(MD5|SHA-?1)\"", "SHA-1 or MD5", "hash", "broken today"),
    (r"aes-?256|SYMMETRIC_DEFAULT", "AES-256", "bulk encryption", "safe"),
]
SKIP = {".git", "__pycache__", "node_modules"}
TARGET = {"key exchange": "hybrid X25519MLKEM768", "key transport": "ML-KEM-768 + X25519 envelope",
          "signature": "ML-DSA-65, or composite with the current key", "hash": "SHA-256 or SHA3-256",
          "bulk encryption": "AES-256-GCM"}


def scan(root):
    """-> [{system, file, line, name, job, verdict, evidence}]"""
    out = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(files):
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if "/" not in rel: continue
            system = rel.split("/")[0]
            if name.endswith((".crt", ".pem", ".cer")):
                out += certificate(path, rel, system)
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                for number, line in enumerate(fh, 1):
                    for pattern, what, job, verdict in RULES:
                        m = re.search(pattern, line, re.I)
                        if m: out.append(dict(system=system, file=rel, line=number, name=what, job=job,
                                              verdict=verdict, evidence=m.group(0)))
    return out


def certificate(path, rel, system):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    with open(path, "rb") as fh: cert = x509.load_pem_x509_certificate(fh.read())
    key = cert.public_key()
    what = ("RSA-%d certificate" % key.key_size if isinstance(key, rsa.RSAPublicKey) else
            "ECDSA %s certificate" % key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else
            type(key).__name__)
    verdict = "shor" if isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)) else "check"
    return [dict(system=system, file=rel, line=0, name=what, job="signature", verdict=verdict,
                 evidence="expires %s" % cert.not_valid_after_utc.date())]


def rank(findings, owners):
    """One row per system. Confidentiality uses Mosca; signatures count from the day a forger exists."""
    rows = []
    for o in owners:
        mine = [f for f in findings if f["system"] == o["system"]]
        secret, move = int(o["secret for years"]), int(o["migration years"])
        # a file that offers a hybrid group is protected for new clients. Judge file by file: a safe SSH
        # setting says nothing about the IPsec tunnel configured beside it.
        safe_files = {f["file"] for f in mine if f["name"].startswith("ML-KEM")}
        exposed = [f for f in mine if f["verdict"] == "shor" and f["job"] in ("key exchange", "key transport")
                   and f["file"] not in safe_files]
        signs = [f for f in mine if f["verdict"] == "shor" and f["job"] == "signature"]
        broken = [f for f in mine if f["verdict"] == "broken today"]
        gap = secret + move - CRQC_YEARS if exposed else None
        late = (secret + move - CRQC_YEARS) if signs and not exposed else None
        score = (100 if broken and o["blast"] == "high" else 20 if broken else 0)
        if gap is not None: score += 60 + min(40, max(0, gap)) if gap > 0 else 15
        if late is not None: score += 30 + min(20, max(0, late)) if late > 0 else 10
        why = (["broken today: " + ", ".join(sorted({f["name"] for f in broken}))] if broken else [])
        if gap is not None: why.append("recorded traffic or files readable for %d years" % gap if gap > 0 else "key exchange, short-lived data")
        if late is not None: why.append("signature must outlive the assumption by %d years" % late if late > 0 else "signature, short-lived")
        if not why: why.append("hybrid already in place; certificates to follow" if safe_files else "nothing urgent")
        rows.append(dict(o, score=score, why="; ".join(why), findings=mine))
    return sorted(rows, key=lambda r: -r["score"])


def cbom(findings, root):
    """A CycloneDX 1.6 cryptographic bill of materials."""
    primitive = {"key exchange": "key-agree", "key transport": "pke", "signature": "signature",
                 "hash": "hash", "bulk encryption": "block-cipher"}
    groups = {}
    for f in findings: groups.setdefault((f["name"], f["job"]), []).append(f)
    components = []
    for (name, job), fs in sorted(groups.items()):
        level = 0 if fs[0]["verdict"] in ("shor", "broken today") else 5 if "AES-256" in name else 3
        components.append({
            "type": "cryptographic-asset", "bom-ref": "crypto/" + re.sub(r"\W+", "-", name.lower()), "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                "primitive": "kem" if "ML-KEM" in name else primitive[job], "nistQuantumSecurityLevel": level}},
            "evidence": {"occurrences": [{"location": f["file"], "line": f["line"]} for f in fs]}})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
            "version": 1, "metadata": {"component": {"type": "application", "name": os.path.basename(root)}},
            "components": components}


def main(args):
    root = args[0].rstrip("/")
    findings = scan(root)
    if "--gate" in args:
        bad = [f for f in findings if f["verdict"] == "broken today"]
        for f in bad: print("BLOCKED %s:%d %s" % (f["file"], f["line"], f["name"]))
        return 1 if bad else 0
    count = lambda v: sum(f["verdict"] == v for f in findings)
    print("%d findings in %d files: %d fall to Shor, %d broken today, %d safe\n" % (
        len(findings), len({f["file"] for f in findings}), count("shor"), count("broken today"), count("safe")))
    with open(os.path.join(root, "owners.csv"), encoding="utf-8") as fh: owners = list(csv.DictReader(fh))
    print("score  system           why")
    for r in rank(findings, owners): print("%5d  %-15s  %s" % (r["score"], r["system"], r["why"]))
    if "--cbom" in args:
        out = args[args.index("--cbom") + 1]
        with open(out, "w", encoding="utf-8") as fh: json.dump(cbom(findings, root), fh, indent=2)
        print("\nCBOM written to %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
