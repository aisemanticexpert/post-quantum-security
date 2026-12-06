"""Lab 8 - The pragmatic solution: protect a small application with the pqsec toolkit.
Needs: pip install "cryptography>=50"

    python labs/lab08_pqsec_end_to_end.py

1. seal an API token at rest (hybrid ML-KEM-768 + X25519)
2. sign a release folder, then catch a file that was changed afterwards (hybrid ML-DSA-65 + Ed25519)
3. keep a tamper-evident log of security events
4. check that servers negotiate post-quantum TLS
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
from pqsec import PQError, auditlog, release, tlscheck, vault  # noqa: E402

work = tempfile.mkdtemp(prefix="pqsec-lab-")
os.environ["PQSEC_KEY_DIR"] = os.path.join(work, "keys")          # a throwaway key folder for the lab

# 1 ---- a secret at rest ---------------------------------------------------------------------------
envelope = vault.seal("api-token-abc123", label="payments-api-token")
with open(os.path.join(work, "token.sealed.json"), "w") as fh:
    json.dump(envelope, fh)
print("1) sealed envelope: %d bytes, algorithm %s" % (len(json.dumps(envelope)), envelope["alg"]))
print("   opened:", vault.unseal(envelope, "payments-api-token").decode())
try:
    vault.unseal(dict(envelope, data=envelope["data"][:-4] + "AAAA"), "payments-api-token")
except PQError as e:
    print("   a tampered envelope is refused:", e)

# 2 ---- a signed release ---------------------------------------------------------------------------
app = os.path.join(work, "app")
os.makedirs(app)
for name, text in (("server.py", "print('hello')\n"), ("config.json", "{}\n")):
    with open(os.path.join(app, name), "w") as fh:
        fh.write(text)
print("2) signed:", release.sign_tree(app, name="app-1.0.0"))
print("   verify:", release.verify_tree(app)["ok"])
with open(os.path.join(app, "server.py"), "a") as fh:
    fh.write("import backdoor\n")
print("   after someone edits server.py:", release.verify_tree(app))

# 3 ---- a tamper-evident log -----------------------------------------------------------------------
log = auditlog.AuditLog(os.path.join(work, "audit.jsonl"), checkpoint_every=5)
for i in range(12):
    log.append("sign_in", user="student%d" % i, ip="10.0.0.%d" % i)
print("3) log:", log.verify())
lines = open(log.path).read().splitlines()
lines[3] = lines[3].replace("student3", "attacker")
open(log.path, "w").write("\n".join(lines) + "\n")
print("   after someone edits line 4:", log.verify())

# 4 ---- post-quantum TLS ---------------------------------------------------------------------------
print("4) TLS key exchange (needs the OpenSSL 3.5+ command and a network):")
for host in ("www.cloudflare.com", "www.google.com"):
    print("   %-20s %s" % (host, tlscheck.tls_group(host)["detail"]))
