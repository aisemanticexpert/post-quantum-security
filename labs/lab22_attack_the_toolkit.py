"""Lab 22 - Attack the toolkit: a swapped key, a cut log, a signature used twice.
      python labs/lab22_attack_the_toolkit.py       (needs cryptography>=50)

  Every signature in this lab is genuine ML-DSA-65 plus Ed25519. No algorithm is attacked.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
from pqsec import auditlog, release, signing                                        # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey       # noqa: E402

work = tempfile.mkdtemp(prefix="pqsec-attack-")
keys, thief = os.path.join(work, "keys"), os.path.join(work, "thief")
app = os.path.join(work, "app")
os.makedirs(app)


def write(name, text):
    with open(os.path.join(app, name), "w") as fh: fh.write(text)


# 1 ---- the attacker cannot forge a signature, so they bring their own key
write("server.py", "print('hello')\n")
kid = release.sign_tree(app, "app-1.0", keys)["kid"]
write("server.py", "print('hello'); import backdoor\n")
print("1) changed file, old signature:   ok =", release.verify_tree(app, folder=keys)["ok"])
release.sign_tree(app, "app-1.0", thief)
os.replace(os.path.join(thief, "release.sign.pub.json"), os.path.join(keys, "release.sign.pub.json"))
print("   re-signed with a swapped key:  ok =", release.verify_tree(app, folder=keys)["ok"], " <- the attack works")
print("   same, with the key id pinned:  ok =", release.verify_tree(app, folder=keys, kid=kid)["ok"])

# 2 ---- an intruder removes the last lines of the log, the ones about the intruder
anchor = os.path.join(work, "elsewhere.jsonl")
log = auditlog.AuditLog(os.path.join(work, "audit.jsonl"), keys, checkpoint_every=5, anchor_path=anchor)
for i in range(10): log.append("sign_in", user="clerk%d" % i)
log.append("role_change", user="clerk7", role="admin")
lines = open(log.path).read().splitlines(True)
open(log.path, "w").writelines(lines[:8])
print("2) log cut from 11 lines to 8:    ok =", log.verify()["ok"], " <- the attack works")
r = log.verify(anchor=anchor)
print("   same, against the anchor file: ok =", r["ok"], "-", r["why"])

# 3 ---- one key, two jobs, and nobody says which
key = MLDSA65PrivateKey.generate()
challenge = b"transfer 90000 to account 4471"            # "please sign this random challenge to log in"
login_signature = key.sign(challenge)
key.public_key().verify(login_signature, challenge)      # ... which is also a valid payment order
print("3) login signature accepted as a payment order: True  <- the attack works")
s = signing.sign(challenge, "login", keys)
print("   same, with the purpose inside:             ", signing.verify(challenge, s, "payment", folder=keys))
