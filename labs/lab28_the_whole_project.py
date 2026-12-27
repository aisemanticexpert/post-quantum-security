"""Lab 28 - The whole project in one run: scan, three waves, 1,000 old envelopes, one interruption, one closed door.
      python labs/lab28_the_whole_project.py            (needs cryptography>=50)
  Wrenfield is invented and its files are small. The scanner, the re-wrapping and the numbers are real.
"""
import hashlib
import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [ROOT, os.path.join(ROOT, "migrate")]
import pqscan
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lab18_agility import Hybrid

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def progress(name, folder):
    """One line per wave: what falls to a quantum computer, by job, and whether the gate is open."""
    found = pqscan.scan(folder)
    hybrid = {f["file"] for f in found if f["name"].startswith("ML-KEM")}
    shor = [f for f in found if f["verdict"] == "shor"]
    secrets = [f for f in shor if f["job"] != "signature" and f["file"] not in hybrid]
    print("%-22s %8d %10d %12d %8d" % (name, len(secrets), sum(f["job"] == "signature" for f in shor),
          sum(f["verdict"] == "broken today" for f in found), sum(f["verdict"] == "safe" for f in found)))
    return found


def waves(folder):
    shutil.copytree(os.path.join(ROOT, "migrate", "estate"), folder)
    print("%-22s %8s %10s %12s %8s" % ("", "secrets", "signatures", "broken today", "safe"))
    progress("before", folder)
    for n in "123":
        shutil.copytree(os.path.join(ROOT, "migrate", "waves", n), folder, dirs_exist_ok=True)
        found = progress("after wave " + n, folder)
    print("\nstill classical at the end:")
    for f in found:
        if f["verdict"] == "shor": print("   %-28s %s" % ("%s:%d" % (f["file"], f["line"]), f["name"]))


class Archive:
    """1,000 encrypted reports. Only the small wrapped key in front of each one will change."""
    def __init__(self, n):
        self.old = rsa.generate_private_key(65537, 3072); self.hybrid = Hybrid(); self.new = self.hybrid.new_key(); self.rows = {}
        for i in range(n):
            key, nonce = os.urandom(32), os.urandom(12); label = b"claim/%d" % i
            self.rows[i] = dict(alg="rsa3072-oaep", wrap=self.old.public_key().encrypt(key, OAEP), nonce=nonce,
                                body=AESGCM(key).encrypt(nonce, b"report %d" % i, label))

    def data_key(self, i, accept):
        row = self.rows[i]
        if row["alg"] not in accept: raise PermissionError("policy no longer opens " + row["alg"])
        if row["alg"] == "rsa3072-oaep": return self.old.decrypt(row["wrap"], OAEP)
        ct, nonce, sealed = row["wrap"][:1120], row["wrap"][1120:1132], row["wrap"][1132:]
        return AESGCM(self.hybrid.unwrap(self.new, ct)).decrypt(nonce, sealed, b"wrap/claim/%d" % i)

    def open(self, i, accept):
        row = self.rows[i]; return AESGCM(self.data_key(i, accept)).decrypt(row["nonce"], row["body"], b"claim/%d" % i)

    def rewrap(self, stop_after=None):
        """Safe to run again: it only touches rows that still have the old label, and checks each before it writes."""
        done = 0
        for i, row in self.rows.items():
            if row["alg"] != "rsa3072-oaep": continue
            if done == stop_after: return done
            key = self.data_key(i, {"rsa3072-oaep"})
            ct, kek = self.hybrid.wrap(self.new); nonce = os.urandom(12)
            new = dict(row, alg="x25519+mlkem768-sha3", wrap=ct + nonce + AESGCM(kek).encrypt(nonce, key, b"wrap/claim/%d" % i))
            before, self.rows[i] = row, new
            if self.data_key(i, {new["alg"]}) != key: self.rows[i] = before; raise RuntimeError("row %d" % i)
            done += 1
        return done

    def old_left(self): return sum(r["alg"] == "rsa3072-oaep" for r in self.rows.values())


def archive():
    a = Archive(1000); both, new_only = {"rsa3072-oaep", "x25519+mlkem768-sha3"}, {"x25519+mlkem768-sha3"}
    tape = {i: dict(a.rows[i]) for i in (12, 480, 733)}                 # a forgotten backup, made before the change
    bodies = hashlib.sha256(b"".join(r["body"] for r in a.rows.values())).hexdigest(); size = len(a.rows[0]["wrap"])
    print("\n1,000 envelopes, old wrap %d bytes" % size)
    print("   first run, interrupted:  %4d done, %4d old ones left" % (a.rewrap(stop_after=417), a.old_left()))
    print("   everything still opens:  %s" % all(a.open(i, both) for i in a.rows))
    t = time.perf_counter(); n = a.rewrap(); ms = (time.perf_counter() - t) * 1000 / n
    print("   second run:              %4d done, %4d old ones left, %.1f ms each" % (n, a.old_left(), ms))
    print("   new wrap %d bytes, reports untouched: %s" % (len(a.rows[0]["wrap"]),
          bodies == hashlib.sha256(b"".join(r["body"] for r in a.rows.values())).hexdigest()))
    print("   old door closed for one hour: %d of 1,000 open" % sum(bool(a.open(i, new_only)) for i in a.rows))
    a.rows.update(tape); failed = 0                                      # somebody restores the forgotten tape
    for i in tape:
        try: a.open(i, new_only)
        except PermissionError as e: failed += 1; why = e
    print("   a restored tape:         %d reports refused (%s)" % (failed, why))
    print("   door open again, third run: %d done, %d old ones left" % (a.rewrap(), a.old_left()))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp: waves(os.path.join(tmp, "wrenfield"))
    archive()
