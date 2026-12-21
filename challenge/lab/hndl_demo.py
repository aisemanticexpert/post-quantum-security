"""Harvest now, decrypt later: the same login recorded twice, then attacked.

    python -m challenge.lab.hndl_demo [--out FOLDER] [--rsa-bits 80] [--guesses 200000]

Alice signs in twice. The two sign-ins differ ONLY in how the session key is agreed:

  classical    the client sends a random seed under the server's RSA key (RSA key transport, as TLS did before
               1.3; ECDHE falls to the same attack)
  post-quantum the hybrid used by pqsec and by browsers today: ML-KEM-768 + X25519, combined like X-Wing

Both then encrypt "username + password" with AES-256-GCM under the agreed key. An eavesdropper records both
sign-ins to files. Years later a quantum computer arrives, and the attacker gets to work on the recordings:

  classical    Shor's algorithm factors the RSA modulus. A laptop cannot run Shor, so the server key here is a
               toy size (default 80 bits) that Pollard's rho factors in seconds: the SAME steps, the same result.
  post-quantum Shor breaks X25519 too. A laptop cannot do that either, so the demo HANDS the attacker the
               server's X25519 private key, exactly what Shor would give. The ML-KEM half has no known fast
               attack, classical or quantum; the attacker tries random guesses of its shared secret to show what
               is left: a 2^256 space, and about 2^165 operations by the best known quantum attack.

Everything the attacker does is written to a tamper-evident, hybrid-signed attack log (pqsec.auditlog), and a
one-page report.md is written next to it. Nothing here claims the post-quantum side is unbreakable: it shows
that recorded traffic protected by the hybrid stays sealed against the one attack that is certain to come.
"""
import argparse
import hashlib
import json
import math
import os
import secrets
import sys
import time

from pqsec import auditlog
from pqsec._util import b64, unb64

XWING_LABEL = b"\\.//^\\"
PASSWORD = "alice-" + secrets.token_urlsafe(12)       # a fresh password every run


# ---- toy RSA, standing in for RSA-2048 under Shor's algorithm ----------------------------------------
def _is_prime(n, rounds=24):
    if n < 4:
        return n in (2, 3)
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def rsa_keygen(bits):
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits - bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            return {"n": p * q, "e": e}, pow(e, -1, phi)


def pollard_rho(n):
    """Find a factor of n in about n^(1/4) steps: here, the laptop's stand-in for Shor."""
    if n % 2 == 0:
        return 2
    while True:
        x = y = secrets.randbelow(n - 2) + 2
        c, d = secrets.randbelow(n - 1) + 1, 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


# ---- the two sign-ins ---------------------------------------------------------------------------------
def _aes_seal(key, payload):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    return {"nonce": b64(nonce), "payload": b64(AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), None))}


def _aes_open(key, rec):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return json.loads(AESGCM(key).decrypt(unb64(rec["nonce"]), unb64(rec["payload"]), None))


def classical_signin(server_pub, credentials):
    n, e = server_pub["n"], server_pub["e"]
    seed = secrets.randbelow(n - 2) + 2
    key = hashlib.sha3_256(b"classical-session|" + seed.to_bytes((n.bit_length() + 7) // 8, "big")).digest()
    return dict({"mode": "classical", "server_pub": server_pub, "rsa_ct": pow(seed, e, n)}, **_aes_seal(key, credentials))


def _xwing(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(XWING_LABEL + ss_m + ss_x + ct_x + pk_x).digest()


def pq_server_keys():
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    return mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()


def pq_signin(mlkem_pub, x_pub, credentials):
    from cryptography.hazmat.primitives.asymmetric import x25519
    ss_m, ct_m = mlkem_pub.encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    ct_x = eph.public_key().public_bytes_raw()
    pk_x = x_pub.public_bytes_raw()
    key = _xwing(ss_m, eph.exchange(x_pub), ct_x, pk_x)
    return dict({"mode": "post-quantum", "alg": "ML-KEM-768 + X25519 (X-Wing combiner), AES-256-GCM",
                 "server_pub": {"mlkem768": b64(mlkem_pub.public_bytes_raw()), "x25519": b64(pk_x)},
                 "ct_mlkem": b64(ct_m), "ct_x25519": b64(ct_x)}, **_aes_seal(key, credentials))


def server_check(rec, server):
    """The real server opens both: the recordings are genuine sign-ins, not unopenable noise."""
    if rec["mode"] == "classical":
        n = rec["server_pub"]["n"]
        seed = pow(rec["rsa_ct"], server["rsa_d"], n)
        key = hashlib.sha3_256(b"classical-session|" + seed.to_bytes((n.bit_length() + 7) // 8, "big")).digest()
        return _aes_open(key, rec)
    from cryptography.hazmat.primitives.asymmetric import x25519
    mk, xk = server["mlkem"], server["x25519"]
    ct_x = unb64(rec["ct_x25519"])
    key = _xwing(mk.decapsulate(unb64(rec["ct_mlkem"])),
                 xk.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x)), ct_x, unb64(rec["server_pub"]["x25519"]))
    return _aes_open(key, rec)


# ---- the attacker: works from the recording files alone ---------------------------------------------
def attack_classical(rec, log):
    n, e = rec["server_pub"]["n"], rec["server_pub"]["e"]
    log.append("attack_started", target="classical", what="factor the RSA modulus (Shor; Pollard's rho stands in)",
               modulus_bits=n.bit_length())
    t = time.time()
    p = pollard_rho(n)
    q = n // p
    d = pow(e, -1, (p - 1) * (q - 1))
    log.append("private_key_recovered", target="classical", seconds=round(time.time() - t, 3))
    seed = pow(rec["rsa_ct"], d, n)
    key = hashlib.sha3_256(b"classical-session|" + seed.to_bytes((n.bit_length() + 7) // 8, "big")).digest()
    creds = _aes_open(key, rec)
    log.append("traffic_decrypted", target="classical", username=creds["username"],
               password_sha3=hashlib.sha3_256(creds["password"].encode()).hexdigest()[:16])
    return {"broken": True, "seconds": round(time.time() - t, 3), "credentials": creds}


def attack_pq(rec, log, quantum_x25519_key, guesses):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import x25519
    log.append("attack_started", target="post-quantum", what="break both halves of the hybrid key exchange")
    ct_x, pk_x = unb64(rec["ct_x25519"]), unb64(rec["server_pub"]["x25519"])
    ss_x = quantum_x25519_key.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
    log.append("x25519_broken", target="post-quantum",
               how="granted by the demo: the server's X25519 private key, as Shor's algorithm would recover it")
    log.append("mlkem_attack", target="post-quantum",
               note="no known classical or quantum algorithm recovers the ML-KEM-768 shared secret faster than "
                    "about 2^165 operations (core-SVP estimate); trying random guesses instead", guesses=guesses)
    t = time.time()
    hits = 0
    for _ in range(guesses):
        try:
            _aes_open(_xwing(os.urandom(32), ss_x, ct_x, pk_x), rec)
            hits += 1
        except InvalidTag:
            pass
    seconds = round(time.time() - t, 3)
    log.append("attack_ended", target="post-quantum", result="sealed" if not hits else "OPENED", guesses=guesses,
               seconds=seconds)
    return {"broken": bool(hits), "guesses": guesses, "seconds": seconds}


# ---- the run ------------------------------------------------------------------------------------------
def run(out, rsa_bits=80, guesses=200000):
    os.makedirs(out, exist_ok=True)
    keys = os.path.join(out, "log-keys")
    log = auditlog.AuditLog(os.path.join(out, "attack-log.jsonl"), keys, checkpoint_every=1,
                            anchor_path=os.path.join(out, "attack-log.anchor.jsonl"))
    creds = {"username": "alice", "password": PASSWORD}

    rsa_pub, rsa_d = rsa_keygen(rsa_bits)
    mk, xk = pq_server_keys()
    server = {"rsa_d": rsa_d, "mlkem": mk, "x25519": xk}
    recordings = {"classical": classical_signin(rsa_pub, creds),
                  "post-quantum": pq_signin(mk.public_key(), xk.public_key(), creds)}
    for name, rec in recordings.items():
        assert server_check(rec, server) == creds, "the server must open its own sign-in"
        with open(os.path.join(out, "recording-%s.json" % name), "w") as fh:
            json.dump(rec, fh, indent=1)
        log.append("signin_recorded", target=name, bytes=len(json.dumps(rec)))

    # the attacker reads the files back, with no access to the server
    with open(os.path.join(out, "recording-classical.json")) as fh:
        c = attack_classical(json.load(fh), log)
    with open(os.path.join(out, "recording-post-quantum.json")) as fh:
        q = attack_pq(json.load(fh), log, xk, guesses)
    check = log.verify(os.path.join(out, "attack-log.anchor.jsonl"))

    report = REPORT.format(
        rsa_bits=rsa_bits, c_seconds=c["seconds"], c_ok="yes" if c["credentials"] == creds else "no",
        q_result="still sealed" if not q["broken"] else "OPENED", guesses=q["guesses"], q_seconds=q["seconds"],
        log_ok="verifies" if check["ok"] else "FAILED: " + check.get("why", ""), events=check.get("events"),
        password=PASSWORD)
    with open(os.path.join(out, "report.md"), "w") as fh:
        fh.write(report)
    return {"classical": {"broken": c["broken"], "seconds": c["seconds"]}, "post_quantum": q, "log": check,
            "out": out}


REPORT = """# Harvest now, decrypt later: lab result

Alice signed in twice with the same password. Both sign-ins used AES-256-GCM; they differed only in the key
exchange. An attacker recorded both and attacked the recordings, with no access to the server.

| Sign-in | Key exchange | What the attacker did | Result |
|---|---|---|---|
| Classical | RSA key transport ({rsa_bits}-bit toy key standing in for RSA-2048) | Factored the modulus (Pollard's rho, standing in for Shor's algorithm) in {c_seconds} s | **Password recovered: {c_ok}** |
| Post-quantum | ML-KEM-768 + X25519 (hybrid) | Was handed the X25519 private key (what Shor would give), then made {guesses:,} guesses at the ML-KEM secret in {q_seconds} s | **{q_result}** |

Attack log: `attack-log.jsonl`, {events} events, each checkpoint signed with ML-DSA-65 + Ed25519, anchored in
`attack-log.anchor.jsonl`. Check: {log_ok}.

**How to read this.** A laptop cannot run Shor's algorithm, so the classical key is small enough for a laptop
to factor; a quantum computer does the same to a full-size RSA-2048 or X25519 key. That is why recorded
classical traffic is at risk today. The hybrid sign-in stays sealed even after its classical half is broken,
because recovering the ML-KEM-768 secret has no known shortcut: about 2^165 operations by the best published
quantum estimate. This is evidence about one attack, not a proof that the system is unbreakable.

The demo password this run was `{password}`; the recordings are in this folder for anyone to attack again.
"""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="hndl-demo-output")
    ap.add_argument("--rsa-bits", type=int, default=80)
    ap.add_argument("--guesses", type=int, default=200000)
    a = ap.parse_args(argv)
    r = run(a.out, a.rsa_bits, a.guesses)
    print(json.dumps(r, indent=1))
    print("\nReport: %s" % os.path.join(a.out, "report.md"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
