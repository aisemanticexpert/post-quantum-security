"""Lab 19 - Harvest now, decrypt later, with a lock small enough to pick today.
      python labs/lab19_harvest_now.py             (needs cryptography>=50)

  2^61 - 1 stands in for a real key exchange: big enough that you cannot guess, small enough that this
  laptop can play the part of the future quantum computer. AES-256 is the real thing throughout.
"""
import hashlib
import math
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

P = 2305843009213693951                                   # 2^61 - 1
ORDER = P - 1
FACTORS = {2: 1, 3: 2, 5: 2, 7: 1, 11: 1, 13: 1, 31: 1, 41: 1, 61: 1, 151: 1, 331: 1, 1321: 1}
G = 37


def key_from(*secrets): return hashlib.sha256(b"".join(secrets)).digest()
def num(x): return x.to_bytes(8, "big")


def talk(message, post_quantum):
    """Two honest computers. Returns what someone on the wire sees, and nothing else."""
    a, b = (int.from_bytes(os.urandom(8), "big") % ORDER for _ in range(2))
    wire = {"A": pow(G, a, P), "B": pow(G, b, P)}
    secrets = [num(pow(wire["B"], a, P))]
    if post_quantum:
        kem = MLKEM768PrivateKey.generate()
        secret, wire["kem_ct"] = kem.public_key().encapsulate()
        wire["kem_pk"] = kem.public_key().public_bytes_raw()
        secrets.append(secret)
    wire["nonce"] = os.urandom(12)
    wire["data"] = AESGCM(key_from(*secrets)).encrypt(wire["nonce"], message, None)
    return wire


def discrete_log(h):
    """The future machine: find x with G^x = h (Pohlig and Hellman, 1978)."""
    residue, modulus = 0, 1
    for q, e in FACTORS.items():
        qe = q ** e
        g_i, h_i = pow(G, ORDER // qe, P), pow(h, ORDER // qe, P)
        x_i = next(x for x in range(qe) if pow(g_i, x, P) == h_i)
        residue += modulus * ((x_i - residue) * pow(modulus, -1, qe) % qe)
        modulus *= qe
    return residue


def years_later(wire):
    t = time.perf_counter()
    a = discrete_log(wire["A"])
    shared = num(pow(wire["B"], a, P))
    try: text = AESGCM(key_from(shared)).decrypt(wire["nonce"], wire["data"], None).decode()
    except InvalidTag: text = "(the old key exchange fell, and the file still does not open)"
    print("   private number recovered in %.4f s\n   %s" % (time.perf_counter() - t, text))


if __name__ == "__main__":
    assert math.prod(q ** e for q, e in FACTORS.items()) == ORDER
    note = b"Claim 5521: patient reports chest pain since 2019; HIV test negative."
    print("2026, classical key exchange: %d bytes recorded" % len(talk(note, False)["data"]))
    years_later(talk(note, False))
    print("2026, the same exchange with ML-KEM-768 mixed in")
    years_later(talk(note, True))
