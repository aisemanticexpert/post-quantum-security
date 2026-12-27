"""Lab 18 - Crypto-agility as code: one policy file decides, and old data keeps opening.
      python labs/lab18_agility.py                (needs cryptography>=50)
"""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64, unb64 = lambda b: base64.b64encode(b).decode(), base64.b64decode


class X25519Only:
    """The scheme of 2019: fine then, readable by a quantum computer later."""
    id = "x25519-sha256"
    def new_key(self): return x25519.X25519PrivateKey.generate()
    def wrap(self, key):
        e = x25519.X25519PrivateKey.generate(); ct = e.public_key().public_bytes_raw()
        return ct, hashlib.sha256(e.exchange(key.public_key()) + ct).digest()
    def unwrap(self, key, ct):
        return hashlib.sha256(key.exchange(x25519.X25519PublicKey.from_public_bytes(ct)) + ct).digest()


class Hybrid:
    """The scheme of 2026: both must fall before the data does."""
    id = "x25519+mlkem768-sha3"
    def new_key(self): return x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()
    def _mix(self, a, b, ct_x, pk_x): return hashlib.sha3_256(a + b + ct_x + pk_x + self.id.encode()).digest()
    def wrap(self, key):
        x, m = key; e = x25519.X25519PrivateKey.generate(); ct_x = e.public_key().public_bytes_raw()
        ss_m, ct_m = m.public_key().encapsulate()
        return ct_x + ct_m, self._mix(ss_m, e.exchange(x.public_key()), ct_x, x.public_key().public_bytes_raw())
    def unwrap(self, key, ct):
        x, m = key; ct_x, ct_m = ct[:32], ct[32:]
        ss_x = x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        return self._mix(m.decapsulate(ct_m), ss_x, ct_x, x.public_key().public_bytes_raw())


SCHEMES = {s.id: s for s in (X25519Only(), Hybrid())}
KEYS = {name: s.new_key() for name, s in SCHEMES.items()}


def seal(data, policy):
    name = policy["seal_with"]; ct, key = SCHEMES[name].wrap(KEYS[name]); nonce = os.urandom(12)
    head = {"v": 1, "alg": name}
    aad = json.dumps(head, sort_keys=True).encode()                # the label itself is authenticated
    return dict(head, ct=b64(ct), nonce=b64(nonce), data=b64(AESGCM(key).encrypt(nonce, data, aad)))


def unseal(box, policy):
    if box["alg"] not in policy["open"]: raise PermissionError("policy no longer opens " + box["alg"])
    key = SCHEMES[box["alg"]].unwrap(KEYS[box["alg"]], unb64(box["ct"]))
    aad = json.dumps({"v": box["v"], "alg": box["alg"]}, sort_keys=True).encode()
    return AESGCM(key).decrypt(unb64(box["nonce"]), unb64(box["data"]), aad)


def report(store): return {a: sum(b["alg"] == a for b in store) for a in SCHEMES}


if __name__ == "__main__":
    policy = {"seal_with": "x25519-sha256", "open": ["x25519-sha256"]}
    store = [seal(b"policy file %d" % i, policy) for i in range(5)]
    print("2019 policy:     ", report(store))
    policy = {"seal_with": "x25519+mlkem768-sha3", "open": ["x25519-sha256", "x25519+mlkem768-sha3"]}
    store += [seal(b"policy file %d" % i, policy) for i in range(5, 8)]
    print("step 1, new only:", report(store), " all still open:", all(unseal(b, policy) for b in store))
    store = [b if b["alg"] == policy["seal_with"] else seal(unseal(b, policy), policy) for b in store]
    print("step 2, re-seal: ", report(store))
    old = seal(b"found in a forgotten backup", {"seal_with": "x25519-sha256"})
    policy["open"] = ["x25519+mlkem768-sha3"]
    print("step 3, shut the old door:", end=" ")
    try: unseal(old, policy)
    except PermissionError as e: print(e)
    swapped = dict(store[0], alg="x25519-sha256")
    try: unseal(swapped, {"open": list(SCHEMES)})
    except Exception as e: print("relabelling a new box as an old one fails:", type(e).__name__)
