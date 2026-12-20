"""Hybrid signatures: ML-DSA-65 (post-quantum) AND Ed25519 (classical) over the same message.
Both must verify, so a forger has to break both. `purpose` separates uses: a signature made for
one purpose never verifies for another, and each purpose has its own key pair."""
import hashlib
import os
import threading
import time

from ._util import PQError, b64, key_dir, key_id, read_json, read_secret, require_pq, unb64, write_private, write_secret

ALG = "ML-DSA-65+Ed25519"
_LOCK = threading.Lock()


def _message(purpose, data):
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return b"pqsec-sig-v1|" + purpose.encode() + b"|" + hashlib.sha3_512(raw).digest()


def load_keys(purpose, folder=None, create=True):
    """(ml_dsa_private, ed25519_private, public_doc) for a purpose; made on first use."""
    require_pq()
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    folder = key_dir(folder)
    path = os.path.join(folder, "%s.sign.key.json" % purpose)
    with _LOCK:
        doc = read_secret(path)
        if doc is None:
            if not create:
                raise PQError("no %s signing key in %s" % (purpose, folder))
            doc = {"alg": ALG, "purpose": purpose, "created": time.time(),
                   "mldsa65_seed": b64(mldsa.MLDSA65PrivateKey.generate().private_bytes_raw()),
                   "ed25519": b64(ed25519.Ed25519PrivateKey.generate().private_bytes_raw())}
            write_secret(path, doc)
        pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(unb64(doc["mldsa65_seed"]))
        ed = ed25519.Ed25519PrivateKey.from_private_bytes(unb64(doc["ed25519"]))
        pq_pub, ed_pub = pq.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()
        public = {"alg": ALG, "purpose": purpose, "kid": key_id(pq_pub, ed_pub), "mldsa65": b64(pq_pub),
                  "ed25519": b64(ed_pub)}
        pub_path = os.path.join(folder, "%s.sign.pub.json" % purpose)
        if read_json(pub_path) != public:
            write_private(pub_path, public)             # the public half: safe to copy to verifiers
        return pq, ed, public


def public_key(purpose, folder=None):
    doc = read_json(os.path.join(key_dir(folder), "%s.sign.pub.json" % purpose))
    if doc is None:
        raise PQError("no %s public key in %s" % (purpose, key_dir(folder)))
    return doc


def sign(data, purpose, folder=None):
    pq, ed, public = load_keys(purpose, folder)
    msg = _message(purpose, data)
    return {"pqsec": 1, "alg": ALG, "purpose": purpose, "kid": public["kid"],
            "mldsa65": b64(pq.sign(msg)), "ed25519": b64(ed.sign(msg))}


def public_kid(public):
    """The key id recomputed from the public key bytes themselves (never trust a "kid" field on its own)."""
    return key_id(unb64(public["mldsa65"]), unb64(public["ed25519"]))


def verify(data, signature, purpose, public=None, folder=None, kid=None):
    """True only when BOTH signatures verify with the expected key for this purpose.

    `kid` pins the key: pass the key id you expect (from read-only configuration or your code), and a public
    key file swapped by an attacker who can write the key folder no longer verifies anything."""
    try:
        require_pq()
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        public = public or public_key(purpose, folder)
        real_kid = public_kid(public)
        if public.get("kid") != real_kid or (kid is not None and real_kid != kid):
            return False
        if (not isinstance(signature, dict) or signature.get("alg") != ALG or signature.get("purpose") != purpose
                or signature.get("kid") != public.get("kid")):
            return False
        msg = _message(purpose, data)
        try:
            mldsa.MLDSA65PublicKey.from_public_bytes(unb64(public["mldsa65"])).verify(unb64(signature["mldsa65"]), msg)
            ed25519.Ed25519PublicKey.from_public_bytes(unb64(public["ed25519"])).verify(unb64(signature["ed25519"]), msg)
        except InvalidSignature:
            return False
        return True
    except (PQError, ValueError, KeyError, TypeError):
        return False
