"""Seal a secret so that only this vault's private keys open it, now and after quantum computers.

Hybrid key encapsulation, combined as X-Wing does, then AES-256-GCM:

    ML-KEM-768 (post-quantum)  --+
                                 +--> SHA3-256 --> a fresh 256-bit key --> AES-256-GCM(data)
    X25519 (classical)         --+

The secret stays safe while EITHER ML-KEM-768 or X25519 stays unbroken.
"""
import hashlib
import os
import threading
import time

from ._util import PQError, b64, key_dir, key_id, read_secret, require_pq, unb64, write_secret

ALG = "X25519+ML-KEM-768/SHA3-256+AES-256-GCM"
XWING_LABEL = b"\\.//^\\"            # X-Wing's six-byte domain separator
_LOCK = threading.Lock()


class _Keys:
    def __init__(self, doc):
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
        self.mlkem = mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(doc["mlkem768_seed"]))
        self.x = x25519.X25519PrivateKey.from_private_bytes(unb64(doc["x25519"]))
        self.mlkem_pub = self.mlkem.public_key().public_bytes_raw()
        self.x_pub = self.x.public_key().public_bytes_raw()
        self.kid = key_id(self.mlkem_pub, self.x_pub)


def load_keys(folder=None, create=True):
    """The vault's key pair, generated on first use (vault.key.json, mode 0600)."""
    require_pq()
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    path = os.path.join(key_dir(folder), "vault.key.json")
    with _LOCK:
        doc = read_secret(path)
        if doc is None:
            if not create:
                raise PQError("no vault key in %s" % os.path.dirname(path))
            doc = {"alg": ALG, "created": time.time(),
                   "mlkem768_seed": b64(mlkem.MLKEM768PrivateKey.generate().private_bytes_raw()),
                   "x25519": b64(x25519.X25519PrivateKey.generate().private_bytes_raw())}
            write_secret(path, doc)
        return _Keys(doc)


def _combine(ss_mlkem, ss_x25519, ct_x25519, pk_x25519):
    """The X-Wing combiner: one hash over both shared secrets and the X25519 transcript."""
    return hashlib.sha3_256(XWING_LABEL + ss_mlkem + ss_x25519 + ct_x25519 + pk_x25519).digest()


def _aad(label, kid):
    return ("pqsec-v1|%s|%s" % (label, kid)).encode()


def seal(data, label, folder=None):
    """bytes or str -> an envelope (a JSON-safe dict). `label` names the use; it must match at unseal."""
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    keys = load_keys(folder)
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    ss_m, ct_m = keys.mlkem.public_key().encapsulate()            # post-quantum half
    ephemeral = x25519.X25519PrivateKey.generate()                # classical half
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(keys.x.public_key())
    key = _combine(ss_m, ss_x, ct_x, keys.x_pub)
    nonce = os.urandom(12)
    return {"pqsec": 1, "alg": ALG, "kid": keys.kid, "label": label, "ct_mlkem": b64(ct_m), "ct_x25519": b64(ct_x),
            "nonce": b64(nonce), "data": b64(AESGCM(key).encrypt(nonce, raw, _aad(label, keys.kid)))}


def is_sealed(doc):
    return isinstance(doc, dict) and doc.get("pqsec") == 1 and doc.get("alg") == ALG and "data" in doc


def unseal(envelope, label, folder=None):
    """An envelope -> its bytes. PQError when it is for another vault or another use, or was changed."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not is_sealed(envelope):
        raise PQError("not a sealed envelope")
    keys = load_keys(folder, create=False)
    if envelope.get("kid") != keys.kid:
        raise PQError("sealed to another vault key (%s; this vault is %s)" % (envelope.get("kid"), keys.kid))
    if envelope.get("label") != label:
        raise PQError("sealed for %r, opened as %r" % (envelope.get("label"), label))
    try:
        ss_m = keys.mlkem.decapsulate(unb64(envelope["ct_mlkem"]))
        ct_x = unb64(envelope["ct_x25519"])
        ss_x = keys.x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        key = _combine(ss_m, ss_x, ct_x, keys.x_pub)
        return AESGCM(key).decrypt(unb64(envelope["nonce"]), unb64(envelope["data"]), _aad(label, keys.kid))
    except (InvalidTag, ValueError, KeyError) as e:
        raise PQError("the envelope was changed or damaged (%s)" % type(e).__name__)
