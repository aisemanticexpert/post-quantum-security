"""Shared helpers: base64, private key files, key ids."""
import base64
import hashlib
import json
import os

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: F401  (ML-KEM arrived in recent releases)
    HAVE_PQ = True
except ImportError:                      # pragma: no cover
    HAVE_PQ = False


class PQError(Exception):
    """A sealed envelope, a signature or a log failed its check, or the keys or the library are missing."""


def require_pq():
    if not HAVE_PQ:
        raise PQError('post-quantum algorithms need a recent "cryptography" package: pip install "cryptography>=50"')


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def unb64(text):
    return base64.b64decode(text.encode("ascii"))


def key_dir(folder=None):
    """Where the keys live: the folder given, else $PQSEC_KEY_DIR, else ~/.pqsec/keys."""
    return os.path.abspath(os.path.expanduser(folder or os.environ.get("PQSEC_KEY_DIR") or "~/.pqsec/keys"))


def write_private(path, doc):
    """Write JSON readable by the owner only (folder 0700, file 0600), atomically."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    os.replace(tmp, path)


PASSPHRASE_ENV = "PQSEC_KEY_PASSPHRASE"
_WRAP_ALG = "scrypt(n=2^15,r=8,p=1)+AES-256-GCM"
_UNWRAPPED = {}


def _wrap_key(passphrase, salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode("utf-8"))


def write_secret(path, doc, passphrase=None):
    """Like write_private, but for private key files: when a passphrase is given (or $PQSEC_KEY_PASSPHRASE is
    set) the JSON is encrypted at rest with a key stretched by scrypt, bound to the file's name. That protects
    copies of the key folder (backups, disk images, a file-read bug); it does not protect against code that
    already runs with the passphrase, so keep the passphrase out of reach of the web process where you can."""
    passphrase = passphrase if passphrase is not None else os.environ.get(PASSPHRASE_ENV)
    if not passphrase:
        return write_private(path, doc)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = AESGCM(_wrap_key(passphrase, salt)).encrypt(nonce, json.dumps(doc).encode("utf-8"),
                                                         os.path.basename(path).encode())
    write_private(path, {"pqsec_wrapped": 1, "alg": _WRAP_ALG, "salt": b64(salt), "nonce": b64(nonce),
                         "data": b64(sealed)})


def read_secret(path, passphrase=None):
    """Read a private key file written by write_secret. A plain file is upgraded to a wrapped one when a
    passphrase is set; a wrapped file without the passphrase is an error, never silently ignored."""
    doc = read_json(path)
    if doc is None:
        return None
    passphrase = passphrase if passphrase is not None else os.environ.get(PASSPHRASE_ENV)
    if doc.get("pqsec_wrapped") != 1:
        if passphrase:
            write_secret(path, doc, passphrase)
        return doc
    if not passphrase:
        raise PQError("%s is passphrase-protected: set %s" % (os.path.basename(path), PASSPHRASE_ENV))
    cache_key = (path, os.stat(path).st_mtime_ns, hashlib.sha3_256(passphrase.encode("utf-8")).digest())
    if cache_key in _UNWRAPPED:
        return dict(_UNWRAPPED[cache_key])
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        raw = AESGCM(_wrap_key(passphrase, unb64(doc["salt"]))).decrypt(unb64(doc["nonce"]), unb64(doc["data"]),
                                                                       os.path.basename(path).encode())
    except (InvalidTag, KeyError, ValueError):
        raise PQError("wrong passphrase for %s, or the file was changed" % os.path.basename(path))
    for old in [k for k in _UNWRAPPED if k[0] == path]:   # one cached copy per key file
        del _UNWRAPPED[old]
    _UNWRAPPED[cache_key] = json.loads(raw.decode("utf-8"))
    return dict(_UNWRAPPED[cache_key])


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def key_id(*public_parts):
    """A short fingerprint of a public key: which key sealed or signed this?"""
    return hashlib.sha3_256(b"".join(public_parts)).hexdigest()[:16]
