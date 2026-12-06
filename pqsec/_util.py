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


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def key_id(*public_parts):
    """A short fingerprint of a public key: which key sealed or signed this?"""
    return hashlib.sha3_256(b"".join(public_parts)).hexdigest()[:16]
