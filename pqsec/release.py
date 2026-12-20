"""Sign a folder of files (a software release, a backup, a model) and check it later.

sign_tree() writes MANIFEST: every file's SHA3-256, with a hybrid signature over the list.
verify_tree() recomputes every hash; any file changed, added or removed is named."""
import hashlib
import json
import os
import time

from . import signing
from ._util import read_json

MANIFEST = "pqsec-manifest.json"
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}


def file_hashes(root):
    rows = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(folder, name)
            if name == MANIFEST or name.endswith(".pyc") or os.path.islink(full):
                continue
            with open(full, "rb") as fh:
                rows.append([os.path.relpath(full, root).replace(os.sep, "/"), hashlib.sha3_256(fh.read()).hexdigest()])
    return sorted(rows)


def _canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def sign_tree(root, name=None, folder=None):
    body = {"name": name, "signed": time.time(), "files": file_hashes(root)}
    doc = {"manifest": body, "signature": signing.sign(_canonical(body), "release", folder)}
    with open(os.path.join(root, MANIFEST), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    return {"files": len(body["files"]), "kid": doc["signature"]["kid"]}


PIN_ENV = "PQSEC_RELEASE_KID"


def verify_tree(root, public=None, folder=None, kid=None):
    """-> {"ok": True/False/None, "why", "changed", "pinned"}; None means the folder was never signed.

    Pin the release key with `kid` (or $PQSEC_RELEASE_KID): the key id printed by `python -m pqsec init`,
    kept somewhere an attacker on the server cannot write. Unpinned, the check trusts whatever public key
    sits in the key folder, so anyone who can write that folder can sign their own release."""
    kid = kid or os.environ.get(PIN_ENV) or None
    doc = read_json(os.path.join(root, MANIFEST))
    if doc is None:
        return {"ok": None, "why": "no %s here: this folder was never signed" % MANIFEST, "pinned": bool(kid)}
    if not signing.verify(_canonical(doc.get("manifest")), doc.get("signature"), "release", public, folder, kid):
        which = "the pinned release key" if kid else "the release key"
        return {"ok": False, "why": "the manifest's signature does not verify with " + which, "pinned": bool(kid)}
    signed, now = dict(doc["manifest"]["files"]), dict(file_hashes(root))
    changed = sorted({p for p in signed if now.get(p) != signed[p]} | {p for p in now if p not in signed})
    if changed:
        return {"ok": False, "why": "%d file(s) differ from the signed list" % len(changed), "changed": changed,
                "pinned": bool(kid)}
    result = {"ok": True, "files": len(signed), "name": doc["manifest"].get("name"), "kid": doc["signature"]["kid"],
              "pinned": bool(kid)}
    if not kid:
        result["warning"] = "release key not pinned: set %s to the release key id" % PIN_ENV
    return result
