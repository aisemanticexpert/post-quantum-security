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


def verify_tree(root, public=None, folder=None):
    """-> {"ok": True/False/None, "why", "changed"}; None means the folder was never signed."""
    doc = read_json(os.path.join(root, MANIFEST))
    if doc is None:
        return {"ok": None, "why": "no %s here: this folder was never signed" % MANIFEST}
    if not signing.verify(_canonical(doc.get("manifest")), doc.get("signature"), "release", public, folder):
        return {"ok": False, "why": "the manifest's signature does not verify with the release key"}
    signed, now = dict(doc["manifest"]["files"]), dict(file_hashes(root))
    changed = sorted({p for p in signed if now.get(p) != signed[p]} | {p for p in now if p not in signed})
    if changed:
        return {"ok": False, "why": "%d file(s) differ from the signed list" % len(changed), "changed": changed}
    return {"ok": True, "files": len(signed), "name": doc["manifest"].get("name"), "kid": doc["signature"]["kid"]}
