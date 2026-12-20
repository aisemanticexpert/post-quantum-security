"""A tamper-evident log: every line carries the SHA3-256 of the line before (a hash chain), and every
`checkpoint_every` lines a hybrid signature. Editing, removing, inserting or reordering a line breaks
the chain at that line; rewriting the whole file needs the signing key.

Cutting lines off the END of a log leaves a shorter log that is still a valid chain. Two defences:
- `anchor_path`: every signed checkpoint's (n, hash) is also appended there. Keep that file somewhere the
  log's host cannot rewrite (another machine, write-once storage, a public timestamp) and pass it to verify().
- `head()`: the latest (n, hash); publish it from time to time for the same reason.
A missing log is a failure, not an empty success, unless verify(allow_missing=True)."""
import hashlib
import json
import os
import threading
import time

from . import signing
from ._util import PQError

GENESIS = "0" * 64


def _canonical(row):
    return json.dumps(row, sort_keys=True, separators=(",", ":"))


class AuditLog:
    def __init__(self, path, folder=None, checkpoint_every=50, anchor_path=None):
        self.path, self.folder, self.every, self.anchor_path = path, folder, checkpoint_every, anchor_path
        self.lock = threading.Lock()

    def _last(self):
        try:
            with open(self.path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 65536))
                lines = fh.read().splitlines()
            return json.loads(lines[-1]) if lines else None
        except OSError:
            return None

    def append(self, event, **fields):
        """Add one event -> its hash. Never put a password or a key in `fields`."""
        with self.lock:
            prev = self._last() or {}
            row = dict(fields, n=prev.get("n", 0) + 1, t=time.time(), event=event, prev=prev.get("hash", GENESIS))
            row["hash"] = hashlib.sha3_256(_canonical(row).encode()).hexdigest()
            if row["n"] % self.every == 0:
                row["checkpoint"] = signing.sign(row["hash"], "audit", self.folder)
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(_canonical(row) + "\n")
            if self.anchor_path and "checkpoint" in row:
                fd = os.open(self.anchor_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(_canonical({"n": row["n"], "hash": row["hash"]}) + "\n")
            return row["hash"]

    def head(self):
        """(n, hash) of the last line: publish it outside the host so a cut-off tail is noticed."""
        last = self._last() or {}
        return last.get("n", 0), last.get("hash", GENESIS)

    @staticmethod
    def _anchors(anchor):
        if anchor is None:
            return []
        if isinstance(anchor, (list, tuple)):
            return [(int(n), h) for n, h in anchor]
        try:
            fh = open(anchor, encoding="utf-8")
        except OSError:
            raise PQError("the anchor file %s cannot be read" % anchor)
        with fh:
            return [(int(r["n"]), r["hash"]) for r in map(json.loads, filter(str.strip, fh.read().splitlines()))]

    def verify(self, anchor=None, allow_missing=False):
        """-> {"ok", "events", "checkpoints", "unsigned_tail", "why"}.

        `anchor`: the anchor file's path, or a list of (n, hash) pairs, kept outside the log's host. Every
        anchored line must still be in the log with the same hash, so a cut-off tail is found."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        except OSError:
            if allow_missing and not self._anchors(anchor):
                return {"ok": True, "events": 0, "checkpoints": 0, "unsigned_tail": 0}
            return {"ok": False, "events": 0, "why": "the log file is missing"}
        hashes = {}
        prev, checkpoints, last_signed = GENESIS, 0, 0
        for i, line in enumerate(lines, 1):
            try:
                row = json.loads(line)
            except ValueError:
                return {"ok": False, "events": i - 1, "why": "line %d is not JSON" % i}
            checkpoint, digest = row.pop("checkpoint", None), row.pop("hash", None)
            if row.get("prev") != prev or row.get("n") != i:
                return {"ok": False, "events": i - 1, "why": "line %d does not follow line %d (removed, inserted or reordered)" % (i, i - 1)}
            if hashlib.sha3_256(_canonical(row).encode()).hexdigest() != digest:
                return {"ok": False, "events": i - 1, "why": "line %d was changed after it was written" % i}
            if checkpoint is not None:
                if not signing.verify(digest, checkpoint, "audit", folder=self.folder):
                    return {"ok": False, "events": i - 1, "why": "the signed checkpoint on line %d does not verify" % i}
                checkpoints, last_signed = checkpoints + 1, i
            elif i % self.every == 0:
                return {"ok": False, "events": i - 1, "why": "line %d should carry a signed checkpoint" % i}
            prev = hashes[i] = digest
        for n, h in self._anchors(anchor):
            if hashes.get(n) != h:
                why = "line %d is gone (the log was cut short)" % n if n not in hashes else "line %d differs from its anchor" % n
                return {"ok": False, "events": len(lines), "why": why}
        return {"ok": True, "events": len(lines), "checkpoints": checkpoints, "unsigned_tail": len(lines) - last_signed}
