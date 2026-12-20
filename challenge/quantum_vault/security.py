"""Passwords, signed account records, signed sessions, sealed notes: where pqsec meets the app.

Defence in depth against someone who can write the database (an SQL bug, a stolen and replaced file):
- every account row (id, username, role, password hash) carries a hybrid ML-DSA-65 + Ed25519 signature, so a
  row edited to role='admin' or to a password hash the attacker knows is refused;
- every session row is signed too, and the cookie holds a 256-bit random id that the database stores only
  as its SHA3-256, so a copy of the database holds no live session;
- every note body is a pqsec envelope sealed to its owner's own ML-KEM-768 + X25519 key, labelled with the
  owner and the note id, so an envelope copied to another row or another account does not open.
"""
import hashlib
import hmac
import json
import os
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from pqsec import PQError, signing, vault

PH = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)       # Argon2id
DUMMY_HASH = PH.hash(secrets.token_urlsafe(24))      # verified when a username does not exist: same cost


def canon(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


class Security:
    def __init__(self, key_dir, session_minutes=60, pinned=None):
        """`pinned`: {"account": kid, "session": kid, "audit": kid} from read-only configuration. When given,
        a key file swapped on disk stops the server instead of silently becoming the key it trusts."""
        self.keys, self.minutes = key_dir, session_minutes
        self.kids = {}
        for purpose in ("account", "session", "audit"):
            public = signing.load_keys(purpose, key_dir)[2]     # made on first start
            self.kids[purpose] = signing.public_kid(public)
            if pinned and pinned.get(purpose) and pinned[purpose] != self.kids[purpose]:
                raise PQError("the %s key on disk is not the pinned key %s" % (purpose, pinned[purpose]))

    # passwords ------------------------------------------------------------------------------------
    @staticmethod
    def hash_password(password):
        return PH.hash(password)

    @staticmethod
    def check_password(pw_hash, password):
        try:
            return PH.verify(pw_hash or DUMMY_HASH, password) and bool(pw_hash)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    # account records ------------------------------------------------------------------------------
    @staticmethod
    def _account(row):
        return canon({"id": row["id"], "username": row["username"], "role": row["role"], "pw_hash": row["pw_hash"]})

    def sign_account(self, row):
        return signing.sign(self._account(row), "account", self.keys)

    def account_ok(self, row):
        try:
            sig = json.loads(row["sig"] or "null")
        except ValueError:
            return False
        return signing.verify(self._account(row), sig, "account", folder=self.keys, kid=self.kids["account"])

    # sessions -------------------------------------------------------------------------------------
    @staticmethod
    def sid_hash(sid):
        return hashlib.sha3_256(sid.encode()).hexdigest()

    def new_session(self, uid):
        """-> (cookie value, sid hash, csrf token, expiry, signature)."""
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        expires = time.time() + 60 * self.minutes
        h = self.sid_hash(sid)
        sig = signing.sign(canon({"sid": h, "uid": uid, "csrf": csrf, "expires": expires}), "session", self.keys)
        return sid, h, csrf, expires, sig

    def session_ok(self, row):
        try:
            sig = json.loads(row["sig"])
        except ValueError:
            return False
        body = canon({"sid": row["sid"], "uid": row["user_id"], "csrf": row["csrf"], "expires": row["expires"]})
        return (not row["revoked"] and row["expires"] > time.time()
                and signing.verify(body, sig, "session", folder=self.keys, kid=self.kids["session"]))

    @staticmethod
    def csrf_ok(row, token):
        return bool(token) and hmac.compare_digest(row["csrf"].encode(), token.encode())

    # notes ----------------------------------------------------------------------------------------
    def user_vault(self, uid):
        return os.path.join(self.keys, "users", str(int(uid)))

    @staticmethod
    def note_label(uid, note_id):
        return "note:%d:%d" % (int(uid), int(note_id))

    def seal_note(self, uid, note_id, body):
        return vault.seal(body, self.note_label(uid, note_id), self.user_vault(uid))

    def open_note(self, uid, note_id, envelope):
        try:
            return vault.unseal(envelope, self.note_label(uid, note_id), self.user_vault(uid)).decode("utf-8")
        except PQError:
            return None

    # server secrets -------------------------------------------------------------------------------
    def seal_secret(self, name, value):
        return vault.seal(value, "server:" + name, os.path.join(self.keys, "server"))

    def open_secret(self, name, envelope):
        return vault.unseal(envelope, "server:" + name, os.path.join(self.keys, "server")).decode("utf-8")
