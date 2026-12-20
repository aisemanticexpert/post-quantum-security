"""SQLite storage. Every query is parameterised; note bodies are only ever stored as pqsec envelopes."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user', created REAL NOT NULL, sig TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, sig TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL,
    envelope TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, envelope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS failures (key TEXT NOT NULL, t REAL NOT NULL);
CREATE INDEX IF NOT EXISTS failures_key ON failures(key, t);
"""


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript(SCHEMA)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def q(self, sql, args=(), one=False):
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
        return (rows[0] if rows else None) if one else rows

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            return cur.lastrowid

    # users ----------------------------------------------------------------------------------------
    def add_user(self, username, pw_hash, role="user"):
        return self.x("INSERT INTO users (username, pw_hash, role, created) VALUES (?, ?, ?, ?)",
                      (username, pw_hash, role, time.time()))

    def set_user_sig(self, uid, sig):
        self.x("UPDATE users SET sig = ? WHERE id = ?", (json.dumps(sig), uid))

    def user_by_name(self, username):
        return self.q("SELECT * FROM users WHERE username = ?", (username,), one=True)

    def user(self, uid):
        return self.q("SELECT * FROM users WHERE id = ?", (uid,), one=True)


    # sessions -------------------------------------------------------------------------------------
    def add_session(self, sid_hash, uid, csrf, expires, sig):
        self.x("INSERT INTO sessions (sid, user_id, csrf, created, expires, sig) VALUES (?, ?, ?, ?, ?, ?)",
               (sid_hash, uid, csrf, time.time(), expires, json.dumps(sig)))

    def session(self, sid_hash):
        return self.q("SELECT * FROM sessions WHERE sid = ?", (sid_hash,), one=True)

    def revoke(self, sid_hash):
        self.x("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sid_hash,))

    def revoke_all(self, uid):
        self.x("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (uid,))

    # notes ----------------------------------------------------------------------------------------
    def add_note(self, owner_id, title, envelope):
        return self.x("INSERT INTO notes (owner_id, title, envelope, created) VALUES (?, ?, ?, ?)",
                      (owner_id, title, json.dumps(envelope), time.time()))

    def set_note_envelope(self, note_id, owner_id, envelope):
        self.x("UPDATE notes SET envelope = ? WHERE id = ? AND owner_id = ?", (json.dumps(envelope), note_id, owner_id))

    def notes_of(self, owner_id):
        return self.q("SELECT id, title, created FROM notes WHERE owner_id = ? ORDER BY id", (owner_id,))

    def note(self, note_id, owner_id):
        """Only ever by id AND owner: there is no query that returns someone else's note."""
        return self.q("SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, owner_id), one=True)

    def count_notes(self, owner_id):
        return self.q("SELECT COUNT(*) AS n FROM notes WHERE owner_id = ?", (owner_id,), one=True)["n"]

    # sealed server secrets (the admin flag) -------------------------------------------------------
    def put_secret(self, name, envelope):
        self.x("INSERT OR REPLACE INTO secrets (name, envelope) VALUES (?, ?)", (name, json.dumps(envelope)))

    def secret(self, name):
        row = self.q("SELECT envelope FROM secrets WHERE name = ?", (name,), one=True)
        return json.loads(row["envelope"]) if row else None

    # sign-in throttling ---------------------------------------------------------------------------
    def failures(self, key, window):
        return self.q("SELECT COUNT(*) AS n FROM failures WHERE key = ? AND t > ?", (key, time.time() - window),
                      one=True)["n"]

    def add_failure(self, key):
        self.x("INSERT INTO failures (key, t) VALUES (?, ?)", (key, time.time()))
        self.x("DELETE FROM failures WHERE t < ?", (time.time() - 86400,))
