"""Quantum Vault, the Break the Vault target: the defences the challenge claims, checked."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    from fastapi.testclient import TestClient

    from challenge.quantum_vault.app import create_app
    from challenge.quantum_vault.config import Settings
    HAVE_APP = True
except ImportError:                      # pragma: no cover
    HAVE_APP = False

import pqsec  # noqa: E402


@unittest.skipUnless(HAVE_APP and pqsec.HAVE_PQ, "needs challenge/requirements.txt")
class VaultApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.settings = Settings(data_dir=os.path.join(d, "data"), key_dir=os.path.join(d, "keys"),
                                 anchor_path=os.path.join(d, "anchor", "cp.jsonl"), app_root=os.path.join(d, "app"),
                                 require_release=False, cookie_secure=False, session_minutes=60,
                                 checkpoint_every=5, open_signup=True, trust_cf_ip=False, pinned_kids={})
        self.app = create_app(self.settings)
        self.db_path = os.path.join(d, "data", "vault.sqlite3")

    def client(self):
        return TestClient(self.app, follow_redirects=False)

    def signup(self, c, name, pw="a long enough password"):
        r = c.post("/signup", data={"username": name, "password": pw})
        self.assertEqual(r.status_code, 303, r.text)
        return c

    def csrf(self, c):
        text = c.get("/notes").text
        return text.split('name="csrf" value="')[1].split('"')[0]

    def add_note(self, c, title, body):
        r = c.post("/notes", data={"title": title, "body": body, "csrf": self.csrf(c)})
        self.assertEqual(r.status_code, 303, r.text)
        return int(r.headers["location"].rsplit("/", 1)[1])

    def sql(self, statement, args=()):
        con = sqlite3.connect(self.db_path)
        with con:
            rows = con.execute(statement, args).fetchall()
        con.close()
        return rows

    def test_notes_are_sealed_and_only_their_owner_reads_them(self):
        alice, bob = self.signup(self.client(), "alice"), self.signup(self.client(), "bob")
        nid = self.add_note(alice, "plans", "meet at noon")
        self.assertIn("meet at noon", alice.get("/notes/%d" % nid).text)
        env = json.loads(self.sql("SELECT envelope FROM notes WHERE id = ?", (nid,))[0][0])
        self.assertNotIn("noon", json.dumps(env))
        self.assertEqual(env["alg"], "X25519+ML-KEM-768/SHA3-256+AES-256-GCM")
        self.assertEqual(bob.get("/notes/%d" % nid).status_code, 404)

    def test_an_envelope_moved_to_another_account_does_not_open(self):
        alice, bob = self.signup(self.client(), "alice"), self.signup(self.client(), "bob")
        secret_id = self.add_note(alice, "secret", "the flag")
        bob_id = self.add_note(bob, "mine", "x")
        stolen = self.sql("SELECT envelope FROM notes WHERE id = ?", (secret_id,))[0][0]
        self.sql("UPDATE notes SET envelope = ? WHERE id = ?", (stolen, bob_id))      # a database write bug
        r = bob.get("/notes/%d" % bob_id)
        self.assertEqual(r.status_code, 409)
        self.assertNotIn("the flag", r.text)

    def test_a_role_edited_in_the_database_is_refused(self):
        mallory = self.signup(self.client(), "mallory")
        self.assertEqual(mallory.get("/admin").status_code, 404)
        self.sql("UPDATE users SET role = 'admin' WHERE username = 'mallory'")
        self.assertEqual(mallory.get("/admin").status_code, 404)
        self.assertEqual(mallory.get("/notes").status_code, 303)      # the session no longer counts at all

    def test_a_password_hash_replaced_in_the_database_does_not_sign_in(self):
        self.signup(self.client(), "victim", "victim's real password")
        self.signup(self.client(), "eve", "eve knows this one")
        eve_hash = self.sql("SELECT pw_hash FROM users WHERE username = 'eve'")[0][0]
        self.sql("UPDATE users SET pw_hash = ? WHERE username = 'victim'", (eve_hash,))
        r = self.client().post("/login", data={"username": "victim", "password": "eve knows this one"})
        self.assertEqual(r.status_code, 401)

    def test_a_session_row_inserted_in_the_database_is_refused(self):
        self.signup(self.client(), "alice")
        from challenge.quantum_vault.security import Security
        uid = self.sql("SELECT id FROM users WHERE username = 'alice'")[0][0]
        self.sql("INSERT INTO sessions (sid, user_id, csrf, created, expires, sig) VALUES (?, ?, 'x', 0, 9e9, '{}')",
                 (Security.sid_hash("forged"), uid))
        c = self.client()
        c.cookies.set("qv", "forged")
        self.assertEqual(c.get("/notes").status_code, 303)

    def test_wrong_passwords_are_throttled_and_logged(self):
        self.signup(self.client(), "alice")
        c = self.client()
        codes = [c.post("/login", data={"username": "alice", "password": "guess %d" % i}).status_code
                 for i in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        r = c.post("/login", data={"username": "alice", "password": "a long enough password"})
        self.assertEqual(r.status_code, 429)                        # even the right password, for 15 minutes
        log = self.app.state.log.verify(self.settings.anchor_path)
        self.assertTrue(log["ok"], log)

    def test_forms_need_the_session_csrf_token_and_headers_are_strict(self):
        c = self.signup(self.client(), "alice")
        self.assertEqual(c.post("/notes", data={"title": "t", "body": "b", "csrf": "wrong"}).status_code, 403)
        h = c.get("/notes").headers
        self.assertIn("frame-ancestors 'none'", h["content-security-policy"])
        self.assertEqual(h["x-frame-options"], "DENY")

    def test_the_admin_sees_the_planted_flag(self):
        from challenge.quantum_vault.__main__ import setup
        flags = os.path.join(self.tmp.name, "flags.json")
        with open(flags, "w") as fh:
            json.dump({"B1": "b1-test-flag", "B2": "b2-test-flag"}, fh)
        env = {"QV_DATA_DIR": self.settings.data_dir, "PQSEC_KEY_DIR": self.settings.key_dir}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            import contextlib
            import io
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                setup(flags)
            passwords = json.loads(out.getvalue())["passwords_shown_once"]
        finally:
            for k, v in old.items():
                os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
        owner = self.client()
        self.assertEqual(owner.post("/login", data={"username": "owner", "password": passwords["owner"]}).status_code,
                         303)
        self.assertIn("b2-test-flag", owner.get("/admin").text)
        alice = self.client()
        alice.post("/login", data={"username": "alice", "password": passwords["alice"]})
        self.assertIn("b1-test-flag", alice.get("/notes/1").text)
        self.assertNotIn("b2-test-flag", alice.get("/admin").text)

    def test_the_server_refuses_to_start_without_a_pinned_verified_release(self):
        from dataclasses import replace
        os.makedirs(self.settings.app_root, exist_ok=True)
        with self.assertRaises(SystemExit):
            create_app(replace(self.settings, require_release=True))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(pqsec.HAVE_PQ, 'needs "cryptography>=50"')
class Kit(unittest.TestCase):
    def test_commitments_accept_true_claims_and_refuse_false_ones(self):
        from challenge.kit import make_challenge, verify_claim
        from pqsec import signing
        from pqsec._util import read_json
        with tempfile.TemporaryDirectory() as d:
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                make_challenge.main(os.path.join(d, "bv"))
            pub, sec = os.path.join(d, "bv", "public"), os.path.join(d, "bv", "secret")
            flags = read_json(os.path.join(sec, "flags.json"))
            ladder = read_json(os.path.join(sec, "ladder-secrets.json"))
            seed = read_json(os.path.join(sec, "keys", "vault.key.json"))["mlkem768_seed"]
            self.assertTrue(verify_claim.check(pub, "flag", "A1.03", flags["A1.03"]))
            self.assertFalse(verify_claim.check(pub, "flag", "A1.03", flags["A1.04"]))
            self.assertTrue(verify_claim.check(pub, "flag", "B1", flags["B1"]))
            setup = read_json(os.path.join(sec, "server-setup.json"))
            self.assertTrue(verify_claim.check(pub, "flag", "A5.alice_password", setup["passwords"]["alice"]))
            self.assertTrue(verify_claim.check(pub, "ladder", "A4.n008", ladder["A4.n008"]))
            self.assertTrue(verify_claim.check(pub, "seed", "A3.vault.mlkem768_seed", seed))
            # a real signature by the Track A key on the A2 message passes; one by another key does not
            good, bad = os.path.join(d, "good.json"), os.path.join(d, "bad.json")
            with open(good, "w") as fh:
                json.dump(signing.sign("Break the Vault 2027: red", "release", os.path.join(sec, "keys")), fh)
            with open(bad, "w") as fh:
                json.dump(signing.sign("Break the Vault 2027: red", "release", os.path.join(d, "other")), fh)
            self.assertTrue(verify_claim.check(pub, "forgery", "red", good))
            self.assertFalse(verify_claim.check(pub, "forgery", "red", bad))
            self.assertFalse(verify_claim.check(pub, "forgery", "blue", good))
            # and the published envelopes really hold the committed flags
            from pqsec import vault
            env = read_json(os.path.join(pub, "track-a", "envelopes", "A1.03.json"))
            self.assertEqual(vault.unseal(env, "break-the-vault:A1.03", os.path.join(sec, "keys")).decode(),
                             flags["A1.03"])


@unittest.skipUnless(pqsec.HAVE_PQ, 'needs "cryptography>=50"')
class HarvestNowDemo(unittest.TestCase):
    def test_the_classical_recording_falls_and_the_hybrid_one_stays_sealed(self):
        from challenge.lab import hndl_demo
        with tempfile.TemporaryDirectory() as d:
            r = hndl_demo.run(d, rsa_bits=64, guesses=500)
            self.assertTrue(r["classical"]["broken"])
            self.assertFalse(r["post_quantum"]["broken"])
            self.assertTrue(r["log"]["ok"])
            with open(os.path.join(d, "recording-post-quantum.json")) as fh:
                self.assertNotIn(hndl_demo.PASSWORD, fh.read())
            with open(os.path.join(d, "report.md")) as fh:
                self.assertIn("Password recovered: yes", fh.read())
