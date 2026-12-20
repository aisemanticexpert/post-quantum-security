"""pqsec: a sealed secret opens only for its vault, its use and unchanged; a signature needs both halves;
any change to a signed folder or to the log is found; key files are private."""
import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pqsec  # noqa: E402
from pqsec import PQError, auditlog, release, signing, vault  # noqa: E402
from pqsec._util import b64, unb64  # noqa: E402


def flip(text):
    raw = bytearray(unb64(text))
    raw[len(raw) // 2] ^= 1
    return b64(bytes(raw))


@unittest.skipUnless(pqsec.HAVE_PQ, 'needs "cryptography>=50"')
class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.keys = os.path.join(self.tmp.name, "keys")


class Vault(Base):
    def test_seal_and_unseal(self):
        env = vault.seal("top secret", "db-password", self.keys)
        self.assertEqual(vault.unseal(env, "db-password", self.keys), b"top secret")
        self.assertNotIn("top secret", json.dumps(env))
        self.assertEqual(len(unb64(env["ct_mlkem"])), 1088)

    def test_wrong_label_other_vault_and_any_changed_byte_are_refused(self):
        env = vault.seal(b"x" * 100, "use-a", self.keys)
        with self.assertRaises(PQError):
            vault.unseal(env, "use-b", self.keys)
        other = os.path.join(self.tmp.name, "other")
        vault.load_keys(other)
        with self.assertRaises(PQError):
            vault.unseal(env, "use-a", other)
        for field in ("data", "nonce", "ct_mlkem", "ct_x25519"):
            with self.assertRaises(PQError, msg=field):
                vault.unseal(dict(env, **{field: flip(env[field])}), "use-a", self.keys)

    def test_every_seal_is_fresh_and_key_files_are_private(self):
        a, b = vault.seal("same", "l", self.keys), vault.seal("same", "l", self.keys)
        self.assertNotEqual(a["data"], b["data"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.keys).st_mode), 0o700)
            for f in os.listdir(self.keys):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.keys, f)).st_mode), 0o600)


class Signing(Base):
    def test_both_halves_the_key_and_the_purpose_must_match(self):
        sig = signing.sign("hello", "release", self.keys)
        self.assertTrue(signing.verify("hello", sig, "release", folder=self.keys))
        self.assertEqual(len(unb64(sig["mldsa65"])), 3309)
        self.assertFalse(signing.verify("hellO", sig, "release", folder=self.keys))
        self.assertFalse(signing.verify("hello", sig, "audit", folder=self.keys))
        for half in ("mldsa65", "ed25519"):
            self.assertFalse(signing.verify("hello", dict(sig, **{half: flip(sig[half])}), "release", folder=self.keys))
        stranger = signing.sign("hello", "release", os.path.join(self.tmp.name, "k2"))
        self.assertFalse(signing.verify("hello", stranger, "release", folder=self.keys))


class Release(Base):
    def test_changed_added_and_removed_files_are_named(self):
        root = os.path.join(self.tmp.name, "app")
        os.makedirs(os.path.join(root, "src"))
        for rel, text in (("src/a.py", "A = 1\n"), ("README.md", "hi\n")):
            with open(os.path.join(root, rel), "w") as fh:
                fh.write(text)
        self.assertIsNone(release.verify_tree(root, folder=self.keys)["ok"])
        self.assertEqual(release.sign_tree(root, "v1", self.keys)["files"], 2)
        self.assertTrue(release.verify_tree(root, folder=self.keys)["ok"])
        with open(os.path.join(root, "src/a.py"), "a") as fh:
            fh.write("A = 2\n")
        os.remove(os.path.join(root, "README.md"))
        with open(os.path.join(root, "new.py"), "w") as fh:
            fh.write("x")
        r = release.verify_tree(root, folder=self.keys)
        self.assertFalse(r["ok"])
        self.assertEqual(r["changed"], ["README.md", "new.py", "src/a.py"])


class Log(Base):
    def test_edit_removal_and_forged_checkpoint_are_found(self):
        path = os.path.join(self.tmp.name, "audit.jsonl")
        log = auditlog.AuditLog(path, self.keys, checkpoint_every=5)
        for i in range(12):
            log.append("sign_in", user="u%d" % i)
        self.assertEqual(log.verify(), {"ok": True, "events": 12, "checkpoints": 2, "unsigned_tail": 2})
        with open(path) as fh:
            lines = fh.read().splitlines()

        def broken(new):
            with open(path, "w") as fh:
                fh.write("\n".join(new) + "\n")
            return log.verify()
        self.assertIn("line 3 was changed", broken(lines[:2] + [lines[2].replace("u2", "eve")] + lines[3:])["why"])
        self.assertIn("does not follow", broken(lines[:2] + lines[3:])["why"])
        cp = json.loads(lines[4])
        cp["checkpoint"]["ed25519"] = flip(cp["checkpoint"]["ed25519"])
        self.assertIn("checkpoint", broken(lines[:4] + [json.dumps(cp, sort_keys=True, separators=(",", ":"))] + lines[5:])["why"])
        self.assertTrue(broken(lines)["ok"])

    def test_cut_off_tail_and_missing_log_are_found_with_an_anchor(self):
        path, anchor = os.path.join(self.tmp.name, "audit.jsonl"), os.path.join(self.tmp.name, "anchor.jsonl")
        log = auditlog.AuditLog(path, self.keys, checkpoint_every=5, anchor_path=anchor)
        for i in range(12):
            log.append("sign_in", user="u%d" % i)
        self.assertTrue(log.verify(anchor)["ok"])
        self.assertEqual(log.head()[0], 12)
        with open(path) as fh:
            lines = fh.read().splitlines()
        with open(path, "w") as fh:                               # cut back to the first checkpoint
            fh.write("\n".join(lines[:5]) + "\n")
        self.assertTrue(log.verify()["ok"])                       # without the anchor the cut is invisible
        self.assertIn("line 10 is gone", log.verify(anchor)["why"])
        os.remove(path)
        self.assertFalse(log.verify()["ok"])
        self.assertTrue(log.verify(allow_missing=True)["ok"])
        self.assertFalse(log.verify(anchor, allow_missing=True)["ok"])


class Pinning(Base):
    def test_a_swapped_public_key_file_does_not_pass_a_pinned_check(self):
        root = os.path.join(self.tmp.name, "app")
        os.makedirs(root)
        with open(os.path.join(root, "a.py"), "w") as fh:
            fh.write("A = 1\n")
        real_kid = release.sign_tree(root, "v1", self.keys)["kid"]
        self.assertTrue(release.verify_tree(root, folder=self.keys, kid=real_kid)["ok"])
        # an attacker who can write the key folder makes their own release key and re-signs a changed tree
        attacker = os.path.join(self.tmp.name, "attacker")
        with open(os.path.join(root, "a.py"), "w") as fh:
            fh.write("A = 'backdoor'\n")
        release.sign_tree(root, "evil", attacker)
        for name in ("release.sign.pub.json",):
            with open(os.path.join(attacker, name)) as src, open(os.path.join(self.keys, name), "w") as dst:
                dst.write(src.read())
        self.assertTrue(release.verify_tree(root, folder=self.keys)["ok"])           # unpinned: fooled
        r = release.verify_tree(root, folder=self.keys, kid=real_kid)
        self.assertFalse(r["ok"])
        self.assertTrue(r["pinned"])

    def test_a_kid_field_that_does_not_match_the_key_bytes_is_refused(self):
        sig = signing.sign("m", "release", self.keys)
        public = dict(signing.public_key("release", self.keys))
        other = signing.load_keys("release", os.path.join(self.tmp.name, "k2"))[2]
        forged = dict(other, kid=public["kid"])                                       # claims the real key id
        self.assertFalse(signing.verify("m", sig, "release", public=forged))


class KeyFiles(Base):
    def test_a_passphrase_wraps_key_files_at_rest(self):
        os.environ["PQSEC_KEY_PASSPHRASE"] = "correct horse battery staple"
        self.addCleanup(os.environ.pop, "PQSEC_KEY_PASSPHRASE", None)
        env = vault.seal("secret", "l", self.keys)
        with open(os.path.join(self.keys, "vault.key.json")) as fh:
            raw = fh.read()
        self.assertIn("pqsec_wrapped", raw)
        self.assertNotIn("mlkem768_seed", raw)
        self.assertEqual(vault.unseal(env, "l", self.keys), b"secret")
        os.environ["PQSEC_KEY_PASSPHRASE"] = "wrong"
        with self.assertRaises(PQError):
            vault.unseal(env, "l", self.keys)
        del os.environ["PQSEC_KEY_PASSPHRASE"]
        with self.assertRaises(PQError):
            vault.unseal(env, "l", self.keys)


if __name__ == "__main__":
    unittest.main()
