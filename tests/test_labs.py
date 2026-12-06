"""The labs' own claims, checked. The from-scratch ML-KEM must match a production library byte for byte."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "labs")]

import lab01_classical_crypto as L1  # noqa: E402
import lab02_quantum_threat as L2  # noqa: E402
import lab03_toy_lwe as L3  # noqa: E402
import lab04_ntt as L4  # noqa: E402
import lab05_mlkem_from_scratch as M  # noqa: E402
import lab07_hash_signatures as L7  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None


class Classical(unittest.TestCase):
    def test_rsa_round_trip_and_factoring_recovers_the_key(self):
        n, e, d = L1.rsa_keygen(64)
        self.assertEqual(pow(pow(42, e, n), d, n), 42)
        p = L1.pollard_rho(n)
        self.assertEqual(pow(e, -1, (p - 1) * (n // p - 1)), d)

    def test_shor_factors_and_grover_finds(self):
        p, q, _ = L2.shor_factor(3233)
        self.assertEqual(sorted((p, q)), [53, 61])
        steps, prob = L2.grover(8, marked=77)
        self.assertEqual(steps, 12)
        self.assertGreater(prob, 0.99)


class Lattices(unittest.TestCase):
    def test_lwe_decrypts_and_falls_without_noise(self):
        public, secret = L3.keygen()
        for bit in (0, 1) * 50:
            self.assertEqual(L3.decrypt(secret, L3.encrypt(public, bit))[0], bit)
        self.assertTrue(L3.solve_without_noise())

    def test_ntt_multiplication_equals_schoolbook(self):
        import random
        f = [random.randrange(M.Q) for _ in range(256)]
        g = [random.randrange(M.Q) for _ in range(256)]
        self.assertEqual(M.ntt_inv(M.ntt(f)), f)
        self.assertEqual(M.ntt_inv(M.multiply_ntts(M.ntt(f), M.ntt(g))), L4.schoolbook(f, g))


class MLKEMFromScratch(unittest.TestCase):
    def test_round_trip_sizes_and_implicit_rejection(self):
        ek, dk = M.keygen()
        key, ct = M.encaps(ek)
        self.assertEqual((len(ek), len(dk), len(ct), len(key)), (1184, 2400, 1088, 32))
        self.assertEqual(M.decaps(dk, ct), key)
        bad = ct[:100] + bytes([ct[100] ^ 1]) + ct[101:]
        self.assertNotEqual(M.decaps(dk, bad), key)
        self.assertEqual(M.decaps(dk, bad), M.decaps(dk, bad))          # deterministic pseudorandom key

    @unittest.skipUnless(mlkem, 'needs "cryptography>=50"')
    def test_byte_for_byte_compatible_with_a_production_library(self):
        for _ in range(5):
            d, z = os.urandom(32), os.urandom(32)
            ek, dk = M.keygen(d, z)
            lib = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
            self.assertEqual(ek, lib.public_key().public_bytes_raw())
            key, ct = lib.public_key().encapsulate()
            self.assertEqual(M.decaps(dk, ct), key)                     # library -> ours
            key2, ct2 = M.encaps(ek)
            self.assertEqual(lib.decapsulate(ct2), key2)                # ours -> library
            bad = ct[:7] + bytes([ct[7] ^ 8]) + ct[8:]
            self.assertEqual(M.decaps(dk, bad), lib.decapsulate(bad))   # the same rejection key


class HashSignatures(unittest.TestCase):
    def test_wots_and_merkle(self):
        keys = [L7.wots_keygen() for _ in range(4)]
        leaves = [L7.leaf(pub) for _, pub in keys]
        root = L7.merkle_root(leaves)
        sig = L7.wots_sign(keys[2][0], b"msg")
        self.assertTrue(L7.wots_verify(keys[2][1], b"msg", sig))
        self.assertFalse(L7.wots_verify(keys[2][1], b"other", sig))
        self.assertTrue(L7.merkle_verify(root, leaves[2], 2, L7.merkle_path(leaves, 2)))
        self.assertFalse(L7.merkle_verify(root, leaves[2], 3, L7.merkle_path(leaves, 2)))


if __name__ == "__main__":
    unittest.main()
