"""Lab 10 - SLH-DSA (FIPS 205) from scratch, the SHAKE family. Standard library only.

  A signature scheme with nothing inside but a hash function. Slow and not hardened: for reading.
      python labs/lab10_slhdsa_from_scratch.py            # fast set 128f
      python labs/lab10_slhdsa_from_scratch.py 128s       # small signature, slow signing
"""
import hashlib
import math
import os
import sys
import time

SETS = {"128s": (16, 63, 7, 12, 14), "128f": (16, 66, 22, 6, 33),        # n, h, d, a, k
        "192s": (24, 63, 7, 14, 17), "192f": (24, 66, 22, 8, 33),
        "256s": (32, 64, 8, 14, 22), "256f": (32, 68, 17, 9, 35)}
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def digits(data, bits, count):
    """The first `count` groups of `bits` bits, most significant first."""
    n, total = int.from_bytes(data, "big"), 8 * len(data)
    return [(n >> (total - bits * (i + 1))) & ((1 << bits) - 1) for i in range(count)]


class SLH:
    def __init__(self, name):
        self.n, self.h, self.d, self.a, self.k = SETS[name]
        self.hp = self.h // self.d                                    # height of one small tree
        self.len = 2 * self.n + 3                                     # chains in one WOTS+ key
        self.calls = 0

    # every hash call carries the public seed and an ADDRESS: where in the structure it happens
    def T(self, addr, data):
        self.calls += 1
        layer, tree, kind, x, y, z = addr
        adrs = (layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + kind.to_bytes(4, "big")
                + x.to_bytes(4, "big") + y.to_bytes(4, "big") + z.to_bytes(4, "big"))
        return hashlib.shake_256(self.seed + adrs + data).digest(self.n)

    # ---- WOTS+: a one-time signature made of hash chains
    def chain(self, x, start, steps, layer, tree, leaf, i):
        for j in range(start, start + steps):
            x = self.T((layer, tree, WOTS_HASH, leaf, i, j), x)
        return x

    def wots_secret(self, layer, tree, leaf, i):
        return self.T((layer, tree, WOTS_PRF, leaf, i, 0), self.sk_seed)

    def wots_digits(self, m):
        d = digits(m, 4, 2 * self.n)
        checksum = sum(15 - x for x in d) << 4
        return d + digits(checksum.to_bytes(2, "big"), 4, 3)

    def wots_public(self, layer, tree, leaf):
        ends = [self.chain(self.wots_secret(layer, tree, leaf, i), 0, 15, layer, tree, leaf, i)
                for i in range(self.len)]
        return self.T((layer, tree, WOTS_PK, leaf, 0, 0), b"".join(ends))

    def wots_sign(self, m, layer, tree, leaf):
        return [self.chain(self.wots_secret(layer, tree, leaf, i), 0, d, layer, tree, leaf, i)
                for i, d in enumerate(self.wots_digits(m))]

    def wots_recover(self, sig, m, layer, tree, leaf):
        ends = [self.chain(s, d, 15 - d, layer, tree, leaf, i)
                for i, (s, d) in enumerate(zip(sig, self.wots_digits(m)))]
        return self.T((layer, tree, WOTS_PK, leaf, 0, 0), b"".join(ends))

    # ---- Merkle trees
    def levels(self, leaves, join):
        out = [leaves]
        while len(out[-1]) > 1:
            z, row = len(out), out[-1]
            out.append([join(z, i, row[2 * i] + row[2 * i + 1]) for i in range(len(row) // 2)])
        return out

    def climb(self, node, index, path, join):
        for z, sibling in enumerate(path, 1):
            node = join(z, index >> 1, node + sibling if index % 2 == 0 else sibling + node)
            index >>= 1
        return node

    def xmss(self, layer, tree):
        join = lambda z, i, data: self.T((layer, tree, TREE, 0, z, i), data)
        return self.levels([self.wots_public(layer, tree, i) for i in range(1 << self.hp)], join), join

    # ---- the hypertree: each small tree signs the root of the one below
    def hyper_sign(self, m, tree, leaf):
        sig = []
        for layer in range(self.d):
            rows, _ = self.xmss(layer, tree)
            sig += self.wots_sign(m, layer, tree, leaf) + [rows[z][(leaf >> z) ^ 1] for z in range(self.hp)]
            m, leaf, tree = rows[-1][0], tree & ((1 << self.hp) - 1), tree >> self.hp
        return sig

    def hyper_verify(self, m, sig, tree, leaf):
        step = self.len + self.hp
        for layer in range(self.d):
            part = sig[layer * step:(layer + 1) * step]
            join = lambda z, i, data: self.T((layer, tree, TREE, 0, z, i), data)
            m = self.climb(self.wots_recover(part[:self.len], m, layer, tree, leaf), leaf, part[self.len:], join)
            leaf, tree = tree & ((1 << self.hp) - 1), tree >> self.hp
        return m == self.root

    # ---- FORS: a few-time signature for the message itself
    def fors_join(self, tree, leaf, base):
        return lambda z, i, data: self.T((0, tree, FORS_TREE, leaf, z, (base >> z) + i), data)

    def fors_sign(self, md, tree, leaf):
        sig, roots = [], []
        for i, pick in enumerate(digits(md, self.a, self.k)):
            base = i << self.a
            secret = lambda j: self.T((0, tree, FORS_PRF, leaf, 0, base + j), self.sk_seed)
            join = self.fors_join(tree, leaf, base)
            rows = self.levels([join(0, j, secret(j)) for j in range(1 << self.a)], join)
            sig += [secret(pick)] + [rows[z][(pick >> z) ^ 1] for z in range(self.a)]
            roots.append(rows[-1][0])
        return sig, self.T((0, tree, FORS_ROOTS, leaf, 0, 0), b"".join(roots))

    def fors_recover(self, sig, md, tree, leaf):
        roots = []
        for i, pick in enumerate(digits(md, self.a, self.k)):
            part, join = sig[i * (self.a + 1):(i + 1) * (self.a + 1)], self.fors_join(tree, leaf, i << self.a)
            roots.append(self.climb(join(0, pick, part[0]), pick, part[1:], join))
        return self.T((0, tree, FORS_ROOTS, leaf, 0, 0), b"".join(roots))

    # ---- the three public functions
    def keygen(self, secret=None):
        secret = secret or os.urandom(3 * self.n)
        self.sk_seed, self.sk_prf, self.seed = (secret[i * self.n:(i + 1) * self.n] for i in range(3))
        self.root = self.xmss(self.d - 1, 0)[0][-1][0]
        return self.seed + self.root

    def split(self, r, m):
        a, b, c = -(-self.k * self.a // 8), -(-(self.h - self.hp) // 8), -(-self.hp // 8)
        dg = hashlib.shake_256(r + self.seed + self.root + m).digest(a + b + c)
        tree = int.from_bytes(dg[a:a + b], "big") % (1 << (self.h - self.hp))
        return dg[:a], tree, int.from_bytes(dg[a + b:], "big") % (1 << self.hp)

    def sign(self, message, ctx=b""):
        m = bytes([0, len(ctx)]) + ctx + message
        r = hashlib.shake_256(self.sk_prf + os.urandom(self.n) + m).digest(self.n)
        md, tree, leaf = self.split(r, m)
        fors, pk = self.fors_sign(md, tree, leaf)
        return r + b"".join(fors + self.hyper_sign(pk, tree, leaf))

    def verify(self, message, sig, ctx=b""):
        n, m = self.n, bytes([0, len(ctx)]) + ctx + message
        if len(sig) != n * (1 + self.k * (self.a + 1) + self.h + self.d * self.len): return False
        part = [sig[i:i + n] for i in range(n, len(sig), n)]
        md, tree, leaf = self.split(sig[:n], m)
        cut = self.k * (self.a + 1)
        return self.hyper_verify(self.fors_recover(part[:cut], md, tree, leaf), part[cut:], tree, leaf)


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "128f"
    s, msg = SLH(name), b"root of trust, valid until 2056"
    pk = s.keygen(); s.calls = 0
    t = time.time(); sig = s.sign(msg); t = time.time() - t; signing = s.calls
    s.calls = 0; ok = s.verify(msg, sig)
    print("SLH-DSA-SHAKE-%s: public key %d B, signature %d B" % (name, len(pk), len(sig)))
    print("signing used %d hash calls (%.1f s in Python), verifying %d" % (signing, t, s.calls))
    print("verifies: %s   changed message: %s" % (ok, s.verify(msg + b"!", sig)))
