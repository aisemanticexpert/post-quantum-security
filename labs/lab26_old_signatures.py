"""Lab 26 - Save ten years of old signatures in one afternoon: a Merkle tree, signed once with ML-DSA-65.
      python labs/lab26_old_signatures.py          (needs cryptography>=50)
"""
import hashlib
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

H = lambda kind, *parts: hashlib.sha3_256(kind + b"".join(parts)).digest()   # kind keeps leaves and nodes apart


def tree(leaves):
    """All levels of the tree, from the leaves up to the single root."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        row = levels[-1] + [levels[-1][-1]] * (len(levels[-1]) % 2)
        levels.append([H(b"\x01", row[i], row[i + 1]) for i in range(0, len(row), 2)])
    return levels


def proof(levels, i):
    """The neighbours on the way up: all that one document needs to carry."""
    path = []
    for row in levels[:-1]:
        j = i ^ 1
        path.append(row[j] if j < len(row) else row[i]); i //= 2
    return path


def climb(leaf, i, path):
    for other in path:
        leaf = H(b"\x01", leaf, other) if i % 2 == 0 else H(b"\x01", other, leaf); i //= 2
    return leaf


if __name__ == "__main__":
    n, key = 200_000, mldsa.MLDSA65PrivateKey.generate()
    contract = lambda i, amount=100: b"contract %d, amount %d, signed 2019 with RSA-2048: <old signature %d>" % (i, amount, i)
    start = time.perf_counter()
    levels = tree([H(b"\x00", contract(i)) for i in range(n)]); root = levels[-1][0]
    statement = b"archive root, 27 December 2026|" + root
    signature = key.sign(statement, context=b"archive-timestamp-v1")
    print("%d contracts, one signature of %d bytes, %.1f s" % (n, len(signature), time.perf_counter() - start))
    path = proof(levels, 4711)
    print("proof kept with contract 4711: %d hashes, %d bytes" % (len(path), 32 * len(path)))

    def check(document, i):
        found = b"archive root, 27 December 2026|" + climb(H(b"\x00", document), i, path)
        try: key.public_key().verify(signature, found, context=b"archive-timestamp-v1"); return True
        except InvalidSignature: return False
    print("contract 4711 as archived:            ", check(contract(4711), 4711))
    print("forged later with a perfect RSA sig:  ", check(contract(4711, 900000), 4711))
