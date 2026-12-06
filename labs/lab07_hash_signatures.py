"""Lab 7 - Signatures from nothing but a hash function: a WOTS one-time signature and a Merkle tree,
the two ideas inside SLH-DSA (FIPS 205). Standard library only. Simplified for teaching: the real
standard adds an address to every hash call and a few-time scheme (FORS) at the leaves.

    python labs/lab07_hash_signatures.py
"""
import hashlib
import os

W = 16                      # each chain has 16 positions: one hex digit of the message per chain
LEN1, LEN2 = 64, 3          # 64 digits of SHA-256, plus 3 digits of checksum


def F(x): return hashlib.sha256(x).digest()


def chain(x, steps):
    for _ in range(steps):
        x = F(x)
    return x


def digits(message):
    d = [int(ch, 16) for ch in hashlib.sha256(message).hexdigest()]
    checksum = sum(W - 1 - x for x in d)                    # raising a digit lowers the checksum,
    return d + [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15]   # which would need a hash inverted


def wots_keygen():
    secret = [os.urandom(32) for _ in range(LEN1 + LEN2)]
    public = [chain(s, W - 1) for s in secret]              # the END of every chain
    return secret, public


def wots_sign(secret, message):
    return [chain(s, d) for s, d in zip(secret, digits(message))]        # walk d steps along each chain


def wots_verify(public, message, signature):
    return all(chain(sig, W - 1 - d) == pub for sig, d, pub in zip(signature, digits(message), public))


# ---- a Merkle tree turns many one-time keys into ONE public key ----------------------------------
def leaf(public): return F(b"".join(public))


def merkle_root(leaves):
    level = leaves
    while len(level) > 1:
        level = [F(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_path(leaves, index):
    path, level = [], leaves
    while len(level) > 1:
        path.append(level[index ^ 1])                       # the sibling at this level
        level = [F(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    return path


def merkle_verify(root, leaf_hash, index, path):
    node = leaf_hash
    for sibling in path:
        node = F(node + sibling) if index % 2 == 0 else F(sibling + node)
        index //= 2
    return node == root


if __name__ == "__main__":
    keys = [wots_keygen() for _ in range(8)]                # 8 one-time keys
    leaves = [leaf(pub) for _, pub in keys]
    root = merkle_root(leaves)                              # the ONE long-term public key: 32 bytes
    print("public key (Merkle root):", root.hex())

    i, message = 5, b"firmware-2.0.bin"
    secret, public = keys[i]
    signature, path = wots_sign(secret, message), merkle_path(leaves, i)
    ok = wots_verify(public, message, signature) and merkle_verify(root, leaf(public), i, path)
    print("signature: %d hashes + %d path hashes = %d bytes, verifies: %s"
          % (len(signature), len(path), 32 * (len(signature) + len(path)), ok))
    print("a changed message is rejected:", not wots_verify(public, b"firmware-2.0.bin (evil)", signature))
    print("security rests only on SHA-256: no lattice, no factoring, nothing for Shor to attack.")
