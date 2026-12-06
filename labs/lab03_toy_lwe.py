"""Lab 3 - Learning With Errors: the idea under ML-KEM, with numbers small enough to print.
Standard library only. Toy parameters: this is for understanding, not for security.

    python labs/lab03_toy_lwe.py
"""
import random

N, Q = 16, 3329          # secret length, modulus


def small():
    """A small error: -1, 0 or 1 (ML-KEM uses the centered binomial distribution)."""
    return random.choice((-1, 0, 0, 1))


def keygen(m=32):
    A = [[random.randrange(Q) for _ in range(N)] for _ in range(m)]
    s = [small() for _ in range(N)]
    e = [small() for _ in range(m)]
    t = [(sum(a * b for a, b in zip(row, s)) + err) % Q for row, err in zip(A, e)]     # t = A s + e
    return (A, t), s


def encrypt(public, bit):
    A, t = public
    r = [random.choice((0, 1)) for _ in A]                       # a random subset of the rows
    u = [sum(A[i][j] * r[i] for i in range(len(A))) % Q for j in range(N)]              # u = A^T r
    v = (sum(ti * ri for ti, ri in zip(t, r)) + bit * (Q // 2)) % Q                     # v = t^T r + bit*q/2
    return u, v


def decrypt(s, ciphertext):
    u, v = ciphertext
    w = (v - sum(a * b for a, b in zip(u, s))) % Q               # = bit*q/2 + (small noise e^T r)
    return 1 if Q // 4 < w < 3 * Q // 4 else 0, w


def solve_without_noise():
    """With NO error, t = A s is a linear system: Gaussian elimination mod q recovers s at once."""
    A = [[random.randrange(Q) for _ in range(N)] for _ in range(N)]
    s = [small() % Q for _ in range(N)]
    M = [row + [sum(a * b for a, b in zip(row, s)) % Q] for row in A]
    for col in range(N):
        piv = next(r for r in range(col, N) if M[r][col])
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, Q)
        M[col] = [x * inv % Q for x in M[col]]
        for r in range(N):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(x - f * y) % Q for x, y in zip(M[r], M[col])]
    return [row[N] for row in M] == s


if __name__ == "__main__":
    public, secret = keygen()
    print("secret s (small numbers):", secret)
    print("public t = A s + e looks random:", public[1][:8], "...")
    for bit in (0, 1, 1, 0):
        got, w = decrypt(secret, encrypt(public, bit))
        print("  sent %d -> w = %4d (0 means near 0 or q, 1 means near q/2 = %d) -> decrypted %d" % (bit, w, Q // 2, got))
    ok = sum(decrypt(secret, encrypt(public, b))[0] == b for b in [random.randrange(2) for _ in range(2000)])
    print("2000 random bits decrypted correctly:", ok)
    print("without the noise e, the secret falls to school algebra:", solve_without_noise())
    print("with it, finding s is a lattice problem: no fast classical OR quantum algorithm is known.")
