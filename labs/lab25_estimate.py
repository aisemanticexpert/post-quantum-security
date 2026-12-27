"""Lab 25 - How strong is it? The designers' yardstick (core-SVP) in forty lines, standard library only.
      python labs/lab25_estimate.py
  For each block size b: would lattice reduction find a vector as short as the secret? The first b that does, wins.
"""
from math import e, log2, pi, sqrt


def delta(b):
    """How well reduction with block size b works. Closer to 1 is better for the attacker."""
    return (b / (2 * pi * e) * (pi * b) ** (1 / b)) ** (1 / (2 * (b - 1)))


def block_size(n, q, sigma, samples):
    """Smallest block size that recovers n secret numbers, noise size sigma, modulus q. Tries every sample count."""
    for b in range(50, 2000):
        for m in range(n // 2, samples + 1, 4):
            d = n + m + 1                                      # the dimension of the lattice we build
            found = delta(b) ** (2 * b - d - 1) * q ** (m / d)  # how short a vector reduction can tell apart
            if sigma * sqrt(b) <= found: return b
    raise ValueError("no block size works")


def noise(eta): return sqrt(eta / 2)                           # centered binomial, as in ML-KEM
def uniform(eta): return sqrt(((2 * eta + 1) ** 2 - 1) / 12)   # uniform in -eta..eta, as in ML-DSA


SETS = [("ML-KEM-512", 512, 3329, noise(3), 768), ("ML-KEM-768", 768, 3329, noise(2), 1024),
        ("ML-KEM-1024", 1024, 3329, noise(2), 1280), ("ML-DSA-44", 1024, 8380417, uniform(2), 1024),
        ("ML-DSA-65", 1280, 8380417, uniform(4), 1536), ("ML-DSA-87", 1792, 8380417, uniform(2), 2048)]

if __name__ == "__main__":
    print("%-12s %10s %18s %16s %14s" % ("", "block size", "ordinary computer", "quantum computer", "memory"))
    for name, n, q, sigma, samples in SETS:
        b = block_size(n, q, sigma, samples)
        print("%-12s %10d %18s %16s %14s" % (name, b, "2^%.0f" % (.292 * b), "2^%.0f" % (.265 * b), "2^%.0f" % (.2075 * b)))
