"""Lab 12 - Attack Learning With Errors with lattice reduction, and watch the wall appear.

  Needs fpylll (conda install -c conda-forge fpylll, or pip install fpylll on Linux).
      python labs/lab12_lattice_attack.py
  The attack: put the public numbers into a lattice in which (error, secret, 1) is an unusually short
  vector, then ask BKZ to find short vectors. The secret here is small, as in ML-KEM, and q = 3329.
"""
import random
import sys
import time

from fpylll import BKZ, FPLLL, GSO, LLL, IntegerMatrix
from fpylll.algorithms.bkz2 import BKZReduction

Q = 3329


def cbd2(): return sum(random.getrandbits(1) for _ in range(2)) - sum(random.getrandbits(1) for _ in range(2))


def lwe(n, m):
    A = [[random.randrange(Q) for _ in range(n)] for _ in range(m)]
    s, e = [cbd2() for _ in range(n)], [cbd2() for _ in range(m)]
    return A, [(sum(a * x for a, x in zip(row, s)) + err) % Q for row, err in zip(A, e)], s


def attack(A, b, s, limit):
    """Kannan's embedding, then BKZ with a growing block size. -> (block size, seconds) or None."""
    n, m = len(s), len(b)
    dim = m + n + 1
    M = IntegerMatrix(dim, dim)
    for i in range(m): M[i, i] = Q
    for j in range(n):
        for i in range(m): M[m + j, i] = A[i][j]
        M[m + j, m + j] = -1
    for i in range(m): M[dim - 1, i] = b[i]
    M[dim - 1, dim - 1] = 1
    start = time.time()
    LLL.reduction(M)
    gso = GSO.Mat(M, float_type="ld")                       # long doubles: plain doubles fail near dimension 210
    bkz, beta = BKZReduction(gso), 2
    while True:
        for row in list(M)[:3]:
            v = list(row)
            if abs(v[-1]) == 1 and [x * v[-1] for x in v[m:-1]] == s: return beta, time.time() - start
        beta = 10 if beta == 2 else beta + 5
        if time.time() - start > limit or beta > 65: return None
        flags = BKZ.AUTO_ABORT | BKZ.MAX_LOOPS
        bkz(BKZ.Param(beta, strategies=BKZ.DEFAULT_STRATEGY, flags=flags, max_loops=6))


if __name__ == "__main__":
    limit = float(sys.argv[1]) if len(sys.argv) > 1 else 40
    random.seed(1); FPLLL.set_random_seed(1)
    print("secret length n   lattice dimension   block size needed   seconds")
    for n in map(int, sys.argv[2:]) if len(sys.argv) > 2 else (20, 40, 60, 80, 90, 100, 110, 120):
        A, b, s = lwe(n, n + 10)
        found = attack(A, b, s, limit)
        print("%8d %18d %18s %14s" % (n, 2 * n + 11, *(("%d" % found[0], "%.1f" % found[1]) if found
                                                       else ("not found", "gave up"))), flush=True)
        if not found: break
    print("ML-KEM-512 has n = 512 and needs a block size near 400 by the published estimates.")
