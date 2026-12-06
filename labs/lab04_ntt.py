"""Lab 4 - The number-theoretic transform: how ML-KEM multiplies polynomials fast.
Standard library only (it reuses the NTT of Lab 5 and checks it against schoolbook multiplication).

    python labs/lab04_ntt.py
"""
import random
import time

from lab05_mlkem_from_scratch import N, Q, multiply_ntts, ntt, ntt_inv


def schoolbook(f, g):
    """f*g in Z_q[X]/(X^256 + 1): 65,536 multiplications; X^256 wraps around to -1."""
    h = [0] * N
    for i, a in enumerate(f):
        for j, b in enumerate(g):
            if i + j < N:
                h[i + j] = (h[i + j] + a * b) % Q
            else:
                h[i + j - N] = (h[i + j - N] - a * b) % Q
    return h


if __name__ == "__main__":
    print("17 is a primitive 256th root of unity mod 3329: 17^128 = %d = -1, 17^256 = %d" % (pow(17, 128, Q), pow(17, 256, Q)))
    f = [random.randrange(Q) for _ in range(N)]
    g = [random.randrange(Q) for _ in range(N)]
    assert ntt_inv(ntt(f)) == f
    print("NTT then inverse NTT gives the polynomial back: True")
    t = time.perf_counter(); slow = schoolbook(f, g); t_slow = time.perf_counter() - t
    t = time.perf_counter(); fast = ntt_inv(multiply_ntts(ntt(f), ntt(g))); t_fast = time.perf_counter() - t
    print("schoolbook %.1f ms, NTT %.1f ms, same answer: %s" % (t_slow * 1e3, t_fast * 1e3, slow == fast))
