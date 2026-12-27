"""Lab 11 - Shor's algorithm, simulated amplitude by amplitude. Needs numpy.

  No brute-force period search this time: the period comes out of the simulated quantum measurement.
      python labs/lab11_shor_simulated.py
"""
import math
from fractions import Fraction

import numpy as np

rng = np.random.default_rng(7)


def measured_distribution(a, n):
    """The probabilities of the first register after the quantum Fourier transform."""
    bits = 2 * n.bit_length()                                # Q = 2^bits, at least n^2
    size = 1 << bits
    f = np.empty(size, dtype=np.int64)                       # f(x) = a^x mod n for every x
    f[0] = 1
    for x in range(1, size): f[x] = f[x - 1] * a % n
    seen = f[rng.integers(size)]                             # measuring register 2 picks one value ...
    comb = (f == seen) / math.sqrt((f == seen).sum())        # ... and leaves a comb: x0, x0+r, x0+2r ...
    amplitude = np.fft.fft(comb) / math.sqrt(size)           # the QFT (same formula, up to a sign)
    return np.abs(amplitude) ** 2


def period_from(y, size, a, n):
    """Continued fractions: y/size is close to k/r, so read r off the denominator."""
    r = Fraction(y, size).limit_denominator(n - 1).denominator
    return next((m * r for m in range(1, 5) if m * r < n and pow(a, m * r, n) == 1), None)


def shor(n, a):
    p = measured_distribution(a, n)
    for shot in range(1, 20):
        y = int(rng.choice(len(p), p=p / p.sum()))           # one run of the quantum computer
        r = period_from(y, len(p), a, n)
        print("   run %d: measured y = %d, y/Q = %.5f -> period %s" % (shot, y, y / len(p), r))
        if r and r % 2 == 0 and pow(a, r // 2, n) != n - 1:
            g = math.gcd(pow(a, r // 2, n) - 1, n)
            return r, g, n // g
    return None


if __name__ == "__main__":
    for n, a in ((15, 7), (21, 2), (143, 5), (323, 3)):
        qubits = 3 * n.bit_length()
        print("N = %d, a = %d, %d logical qubits to simulate" % (n, a, qubits))
        r, p, q = shor(n, a)
        print("   period %d, so N = %d x %d" % (r, p, q))
    p = measured_distribution(2, 21)
    top = sorted(range(len(p)), key=lambda y: -p[y])[:6]
    print("N = 21: the six likeliest outcomes of Q = 1024:", sorted(top), "(multiples of 1024/6 = 170.67)")
    print("   together they hold %.0f%% of the probability" % (100 * p[top].sum()))
    print("Every extra qubit doubles the memory of this simulation. A quantum computer adds one qubit.")
