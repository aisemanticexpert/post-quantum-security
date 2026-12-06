"""Lab 2 - The quantum threat, simulated on a laptop. Standard library only.

    python labs/lab02_quantum_threat.py

1. Shor's algorithm: factoring becomes easy once you can find the PERIOD of a^x mod N.
   (Here the period is found by brute force; a quantum computer finds it exponentially faster.)
2. Grover's algorithm: a real state-vector simulation of quantum search.
"""
import math
import random


# ---- 1. Shor: factoring from period finding ------------------------------------------------------
def find_period(a, n):
    """The smallest r > 0 with a^r = 1 (mod n). THIS is the step a quantum computer speeds up."""
    r, x = 1, a % n
    while x != 1:
        x, r = x * a % n, r + 1
    return r


def shor_factor(n):
    while True:
        a = random.randrange(2, n - 1)
        g = math.gcd(a, n)
        if g > 1:
            return g, n // g, "lucky gcd"
        r = find_period(a, n)
        if r % 2 == 0 and pow(a, r // 2, n) != n - 1:
            p = math.gcd(pow(a, r // 2, n) - 1, n)
            if 1 < p < n:
                return p, n // p, "a=%d has period r=%d" % (a, r)


def shor_demo():
    print("1) Shor's algorithm: N -> the period of a^x mod N -> the factors")
    for n in (15, 21, 3233, 1009 * 1013):
        p, q, how = shor_factor(n)
        print("   %-14d = %d x %d   (%s)" % (n, p, q, how))
    print("   Brute-force period finding takes ~N steps. The quantum Fourier transform finds the period")
    print("   in ~(log N)^3 steps: on a large enough machine RSA-2048 falls in hours or days, not billions of years.")


# ---- 2. Grover: quantum search, simulated --------------------------------------------------------
def grover(n_qubits, marked):
    size = 2 ** n_qubits
    state = [1 / math.sqrt(size)] * size                 # Hadamard on every qubit: equal superposition
    steps = int(math.pi / 4 * math.sqrt(size))
    for _ in range(steps):
        state[marked] = -state[marked]                   # the oracle flips the sign of the answer
        mean = sum(state) / size
        state = [2 * mean - a for a in state]            # diffusion: reflect every amplitude about the mean
    return steps, state[marked] ** 2                     # probability of measuring the answer


def grover_demo():
    print("\n2) Grover's algorithm: find 1 marked item among N")
    for n in (4, 8, 12):
        steps, prob = grover(n, marked=random.randrange(2 ** n))
        print("   N = 2^%-2d = %-5d classical ~%-5d tries, Grover %-3d steps, success probability %.4f"
              % (n, 2 ** n, 2 ** n // 2, steps, prob))
    print("   A square-root speed-up: AES-128 drops to ~2^64 work, AES-256 to ~2^128 (still safe).")


if __name__ == "__main__":
    shor_demo()
    grover_demo()
