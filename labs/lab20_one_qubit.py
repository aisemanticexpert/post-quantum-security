"""Lab 20 - One qubit, two qubits, and why "trying everything at once" is not enough. Standard library only.
      python labs/lab20_one_qubit.py
"""
import math
import random

random.seed(1)
S = 1 / math.sqrt(2)


def hadamard(state, qubit):
    """The gate that splits: |0> -> |0>+|1>, |1> -> |0>-|1>."""
    out = list(state)
    for i in range(len(state)):
        if not i >> qubit & 1:
            j = i | 1 << qubit
            out[i], out[j] = S * (state[i] + state[j]), S * (state[i] - state[j])
    return out


def cnot(state, control, target):
    """Flip the target wherever the control is 1."""
    out = list(state)
    for i in range(len(state)):
        if i >> control & 1: out[i] = state[i ^ 1 << target]
    return out


def measure(state): return random.choices(range(len(state)), [a * a for a in state])[0]
def show(state, bits): return "  ".join("%s:%+.3f" % (format(i, "0%db" % bits), a) for i, a in enumerate(state))


if __name__ == "__main__":
    q = [1.0, 0.0]
    print("start          ", show(q, 1))
    q = hadamard(q, 0)
    print("after one H    ", show(q, 1), "  measured 1000 times: %d ones" % sum(measure(q) for _ in range(1000)))
    q = hadamard(q, 0)
    print("after a second ", show(q, 1), "  measured 1000 times: %d ones" % sum(measure(q) for _ in range(1000)))
    pair = cnot(hadamard([1.0, 0, 0, 0], 0), 0, 1)
    print("entangled pair ", show(pair, 2))
    counts = [0] * 4
    for _ in range(1000): counts[measure(pair)] += 1
    print("                measured 1000 times:", {format(i, "02b"): c for i, c in enumerate(counts)})

    n, secret = 10, 618
    everything = [1.0] + [0.0] * (2 ** n - 1)
    for i in range(n): everything = hadamard(everything, i)
    hits = sum(measure(everything) == secret for _ in range(1000))
    print("1024 keys 'tried at once', measured 1000 times: the right key came up %d time(s)" % hits)
