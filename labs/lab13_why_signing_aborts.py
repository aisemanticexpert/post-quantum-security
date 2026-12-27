"""Lab 13 - Why ML-DSA throws signatures away. Needs Lab 9; standard library only.

  An honest signer aborts when the response z is too large. Here is a signer that does not abort, and
  what an observer learns from its signatures. We measure one coefficient of the secret.
      python labs/lab13_why_signing_aborts.py
"""
import random

GAMMA, ETA, TAU = 200, 2, 6          # toy sizes, so that the leak shows in seconds
BETA = ETA * TAU                     # the largest |c*s| can be
N = 32


def challenge():
    c = [0] * N
    for i in random.sample(range(N), TAU): c[i] = random.choice((-1, 1))
    return c


def times(c, s):
    out = [0] * N
    for i, a in enumerate(c):
        if a:
            for j, b in enumerate(s):
                k, sign = (i + j) % N, 1 if i + j < N else -1
                out[k] += sign * a * b
    return out


def signature(s, honest):
    while True:
        c, y = challenge(), [random.randint(-GAMMA, GAMMA) for _ in range(N)]
        z = [a + b for a, b in zip(y, times(c, s))]
        if not honest or max(map(abs, z)) <= GAMMA - BETA: return c, z


def recover(s, count, honest):
    """The average of z*c over many signatures: noise if z hides s, the secret if it does not."""
    total = [0.0] * N
    for _ in range(count):
        c, z = signature(s, honest)
        for i, a in enumerate(c):                       # correlate z with each shift of the challenge
            if a:
                for k in range(N):
                    total[k] += a * (z[(i + k) % N] if i + k < N else -z[i + k - N])
    guess = [round(t / (count * TAU)) for t in total]
    return sum(g == x for g, x in zip(guess, s)), [t / (count * TAU) for t in total]


if __name__ == "__main__":
    random.seed(3)
    s = [random.randint(-ETA, ETA) for _ in range(N)]
    print("signatures seen    never aborts: secret recovered    aborts: secret recovered")
    for count in (1000, 5000, 20000, 60000):
        bad, good = recover(s, count, False)[0], recover(s, count, True)[0]
        print("%12d %22d of %d %23d of %d" % (count, bad, N, good, N))
    print("guessing 0 everywhere would already score", s.count(0), "of", N)
