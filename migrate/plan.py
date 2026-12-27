"""plan - from a ranked list to effort, order and an honest range. Standard library only.
      python migrate/plan.py [engineers]
  The estimates below are illustrative, for the invented company. Replace them with your own.
"""
import random
import sys

# work item: (wave, needs, best / likely / worst case in engineer-days, including tests and rollback)
WORK = {
    "retire 3DES partner file":        (1, [],                              (10, 20, 60)),
    "log TLS group everywhere":        (1, [],                              (5, 8, 15)),
    "hybrid TLS at partner gateway":   (1, ["log TLS group everywhere"],    (8, 15, 40)),
    "rewrap policy archive":           (1, ["key service with ML-KEM"],     (10, 18, 35)),
    "key service with ML-KEM":         (1, [],                              (15, 25, 60)),
    "claims documents to envelopes":   (1, ["key service with ML-KEM"],     (15, 30, 70)),
    "VPN: pre-shared keys":            (1, [],                              (4, 6, 12)),
    "VPN: ML-KEM on new firmware":     (2, ["VPN: pre-shared keys"],        (10, 20, 60)),
    "private CA with ML-DSA":          (2, [],                              (20, 40, 90)),
    "service certificates automated":  (2, ["private CA with ML-DSA"],      (25, 45, 110)),
    "identity tokens to ML-DSA":       (2, ["private CA with ML-DSA"],      (15, 30, 80)),
    "firmware: second key in device":  (2, [],                              (30, 60, 180)),
    "mobile pin format":               (2, [],                              (3, 5, 12)),
    "payments signature":              (3, ["identity tokens to ML-DSA"],   (15, 35, 100)),
    "switch the old algorithms off":   (3, ["service certificates automated", "payments signature"], (20, 40, 120)),
}


def simulate(engineers, runs=20000, seed=5):
    """Total days if everything ran in parallel (the longest chain) or was limited by people, whichever is larger."""
    rng, totals, spans = random.Random(seed), [], []
    for _ in range(runs):
        days = {k: rng.triangular(lo, hi, mode) for k, (_, _, (lo, mode, hi)) in WORK.items()}
        done = {}
        def finish(k):
            if k not in done: done[k] = days[k] + max([finish(n) for n in WORK[k][1]], default=0)
            return done[k]
        chain = max(finish(k) for k in WORK)
        totals.append(sum(days.values()))
        spans.append(max(chain, sum(days.values()) / engineers))
    return sorted(totals), sorted(spans)


if __name__ == "__main__":
    engineers = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    likely = sum(v[2][1] for v in WORK.values())
    totals, spans = simulate(engineers)
    at = lambda xs, p: xs[int(p * len(xs))]
    print("sum of the 'likely' column: %d engineer-days" % likely)
    print("chance of finishing within that: %.1f%%" % (100 * sum(t <= likely for t in totals) / len(totals)))
    print("even odds: %d days, four in five: %d days" % (at(totals, .5), at(totals, .8)))
    print("calendar with %d engineers, 220 working days a year, 60%% of their time: %.1f years at four in five"
          % (engineers, at(spans, .8) / 0.6 / 220))
    for wave in (1, 2, 3):
        items = [k for k, v in WORK.items() if v[0] == wave]
        print("wave %d: %3d likely days, %d items" % (wave, sum(WORK[k][2][1] for k in items), len(items)))
