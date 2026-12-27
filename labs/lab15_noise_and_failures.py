"""Lab 15 - Look at the noise inside ML-KEM, and break it on purpose. Needs Lab 5; standard library only.
      python labs/lab15_noise_and_failures.py
"""
import collections
import os

import lab05_mlkem_from_scratch as k


def noise(ek_pke, dk_pke, m):
    """w - mu, coefficient by coefficient: everything decryption has to round away."""
    c = k.kpke_encrypt(ek_pke, m, os.urandom(32))
    step = 32 * k.DU
    u = [k.decompress(k.DU, k.byte_decode(k.DU, c[step * i:step * (i + 1)])) for i in range(k.K)]
    v = k.decompress(k.DV, k.byte_decode(k.DV, c[step * k.K:]))
    s = [k.byte_decode(12, dk_pke[384 * i:384 * (i + 1)]) for i in range(k.K)]
    w = k.sub(v, k.ntt_inv(k.dot(s, [k.ntt(p) for p in u])))
    mu = k.decompress(1, k.byte_decode(1, m))
    return [(x + k.Q // 2) % k.Q - k.Q // 2 for x in k.sub(w, mu)]


if __name__ == "__main__":
    values = []
    for _ in range(10):
        ek, dk = k.kpke_keygen(os.urandom(32))
        for _ in range(20): values += noise(ek, dk, os.urandom(32))
    sd = (sum(x * x for x in values) / len(values)) ** .5
    print("%d noise values: standard deviation %.1f, largest %d, limit 832" % (len(values), sd, max(map(abs, values))))
    bins = collections.Counter(round(x / 50) * 50 for x in values)
    for b in sorted(bins): print("%6d %s" % (b, "#" * (bins[b] * 60 // max(bins.values()))))
    print("\nNow drop more bits from the ciphertext and count wrong messages out of 100:")
    for du, dv in ((10, 4), (8, 4), (7, 3), (6, 3), (5, 3)):
        k.DU, k.DV = du, dv
        ek, dk = k.kpke_keygen(os.urandom(32)); bad = 0
        for _ in range(100):
            m = os.urandom(32)
            bad += k.kpke_decrypt(dk, k.kpke_encrypt(ek, m, os.urandom(32))) != m
        print("  du=%2d dv=%d  ciphertext %4d B  wrong %3d" % (du, dv, 32 * (du * k.K + dv), bad))
