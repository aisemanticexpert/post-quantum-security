"""Lab 9 - ML-DSA (FIPS 204) from scratch, all three parameter sets, in plain Python.

  Every function is one algorithm of the standard. It is written to be READ: slow, not constant-time,
  never for real data. Run it and it checks itself against a production library in both directions.
      python labs/lab09_mldsa_from_scratch.py
"""
import hashlib
import os

Q, N, D = 8380417, 256, 13
SETS = {  # k, l, eta, tau, lambda, gamma1, gamma2, omega
    44: (4, 4, 2, 39, 128, 1 << 17, (Q - 1) // 88, 80),
    65: (6, 5, 4, 49, 192, 1 << 19, (Q - 1) // 32, 55),
    87: (8, 7, 2, 60, 256, 1 << 19, (Q - 1) // 32, 75)}


def H(data, size): return hashlib.shake_256(data).digest(size)
def center(a, m): a %= m; return a - m if a > m // 2 else a          # a mod+- m


# ---- the number-theoretic transform: complete this time, 1753 is a 512th root of unity -----------
ZETAS = [pow(1753, int(format(i, "08b")[::-1], 2), Q) for i in range(256)]


def ntt(w):
    w, m, size = list(w), 0, 128
    while size:
        for start in range(0, 256, 2 * size):
            m += 1
            for j in range(start, start + size):
                t = ZETAS[m] * w[j + size] % Q
                w[j + size], w[j] = (w[j] - t) % Q, (w[j] + t) % Q
        size //= 2
    return w


def ntt_inv(w):
    w, m, size = list(w), 256, 1
    while size < 256:
        for start in range(0, 256, 2 * size):
            m -= 1
            for j in range(start, start + size):
                t = w[j]
                w[j], w[j + size] = (t + w[j + size]) % Q, -ZETAS[m] * (t - w[j + size]) % Q
        size *= 2
    return [x * 8347681 % Q for x in w]                              # 8347681 = 256^-1 mod q


def add(f, g): return [(a + b) % Q for a, b in zip(f, g)]
def sub(f, g): return [(a - b) % Q for a, b in zip(f, g)]
def mul(f, g): return [a * b % Q for a, b in zip(f, g)]               # coordinate by coordinate


def mat_vec(A, v):
    """A times v, both already in the NTT domain."""
    out = []
    for row in A:
        acc = [0] * N
        for a, b in zip(row, v):
            acc = add(acc, mul(a, b))
        out.append(acc)
    return out


# ---- bytes and bits -------------------------------------------------------------------------------
def pack(values, bits):
    n = sum(v << (bits * i) for i, v in enumerate(values))
    return n.to_bytes(len(values) * bits // 8, "little")


def unpack(data, bits):
    n = int.from_bytes(data, "little")
    return [(n >> (bits * i)) & ((1 << bits) - 1) for i in range(len(data) * 8 // bits)]


def pack_signed(w, a, b): return pack([b - center(x, Q) for x in w], (a + b).bit_length())
def unpack_signed(data, a, b): return [b - x for x in unpack(data, (a + b).bit_length())]


# ---- sampling -------------------------------------------------------------------------------------
def expand_a(rho, k, l):
    def poly(seed):
        out, stream = [], hashlib.shake_128(seed).digest(1344)
        for i in range(0, len(stream), 3):
            z = stream[i] | stream[i + 1] << 8 | (stream[i + 2] & 127) << 16
            if z < Q: out.append(z)
            if len(out) == 256: return out
    return [[poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def small_poly(seed, eta):
    out = []
    for byte in H(seed, 1000):
        for z in (byte & 15, byte >> 4):
            if eta == 2 and z < 15: out.append(2 - z % 5)
            elif eta == 4 and z < 9: out.append(4 - z)
            if len(out) == 256: return out


def sample_in_ball(seed, tau):
    stream, c = iter(H(seed, 1000)), [0] * 256
    signs = int.from_bytes(bytes(next(stream) for _ in range(8)), "little")
    for i in range(256 - tau, 256):
        j = next(b for b in stream if b <= i)
        c[i], c[j] = c[j], 1 - 2 * (signs & 1)
        signs >>= 1
    return c                                                         # tau coefficients are +-1


# ---- splitting a number into a high part and a low part -------------------------------------------
def power2round(r): r0 = center(r, 1 << D); return (r % Q - r0) >> D, r0


def decompose(r, g2):
    r %= Q
    r0 = center(r, 2 * g2)
    return (0, r0 - 1) if r - r0 == Q - 1 else ((r - r0) // (2 * g2), r0)


def high(v, g2): return [[decompose(x, g2)[0] for x in p] for p in v]


def use_hint(h, r, g2):
    m, (r1, r0) = (Q - 1) // (2 * g2), decompose(r, g2)
    return r1 if not h else (r1 + 1) % m if r0 > 0 else (r1 - 1) % m


def norm(v): return max(abs(center(x, Q)) for p in v for x in p)
def encode_w1(w1, g2): return b"".join(pack(p, ((Q - 1) // (2 * g2) - 1).bit_length()) for p in w1)


# ---- key generation -------------------------------------------------------------------------------
def keygen(level, seed=None):
    k, l, eta, *_ = SETS[level]
    seed = H((seed or os.urandom(32)) + bytes([k, l]), 128)
    rho, rho2, key = seed[:32], seed[32:96], seed[96:]
    A = expand_a(rho, k, l)
    s1 = [small_poly(rho2 + bytes([i, 0]), eta) for i in range(l)]
    s2 = [small_poly(rho2 + bytes([l + i, 0]), eta) for i in range(k)]
    t = [add(ntt_inv(p), e) for p, e in zip(mat_vec(A, [ntt(p) for p in s1]), s2)]     # t = A s1 + s2
    t1 = [[power2round(x)[0] for x in p] for p in t]
    t0 = [[power2round(x)[1] for x in p] for p in t]
    pk = rho + b"".join(pack(p, 10) for p in t1)
    return pk, (rho, key, H(pk, 64), s1, s2, t0)


# ---- signing: Fiat-Shamir with aborts -------------------------------------------------------------
def sign(level, sk, message, ctx=b"", rnd=None, trace=None):
    k, l, eta, tau, lam, g1, g2, omega = SETS[level]
    beta, (rho, key, tr, s1, s2, t0) = tau * eta, sk
    A = expand_a(rho, k, l)
    s1h, s2h, t0h = ([ntt(p) for p in v] for v in (s1, s2, t0))
    mu = H(tr + bytes([0, len(ctx)]) + ctx + message, 64)
    rho2 = H(key + (os.urandom(32) if rnd is None else rnd) + mu, 64)
    kappa, bits = 0, 1 + (g1 - 1).bit_length()
    while True:
        y = [unpack_signed(H(rho2 + (kappa + i).to_bytes(2, "little"), 32 * bits), g1 - 1, g1)
             for i in range(l)]                                                        # the mask
        kappa += l
        w = [ntt_inv(p) for p in mat_vec(A, [ntt(p) for p in y])]
        w1 = high(w, g2)                                                               # the commitment
        ctilde = H(mu + encode_w1(w1, g2), lam // 4)                                   # the challenge
        c = ntt(sample_in_ball(ctilde, tau))
        times = lambda v: [ntt_inv(mul(c, p)) for p in v]
        z = [add(a, b) for a, b in zip(y, times(s1h))]                                 # the response
        r = [sub(a, b) for a, b in zip(w, times(s2h))]
        low = max(abs(decompose(x, g2)[1]) for p in r for x in p)
        if norm(z) >= g1 - beta or low >= g2 - beta:
            if trace is not None: trace.append("z" if norm(z) >= g1 - beta else "low")
            continue                                                                   # abort, new mask
        ct0 = times(t0h)
        full = [add(a, b) for a, b in zip(r, ct0)]
        h = [[int(a != b) for a, b in zip(p, q)] for p, q in zip(high(full, g2), high(r, g2))]
        if norm(ct0) >= g2 or sum(map(sum, h)) > omega:
            if trace is not None: trace.append("hint")
            continue
        return ctilde + b"".join(pack_signed(p, g1 - 1, g1) for p in z) + pack_hint(h, omega)


def pack_hint(h, omega):
    places, ends = [], []
    for p in h:
        places += [i for i, bit in enumerate(p) if bit]
        ends.append(len(places))
    return bytes(places + [0] * (omega - len(places)) + ends)


def unpack_hint(data, k, omega):
    h, start = [], 0
    for end in data[omega:]:
        places = data[start:end]
        if end < start or end > omega or list(places) != sorted(set(places)): return None
        h.append([int(i in places) for i in range(256)]); start = end
    return None if any(data[start:omega]) else h


# ---- verification ---------------------------------------------------------------------------------
def verify(level, pk, message, sig, ctx=b""):
    k, l, eta, tau, lam, g1, g2, omega = SETS[level]
    rho, t1 = pk[:32], [unpack(pk[32 + 320 * i:352 + 320 * i], 10) for i in range(k)]
    size, step = lam // 4, 32 * (1 + (g1 - 1).bit_length())
    if len(sig) != size + l * step + omega + k: return False
    ctilde = sig[:size]
    z = [unpack_signed(sig[size + step * i:size + step * (i + 1)], g1 - 1, g1) for i in range(l)]
    h = unpack_hint(sig[size + step * l:], k, omega)
    if h is None or norm(z) >= g1 - tau * eta: return False
    mu = H(H(pk, 64) + bytes([0, len(ctx)]) + ctx + message, 64)
    c = ntt(sample_in_ball(ctilde, tau))
    Az = mat_vec(expand_a(rho, k, l), [ntt(p) for p in z])
    ct1 = [mul(c, ntt([x << D for x in p])) for p in t1]
    approx = [ntt_inv(sub(a, b)) for a, b in zip(Az, ct1)]                             # A z - c t1 2^d
    w1 = [[use_hint(b, x, g2) for b, x in zip(hp, p)] for hp, p in zip(h, approx)]
    return ctilde == H(mu + encode_w1(w1, g2), lam // 4)


if __name__ == "__main__":
    from cryptography.hazmat.primitives.asymmetric import mldsa
    msg = b"firmware 2.0 for pump controller"
    for level in (44, 65, 87):
        seed = os.urandom(32)
        theirs = getattr(mldsa, "MLDSA%dPrivateKey" % level).from_seed_bytes(seed)
        pk, sk = keygen(level, seed)
        tries = []
        sig = sign(level, sk, msg, trace=tries)
        theirs.public_key().verify(sig, msg)                         # raises if our signature is wrong
        print("ML-DSA-%d  public key %d B (same as the library: %s)  signature %d B  attempts %d"
              % (level, len(pk), pk == theirs.public_key().public_bytes_raw(), len(sig), len(tries) + 1))
        print("           library accepts ours: True   we accept the library's: %s   changed message: %s"
              % (verify(level, pk, msg, theirs.sign(msg)), verify(level, pk, msg + b"!", sig)))
