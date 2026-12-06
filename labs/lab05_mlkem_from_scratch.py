"""Lab 5 - ML-KEM-768 (FIPS 203) from scratch, in plain Python.

Every function below is one algorithm of the standard, in the standard's own order. It is written to be READ:
it is slow and NOT constant-time, so never use it to protect real data (use a vetted library: Lab 6).
tests/test_labs.py proves it is byte-for-byte compatible with a production implementation.

    python labs/lab05_mlkem_from_scratch.py
"""
import hashlib
import os

N, Q = 256, 3329                       # polynomials have 256 coefficients, each modulo 3329
K, ETA1, ETA2, DU, DV = 3, 2, 2, 10, 4   # the ML-KEM-768 parameter set


# ---- hash functions (all from the SHA-3 family) -------------------------------------------------
def H(b): return hashlib.sha3_256(b).digest()
def J(b): return hashlib.shake_256(b).digest(32)
def G(b): d = hashlib.sha3_512(b).digest(); return d[:32], d[32:]
def PRF(eta, seed, counter): return hashlib.shake_256(seed + bytes([counter])).digest(64 * eta)


# ---- the number-theoretic transform (Section 18 of the paper) -----------------------------------
def bitrev7(i): return int(format(i, "07b")[::-1], 2)

ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]            # 17 is a primitive 256th root of unity
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]   # the 128 quadratic factors X^2 - gamma


def ntt(f):
    f, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]; i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    f, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]; i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]                             # 3303 = 128^-1 mod q


def multiply_ntts(f, g):
    """The product of two polynomials in the NTT domain: 128 small products modulo X^2 - gamma."""
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def add(f, g): return [(a + b) % Q for a, b in zip(f, g)]
def sub(f, g): return [(a - b) % Q for a, b in zip(f, g)]


def dot(u, v):
    """Inner product of two vectors of NTT-domain polynomials."""
    acc = [0] * 256
    for a, b in zip(u, v):
        acc = add(acc, multiply_ntts(a, b))
    return acc


# ---- sampling ------------------------------------------------------------------------------------
def sample_ntt(seed34):
    """A uniformly random polynomial (already in the NTT domain) from SHAKE128, by rejection."""
    stream, out, pos = hashlib.shake_128(seed34).digest(1680), [], 0
    while len(out) < 256:
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]; pos += 3
        d1, d2 = c0 + 256 * (c1 % 16), (c1 // 16) + 16 * c2
        if d1 < Q: out.append(d1)
        if d2 < Q and len(out) < 256: out.append(d2)
    return out


def sample_cbd(eta, data):
    """Small noise from the centered binomial distribution: (sum of eta bits) - (sum of eta bits)."""
    bits = [(byte >> k) & 1 for byte in data for k in range(8)]
    return [(sum(bits[2 * i * eta + j] for j in range(eta))
             - sum(bits[2 * i * eta + eta + j] for j in range(eta))) % Q for i in range(256)]


# ---- encoding and compression --------------------------------------------------------------------
def byte_encode(d, f):
    bits = [(c >> k) & 1 for c in f for k in range(d)]
    return bytes(sum(bits[8 * i + k] << k for k in range(8)) for i in range(len(bits) // 8))


def byte_decode(d, data):
    bits = [(byte >> k) & 1 for byte in data for k in range(8)]
    m = Q if d == 12 else 1 << d
    return [sum(bits[d * i + k] << k for k in range(d)) % m for i in range(256)]


def compress(d, f): return [((x << d) + Q // 2) // Q % (1 << d) for x in f]
def decompress(d, f): return [(y * Q + (1 << (d - 1))) >> d for y in f]


def matrix_a(rho):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


# ---- K-PKE: the encryption core (only safe against passive attackers) ---------------------------
def kpke_keygen(d):
    rho, sigma = G(d + bytes([K]))
    A = matrix_a(rho)
    s = [ntt(sample_cbd(ETA1, PRF(ETA1, sigma, n))) for n in range(K)]
    e = [ntt(sample_cbd(ETA1, PRF(ETA1, sigma, K + n))) for n in range(K)]
    t = [add(dot(A[i], s), e[i]) for i in range(K)]                       # t = A s + e
    ek = b"".join(byte_encode(12, p) for p in t) + rho
    dk = b"".join(byte_encode(12, p) for p in s)
    return ek, dk


def kpke_encrypt(ek, m, r):
    t = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    A = matrix_a(ek[384 * K:])
    y = [ntt(sample_cbd(ETA1, PRF(ETA1, r, n))) for n in range(K)]
    e1 = [sample_cbd(ETA2, PRF(ETA2, r, K + n)) for n in range(K)]
    e2 = sample_cbd(ETA2, PRF(ETA2, r, 2 * K))
    u = [add(ntt_inv(dot([A[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]   # u = A^T y + e1
    mu = decompress(1, byte_decode(1, m))                                 # each bit -> 0 or q/2
    v = add(add(ntt_inv(dot(t, y)), e2), mu)                              # v = t^T y + e2 + mu
    return (b"".join(byte_encode(DU, compress(DU, p)) for p in u) + byte_encode(DV, compress(DV, v)))


def kpke_decrypt(dk, c):
    step = 32 * DU
    u = [decompress(DU, byte_decode(DU, c[step * i:step * (i + 1)])) for i in range(K)]
    v = decompress(DV, byte_decode(DV, c[step * K:]))
    s = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    w = sub(v, ntt_inv(dot(s, [ntt(p) for p in u])))                      # w = v - s^T u = mu + small noise
    return byte_encode(1, compress(1, w))                                 # round each coefficient to 0 or q/2


# ---- ML-KEM: K-PKE made safe against active attackers (Fujisaki-Okamoto transform) --------------
def keygen(d=None, z=None):
    d, z = d or os.urandom(32), z or os.urandom(32)
    ek, dk_pke = kpke_keygen(d)
    return ek, dk_pke + ek + H(ek) + z


def encaps(ek, m=None):
    m = m or os.urandom(32)
    shared_key, r = G(m + H(ek))
    return shared_key, kpke_encrypt(ek, m, r)


def decaps(dk, c):
    dk_pke, ek = dk[:384 * K], dk[384 * K:768 * K + 32]
    h, z = dk[768 * K + 32:768 * K + 64], dk[768 * K + 64:]
    m2 = kpke_decrypt(dk_pke, c)
    shared_key, r2 = G(m2 + h)
    if kpke_encrypt(ek, m2, r2) != c:      # re-encryption check. A real implementation compares and selects
        return J(z + c)                    # in constant time; implicit rejection returns a harmless random key
    return shared_key


if __name__ == "__main__":
    ek, dk = keygen()
    key_sender, ct = encaps(ek)
    key_receiver = decaps(dk, ct)
    print("encapsulation key %d bytes, ciphertext %d bytes" % (len(ek), len(ct)))
    print("sender   key:", key_sender.hex())
    print("receiver key:", key_receiver.hex())
    assert key_sender == key_receiver
    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    print("tampered ciphertext gives another key (implicit rejection):", decaps(dk, tampered) != key_sender)
