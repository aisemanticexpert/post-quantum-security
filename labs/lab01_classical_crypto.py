"""Lab 1 - Classical cryptography and why it kept changing. Standard library only.

    python labs/lab01_classical_crypto.py

1. a hash is a fingerprint (and why MD5 -> SHA-1 -> SHA-256 kept growing)
2. toy RSA: key generation, encryption, signature
3. why key sizes grew: a small RSA key is factored in a moment
4. why "textbook" RSA needed padding
"""
import hashlib
import math
import random
import time


# ---- 1. hashes: fingerprints of data --------------------------------------------------------------
def hash_demo():
    print("1) One changed letter changes the whole fingerprint (the avalanche effect):")
    for text in (b"Pay Alice $100", b"Pay Alice $900"):
        print("   %-16s SHA-256 = %s..." % (text.decode(), hashlib.sha256(text).hexdigest()[:32]))
    print("   A collision (two inputs, one fingerprint) takes about 2^(bits/2) tries, the birthday bound:")
    for name, bits, state in (("MD5", 128, "broken 2004: collisions in seconds"),
                              ("SHA-1", 160, "broken 2017: SHAttered, 2^63 work"),
                              ("SHA-256", 256, "safe: 2^128 work"),
                              ("SHA3-256", 256, "safe: another design, as insurance")):
        print("   %-9s %3d-bit output, birthday bound 2^%-3d  %s" % (name, bits, bits // 2, state))


# ---- 2. toy RSA -----------------------------------------------------------------------------------
def is_prime(n, rounds=20):
    """Miller-Rabin primality test."""
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(random.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(p):
            return p


def rsa_keygen(bits):
    """-> (n, e, d). Public key (n, e); private exponent d with e*d = 1 mod (p-1)(q-1)."""
    e = 65537
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            return p * q, e, pow(e, -1, phi)


def rsa_demo():
    n, e, d = rsa_keygen(512)
    m = int.from_bytes(b"hello students", "big")
    c = pow(m, e, n)                                    # encrypt with the PUBLIC key
    back = pow(c, d, n)                                 # decrypt with the PRIVATE key
    print("\n2) Toy RSA-512: decrypted ->", back.to_bytes((back.bit_length() + 7) // 8, "big").decode())
    digest = int.from_bytes(hashlib.sha256(b"release v1.0").digest(), "big")
    signature = pow(digest, d, n)                       # sign the HASH with the private key
    print("   signature verifies:", pow(signature, e, n) == digest,
          "(this is why RSA needs a hash function: it signs the fingerprint, not the file)")


# ---- 3. why key sizes grew ------------------------------------------------------------------------
def pollard_rho(n):
    """Find a factor of n (Pollard's rho, 1975): about n^(1/4) steps."""
    if n % 2 == 0:
        return 2
    while True:
        x = y = random.randrange(2, n)
        c, d = random.randrange(1, n), 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


def factoring_demo():
    print("\n3) Breaking small RSA keys by factoring n = p*q:")
    for bits in (32, 48, 64, 80):
        n, e, d = rsa_keygen(bits)
        t = time.time()
        p = pollard_rho(n)
        recovered_d = pow(e, -1, (p - 1) * (n // p - 1))
        print("   RSA-%-3d factored in %6.3f s, private key recovered: %s" % (bits, time.time() - t, recovered_d == d))
    print("   Each step up costs the attacker more: RSA-512 fell in 1999, RSA-768 in 2009, RSA-829 in 2020.")
    print("   So keys grew to 2048 bits. Shor's algorithm on a quantum computer ends this race at any size.")


# ---- 4. why padding was added ---------------------------------------------------------------------
def padding_demo():
    n, e, d = rsa_keygen(512)
    yes, no = int.from_bytes(b"YES", "big"), int.from_bytes(b"NO", "big")
    intercepted = pow(yes, e, n)
    guess = "YES" if pow(yes, e, n) == intercepted else "NO"
    print("\n4) Textbook RSA is deterministic: an eavesdropper encrypts each guess and compares ->", guess)
    print("   It is also malleable: E(m1)*E(m2) = E(m1*m2):",
          pow(yes, e, n) * pow(no, e, n) % n == pow(yes * no, e, n))
    print("   Hence random padding: PKCS#1 v1.5 (1993), broken by Bleichenbacher (1998), then OAEP and PSS.")


if __name__ == "__main__":
    hash_demo()
    rsa_demo()
    factoring_demo()
    padding_demo()
