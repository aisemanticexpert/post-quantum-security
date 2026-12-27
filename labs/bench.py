"""Time the library on your own machine: median of 300 runs, in microseconds. python labs/bench.py"""
import os
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def us(f, runs=300):
    out = []
    for _ in range(runs):
        t = time.perf_counter_ns(); f(); out.append(time.perf_counter_ns() - t)
    return statistics.median(out) / 1000


print("%-22s %10s %14s %16s" % ("key exchange", "keygen", "encapsulate", "decapsulate"))
for name, C in (("ML-KEM-768", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
    k = C.generate(); p = k.public_key(); _, ct = p.encapsulate()
    print("%-22s %10.1f %14.1f %16.1f" % (name, us(C.generate), us(p.encapsulate), us(lambda: k.decapsulate(ct))))
k = x25519.X25519PrivateKey.generate(); p = x25519.X25519PrivateKey.generate().public_key(); x = us(lambda: k.exchange(p))
print("%-22s %10.1f %14.1f %16.1f" % ("X25519", us(x25519.X25519PrivateKey.generate), x, x))

print("\n%-22s %10s %14s %16s %10s" % ("signature", "keygen", "sign", "verify", "bytes"))
m = os.urandom(1024); H = hashes.SHA256()
def row(name, gen, sign, verify):
    k = gen(); s = sign(k); p = k.public_key()
    runs = 5 if name.startswith("RSA") else 300
    print("%-22s %10.1f %14.1f %16.1f %10d" % (name, us(gen, runs), us(lambda: sign(k)), us(lambda: verify(p, s)), len(s)))
for n in (44, 65, 87):
    row("ML-DSA-%d" % n, getattr(mldsa, "MLDSA%dPrivateKey" % n).generate, lambda k: k.sign(m), lambda p, s: p.verify(s, m))
row("Ed25519", ed25519.Ed25519PrivateKey.generate, lambda k: k.sign(m), lambda p, s: p.verify(s, m))
row("ECDSA P-256", lambda: ec.generate_private_key(ec.SECP256R1()), lambda k: k.sign(m, ec.ECDSA(H)), lambda p, s: p.verify(s, m, ec.ECDSA(H)))
for b in (2048, 3072):
    row("RSA-%d" % b, lambda: rsa.generate_private_key(65537, b), lambda k: k.sign(m, padding.PKCS1v15(), H), lambda p, s: p.verify(s, m, padding.PKCS1v15(), H))
a = AESGCM(os.urandom(32)); nonce = os.urandom(12)
print("\nAES-256-GCM, 1 KiB: %.1f us" % us(lambda: a.encrypt(nonce, m, None)))
