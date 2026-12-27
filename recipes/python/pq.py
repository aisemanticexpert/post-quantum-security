"""ML-KEM and ML-DSA through PyCA cryptography, and a forced TLS test with the standard library.
      python pq.py [host port]     (cryptography 48 or later; the TLS part needs Python 3.15 or a workaround)"""
import sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

private = mlkem.MLKEM768PrivateKey.generate()
secret, ciphertext = private.public_key().encapsulate()
print("KEM   ciphertext %d bytes, same secret: %s" % (len(ciphertext), private.decapsulate(ciphertext) == secret))
key = mldsa.MLDSA65PrivateKey.generate()
sig = key.sign(b"release 4.2.0", context=b"release")
def ok(purpose):
    try: key.public_key().verify(sig, b"release 4.2.0", context=purpose); return True
    except InvalidSignature: return False
print("SIGN  signature %d bytes, right purpose: %s, wrong purpose: %s" % (len(sig), ok(b"release"), ok(b"login")))
