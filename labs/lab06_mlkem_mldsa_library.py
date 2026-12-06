"""Lab 6 - ML-KEM and ML-DSA the way you use them in production: through a vetted library.
Needs: pip install "cryptography>=50"

    python labs/lab06_mlkem_mldsa_library.py
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem


def kem_demo():
    receiver = mlkem.MLKEM768PrivateKey.generate()              # the receiver makes a key pair
    public = receiver.public_key().public_bytes_raw()           # ... and publishes 1,184 bytes

    sender_view = mlkem.MLKEM768PublicKey.from_public_bytes(public)
    shared_sender, ciphertext = sender_view.encapsulate()       # the sender gets a key and 1,088 bytes to send
    shared_receiver = receiver.decapsulate(ciphertext)          # the receiver recovers the same key

    print("ML-KEM-768: public key %d B, ciphertext %d B, shared key %d B, keys equal: %s"
          % (len(public), len(ciphertext), len(shared_sender), shared_sender == shared_receiver))


def signature_demo():
    signer = mldsa.MLDSA65PrivateKey.generate()
    public = signer.public_key()
    message = b"release 1.4.2: sha3-256 of every file ..."
    signature = signer.sign(message)
    public.verify(signature, message)                           # raises if the signature is wrong
    print("ML-DSA-65: public key %d B, signature %d B, verifies: True"
          % (len(public.public_bytes_raw()), len(signature)))
    try:
        public.verify(signature, message + b"!")
    except InvalidSignature:
        print("ML-DSA-65: a changed message is rejected: True")


if __name__ == "__main__":
    kem_demo()
    signature_demo()
