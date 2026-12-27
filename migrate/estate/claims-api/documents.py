"""Medical reports attached to claims are encrypted before they reach object storage."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

def wrap_key(data_key, archive_public_key):
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return archive_public_key.encrypt(data_key, oaep)      # RSA-3072
