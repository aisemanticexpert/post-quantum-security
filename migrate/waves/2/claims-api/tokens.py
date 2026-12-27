"""Session tokens for the claims API. The list of accepted algorithms comes from the policy."""
import jwt

def issue(claims, private_key):
    return jwt.encode(claims, private_key, algorithm="ML-DSA-65")

def read(token, public_key):
    return jwt.decode(token, public_key, algorithms=["ML-DSA-65"])
