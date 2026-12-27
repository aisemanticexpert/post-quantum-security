"""Session tokens for the claims API."""
import jwt

def issue(claims, private_key):
    return jwt.encode(claims, private_key, algorithm="RS256")

def read(token, public_key):
    return jwt.decode(token, public_key, algorithms=["RS256"])
