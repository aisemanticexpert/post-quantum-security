"""Medical reports: the policy names the method (version 14: x25519+mlkem768-sha3). Old envelopes still open."""
from crypto_service import seal

def protect(report, claim):
    return seal(report, purpose="claims/archive", label="claim/%s/report" % claim)
