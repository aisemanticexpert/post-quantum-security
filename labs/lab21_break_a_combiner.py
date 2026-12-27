"""Lab 21 - Two unbroken locks, one broken door: why the way you combine secrets matters.
      python labs/lab21_break_a_combiner.py         (needs cryptography>=50)

  The server decapsulates whatever strangers send and uses the key at once, so an attacker can learn the
  key of any ciphertext EXCEPT the recorded one. Neither ML-KEM nor X25519 is attacked here at all.
"""
import hashlib

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

raw = lambda key: key.public_key().public_bytes_raw()
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))


def combine_xor(ss_m, ss_x, ct_m, ct_x, pk_x): return xor(ss_m, ss_x)
def combine_hash(ss_m, ss_x, ct_m, ct_x, pk_x):
    return hashlib.sha3_256(b"\\.//^\\" + ss_m + ss_x + ct_x + pk_x).digest()          # X-Wing


class Server:
    def __init__(self, combine):
        self.m, self.x, self.combine = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate(), combine
        self.recorded = None
    def encapsulate(self):
        ss_m, ct_m = self.m.public_key().encapsulate()
        eph = X25519PrivateKey.generate()
        return self.combine(ss_m, eph.exchange(self.x.public_key()), ct_m, raw(eph), raw(self.x)), (ct_m, raw(eph))
    def decapsulate(self, ct):
        if ct == self.recorded: raise PermissionError("the attacker may not simply ask for the answer")
        ss_x = self.x.exchange(X25519PublicKey.from_public_bytes(ct[1]))
        return self.combine(self.m.decapsulate(ct[0]), ss_x, ct[0], ct[1], raw(self.x))


def mix_and_match(server, target):
    """Splice each recorded half with a half of our own making, and subtract what we know."""
    ct_m, ct_x = target
    mine_m, mine_ct_m = server.m.public_key().encapsulate()
    eph = X25519PrivateKey.generate()
    mine_x = eph.exchange(server.x.public_key())
    ss_m = xor(server.decapsulate((ct_m, raw(eph))), mine_x)
    ss_x = xor(server.decapsulate((mine_ct_m, ct_x)), mine_m)
    return xor(ss_m, ss_x)


if __name__ == "__main__":
    for name, combine in (("XOR of the two secrets", combine_xor), ("X-Wing's hash", combine_hash)):
        server = Server(combine)
        key, server.recorded = server.encapsulate()
        guess = mix_and_match(server, server.recorded)
        print("%-24s real key %s...  attacker's %s...  %s" % (
            name, key.hex()[:12], guess.hex()[:12], "BROKEN with two questions" if key == guess else "holds"))
