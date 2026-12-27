"""Lab 27. A re-encryption check that compares only half of the ciphertext, and the test that finds it.

The bug is modeled on real advisories from 2026. The ordinary tests pass. For learning only.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lab05_mlkem_from_scratch import G, J, K, decaps, encaps, keygen, kpke_decrypt, kpke_encrypt


def decaps_half(dk, c, compared):
    """Decapsulation as in Lab 5, except that only the first `compared` bytes are checked."""
    dk_pke, ek = dk[:384 * K], dk[384 * K:768 * K + 32]
    h, z = dk[768 * K + 32:768 * K + 64], dk[768 * K + 64:]
    m = kpke_decrypt(dk_pke, c)
    key, r = G(m + h)
    if kpke_encrypt(ek, m, r)[:compared] != c[:compared]:
        return J(z + c)
    return key


def accepted_changes(decapsulate, ek, dk):
    """Flip the lowest bit of every ciphertext byte in turn. Return the positions that went unnoticed."""
    key, ct = encaps(ek)
    bad = []
    for i in range(len(ct)):
        changed = ct[:i] + bytes([ct[i] ^ 1]) + ct[i + 1:]
        if decapsulate(dk, changed) == key:
            bad.append(i)
    return bad


if __name__ == "__main__":
    ek, dk = keygen()
    for name, f in (("whole ciphertext", decaps), ("first half only", lambda d, c: decaps_half(d, c, 544))):
        key, ct = encaps(ek)
        round_trip = f(dk, ct) == key
        first_byte = f(dk, bytes([ct[0] ^ 1]) + ct[1:]) != key
        bad = accepted_changes(f, ek, dk)
        print("%-17s round trip %s   first byte changed: %s   every byte: %d of %d changes accepted" % (
            name, "ok" if round_trip else "BAD", "refused" if first_byte else "ACCEPTED", len(bad), len(ct)))
