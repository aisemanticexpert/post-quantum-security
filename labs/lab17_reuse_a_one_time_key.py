"""Lab 17 - Use a one-time key more than once and let a stranger sign with it. Needs Lab 7.
      python labs/lab17_reuse_a_one_time_key.py
"""
import lab07_hash_signatures as w


def forge(count, limit=400_000):
    """An honest signer reuses one key `count` times. The attacker sees only the signatures."""
    secret, public = w.wots_keygen()
    signed = [b"pump setpoint %d" % (40 + i) for i in range(count)]
    signatures = [w.wots_sign(secret, m) for m in signed]
    # on every chain keep the EARLIEST link ever published: anyone can walk forward from it
    seen = [min(zip(row, links)) for row, links in
            zip(zip(*map(w.digits, signed)), zip(*signatures))]
    for tries in range(1, limit + 1):
        message = b"pump setpoint 95 ref %d" % tries               # vary something harmless
        d = w.digits(message)
        if all(x >= low for x, (low, _) in zip(d, seen)):
            forged = [w.chain(link, x - low) for x, (low, link) in zip(d, seen)]
            return tries, message, w.wots_verify(public, message, forged)
    return None


if __name__ == "__main__":
    print("times the key was used   attacker's tries   forged message                 verifier says")
    for count in (2, 4, 6, 8, 12, 16):
        found = forge(count)
        print("%12d %22s   %-30s %s" % ((count, found[0], found[1].decode(), found[2]) if found
                                        else (count, "none in 400000", "", "")))
