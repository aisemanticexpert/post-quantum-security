"""Make the Break the Vault challenge material. Run it ONCE, on an offline machine.

    python -m challenge.kit.make_challenge OUT_FOLDER [--team-message-prefix "Break the Vault 2027: "]

Writes two folders:

  OUT_FOLDER/public/   publish all of it (git tag + a public timestamp) before launch
      commitments.json           SHA3-512 commitments to every seed, flag and ladder secret, signed by the
                                 organizer key; the judges check every claim against it
      organizer.pub.json         the organizer's public key (ML-DSA-65 + Ed25519)
      track-a/vault.pub.json     the Track A vault's public keys (ML-KEM-768, X25519)
      track-a/release.pub.json   the Track A signing public key: the A2 forgery target
      track-a/envelopes/A1.*.json  ten sealed envelopes, each holding one flag
      track-a/ladder/n*.json     toy Learning-With-Errors instances of growing size (A4)

  OUT_FOLDER/secret/   keep OFFLINE until the reveal; only server-setup.json goes to the server, once
      keys/                      the Track A private seeds and the organizer key
      flags.json                 every flag in clear
      server-setup.json          B1, B2 and the alice and owner passwords, for `python -m challenge.quantum_vault
                                 setup`; delete it from the server once setup has run
      ladder-secrets.json        the ladder's secret vectors

Every commitment is SHA3-512("break-the-vault-v1|" + name + "|" + value). Seeds and flags are 256-bit random, so
the hash alone reveals nothing; after the challenge, publishing secret/ lets anyone recheck every commitment.
"""
import hashlib
import json
import os
import secrets
import sys
import time

from pqsec import signing, vault
from pqsec._util import b64, read_secret, write_private

DOMAIN = "break-the-vault-v1"
LADDER = (8, 12, 16, 24, 32, 48, 64, 96, 128)     # secret dimension n; q = 3329, m = 2n samples, errors in [-2, 2]
Q, ETA = 3329, 2


def commit(name, value):
    return hashlib.sha3_512(("%s|%s|%s" % (DOMAIN, name, value)).encode()).hexdigest()


def cbd():
    """Centered binomial, eta = 2, as ML-KEM samples its secrets and errors."""
    bits = secrets.randbits(2 * ETA)
    return sum((bits >> i) & 1 for i in range(ETA)) - sum((bits >> (ETA + i)) & 1 for i in range(ETA))


def lwe_instance(n):
    m = 2 * n
    A = [[secrets.randbelow(Q) for _ in range(n)] for _ in range(m)]
    s = [cbd() for _ in range(n)]
    b = [(sum(a * x for a, x in zip(row, s)) + cbd()) % Q for row in A]
    return {"n": n, "m": m, "q": Q, "secret_and_error": "centered binomial, eta = 2 (values -2..2)", "A": A,
            "b": b}, s


def ladder_value(s):
    return ",".join(str(x) for x in s)


def main(out):
    pub, sec = os.path.join(out, "public"), os.path.join(out, "secret")
    if os.path.exists(out) and os.listdir(out):
        raise SystemExit("%s is not empty: make the challenge once, into an empty folder" % out)
    keys = os.path.join(sec, "keys")
    commitments, flags = {}, {}

    # Track A keys: a vault (A1, A3) and a signing key (A2, A3)
    v = vault.load_keys(keys)
    vdoc = read_secret(os.path.join(keys, "vault.key.json"))
    rdoc_pub = signing.load_keys("release", keys)[2]
    rdoc = read_secret(os.path.join(keys, "release.sign.key.json"))
    for name, value in (("A3.vault.mlkem768_seed", vdoc["mlkem768_seed"]), ("A3.vault.x25519", vdoc["x25519"]),
                        ("A3.release.mldsa65_seed", rdoc["mldsa65_seed"]), ("A3.release.ed25519", rdoc["ed25519"])):
        commitments[name] = commit(name, value)
    write_private(os.path.join(pub, "track-a", "vault.pub.json"),
                  {"alg": vault.ALG, "kid": v.kid, "mlkem768": b64(v.mlkem_pub), "x25519": b64(v.x_pub)})
    write_private(os.path.join(pub, "track-a", "release.pub.json"), rdoc_pub)

    # A1: ten envelopes, one flag each
    for i in range(1, 11):
        name = "A1.%02d" % i
        flags[name] = secrets.token_hex(32)
        commitments[name] = commit(name, flags[name])
        env = vault.seal(flags[name], "break-the-vault:%s" % name, keys)
        write_private(os.path.join(pub, "track-a", "envelopes", "%s.json" % name), env)

    # A4: the ladder
    ladder_secrets = {}
    for n in LADDER:
        inst, s = lwe_instance(n)
        name = "A4.n%03d" % n
        ladder_secrets[name] = ladder_value(s)
        commitments[name] = commit(name, ladder_secrets[name])
        write_private(os.path.join(pub, "track-a", "ladder", "n%03d.json" % n), dict(inst, name=name))

    # Track B: flags the challenge server plants
    for name in ("B1", "B2"):
        flags[name] = secrets.token_hex(32)
        commitments[name] = commit(name, flags[name])

    # A5: alice's password, which the recorded post-quantum TLS sign-in carries; long and random, so the only
    # way to it is through the recording (or through the server)
    passwords = {"alice": secrets.token_urlsafe(24), "owner": secrets.token_urlsafe(24)}
    commitments["A5.alice_password"] = commit("A5.alice_password", passwords["alice"])

    # sign the whole commitment file with the organizer key
    org = signing.load_keys("organizer", keys)[2]
    body = {"challenge": "Break the Vault", "format": DOMAIN, "made": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "commitment_rule": "SHA3-512('%s|' + name + '|' + value), value as published at the reveal" % DOMAIN,
            "a2_message": "Break the Vault 2027: <team name>",
            "track_a_vault_kid": v.kid, "track_a_release_kid": rdoc_pub["kid"], "commitments": commitments}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
    write_private(os.path.join(pub, "commitments.json"),
                  {"body": body, "signature": signing.sign(canon, "organizer", keys)})
    write_private(os.path.join(pub, "organizer.pub.json"), org)

    write_private(os.path.join(sec, "flags.json"), flags)
    write_private(os.path.join(sec, "server-setup.json"), {"B1": flags["B1"], "B2": flags["B2"], "passwords": passwords})
    write_private(os.path.join(sec, "ladder-secrets.json"), ladder_secrets)
    for folder, _, files in os.walk(pub):                       # public files are for everyone
        os.chmod(folder, 0o755)
        for f in files:
            os.chmod(os.path.join(folder, f), 0o644)
    print(json.dumps({"public": pub, "secret": sec, "commitments": len(commitments), "vault_kid": v.kid,
                      "release_kid": rdoc_pub["kid"], "organizer_kid": org["kid"]}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
