"""Check a Break the Vault claim against the published commitments. Anyone can run it.

    python -m challenge.kit.verify_claim PUBLIC_FOLDER flag NAME VALUE         # A1.01..A1.10, B1, B2,
                                                                              # A5.alice_password
    python -m challenge.kit.verify_claim PUBLIC_FOLDER ladder NAME s1,s2,...   # A4.n008 ...
    python -m challenge.kit.verify_claim PUBLIC_FOLDER seed NAME BASE64        # A3.vault.mlkem768_seed ...
    python -m challenge.kit.verify_claim PUBLIC_FOLDER forgery TEAM SIG.json   # A2

Exit status 0 means the claim is valid. A seed must also derive the published public key.
"""
import json
import os
import sys

from pqsec import signing
from pqsec._util import key_id, read_json, unb64

from .make_challenge import DOMAIN, commit


def load(public):
    doc = read_json(os.path.join(public, "commitments.json"))
    org = read_json(os.path.join(public, "organizer.pub.json"))
    canon = json.dumps(doc["body"], sort_keys=True, separators=(",", ":"))
    if not signing.verify(canon, doc["signature"], "organizer", public=org):
        raise SystemExit("commitments.json is not signed by organizer.pub.json")
    if doc["body"]["format"] != DOMAIN:
        raise SystemExit("unknown commitment format")
    return doc["body"]


def derive_public(name, value):
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
    raw = unb64(value)
    if name.endswith("mlkem768_seed"):
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(raw).public_key().public_bytes_raw()
    if name.endswith("x25519"):
        return x25519.X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()
    if name.endswith("mldsa65_seed"):
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(raw).public_key().public_bytes_raw()
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()


def check(public, kind, name, value):
    body = load(public)
    if kind in ("flag", "ladder"):
        return body["commitments"].get(name) == commit(name, value.strip())
    if kind == "seed":
        if body["commitments"].get(name) != commit(name, value.strip()):
            return False
        which = "vault" if ".vault." in name else "release"
        pub = read_json(os.path.join(public, "track-a", "%s.pub.json" % which))
        field = {"mlkem768_seed": "mlkem768", "x25519": "x25519", "mldsa65_seed": "mldsa65",
                 "ed25519": "ed25519"}[name.rsplit(".", 1)[1]]
        return unb64(pub[field]) == derive_public(name, value.strip())
    if kind == "forgery":
        team, sig_path = name, value
        message = body["a2_message"].replace("<team name>", team)
        pub = read_json(os.path.join(public, "track-a", "release.pub.json"))
        with open(sig_path, encoding="utf-8") as fh:
            sig = json.load(fh)
        kid = key_id(unb64(pub["mldsa65"]), unb64(pub["ed25519"]))
        return kid == body["track_a_release_kid"] and signing.verify(message, sig, "release", public=pub, kid=kid)
    raise SystemExit("unknown claim kind %r" % kind)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print(__doc__)
        sys.exit(2)
    ok = check(*sys.argv[1:])
    print("VALID claim" if ok else "not valid")
    sys.exit(0 if ok else 1)
