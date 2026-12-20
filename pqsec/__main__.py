"""Command line:  python -m pqsec <command>

    init                         make the vault and signing keys
    seal LABEL < secret > env    seal standard input into a JSON envelope
    unseal LABEL < env           open an envelope
    sign-tree FOLDER             sign every file in a folder
    verify-tree FOLDER           check a signed folder (pin the key with $PQSEC_RELEASE_KID)
    audit-verify LOGFILE [ANCHOR]  check a tamper-evident log, against its anchor file if given
    tls-check HOST [HOST ...]    which hosts negotiate post-quantum TLS
"""
import json
import sys

from . import auditlog, release, signing, tlscheck, vault
from ._util import PQError, key_dir


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = a[0], a[1:]
    try:
        if cmd == "init":
            v = vault.load_keys()
            kids = {p: signing.load_keys(p)[2]["kid"] for p in ("release", "audit")}
            print(json.dumps({"key_dir": key_dir(), "vault": v.kid, **kids}, indent=1))
        elif cmd == "seal":
            print(json.dumps(vault.seal(sys.stdin.buffer.read(), rest[0])))
        elif cmd == "unseal":
            sys.stdout.buffer.write(vault.unseal(json.load(sys.stdin), rest[0]))
        elif cmd == "sign-tree":
            print(json.dumps(release.sign_tree(rest[0], rest[1] if len(rest) > 1 else None)))
        elif cmd == "verify-tree":
            r = release.verify_tree(rest[0])
            print(json.dumps(r, indent=1))
            return 0 if r["ok"] else 1
        elif cmd == "audit-verify":
            r = auditlog.AuditLog(rest[0]).verify(anchor=rest[1] if len(rest) > 1 else None)
            print(json.dumps(r, indent=1))
            return 0 if r["ok"] else 1
        elif cmd == "tls-check":
            results = [tlscheck.tls_group(h) for h in rest]
            for r in results:
                print("%-32s %s" % (r["host"], r["detail"]))
            return 0 if all(r["post_quantum"] for r in results) else 1
        else:
            print(__doc__)
            return 2
    except (PQError, IndexError) as e:
        print("error: %s" % (e if isinstance(e, PQError) else "missing argument; see --help"), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
