"""python -m challenge.quantum_vault <command>

    setup SETUP.json     make the owner (admin) and alice accounts with the kit's long random passwords and
                         plant the B1 flag in alice's notes and the B2 flag on the admin page
                         (SETUP.json is the kit's secret/server-setup.json; delete it afterwards)
    kids                 print the key ids to pin (QV_PINNED_KIDS) after the first start
    serve [PORT]         run the app on 127.0.0.1 (put Cloudflare Tunnel or another TLS proxy in front)
"""
import json
import os
import secrets
import sys

from .config import Settings
from .security import Security
from .store import Store


def setup(flags_path):
    s = Settings.from_env()
    with open(flags_path, encoding="utf-8") as fh:
        flags = json.load(fh)
    sec, db = Security(s.key_dir, s.session_minutes, s.pinned_kids), Store(os.path.join(s.data_dir, "vault.sqlite3"))
    out = {}
    for name, role in (("owner", "admin"), ("alice", "user")):
        if db.user_by_name(name):
            raise SystemExit("%s already exists: setup runs once, on an empty data folder" % name)
        password = flags.get("passwords", {}).get(name) or secrets.token_urlsafe(24)   # 192 bits: not guessable
        uid = db.add_user(name, sec.hash_password(password), role)
        db.set_user_sig(uid, sec.sign_account(db.user(uid)))
        out[name] = password
    alice = db.user_by_name("alice")
    note_id = db.add_note(alice["id"], "Alice's private note", {})
    db.set_note_envelope(note_id, alice["id"], sec.seal_note(alice["id"], note_id, "B1 flag: " + flags["B1"]))
    db.put_secret("admin_flag", sec.seal_secret("admin_flag", "B2 flag: " + flags["B2"]))
    db.db.close()
    print(json.dumps({"passwords_shown_once": out, "keys": sec.kids}, indent=1))
    print("Keep the passwords offline. Alice's is needed once, to record the TLS sign-in (Track A5).",
          file=sys.stderr)


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[0] == "setup" and len(argv) == 2:
        setup(argv[1])
    elif argv[0] == "kids":
        s = Settings.from_env()
        print(json.dumps(Security(s.key_dir).kids))
    elif argv[0] == "serve":
        import uvicorn
        uvicorn.run("challenge.quantum_vault.app:create_app", factory=True, host="127.0.0.1",
                    port=int(argv[1]) if len(argv) > 1 else 8443, proxy_headers=False, server_header=False)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
