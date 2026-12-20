"""Settings, all from the environment so the same release runs in tests, staging and the challenge."""
import json
import os
from dataclasses import dataclass


def _flag(name, default):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data_dir: str            # SQLite database and the security log
    key_dir: str             # pqsec keys (vault, per-user vaults, session and audit signing keys)
    anchor_path: str         # copy of every signed log checkpoint; ship it off the host
    app_root: str            # the folder whose files the release check covers
    require_release: bool    # refuse to start unless the release signature verifies (and is pinned)
    cookie_secure: bool      # Secure cookies: off only for local tests over plain HTTP
    session_minutes: int
    checkpoint_every: int
    open_signup: bool        # challenge participants may make their own accounts
    trust_cf_ip: bool        # take the client address from Cloudflare's CF-Connecting-IP header
    pinned_kids: dict        # {"account": kid, "session": kid, "audit": kid}; empty = not pinned
    client_ip_header: str = ""   # or from this header set by your own reverse proxy (x-forwarded-for: last hop)

    @classmethod
    def from_env(cls):
        data = os.path.abspath(os.path.expanduser(os.environ.get("QV_DATA_DIR", "~/.quantum-vault")))
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return cls(
            data_dir=data,
            key_dir=os.path.abspath(os.path.expanduser(os.environ.get("PQSEC_KEY_DIR", os.path.join(data, "keys")))),
            anchor_path=os.environ.get("QV_ANCHOR_PATH", os.path.join(data, "anchor", "checkpoints.jsonl")),
            app_root=os.environ.get("QV_APP_ROOT", here),
            require_release=_flag("QV_REQUIRE_RELEASE", "1"),
            cookie_secure=_flag("QV_COOKIE_SECURE", "1"),
            session_minutes=int(os.environ.get("QV_SESSION_MINUTES", "60")),
            checkpoint_every=int(os.environ.get("QV_CHECKPOINT_EVERY", "10")),
            open_signup=_flag("QV_OPEN_SIGNUP", "1"),
            trust_cf_ip=_flag("QV_TRUST_CF_IP", "0"),
            pinned_kids=json.loads(os.environ.get("QV_PINNED_KIDS", "{}")),
            client_ip_header=os.environ.get("QV_CLIENT_IP_HEADER", "").strip().lower(),
        )
