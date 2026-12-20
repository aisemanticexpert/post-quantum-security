"""Quantum Vault: a small notes vault protected end to end by pqsec. The target of "Break the Vault".

    uvicorn --factory challenge.quantum_vault.app:create_app --host 127.0.0.1 --port 8443

Everything a participant may attack is here; nothing is hidden behind obscurity. See challenge/README.md.
"""
import html
import json
import os
import re
import time

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from pqsec import PQError, auditlog, release

from .config import Settings
from .security import Security
from .store import Store

USERNAME = re.compile(r"^[a-z0-9_]{3,32}$")
MAX_NOTE, MAX_TITLE, MAX_NOTES, MAX_PASSWORD = 16 * 1024, 120, 50, 256
USER_FAILS, IP_FAILS, SIGNUPS, WINDOW = 5, 30, 5, 15 * 60

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Strict-Transport-Security": "max-age=31536000",
    "Cross-Origin-Opener-Policy": "same-origin",
}

STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#1d1d1f}
h1{font-size:22px}form{margin:16px 0}input,textarea{display:block;width:100%;margin:6px 0 12px;padding:8px;
font:inherit;box-sizing:border-box}button{padding:8px 16px;font:inherit}.err{color:#b00020}.muted{color:#666}
pre{white-space:pre-wrap;background:#f5f5f7;padding:12px;border-radius:8px}nav form{display:inline;margin:0}"""


def page(title, body, user=None, csrf=None, status=200):
    nav = ""
    if user is not None:
        admin = ' · <a href="/admin">Admin</a>' if user["role"] == "admin" else ""
        nav = ('<nav class="muted">Signed in as %s · <a href="/notes">Notes</a>%s · '
               '<form method="post" action="/logout"><input type="hidden" name="csrf" value="%s">'
               '<button>Sign out</button></form></nav>' % (html.escape(user["username"]), admin, html.escape(csrf)))
    doc = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
           'content="width=device-width,initial-scale=1"><title>%s · Quantum Vault</title><style>%s</style>'
           '%s<h1>%s</h1>%s<p class="muted">Quantum Vault: ML-KEM-768 + X25519 sealed notes, ML-DSA-65 + Ed25519 '
           'signed accounts and sessions. <a href="/status">Status</a></p></html>'
           % (html.escape(title), STYLE, nav, html.escape(title), body))
    return HTMLResponse(doc, status_code=status)


def create_app(settings=None):
    s = settings or Settings.from_env()
    os.makedirs(s.data_dir, exist_ok=True)
    os.makedirs(os.path.dirname(s.anchor_path), exist_ok=True)
    pinned_release = os.environ.get(release.PIN_ENV) or None
    check = release.verify_tree(s.app_root, folder=s.key_dir, kid=pinned_release)
    if s.require_release and not (check["ok"] and check.get("pinned")):
        raise SystemExit("refusing to start: release check failed or release key not pinned: %s" % check)
    sec = Security(s.key_dir, s.session_minutes, s.pinned_kids)
    db = Store(os.path.join(s.data_dir, "vault.sqlite3"))
    log = auditlog.AuditLog(os.path.join(s.data_dir, "security-log.jsonl"), s.key_dir, s.checkpoint_every,
                            anchor_path=s.anchor_path)
    log.append("server_start", release_ok=check["ok"], release_pinned=check.get("pinned"))
    cookie_name = "__Host-qv" if s.cookie_secure else "qv"

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings, app.state.security, app.state.store, app.state.log = s, sec, db, log
    app.state.release = check

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        for k, v in HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def client_ip(request):
        if s.trust_cf_ip and request.headers.get("cf-connecting-ip"):
            return request.headers["cf-connecting-ip"][:64]
        if s.client_ip_header and request.headers.get(s.client_ip_header):
            # the proxy appends the address it saw last; anything before it was sent by the client
            return request.headers[s.client_ip_header].split(",")[-1].strip()[:64]
        return request.client.host if request.client else "unknown"

    def current(request):
        """-> (user row, session row) or (None, None). Both rows must carry valid signatures."""
        sid = request.cookies.get(cookie_name)
        if not sid or len(sid) > 128:
            return None, None
        row = db.session(sec.sid_hash(sid))
        if row is None or not sec.session_ok(row):
            return None, None
        user = db.user(row["user_id"])
        if user is None or not sec.account_ok(user):
            if user is not None:
                log.append("account_signature_bad", user=user["username"])
            return None, None
        return user, row

    def sign_in_response(user, request):
        sid, h, csrf, expires, sig = sec.new_session(user["id"])
        db.add_session(h, user["id"], csrf, expires, sig)
        log.append("sign_in", user=user["username"], ip=client_ip(request))
        r = RedirectResponse("/notes", status_code=303)
        r.set_cookie(cookie_name, sid, max_age=60 * s.session_minutes, httponly=True, secure=s.cookie_secure,
                     samesite="strict", path="/")
        return r

    def login_form(error="", username=""):
        err = '<p class="err">%s</p>' % html.escape(error) if error else ""
        signup = '<p><a href="/signup">Make an account</a></p>' if s.open_signup else ""
        return ('%s<form method="post" action="/login"><label>Username<input name="username" value="%s" '
                'autocomplete="username" required></label><label>Password<input type="password" name="password" '
                'autocomplete="current-password" required></label><button>Sign in</button></form>%s'
                % (err, html.escape(username), signup))

    @app.get("/")
    def home(request: Request):
        user, _ = current(request)
        return RedirectResponse("/notes" if user else "/login", status_code=303)

    @app.get("/login")
    def login_page(request: Request):
        return page("Sign in", login_form())

    @app.post("/login")
    def login(request: Request, username: str = Form(""), password: str = Form("")):
        ip, name = client_ip(request), username.strip().lower()[:64]
        if db.failures("u:" + name, WINDOW) >= USER_FAILS or db.failures("ip:" + ip, WINDOW) >= IP_FAILS:
            log.append("sign_in_throttled", user=name, ip=ip)
            return page("Sign in", login_form("Too many attempts. Try again in 15 minutes.", name), status=429)
        user = db.user_by_name(name) if USERNAME.match(name) else None
        ok = sec.check_password(user["pw_hash"] if user else None, password[:MAX_PASSWORD])
        if ok and not sec.account_ok(user):
            log.append("account_signature_bad", user=name, ip=ip)
            ok = False
        if not ok:
            db.add_failure("u:" + name)
            db.add_failure("ip:" + ip)
            log.append("sign_in_failed", user=name, ip=ip)
            return page("Sign in", login_form("Wrong username or password.", name), status=401)
        return sign_in_response(user, request)

    @app.get("/signup")
    def signup_page(request: Request):
        if not s.open_signup:
            return page("Sign up", "<p>Sign-up is closed.</p>", status=403)
        return page("Make an account", signup_form())

    def signup_form(error=""):
        err = '<p class="err">%s</p>' % html.escape(error) if error else ""
        return ('%s<form method="post" action="/signup"><label>Username (3 to 32 of a-z, 0-9, _)<input '
                'name="username" required></label><label>Password (at least 12 characters)<input type="password" '
                'name="password" autocomplete="new-password" required></label><button>Make account</button></form>'
                % err)

    @app.post("/signup")
    def signup(request: Request, username: str = Form(""), password: str = Form("")):
        if not s.open_signup:
            return page("Sign up", "<p>Sign-up is closed.</p>", status=403)
        ip, name = client_ip(request), username.strip().lower()
        if db.failures("signup:" + ip, 3600) >= SIGNUPS:
            return page("Make an account", signup_form("Too many new accounts from your address."), status=429)
        if not USERNAME.match(name):
            return page("Make an account", signup_form("Use 3 to 32 of a-z, 0-9 and _."), status=400)
        if not 12 <= len(password) <= MAX_PASSWORD:
            return page("Make an account", signup_form("Use 12 to 256 characters."), status=400)
        if db.user_by_name(name):
            return page("Make an account", signup_form("That username is taken."), status=409)
        uid = db.add_user(name, sec.hash_password(password))
        db.set_user_sig(uid, sec.sign_account(db.user(uid)))
        db.add_failure("signup:" + ip)                     # counts sign-ups per address
        log.append("sign_up", user=name, ip=ip)
        return sign_in_response(db.user(uid), request)

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        user, sess = current(request)
        if user and sec.csrf_ok(sess, csrf):
            db.revoke(sess["sid"])
            log.append("sign_out", user=user["username"])
        r = RedirectResponse("/login", status_code=303)
        r.delete_cookie(cookie_name, path="/", secure=s.cookie_secure, httponly=True, samesite="strict")
        return r

    @app.get("/notes")
    def notes(request: Request):
        user, sess = current(request)
        if not user:
            return RedirectResponse("/login", status_code=303)
        items = "".join('<li><a href="/notes/%d">%s</a> <span class="muted">%s</span></li>'
                        % (n["id"], html.escape(n["title"]), time.strftime("%Y-%m-%d %H:%M", time.gmtime(n["created"])))
                        for n in db.notes_of(user["id"])) or "<li class=muted>No notes yet.</li>"
        form = ('<form method="post" action="/notes"><input type="hidden" name="csrf" value="%s"><label>Title'
                '<input name="title" maxlength="%d" required></label><label>Note<textarea name="body" rows="6" '
                'maxlength="%d" required></textarea></label><button>Seal and save</button></form>'
                % (html.escape(sess["csrf"]), MAX_TITLE, MAX_NOTE))
        return page("Your notes", "<ul>%s</ul>%s" % (items, form), user, sess["csrf"])

    @app.post("/notes")
    def add_note(request: Request, title: str = Form(""), body: str = Form(""), csrf: str = Form("")):
        user, sess = current(request)
        if not user:
            return RedirectResponse("/login", status_code=303)
        if not sec.csrf_ok(sess, csrf):
            log.append("csrf_refused", user=user["username"])
            return page("Refused", "<p>That form has expired. Go back and try again.</p>", user, sess["csrf"], 403)
        title, body = title.strip()[:MAX_TITLE], body[:MAX_NOTE]
        if not title or not body or db.count_notes(user["id"]) >= MAX_NOTES:
            return page("Not saved", "<p>A note needs a title and text; at most %d notes.</p>" % MAX_NOTES, user,
                        sess["csrf"], 400)
        note_id = db.add_note(user["id"], title, {})
        db.set_note_envelope(note_id, user["id"], sec.seal_note(user["id"], note_id, body))
        log.append("note_created", user=user["username"], note=note_id)
        return RedirectResponse("/notes/%d" % note_id, status_code=303)

    @app.get("/notes/{note_id}")
    def read_note(request: Request, note_id: int):
        user, sess = current(request)
        if not user:
            return RedirectResponse("/login", status_code=303)
        row = db.note(note_id, user["id"])
        if row is None:
            log.append("note_not_found", user=user["username"], note=note_id)
            return page("Not found", "<p>No such note.</p>", user, sess["csrf"], 404)
        text = sec.open_note(user["id"], note_id, json.loads(row["envelope"]))
        if text is None:
            log.append("note_envelope_refused", user=user["username"], note=note_id)
            return page("Refused", "<p>This note's envelope did not open: it was changed or moved.</p>", user,
                        sess["csrf"], 409)
        log.append("note_read", user=user["username"], note=note_id)
        return page(row["title"], "<pre>%s</pre>" % html.escape(text), user, sess["csrf"])

    @app.get("/admin")
    def admin(request: Request):
        user, sess = current(request)
        if not user or user["role"] != "admin":
            if user:
                log.append("admin_refused", user=user["username"])
            return page("Not found", "<p>No such page.</p>", user, sess["csrf"] if sess else None, 404)
        log.append("admin_view", user=user["username"])
        env = db.secret("admin_flag")
        try:
            flag = sec.open_secret("admin_flag", env) if env else "(not planted)"
        except PQError:
            flag = "(the sealed admin flag did not open)"
        body = ("<p>Admin flag: <code>%s</code></p><h2>Security</h2><pre>release: %s\nlog: %s\nkeys: %s</pre>"
                % (html.escape(flag), html.escape(str(app.state.release)),
                   html.escape(str(log.verify(s.anchor_path if os.path.exists(s.anchor_path) else None))),
                   html.escape(str(sec.kids))))
        return page("Admin", body, user, sess["csrf"])

    @app.get("/status")
    def status():
        """Public, so participants and the blue team see the same facts. No secrets in it."""
        return JSONResponse({
            "release": {k: app.state.release.get(k) for k in ("ok", "pinned", "files", "kid", "why")},
            "keys": sec.kids,
            "algorithms": {"notes": "X25519+ML-KEM-768/SHA3-256+AES-256-GCM, a key pair per user",
                           "accounts_sessions_log": "ML-DSA-65+Ed25519", "passwords": "Argon2id (t=3, m=64 MiB)"},
            "log_events": log.head()[0],
        })

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app
