#!/usr/bin/env bash
# Deploy Quantum Vault on a fresh Ubuntu 22.04 or 24.04 server (a Hostinger KVM VPS, or any VPS).
#
#   Demo / staging (everything made on the server; fine for a preview, NOT for the real challenge):
#     sudo bash setup_server.sh vault-challenge.example.com
#
#   Real challenge (secrets and release signature made on your offline laptop, see the hosting guide):
#     sudo bash setup_server.sh vault-challenge.example.com \
#         --setup server-setup.json --manifest pqsec-manifest.json --release-pub release.sign.pub.json --ref <commit>
#
# What it does: installs Python and Caddy (Caddy serves HTTPS with a Let's Encrypt certificate and offers the
# post-quantum TLS group X25519MLKEM768), opens only ports 22, 80 and 443, runs the app as an unprivileged
# systemd service on 127.0.0.1:8443, encrypts its keys with a random passphrase, pins every key id, and checks
# that /status reports a verified, pinned release before it finishes.
#
# Before running: point the host name's DNS A record at this server's IP (in Cloudflare, "DNS only", grey cloud).
set -euo pipefail

REPO="${QV_REPO:-https://github.com/aisemanticexpert/post-quantum-security}"
HOST="${1:-}"; shift || true
SETUP=""; MANIFEST=""; RELEASE_PUB=""; REF="main"
while [ $# -gt 0 ]; do
  case "$1" in
    --setup) SETUP="$2"; shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --release-pub) RELEASE_PUB="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$HOST" ] || { sed -n 2,18p "$0"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
if [ -n "$SETUP$MANIFEST$RELEASE_PUB" ] && [ -z "$SETUP" -o -z "$MANIFEST" -o -z "$RELEASE_PUB" ]; then
  echo "real mode needs all three of --setup, --manifest and --release-pub" >&2; exit 2
fi
MODE=demo; [ -n "$SETUP" ] && MODE=real

BASE=/srv/qv; APP=$BASE/app; VENV=$BASE/venv; DATA=$BASE/data; ENVF=/etc/qv.env
TEST="${QV_DEPLOY_TEST:-0}"      # 1 = skip apt, firewall, systemd and Caddy (used by the repository's own test)
if [ "$TEST" = 1 ]; then BASE="${QV_TEST_BASE:?}"; APP=$BASE/app; VENV=$BASE/venv; DATA=$BASE/data; ENVF=$BASE/qv.env; fi
as_qv() { if [ "$TEST" = 1 ]; then "$@"; else runuser -u qv -- "$@"; fi; }
step() { printf '\n==> %s\n' "$*"; }

if [ "$TEST" != 1 ]; then
  step "Packages"
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -yq python3-venv git ufw curl gnupg debian-keyring \
      debian-archive-keyring apt-transport-https
  if ! command -v caddy >/dev/null; then
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key \
      | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -q && apt-get install -yq caddy
  fi

  step "Firewall: SSH, HTTP (certificate checks) and HTTPS only"
  ufw default deny incoming && ufw default allow outgoing
  ufw allow 22/tcp && ufw allow 80/tcp && ufw allow 443/tcp
  ufw --force enable

  step "Service user and code at $REF"
  id qv >/dev/null 2>&1 || adduser --system --group --home "$BASE" qv
  mkdir -p "$BASE" && chown qv:qv "$BASE"
  [ -d "$APP/.git" ] || as_qv git clone -q "$REPO" "$APP"
  as_qv git -C "$APP" fetch -q origin && as_qv git -C "$APP" checkout -q "$REF"
fi

step "Python environment"
[ -x "$VENV/bin/python" ] || as_qv python3 -m venv "$VENV"
as_qv "$VENV/bin/pip" install -q -r "$APP/requirements.txt" -r "$APP/challenge/requirements.txt"
PY="$VENV/bin/python"

mkdir -p "$DATA/keys"
if [ "$MODE" = demo ]; then
  step "DEMO mode: making the challenge material and the release signature ON THIS SERVER"
  echo "   Fine for a preview. For the real challenge, make them on your offline laptop (hosting guide)."
  DEMO=$BASE/demo-secrets; rm -rf "$DEMO"; mkdir -p "$DEMO"
  (cd "$APP" && "$PY" -m challenge.kit.make_challenge "$DEMO/bv" >/dev/null)
  (cd "$APP" && PQSEC_KEY_DIR="$DEMO/build-keys" "$PY" -m pqsec sign-tree . >/dev/null)
  SETUP="$DEMO/bv/secret/server-setup.json"; RELEASE_PUB="$DEMO/build-keys/release.sign.pub.json"
  chmod -R go-rwx "$DEMO"
else
  step "Real mode: installing the release signature made on your laptop"
  cp "$MANIFEST" "$APP/pqsec-manifest.json"
fi
cp "$RELEASE_PUB" "$DATA/keys/release.sign.pub.json"
KID=$("$PY" -c 'import json,sys
sys.path.insert(0, sys.argv[2])
from pqsec import signing
print(signing.public_kid(json.load(open(sys.argv[1]))))' "$RELEASE_PUB" "$APP")
[ "$TEST" = 1 ] || chown -R qv:qv "$APP" "$DATA"
chmod 700 "$DATA" "$DATA/keys"

step "Settings in $ENVF (root only)"
if [ ! -f "$ENVF" ]; then
  umask 077
  cat > "$ENVF" <<EOF
QV_DATA_DIR=$DATA
QV_APP_ROOT=$APP
PQSEC_KEY_DIR=$DATA/keys
PQSEC_KEY_PASSPHRASE=$(head -c 30 /dev/urandom | base64 | tr -d '/+=' | head -c 40)
PQSEC_RELEASE_KID=$KID
QV_CLIENT_IP_HEADER=x-forwarded-for
EOF
  [ "$TEST" = 1 ] && echo "QV_COOKIE_SECURE=0" >> "$ENVF"
fi
sed -i "s/^PQSEC_RELEASE_KID=.*/PQSEC_RELEASE_KID=$KID/" "$ENVF"
run_env() { as_qv env $(grep -v '^QV_PINNED_KIDS=' "$ENVF" | xargs) "$@"; }

step "Accounts and flags"
if [ ! -f "$DATA/vault.sqlite3" ]; then
  (cd "$APP" && run_env "$PY" -m challenge.quantum_vault setup "$SETUP" > "$BASE/setup-output.json" 2>/dev/null)
  chmod 600 "$BASE/setup-output.json"
  [ "$MODE" = real ] && shred -u "$SETUP" 2>/dev/null || true
else
  echo "   already set up; leaving accounts as they are"
fi
KIDS=$(cd "$APP" && run_env "$PY" -m challenge.quantum_vault kids)
sed -i '/^QV_PINNED_KIDS=/d' "$ENVF" && echo "QV_PINNED_KIDS=$KIDS" >> "$ENVF"

if [ "$TEST" = 1 ]; then
  step "Test mode: checking that the app starts with these settings"
  (cd "$APP" && env $(grep -v '^QV_PINNED_KIDS=' "$ENVF" | xargs) QV_PINNED_KIDS="$KIDS" "$PY" -c '
from fastapi.testclient import TestClient
from challenge.quantum_vault.app import create_app
s = TestClient(create_app()).get("/status").json()
assert s["release"]["ok"] and s["release"]["pinned"], s
print("status ok:", s["release"])')
  exit 0
fi

step "systemd service"
cat > /etc/systemd/system/quantum-vault.service <<EOF
[Unit]
Description=Quantum Vault (Break the Vault challenge)
After=network-online.target

[Service]
User=qv
WorkingDirectory=$APP
EnvironmentFile=$ENVF
ExecStart=$PY -m challenge.quantum_vault serve 8443
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable -q --now quantum-vault && systemctl restart quantum-vault
for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8443/healthz >/dev/null && break; sleep 1; done
curl -s http://127.0.0.1:8443/status | "$PY" -c 'import json,sys; s=json.load(sys.stdin)["release"]
assert s["ok"] and s["pinned"], s; print("   release verified and pinned:", s["kid"], s["files"], "files")'

step "Caddy: HTTPS for $HOST"
cat > /etc/caddy/Caddyfile <<EOF
$HOST {
    reverse_proxy 127.0.0.1:8443
}
EOF
systemctl reload caddy || systemctl restart caddy

step "Done"
cat <<EOF
   Site:      https://$HOST  (give the certificate a minute after DNS points here)
   Status:    https://$HOST/status
   Mode:      $MODE
   Passwords: $BASE/setup-output.json (root only). Copy them off the server, then delete that file.
   Passphrase for the keys is in $ENVF: keep an offline copy, or the keys cannot be opened again.
   Check post-quantum TLS from your laptop:  python -m pqsec tls-check $HOST
EOF
[ "$MODE" = demo ] && echo "   DEMO secrets are in $BASE/demo-secrets. Rebuild in real mode before the challenge starts."
