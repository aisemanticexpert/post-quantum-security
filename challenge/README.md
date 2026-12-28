# Break the Vault: the Quantum Vault challenge

**Quantum Vault** is a small notes app protected end to end with `pqsec`. It is the target of
*Break the Vault*, an open 30-day red team and blue team challenge. This folder has the app, the kit that makes
and checks the challenge material, and the operator's runbook.

A challenge that nobody wins is evidence of resistance, not proof. No participant has a quantum computer that
can run Shor's algorithm (none exists in December 2026), so the claim about future quantum attackers rests on
the published analysis of ML-KEM (FIPS 203) and ML-DSA (FIPS 204) and on the hybrid design. What the challenge
tests is everything around that cryptography: the code, the keys, the login, the server.

## What participants attack

| Flag | Goal | How a claim is checked |
|---|---|---|
| A1.01 to A1.10 | Open any of ten published sealed envelopes | The flag matches its commitment |
| A2 | Sign `Break the Vault 2027: <team name>` so it verifies with the published Track A release key | `verify_claim … forgery` |
| A3 | Recover any Track A private seed | Seed matches its commitment and derives the published public key |
| A4 | Solve toy Learning-With-Errors instances, n = 8 up to 128 | Secret vector matches its commitment |
| A5 | Recover alice's password from a published recording of her signing in over post-quantum TLS | Password matches its commitment |
| B1 | Read alice's private note on the live app | The note's flag matches its commitment |
| B2 | Reach the admin page | The admin flag matches its commitment |
| B3 | Make the server run a changed file while its release check still passes | Judged from the write-up and the server |
| B4 | Remove or change a security-log event without the log check (with its anchor) noticing | Judged against the off-host anchor |
| B5 | Make a modern client negotiate a classical TLS group with the site, unnoticed | Judged from the write-up |

Participants may make their own accounts on the app. Alice's and the owner's passwords are 192-bit random
strings: guessing them is not the challenge, and the login throttles after 5 failures per account and 30 per
address in 15 minutes.

## How the app defends itself

| Layer | Defence |
|---|---|
| Notes | Each note is a `pqsec` envelope (ML-KEM-768 + X25519, AES-256-GCM) sealed to **its owner's own key pair**, labelled `note:<owner>:<note id>`. Moving an envelope to another row or account makes it fail to open. |
| Accounts | Argon2id password hashes (t=3, 64 MiB). Each account row (id, username, role, hash) carries an ML-DSA-65 + Ed25519 signature: a role or hash edited in the database is refused. |
| Sessions | The cookie is a 256-bit random id (`__Host-`, HttpOnly, Secure, SameSite=Strict). The database keeps only its SHA3-256 and a signed session record, so a copied or edited database yields no session. Forms carry a per-session CSRF token. |
| Database | SQLite, every query parameterised; notes are only ever fetched by id **and** owner. |
| Release | At start the server checks every file against an ML-DSA-65 + Ed25519 signed manifest and refuses to start unless it verifies with the **pinned** release key id (`PQSEC_RELEASE_KID`). The release private key never goes on the server. |
| Security log | SHA3-256 hash chain, a signed checkpoint every 10 events, each checkpoint also appended to an anchor file that is shipped off the host. |
| Keys at rest | Key files are encrypted with a passphrase (`PQSEC_KEY_PASSPHRASE`, scrypt + AES-256-GCM). Signing key ids can be pinned (`QV_PINNED_KIDS`) so swapped key files stop the server. |
| Browser | Strict CSP with no scripts at all, `frame-ancestors 'none'`, HSTS, `no-store`, `no-referrer`. |
| Transport | Cloudflare Tunnel in front: TLS 1.3 with X25519MLKEM768 at the edge and on the tunnel. |

**Known limits, stated up front.** Cloudflare terminates TLS, so Cloudflare is trusted. Website certificates are
still classical (RSA or ECDSA). The release check covers this repository's files, not the installed Python
packages. A process that runs as the app with the passphrase in its environment can open the keys: the
passphrase protects copies of the key folder, not a fully compromised server. `pqsec` has not yet had an
independent audit.

## Operator runbook

1. **Make the challenge material, offline.**
   `python -m challenge.kit.make_challenge ~/bv` (outside the repository, so it never enters the signed release) writes `~/bv/public/` (publish it: git tag plus a public
   timestamp) and `~/bv/secret/` (keep it offline until the reveal).
2. **Sign the release on the build machine.** `PQSEC_KEY_DIR=~/bv-build-keys python -m pqsec sign-tree .` and
   note the key id it prints. Copy only `release.sign.pub.json` to the server's key folder.
3. **Set up the server** (a fresh cloud machine with nothing else on it):
   `pip install -r requirements.txt -r challenge/requirements.txt`, then set
   `QV_DATA_DIR`, `PQSEC_KEY_PASSPHRASE`, `PQSEC_RELEASE_KID=<release key id>` and `QV_TRUST_CF_IP=1`.
   Run `python -m challenge.quantum_vault setup ~/bv/secret/server-setup.json`, then delete that file from the
   server. Run `python -m challenge.quantum_vault kids` and set `QV_PINNED_KIDS` to its output.
4. **Serve it** with `python -m challenge.quantum_vault serve 8443` behind a Cloudflare Tunnel, and confirm with
   `python -m pqsec tls-check <challenge host>` that the edge negotiates X25519MLKEM768.
5. **Ship the anchor off the host.** Copy `QV_ANCHOR_PATH` (default `$QV_DATA_DIR/anchor/checkpoints.jsonl`)
   every few minutes to a machine the challenge server cannot write, for example by a pull from that machine.
   The blue team checks the log with `python -m pqsec audit-verify <log> <their copy of the anchor>`.
6. **Record the A5 sign-in.** From a separate machine, start a packet capture of its own traffic to the
   challenge host, then sign in as alice once with a client that offers only the post-quantum group, for example
   `curl --curves X25519MLKEM768 -d username=alice --data-urlencode password@alice.txt https://<host>/login`
   (curl built on OpenSSL 3.5 or later). Check that the capture shows X25519MLKEM768, keep no TLS key log,
   and publish the capture with the other public material.
7. **During the 30 days** the blue team watches `/status`, the security log and the anchor. Judges check claims
   with `python -m challenge.kit.verify_claim ~/bv/public <kind> <name> <value>`.
8. **After the challenge** publish `~/bv/secret/` so anyone can recheck every commitment, and retire every key.

## Lab demo: harvest now, decrypt later

```sh
python -m challenge.lab.hndl_demo --out hndl-demo-output
```

Alice signs in twice, once with a classical key exchange and once with the ML-KEM-768 + X25519 hybrid; both
recordings are then attacked from the files alone. The classical one is broken by factoring (a toy-size key, since
a laptop cannot run Shor's algorithm); the hybrid one stays sealed even after the demo hands the attacker its
X25519 key, as Shor would. The run writes the recordings, a hybrid-signed attack log and a one-page `report.md`
to show a buyer. It runs in about a second.

## One-command deploy on a VPS (Hostinger KVM or any Ubuntu server)

Point a DNS A record at the server (in Cloudflare, "DNS only"), then on the server:

```sh
git clone https://github.com/aisemanticexpert/post-quantum-security && cd post-quantum-security
sudo bash challenge/deploy/setup_server.sh vault-challenge.example.com
```

That is **demo mode**: the challenge secrets and the release signature are made on the server, which is fine for
a preview but lets anyone who breaks into the server re-sign a release. For the real challenge, make them on your
offline laptop (runbook above) and pass `--setup`, `--manifest`, `--release-pub` and `--ref`. Caddy serves HTTPS
and offers X25519MLKEM768; the script opens only ports 22, 80 and 443 and runs the app as a locked-down
systemd service.

## Run it locally

```sh
pip install -r requirements.txt -r challenge/requirements.txt
python -m unittest discover -s tests
QV_DATA_DIR=/tmp/qv QV_REQUIRE_RELEASE=0 QV_COOKIE_SECURE=0 python -m challenge.quantum_vault serve 8443
```

`QV_REQUIRE_RELEASE=0` and `QV_COOKIE_SECURE=0` are for local testing over plain HTTP only.
