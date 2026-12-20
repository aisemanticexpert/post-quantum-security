# Post-Quantum Security: from zero to implementation

A white paper, a course and working Python code that take you from "what is computer security?" to
implementing NIST's post-quantum standards (ML-KEM, ML-DSA, SLH-DSA).

- **White paper (57 pages, PDF):** [docs/whitepaper/post-quantum-security.pdf](docs/whitepaper/post-quantum-security.pdf)
- **Eight hands-on labs:** [`labs/`](labs), from toy RSA to ML-KEM-768 written from scratch
- **A small toolkit you can reuse:** [`pqsec/`](pqsec): sealed secrets, signed releases, a tamper-evident log, a TLS check
- **An open challenge:** [`challenge/`](challenge): Quantum Vault, a notes app built on `pqsec`, and the kit for
  *Break the Vault*, a 30-day red team and blue team challenge with hash-committed flags

## Who it is for

| You are | Start with |
|---|---|
| New to security | Parts I–III of the paper, then Labs 1, 2 and 6 |
| A software engineer | Add Parts IV, VII–IX and Labs 3, 7 and 8 |
| A security or cryptography engineer | Everything, especially Parts V–VI and Labs 4 and 5 |

## Quick start

```sh
git clone https://github.com/aisemanticexpert/post-quantum-security
cd post-quantum-security
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests              # 27 tests (the challenge app's need challenge/requirements.txt)
python labs/lab01_classical_crypto.py             # then lab02 ... lab08
```

Python 3.9 or newer. Labs 1–5 and 7 use only the standard library; Labs 6 and 8 and `pqsec` need
`cryptography>=50`.

## The labs

| Lab | You build | Paper |
|---|---|---|
| 1 | Hash fingerprints, toy RSA, factoring small keys, why padding exists | Parts I–II |
| 2 | Shor's factoring idea and a Grover search simulator | Part IV |
| 3 | Learning-With-Errors encryption with small numbers | §17 |
| 4 | The number-theoretic transform against schoolbook multiplication | §18 |
| 5 | **ML-KEM-768 from scratch**, byte-for-byte compatible with a production library | §20 |
| 6 | ML-KEM and ML-DSA through a production library | Part VI |
| 7 | A hash-based one-time signature and a Merkle tree | §22 |
| 8 | The `pqsec` toolkit protecting a small application | Part IX |

## The toolkit

```python
from pqsec import vault, signing, release, auditlog, tlscheck

envelope = vault.seal("api-token", label="payments-token")      # ML-KEM-768 + X25519, AES-256-GCM
vault.unseal(envelope, "payments-token")

release.sign_tree("./my-app", name="1.0.0")                     # ML-DSA-65 + Ed25519 over every file
release.verify_tree("./my-app")                                 # names any file changed since

log = auditlog.AuditLog("audit.jsonl")                          # SHA3-256 hash chain, signed checkpoints
log.append("sign_in", user="alice")
log.verify()

tlscheck.tls_group("www.cloudflare.com")                        # {'group': 'X25519MLKEM768', ...}
```

Or from the command line: `python -m pqsec --help`. Keys live in `~/.pqsec/keys` (or `$PQSEC_KEY_DIR`),
readable by you only. Back that folder up offline.

## Rebuilding the paper

`python tools/build_paper.py` puts the repository's real code into
`docs/whitepaper/paper.template.html` and prints the PDF with Chrome, so the paper always shows the
code the tests run.

## Read this before using it for real

- The labs are for **learning**. They are not constant-time and must never protect real data.
- `pqsec` is a teaching and reference implementation on a vetted library (PyCA `cryptography`). It has
  **not** had an independent security audit.
- Dates, deployment facts and attack-cost estimates in the paper reflect public sources as of
  December 2026. Check the primary documents (FIPS 203, 204, 205) before relying on a detail.

## Licence

MIT. See [LICENSE](LICENSE).
