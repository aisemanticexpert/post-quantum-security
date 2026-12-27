# Post-Quantum Security: from zero to implementation

A white paper, a course and working Python code that take you from "what is computer security?" to
implementing NIST's post-quantum standards (ML-KEM, ML-DSA, SLH-DSA).

- **White paper (57 pages, PDF):** [docs/whitepaper/post-quantum-security.pdf](docs/whitepaper/post-quantum-security.pdf)
- **28 hands-on labs:** [`labs/`](labs), from toy RSA to ML-KEM, ML-DSA and SLH-DSA written from scratch and a
  whole migration in one program
- **Finding and planning:** [`migrate/`](migrate), a scanner, an invented example company and a planning program
- **AI agent skills:** [`agents/`](agents), two skills and a program that checks an agent's findings
- **Recipes:** [`recipes/`](recipes) in Go, Java, Node.js, .NET, Rust and Python, and for nginx and OpenSSH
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
python -m unittest discover -s tests              # 31 tests (the challenge app's need challenge/requirements.txt)
python labs/lab01_classical_crypto.py             # then lab02 ... lab08
```

Python 3.10 or newer. Many labs use only the standard library; `pqsec` and the labs built on it need
`cryptography>=50`.

## The labs

Labs 1 to 8 belong to the white paper. Labs 9 to 28 were added for the book *Post-Quantum Security: From Zero to
Implementation*.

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

| Lab | What happens | Book chapter |
|---|---|---|
| 9 | ML-DSA from scratch | 17 |
| 10 | SLH-DSA from scratch | 18 |
| 11 | Shor's algorithm with a simulated quantum register | 7 |
| 12 | A real lattice attack, up to where it stops (needs `fpylll`) | 12 |
| 13 | Why signing sometimes starts over | 17 |
| 14 | A stopwatch attack, in C (needs a C compiler) | 26 |
| 15 | How much noise ML-KEM can take | 15 |
| 16 | Bytes and time of a TLS handshake (needs OpenSSL 3.5 or later) | 23, 27 |
| 17 | What happens if a one-time key is used twice | 18 |
| 18 | Changing the algorithm without changing the program | 34 |
| 19 | Record now, open later | 1 |
| 20 | One qubit | 6 |
| 21 | A bad way to combine two secrets | 22 |
| 22 | Attacks on the toolkit | 30 |
| 23 | The inventory as a graph (needs `rdflib`) | 37 |
| 24 | How late are we? | 10 |
| 25 | How strong is it? | 20 |
| 26 | 200,000 old signatures rescued with one | 30, 39 |
| 27 | A check that checks half | 26 |
| 28 | The whole project: three waves, a thousand envelopes | 43 |

The company Wrenfield Financial in `migrate/` and all its data are invented.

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
- `pqsec` puts the X-Wing label in front, as early drafts did. The current draft puts it at the end, so `pqsec`
  does not interoperate with other X-Wing implementations.
- Dates, deployment facts and attack-cost estimates in the paper reflect public sources as of
  December 2026. Check the primary documents (FIPS 203, 204, 205) before relying on a detail.

## Licence

MIT. See [LICENSE](LICENSE).
