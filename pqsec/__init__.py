"""pqsec: a small, readable post-quantum security toolkit built on NIST's standards.

    vault.seal / vault.unseal          secrets at rest: ML-KEM-768 + X25519, AES-256-GCM
    signing.sign / signing.verify      hybrid signatures: ML-DSA-65 + Ed25519
    release.sign_tree / verify_tree    sign a folder of files and detect any later change
    auditlog.AuditLog                  a tamper-evident log: SHA3-256 hash chain, signed checkpoints
    tlscheck.tls_group                 does a server negotiate post-quantum TLS?

A teaching and reference implementation: it has not had an independent security audit.
"""
from . import auditlog, release, signing, tlscheck, vault  # noqa: F401
from ._util import HAVE_PQ, PQError  # noqa: F401

__version__ = "1.0.0"
