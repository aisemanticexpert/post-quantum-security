#!/bin/sh
# Two signatures. Units built from spring 2027 on check both, older units check the first.
openssl dgst -sha256 -sign /hsm/fw-root.key -out unit.bin.sig unit.bin     # ECDSA P-256
openssl pkeyutl -sign -inkey /hsm/fw-mldsa.key -rawin -in unit.bin -out unit.bin.sig2   # ML-DSA-65
