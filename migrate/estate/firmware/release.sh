#!/bin/sh
# Signs telematics firmware. The public key is burned into 40,000 vehicle units.
openssl dgst -sha256 -sign /hsm/fw-root.key -out unit.bin.sig unit.bin     # ECDSA P-256
