#!/bin/sh
# Policy archive, kept for the life of the policy plus ten years, copied to a second provider.
tar cz /data/policies | openssl enc -aes-256-cbc -pbkdf2 -pass file:/keys/archive.pass > policies.tgz.enc
openssl pkeyutl -encrypt -pubin -inkey archive-rsa.pub -in /keys/archive.pass -out archive.pass.rsa   # RSA-4096
