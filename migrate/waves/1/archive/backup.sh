#!/bin/sh
# Policy archive. A fresh data key for each backup, sealed for the archive key (x25519+mlkem768-sha3).
cryptoctl seal --purpose archive/policies --label "policies/$(date +%F)" /data/policies > policies.sealed
