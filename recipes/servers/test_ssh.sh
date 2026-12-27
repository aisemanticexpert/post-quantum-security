#!/bin/sh
# An SSH server that accepts only post-quantum key exchange, and three clients.   sh test_ssh.sh   (OpenSSH 9.9 or later)
# Needs an account named sshd, which every system with an SSH server has.
cd "$(dirname "$0")" && rm -rf run_ssh && mkdir run_ssh && cd run_ssh && D=$PWD
ssh-keygen -q -t ed25519 -N '' -f host; ssh-keygen -q -t ed25519 -N '' -f user; cp user.pub authorized
cat > sshd_config <<C
Port 2222
ListenAddress 127.0.0.1
HostKey $D/host
AuthorizedKeysFile $D/authorized
StrictModes no
PidFile $D/pid
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
C
"$(command -v sshd)" -f sshd_config -E log; sleep 1
[ -f pid ] || { echo "sshd did not start"; cat log; exit 1; }
try() { ssh -v -p 2222 -i user -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes ${1:+-o KexAlgorithms=$1} 127.0.0.1 true > out 2>&1
    kex=$(sed -n 's/^debug1: kex: algorithm: //p' out | tr -d '\r' | grep -v 'no match'); printf '%-26s %s\n' "${1:-(client default)}" "${kex:-refused: no matching key exchange method}"; }
echo "client offers              result"; try ""; try mlkem768x25519-sha256; try curve25519-sha256
kill "$(cat pid)"
