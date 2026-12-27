#!/bin/sh
# Starts nginx with two certificates and tries four clients.   sh test_nginx.sh   (needs nginx and openssl >= 3.5 on the PATH)
cd "$(dirname "$0")" && rm -rf run && mkdir -p run/logs run/var/log/nginx run/var/tmp/nginx run/var/run run/tmp && cp nginx.conf run/ && cd run
new() { openssl req -x509 -newkey "$1" $2 -keyout "$3.key" -out "$3.pem" -nodes -days 30 -subj /CN=localhost 2>/dev/null; }
new ec "-pkeyopt ec_paramgen_curve:P-256" ecdsa
new mldsa44 "" mldsa
grep -q '^nobody:' /etc/group && user="" || user="user $(id -un) $(id -gn);"
nginx -p "$PWD" -c nginx.conf -e logs/error.log -g "$user pid logs/nginx.pid;"; sleep 1
[ -f logs/nginx.pid ] || { echo "nginx did not start. Without this check, every line below would say 'refused'."; exit 1; }
try() {  # port, groups, signatures
    out=$(printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:$1 -groups $2 -sigalgs $3 -ign_eof 2>&1)
    case "$out" in *errno=*) echo "$1 no server there"; return;; esac
    group=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: \([^,]*\).*/\1/p' | head -1)
    sig=$(echo "$out" | sed -n 's/^Peer signature type: //p')
    [ -n "$sig" ] && result="$group, $sig" || result=refused
    printf '%-6s %-16s %-24s %s\n' $1 $2 $3 "$result"
}
echo "port   client offers    client accepts           result"
try 8443 X25519MLKEM768 ecdsa_secp256r1_sha256
try 8443 X25519         ecdsa_secp256r1_sha256
try 8443 X25519MLKEM768 mldsa44
try 8444 X25519         ecdsa_secp256r1_sha256
echo; cat access.log
[ "$1" = keep ] || kill "$(cat logs/nginx.pid)"
