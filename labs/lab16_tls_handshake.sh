#!/bin/sh
# Lab 16 - A post-quantum TLS 1.3 handshake on your own machine, measured. Needs OpenSSL 3.5 or newer.
#     sh labs/lab16_tls_handshake.sh            (OPENSSL=/path/to/openssl to choose the binary)
O=${OPENSSL:-openssl}; D=$(mktemp -d); cd "$D" || exit 1
"$O" version
printf '%-20s %-20s %9s %9s %9s %9s\n' "certificates" "key exchange" "cert DER" "chain" "sent" "received"
port=14433
for sig in EC ED25519 RSA:2048 ML-DSA-44 ML-DSA-65; do
  alg=${sig%%:*}; opt=""
  [ "$alg" = EC ] && opt="-pkeyopt ec_paramgen_curve:P-256"
  [ "$alg" = RSA ] && opt="-pkeyopt rsa_keygen_bits:2048"
  for who in root inter leaf; do "$O" genpkey -algorithm $alg $opt -out $who.key 2>/dev/null; done
  printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
  printf 'subjectAltName=DNS:localhost\n' > leaf.ext
  "$O" req -new -x509 -key root.key -subj "/CN=Lab root" -days 30 -out root.crt 2>/dev/null
  "$O" req -new -key inter.key -subj "/CN=Lab intermediate" -out inter.csr
  "$O" x509 -req -in inter.csr -CA root.crt -CAkey root.key -days 30 -extfile ca.ext -out inter.crt 2>/dev/null
  "$O" req -new -key leaf.key -subj "/CN=localhost" -out leaf.csr
  "$O" x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -days 30 -extfile leaf.ext -out leaf.crt 2>/dev/null
  one=$("$O" x509 -in leaf.crt -outform DER | wc -c); two=$("$O" x509 -in inter.crt -outform DER | wc -c)
  for group in X25519 X25519MLKEM768; do
    port=$((port + 1))
    "$O" s_server -accept $port -key leaf.key -cert leaf.crt -cert_chain inter.crt -groups $group -quiet >/dev/null 2>&1 &
    server=$!; sleep 0.4
    out=$("$O" s_client -connect localhost:$port -CAfile root.crt -groups $group -servername localhost </dev/null 2>&1)
    kill $server 2>/dev/null; wait $server 2>/dev/null
    io=$(printf '%s' "$out" | sed -n 's/.*has read \([0-9]*\) bytes and written \([0-9]*\) bytes.*/\2 \1/p')
    ok=$(printf '%s' "$out" | grep -c 'Verify return code: 0')
    [ "$ok" -ge 1 ] || echo "   verification failed for $sig"
    printf '%-20s %-20s %9d %9d %9d %9d\n' "$sig" "$group" $one $((one + two)) ${io:-0 0}
  done
done
rm -rf "$D"
