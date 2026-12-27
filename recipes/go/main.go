// Post-quantum building blocks with nothing but Go's standard library.   go run .   (Go 1.27 or later)
package main

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A server that refuses every client without the hybrid group, and two clients that try.
func hybridOnly() {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%v", r.TLS.CurveID)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	defer srv.Close()
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519} {
		client := srv.Client()
		tr := client.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.CurvePreferences = []tls.CurveID{group}
		client.Transport = tr
		resp, err := client.Get(srv.URL)
		if err != nil {
			fmt.Printf("TLS   client offers %v: refused\n", group)
			continue
		}
		body := must(io.ReadAll(resp.Body))
		resp.Body.Close()
		fmt.Printf("TLS   client offers %v: connected with %s\n", group, body)
	}
}

// Sealing for a recipient: HPKE (RFC 9180) with a hybrid KEM. "info" binds the box to its purpose.
func seal() {
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	private := must(kem.GenerateKey())
	info := []byte("wrenfield/claims/88213")
	box := must(hpke.Seal(private.PublicKey(), kdf, aead, info, []byte("medical report")))
	text := must(hpke.Open(private, kdf, aead, info, box))
	_, err := hpke.Open(private, kdf, aead, []byte("wrenfield/claims/99999"), box)
	fmt.Printf("HPKE  %d bytes sealed into %d, opened: %q, wrong label refused: %v\n", len(text), len(box), text, err != nil)
}

// Signing with ML-DSA-65 and a context string that says what the signature is for.
func sign() {
	key := must(mldsa.GenerateKey(mldsa.MLDSA65()))
	msg := []byte("release 4.2.0")
	sig := must(key.Sign(nil, msg, &mldsa.Options{Context: "release"}))
	good := mldsa.Verify(key.PublicKey(), msg, sig, &mldsa.Options{Context: "release"}) == nil
	wrong := mldsa.Verify(key.PublicKey(), msg, sig, &mldsa.Options{Context: "login"}) == nil
	fmt.Printf("SIGN  signature %d bytes, right purpose: %v, wrong purpose: %v\n", len(sig), good, wrong)
}

func main() { hybridOnly(); seal(); sign() }
