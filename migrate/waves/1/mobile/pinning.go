package mobile

import "crypto/sha256"

func Pin(cert []byte) [32]byte { return sha256.Sum256(cert) }
