package mobile

import "crypto/sha1" // fingerprint format chosen in 2013

func Pin(cert []byte) [20]byte { return sha1.Sum(cert) }
