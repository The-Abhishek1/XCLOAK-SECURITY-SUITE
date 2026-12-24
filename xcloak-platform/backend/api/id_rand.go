package api

import (
	"crypto/rand"
	"encoding/binary"
)

// cryptoRandIntn returns a uniform random int in [0, n). n must be > 0.
func cryptoRandIntn(n int) int {
	if n <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	return int(binary.BigEndian.Uint64(buf[:]) % uint64(n)) // #nosec G115 -- n is a small positive bound; modulo result fits in int
}
