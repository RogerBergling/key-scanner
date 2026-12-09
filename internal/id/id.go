// Package id creates random, URL-safe identifiers.
package id

import (
	"crypto/rand"
	"encoding/hex"
)

// New returns a random identifier with the given prefix, for example
// "scan_9f2c...". Prefixes make logs and exports easier to read.
func New(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return prefix + hex.EncodeToString(b)
}
