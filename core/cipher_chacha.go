//go:build !nochacha

package cloak

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
)

func newChaChaAEAD(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key)
}
