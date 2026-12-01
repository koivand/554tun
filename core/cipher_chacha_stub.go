//go:build nochacha

package cloak

import (
	"crypto/cipher"
	"errors"
)

func newChaChaAEAD(key []byte) (cipher.AEAD, error) {
	return nil, errors.New("chacha20 не включён в этой сборке (собрано с -tags nochacha)")
}
