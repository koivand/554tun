package cloak

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// newAEAD строит AEAD по имени (как набор методов shadowsocks-rust).
// Ключ key должен быть >=32 байт (берём нужный префикс).
//
//	aes-256-gcm              (по умолчанию, stdlib)
//	aes-128-gcm              (легче, stdlib)
//	chacha20-ietf-poly1305   (лучший выбор на роутерах без аппаратного AES;
//	                          требует golang.org/x/crypto, см. cipher_chacha.go)
func newAEAD(name string, key []byte) (cipher.AEAD, error) {
	switch name {
	case "", "aes-256-gcm":
		blk, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "aes-128-gcm":
		blk, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return newChaChaAEAD(key[:32])
	default:
		return nil, fmt.Errorf("неизвестный шифр: %s", name)
	}
}
