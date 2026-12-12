package tokenstorage

import (
	"fmt"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
)

// codec encrypts tokens before they are handed to a storage backend and
// decrypts them after they are read. Every backend uses it, so a token never
// leaves the process in plain text.
type codec struct {
	cipher *crypto.Cipher
}

// newCodec creates a codec with a key derived from encryptionKey.
func newCodec(encryptionKey string) (codec, error) {
	encryptionCipher, err := crypto.New(encryptionKey)
	if err != nil {
		return codec{}, fmt.Errorf("create token cipher: %w", err)
	}

	return codec{cipher: encryptionCipher}, nil
}

// seal encrypts the token stored under client.
func (c codec) seal(_, token string) ([]byte, error) {
	encryptedBytes, err := c.cipher.EncryptBytes([]byte(token))
	if err != nil {
		return nil, fmt.Errorf("encrypt error: %w", err)
	}

	return encryptedBytes, nil
}

// open decrypts the token stored under client.
func (c codec) open(_ string, data []byte) (string, error) {
	token, err := c.cipher.DecryptBytes(data)
	if err != nil {
		return "", fmt.Errorf("decrypt error: %w", err)
	}

	return string(token), nil
}
