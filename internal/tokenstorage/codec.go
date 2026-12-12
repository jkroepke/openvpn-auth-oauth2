package tokenstorage

import (
	"fmt"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
)

// additionalDataLabel separates refresh-state ciphertext from other uses of
// the same key and binds it to the key it is stored under. It carries the
// format version: a value of another version fails authentication. A shared
// storage keeps values across upgrades, so bump it on every format change.
const additionalDataLabel = "openvpn-auth-oauth2/tokenstorage/v1\x00"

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
//
// client is part of the GCM additional data, so the ciphertext only decrypts
// under the same client. Someone with write access to a shared storage can
// not move the refresh state of one session to another.
func (c codec) seal(client, token string) ([]byte, error) {
	encryptedBytes, err := c.cipher.EncryptBytesWithAdditionalData([]byte(token), additionalData(client))
	if err != nil {
		return nil, fmt.Errorf("encrypt error: %w", err)
	}

	return encryptedBytes, nil
}

// open decrypts the token stored under client.
func (c codec) open(client string, data []byte) (string, error) {
	token, err := c.cipher.DecryptBytesWithAdditionalData(data, additionalData(client))
	if err != nil {
		return "", fmt.Errorf("decrypt error: %w", err)
	}

	return string(token), nil
}

// additionalData returns the GCM additional data of the token stored under client.
func additionalData(client string) []byte {
	return []byte(additionalDataLabel + client)
}
