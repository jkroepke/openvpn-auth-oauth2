package tokenstorage

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
)

// additionalDataLabel separates refresh-state ciphertext from other uses of
// the same key and binds it to the key it is stored under. It carries the
// format version: a value of another version fails authentication. A shared
// storage keeps values across upgrades, so bump it on every format change.
const additionalDataLabel = "openvpn-auth-oauth2/tokenstorage/v2\x00"

// expirySize is the length of the expiration time at the start of the plaintext.
const expirySize = 8

// errMalformed is returned for a value that decrypts but has no expiration time.
var errMalformed = errors.New("malformed token")

// codec encrypts tokens before they are handed to a storage backend and
// decrypts them after they are read. Every backend uses it, so a token never
// leaves the process in plain text.
//
// The plaintext is the expiration time in Unix milliseconds (big endian), followed
// by the token. The expiration is checked on every read, so a storage that
// keeps a value longer than configured, for example after someone changed its
// TTL on a shared server, cannot extend the life of a refresh token.
type codec struct {
	cipher  *crypto.Cipher
	now     func() time.Time
	expires time.Duration
}

// newCodec creates a codec with a key derived from encryptionKey whose tokens
// expire after expires.
func newCodec(encryptionKey string, expires time.Duration) (codec, error) {
	encryptionCipher, err := crypto.New(encryptionKey)
	if err != nil {
		return codec{}, fmt.Errorf("create token cipher: %w", err)
	}

	return codec{cipher: encryptionCipher, expires: expires, now: time.Now}, nil
}

// seal encrypts the token stored under client.
//
// client is part of the GCM additional data, so the ciphertext only decrypts
// under the same client. Someone with write access to a shared storage can
// not move the refresh state of one session to another.
func (c codec) seal(client, token string) ([]byte, error) {
	plainText := make([]byte, expirySize, expirySize+len(token))
	binary.BigEndian.PutUint64(plainText, uint64(c.now().Add(c.expires).UnixMilli()))
	plainText = append(plainText, token...)

	encryptedBytes, err := c.cipher.EncryptBytesWithAdditionalData(plainText, additionalData(client))

	clear(plainText)

	if err != nil {
		return nil, fmt.Errorf("encrypt error: %w", err)
	}

	return encryptedBytes, nil
}

// open decrypts the token stored under client.
// It returns ErrNotExists if the token has expired.
func (c codec) open(client string, data []byte) (string, error) {
	plainText, err := c.cipher.DecryptBytesWithAdditionalData(data, additionalData(client))
	if err != nil {
		return "", fmt.Errorf("decrypt error: %w", err)
	}

	if len(plainText) < expirySize {
		return "", errMalformed
	}

	expiry := time.UnixMilli(int64(binary.BigEndian.Uint64(plainText))) //nolint:gosec // written by seal
	if !c.now().Before(expiry) {
		return "", ErrNotExists
	}

	return string(plainText[expirySize:]), nil
}

// keyLabel separates the MAC of storage keys from other uses of the key.
const keyLabel = "openvpn-auth-oauth2/tokenstorage/key"

// hashKey returns an HMAC of client under the encryption key, so a shared
// storage does not learn OpenVPN session IDs or client IDs from its keys.
func (c codec) hashKey(client string) string {
	mac := c.cipher.MAC(keyLabel, []byte(client))

	return base64.RawURLEncoding.EncodeToString(mac[:])
}

// additionalData returns the GCM additional data of the token stored under client.
func additionalData(client string) []byte {
	return []byte(additionalDataLabel + client)
}
