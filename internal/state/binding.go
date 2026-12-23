package state

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// Binding identifies one encrypted state: the first 16 bytes of the SHA-256
// of the decoded ciphertext. Every [Encrypt] uses a fresh GCM nonce, so two
// sign-in links never share a binding, even for the same client.
//
// The binding is not part of the encrypted payload. The daemon records it when
// it issues a sign-in link and accepts or denies the client for a state only
// while the binding is recorded for that client.
type Binding [16]byte

// IsZero reports whether b is the zero value, which identifies no state.
func (b Binding) IsZero() bool {
	return b == Binding{}
}

// BindingOf returns the binding of an encrypted state. It decodes the
// base64 text, so two spellings of the same ciphertext have the same binding.
func BindingOf(encryptedState EncryptedState) (Binding, error) {
	ciphertext, err := base64.RawURLEncoding.DecodeString(encryptedState)
	if err != nil {
		return Binding{}, fmt.Errorf("decode state: %w", err)
	}

	sum := sha256.Sum256(ciphertext)

	var binding Binding

	copy(binding[:], sum[:len(binding)])

	return binding, nil
}
