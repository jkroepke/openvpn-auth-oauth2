package state_test

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

func TestState(t *testing.T) {
	t.Parallel()
	cipher := testsuite.NewCipher(t)

	for _, tc := range []struct {
		name         string
		sessionID    string
		commonName   string
		ipAddr       string
		ipPort       string
		sessionState string
		usernameSet  int
	}{
		{name: "empty session state", commonName: "foobar", ipAddr: "127.0.0.1", ipPort: "12345", sessionState: ""},
		{name: "non-empty session state", commonName: "", ipAddr: "127.0.0.1", ipPort: "12345", sessionState: "Authenticated"},
		{name: "empty ip address and port", commonName: "foobar", ipAddr: "", ipPort: "", sessionState: "Authenticated"},
		{name: "ipv6 address", commonName: "foobar", ipAddr: "2001:db8::1", ipPort: "12345", sessionState: "Authenticated"},
		{name: "maximum length ipv6 address", commonName: "foobar", ipAddr: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ipPort: "12345", sessionState: "Authenticated"},
		{name: "ipv6 address with zone", commonName: "foobar", ipAddr: "fe80::1%eth0", ipPort: "12345", sessionState: "Authenticated"},
		{name: "certificate serial and digest", sessionID: "K3waLcCGyUuzkdXh", commonName: "ab:cd:01", ipAddr: "127.0.0.1", ipPort: "1194"},
		{name: "decimal common name", commonName: "1234567890123456789012345678901234567890123456", ipAddr: "127.0.0.1", ipPort: "0"},
		{name: "noncanonical ipv6 address", commonName: "foobar", ipAddr: "2001:0DB8:0:0:0:0:0:1", ipPort: "12345", sessionState: "Authenticated"},
		{name: "with special characters", commonName: "foo bar/baz@qux", ipAddr: "127.0.0.1", ipPort: "12345", sessionState: "AuthenticatedEmptyUser"},
		{name: "with unicode characters", commonName: "foo bar/baz@qux 你好", ipAddr: "127.0.0.1", ipPort: "12345", sessionState: "ExpiredEmptyUser"},
		{name: "all packed strings", sessionID: "session-123", commonName: "foobar", ipAddr: "127.0.0.1", ipPort: "12345", sessionState: "Authenticated"},
		{name: "larger than encoding scratch", commonName: strings.Repeat("a", 512), ipAddr: "::", ipPort: "12345", sessionState: "Authenticated"},
		{name: "strings larger than string scratch", commonName: strings.Repeat("a", 120), ipAddr: "127.0.0.1", ipPort: "12345"},
		{name: "username is defined", commonName: "foobar", sessionState: "Initial", usernameSet: 1},
		{name: "email common name", commonName: "firstname.lastname@example.com", sessionState: "Initial"},
		{name: "empty common name only", sessionState: "Invalid"},
		{name: "every session state bit", commonName: "Foo", sessionState: "ExpiredEmptyUser", usernameSet: 1, sessionID: "K3waLcCGyUuzkdXh", ipAddr: "fe80::1%eth0", ipPort: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sessionState := state.State{
				Client: state.ClientIdentifier{
					CID:               9223372036854775807,
					KID:               2,
					SessionID:         tc.sessionID,
					CommonName:        tc.commonName,
					UsernameIsDefined: tc.usernameSet,
				},
				IPAddr:       tc.ipAddr,
				IPPort:       tc.ipPort,
				SessionState: tc.sessionState,
			}

			encryptedToken, err := state.Encrypt(cipher, sessionState)
			require.NoError(t, err)

			token, err := state.Decrypt(cipher, encryptedToken)
			require.NoError(t, err)

			require.Regexp(t, "^[0-9a-f]{32}$", token.Nonce)

			token.Nonce = ""

			binding, err := state.BindingOf(encryptedToken)
			require.NoError(t, err)
			require.False(t, binding.IsZero())
			require.Equal(t, binding, token.Binding)

			token.Binding = state.Binding{}

			require.Equal(t, sessionState, token)
		})
	}
}

func TestStateInvalid(t *testing.T) {
	t.Parallel()
	cipher := testsuite.NewCipher(t)

	for _, tc := range []struct {
		name         string
		encodedToken func() (state.EncryptedState, error)
		expectedErr  string
	}{
		{
			name: "invalid base64",
			encodedToken: func() (state.EncryptedState, error) {
				return "invalid*", nil
			},
			expectedErr: "illegal base64 data at input",
		},
		{
			name: "invalid ciphertext",
			encodedToken: func() (state.EncryptedState, error) {
				return base64.RawURLEncoding.EncodeToString([]byte("a")), nil
			},
			expectedErr: "ciphertext block size is too short",
		},
		{
			name: "invalid state too long",
			encodedToken: func() (state.EncryptedState, error) {
				return strings.Repeat("a", 10000), nil
			},
			expectedErr: "invalid data: token too large",
		},
		{
			name: "empty state",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, nil)
			},
			expectedErr: "state is empty",
		},
		{
			name: "payload without the state additional data",
			encodedToken: func() (state.EncryptedState, error) {
				return cipher.EncryptStringWithTime([]byte{0, 1, 1, 0}, nil)
			},
			expectedErr: "ciphertext authentication failed",
		},
		{
			name: "state of another version",
			encodedToken: func() (state.EncryptedState, error) {
				return cipher.EncryptStringWithTime([]byte{0, 1, 1, 0}, []byte("state\x03"))
			},
			expectedErr: "ciphertext authentication failed",
		},
		{
			name: "invalid CID",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{0})
			},
			expectedErr: "read CID: invalid uvarint",
		},
		{
			name: "invalid KID",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{0, 1})
			},
			expectedErr: "read KID: invalid uvarint",
		},
		{
			name: "missing common name",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{0, 1, 1})
			},
			expectedErr: "read CommonName: missing string header",
		},
		{
			name: "truncated common name",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{0, 1, 1, 5 << 3, 'a'})
			},
			expectedErr: "read CommonName: string length 5 exceeds remaining data 1",
		},
		{
			name: "truncated session id",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{1, 1, 1, 5 << 3, 'a'})
			},
			expectedErr: "read SessionID: string length 5 exceeds remaining data 1",
		},
		{
			name: "trailing data",
			encodedToken: func() (state.EncryptedState, error) {
				return stateOf(cipher, []byte{0, 1, 1, 0, 'x'})
			},
			expectedErr: "unexpected trailing state data",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			encodedTokenString, err := tc.encodedToken()
			require.NoError(t, err)

			_, err = state.Decrypt(cipher, encodedTokenString)

			require.ErrorContains(t, err, tc.expectedErr)
		})
	}
}

// stateOf encrypts a raw state payload the way state.Encrypt does.
func stateOf(cipher *crypto.Cipher, payload []byte) (state.EncryptedState, error) {
	return cipher.EncryptStringWithTime(payload, []byte("state\x04"))
}

func TestStateValid(t *testing.T) {
	t.Parallel()

	cipher := testsuite.NewCipher(t)

	encrypted, err := stateOf(cipher, []byte{0, 1, 2, 0})
	require.NoError(t, err)

	decrypted, err := state.Decrypt(cipher, encrypted)
	require.NoError(t, err)
	require.Equal(t, state.ClientIdentifier{CID: 1, KID: 2}, decrypted.Client)
}

func TestStateNonce(t *testing.T) {
	t.Parallel()

	cipher := testsuite.NewCipher(t)
	sessionState := state.State{Client: state.ClientIdentifier{CID: 1, KID: 2, CommonName: "test"}, Nonce: "ignored"}

	first, err := state.Encrypt(cipher, sessionState)
	require.NoError(t, err)

	second, err := state.Encrypt(cipher, sessionState)
	require.NoError(t, err)

	firstState, err := state.Decrypt(cipher, first)
	require.NoError(t, err)

	firstStateAgain, err := state.Decrypt(cipher, first)
	require.NoError(t, err)

	secondState, err := state.Decrypt(cipher, second)
	require.NoError(t, err)

	// The nonce is stable per encrypted state and differs between logins of the same client.
	require.Len(t, firstState.Nonce, 32)
	require.Equal(t, firstState.Nonce, firstStateAgain.Nonce)
	require.NotEqual(t, firstState.Nonce, secondState.Nonce)
	require.NotEqual(t, "ignored", firstState.Nonce)

	// The state has no room for a stored nonce: besides the 12-byte GCM nonce
	// and the 16-byte tag, it holds the header, CID, KID and the common name.
	raw, err := base64.RawURLEncoding.DecodeString(first)
	require.NoError(t, err)
	require.Len(t, raw, 12+16+3+1+3)

	// The nonce is the HMAC of the GCM nonce, so it depends on the secret.
	sum := cipher.MAC("oidc-nonce", raw[:12])
	require.Equal(t, hex.EncodeToString(sum[:16]), firstState.Nonce)

	otherCipher, err := crypto.New("another secret")
	require.NoError(t, err)

	otherSum := otherCipher.MAC("oidc-nonce", raw[:12])
	require.NotEqual(t, sum, otherSum)
}

func TestStateLength(t *testing.T) {
	t.Parallel()

	cipher := testsuite.NewCipher(t)

	for _, tc := range []struct {
		name     string
		state    state.State
		expected int
	}{
		{
			name:     "short common name",
			state:    state.State{Client: state.ClientIdentifier{CID: 5, KID: 1, CommonName: "client1"}, SessionState: "Initial"},
			expected: 50,
		},
		{
			name:     "email common name",
			state:    state.State{Client: state.ClientIdentifier{CID: 5, KID: 1, CommonName: "user@example.com"}, SessionState: "Initial"},
			expected: 58,
		},
		{
			name: "long email common name",
			state: state.State{
				Client: state.ClientIdentifier{CID: 300, KID: 1, CommonName: "firstname.lastname@example.com"}, SessionState: "Initial",
			},
			expected: 71,
		},
		{
			name: "all fields",
			state: state.State{
				Client: state.ClientIdentifier{CID: 300, KID: 1, CommonName: "firstname.lastname@example.com", SessionID: "K3waLcCGyUuzkdXh"},
				IPAddr: "203.0.113.25", IPPort: "51820", SessionState: "Initial",
			},
			expected: 98,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			encrypted, err := state.Encrypt(cipher, tc.state)
			require.NoError(t, err)
			require.Len(t, encrypted, tc.expected)
		})
	}
}

func TestStateBindingIsUniquePerEncryption(t *testing.T) {
	t.Parallel()

	cipher := testsuite.NewCipher(t)
	sessionState := state.State{Client: state.ClientIdentifier{CID: 1, KID: 1, CommonName: "alice"}}

	first, err := state.Encrypt(cipher, sessionState)
	require.NoError(t, err)

	second, err := state.Encrypt(cipher, sessionState)
	require.NoError(t, err)

	firstBinding, err := state.BindingOf(first)
	require.NoError(t, err)

	secondBinding, err := state.BindingOf(second)
	require.NoError(t, err)

	require.NotEqual(t, firstBinding, secondBinding)
}
