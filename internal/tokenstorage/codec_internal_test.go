package tokenstorage

import (
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodecBindsClient(t *testing.T) {
	t.Parallel()

	tokenCodec, err := newCodec("0123456789101112", time.Hour)
	require.NoError(t, err)

	data, err := tokenCodec.seal("client", "token")
	require.NoError(t, err)

	token, err := tokenCodec.open("client", data)
	require.NoError(t, err)
	assert.Equal(t, "token", token)

	_, err = tokenCodec.open("other", data)
	require.ErrorIs(t, err, crypto.ErrAuthenticationFailed)
}

func TestCodecExpiry(t *testing.T) {
	t.Parallel()

	tokenCodec, err := newCodec("0123456789101112", time.Hour)
	require.NoError(t, err)

	now := time.Now()
	tokenCodec.now = func() time.Time { return now }

	data, err := tokenCodec.seal("client", "token")
	require.NoError(t, err)

	tokenCodec.now = func() time.Time { return now.Add(time.Hour - time.Second) }

	token, err := tokenCodec.open("client", data)
	require.NoError(t, err)
	assert.Equal(t, "token", token)

	// The storage may keep the value longer, for example after its TTL was
	// changed on a shared server. The value itself still expires.
	tokenCodec.now = func() time.Time { return now.Add(time.Hour) }

	_, err = tokenCodec.open("client", data)
	require.ErrorIs(t, err, ErrNotExists)
}

func TestCodecMalformed(t *testing.T) {
	t.Parallel()

	tokenCodec, err := newCodec("0123456789101112", time.Hour)
	require.NoError(t, err)

	data, err := tokenCodec.cipher.EncryptBytesWithAdditionalData([]byte("short"), additionalData("client"))
	require.NoError(t, err)

	_, err = tokenCodec.open("client", data)
	require.ErrorIs(t, err, errMalformed)
}

func TestCodecHashKey(t *testing.T) {
	t.Parallel()

	tokenCodec, err := newCodec("0123456789101112", time.Hour)
	require.NoError(t, err)

	otherCodec, err := newCodec("another-secret-1", time.Hour)
	require.NoError(t, err)

	key := tokenCodec.hashKey("client")

	assert.Equal(t, key, tokenCodec.hashKey("client"), "instances with the same secret must find each other's keys")
	assert.NotEqual(t, key, tokenCodec.hashKey("other"))
	assert.NotEqual(t, key, otherCodec.hashKey("client"))
	assert.NotContains(t, key, "client")
}
