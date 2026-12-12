package tokenstorage

import (
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodecBindsClient(t *testing.T) {
	t.Parallel()

	tokenCodec, err := newCodec("0123456789101112")
	require.NoError(t, err)

	data, err := tokenCodec.seal("client", "token")
	require.NoError(t, err)

	token, err := tokenCodec.open("client", data)
	require.NoError(t, err)
	assert.Equal(t, "token", token)

	_, err = tokenCodec.open("other", data)
	require.ErrorIs(t, err, crypto.ErrAuthenticationFailed)
}
