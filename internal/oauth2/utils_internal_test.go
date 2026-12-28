package oauth2

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetAuthorizeParams(t *testing.T) {
	t.Parallel()

	params, err := getAuthorizeParams("prompt=login&resource=https://a.example.com")
	require.NoError(t, err)
	require.Len(t, params, 2)

	_, err = getAuthorizeParams("resource=https://a.example.com&resource=https://b.example.com")
	require.ErrorContains(t, err, "authorize param resource is set 2 times")

	_, err = getAuthorizeParams("prompt=%zz")
	require.ErrorContains(t, err, "unable to parse")
}
