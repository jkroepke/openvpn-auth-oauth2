package oauth2

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRestoreLoginCookies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, header, expected string
	}{
		{"cookies of this login", "lang=de; state-a=1; pkce-a=2; state-b=3; state=old", "1"},
		{"login started before the update", "state=old; pkce=old", "old"},
		{"cookies of another login", "state-b=3; pkce-b=4", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth2/callback", nil)
			req.Header.Set("Cookie", tc.header)

			cookie, err := restoreLoginCookies(req, "-a").Cookie("state")
			if tc.expected == "" {
				require.ErrorIs(t, err, http.ErrNoCookie)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.expected, cookie.Value)
			require.Equal(t, tc.header, req.Header.Get("Cookie"))
		})
	}
}
