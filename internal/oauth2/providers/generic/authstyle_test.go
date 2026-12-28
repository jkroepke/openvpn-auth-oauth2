package generic_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/generic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"
)

// TestAuthStyle checks the refresh and the revocation of a token with a
// provider that accepts only one way to send the client credentials.
func TestAuthStyle(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		style     oauth2.AuthStyle
		basicOnly bool
		requests  int
		ok        bool
	}{
		{"auto with basic only", oauth2.AuthStyleAutoDetect, true, 2, true},
		{"auto with post only", oauth2.AuthStyleAutoDetect, false, 1, true},
		{"params with basic only", oauth2.AuthStyleInParams, true, 1, false},
		{"header with basic only", oauth2.AuthStyleInHeader, true, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			requests := make(map[string]int)
			mux := http.NewServeMux()
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)

			mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"issuer":"` + server.URL + `","token_endpoint":"` + server.URL + `/token",` +
					`"revocation_endpoint":"` + server.URL + `/revoke"}`))
			})

			handler := func(w http.ResponseWriter, r *http.Request) {
				requests[r.URL.Path]++

				clientID, secret, basic := r.BasicAuth()
				if !basic {
					clientID, secret = r.FormValue("client_id"), r.FormValue("client_secret")
				}

				w.Header().Set("Content-Type", "application/json")

				if basic != tc.basicOnly || clientID != "id" || secret != "secret" {
					w.WriteHeader(http.StatusUnauthorized)

					_, _ = w.Write([]byte(`{"error":"invalid_client"}`))

					return
				}

				_, _ = w.Write([]byte(`{"access_token":"access","token_type":"Bearer","refresh_token":"refresh-2"}`))
			}

			mux.HandleFunc("POST /token", handler)
			mux.HandleFunc("POST /revoke", handler)

			relyingParty, err := rp.NewRelyingPartyOIDC(
				t.Context(), server.URL, "id", "secret", "http://localhost/oauth2/callback", nil, rp.WithAuthStyle(tc.style),
			)
			require.NoError(t, err)

			provider, err := generic.NewProvider(t.Context(), new(config.Defaults), http.DefaultClient)
			require.NoError(t, err)

			tokens, refreshErr := provider.Refresh(t.Context(), relyingParty, "refresh-1")
			revokeErr := provider.RevokeRefreshToken(t.Context(), relyingParty, "refresh-1")

			assert.Equal(t, map[string]int{"/token": tc.requests, "/revoke": tc.requests}, requests)

			if !tc.ok {
				require.Error(t, refreshErr)
				require.Error(t, revokeErr)

				return
			}

			require.NoError(t, refreshErr)
			require.NoError(t, revokeErr)
			require.Equal(t, "refresh-2", tokens.RefreshToken)
		})
	}
}
