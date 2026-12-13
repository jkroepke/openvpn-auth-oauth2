package oauth2_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	oauth2types "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

func clientDenyTestConfig(clientDeny config.OpenVPNClientDeny) config.Config {
	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret
	conf.HTTP.Check.IPAddr = false
	conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
	conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
	conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
	conf.OpenVPN.AuthTokenUser = true
	conf.OpenVPN.ClientDeny = clientDeny
	conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

	return conf
}

// TestClientDenyFailedSecondSignIn opens the sign-in link of a connected client
// again and lets the second sign-in fail at the provider. With
// openvpn.client-deny=always, the connected client is denied; with
// unauthorized-only, nothing is sent to OpenVPN. See issue #1328.
func TestClientDenyFailedSecondSignIn(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		clientDeny config.OpenVPNClientDeny
	}{
		{name: "always", clientDeny: config.OpenVPNClientDenyAlways},
		{name: "unauthorized-only", clientDeny: config.OpenVPNClientDenyUnauthorizedOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := clientDenyTestConfig(tc.clientDeny)

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			suite := testsuite.New(&conf)
			suite.SetupMockEnvironment(ctx, t, nil)
			suite.ExpectVersionAndReleaseHold(t)

			httpClient := suite.GetHTTPClient()
			httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}

			session, err := state.Encrypt(testsuite.NewCipher(t), state.State{
				Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345",
			})
			require.NoError(t, err)

			// First sign-in: the client is accepted.
			resp, _, err := suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
			require.NoError(t, err)
			require.Equal(t, http.StatusFound, resp.StatusCode, suite.Logs())

			httpClient.CheckRedirect = nil
			errCh := make(chan error, 1)

			go func() {
				var err error

				resp, _, err = suite.DoHTTPRequest(t, http.MethodGet, resp.Header.Get("Location"), nil, http.NoBody) //nolint:bodyclose
				errCh <- err
			}()

			suite.ExpectMessage(t, "client-auth 0 1\r\npush \"auth-token-user aWQx\"\r\nEND")
			suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
			require.NoError(t, <-errCh)
			require.Equal(t, http.StatusOK, resp.StatusCode, suite.Logs())

			// Second sign-in with the same link; the provider answers with an error.
			httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}

			resp, _, err = suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
			require.NoError(t, err)
			require.Equal(t, http.StatusFound, resp.StatusCode, suite.Logs())

			callbackURL := "/oauth2/callback?error=access_denied&state=" + session

			go func() {
				var err error

				resp, _, err = suite.DoHTTPRequest(t, http.MethodGet, callbackURL, nil, http.NoBody) //nolint:bodyclose
				errCh <- err
			}()

			if tc.clientDeny == config.OpenVPNClientDenyAlways {
				suite.ExpectMessage(t, `client-deny 0 1 "client rejected"`)
				suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")
			}

			select {
			case err := <-errCh:
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatalf("the failed second sign-in sent %q to OpenVPN. Logs:\n\n%s", suite.ReadLine(t), suite.Logs())
			}

			require.Equal(t, http.StatusInternalServerError, resp.StatusCode, suite.Logs())

			if tc.clientDeny == config.OpenVPNClientDenyUnauthorizedOnly {
				require.Contains(t, suite.Logs(), "openvpn.client-deny is unauthorized-only")
			}
		})
	}
}

// TestClientDenyUnauthorizedOnlyIPAddrMismatch checks that a sign-in link
// opened from another IP address does not deny the client with
// openvpn.client-deny=unauthorized-only.
func TestClientDenyUnauthorizedOnlyIPAddrMismatch(t *testing.T) {
	t.Parallel()

	conf := clientDenyTestConfig(config.OpenVPNClientDenyUnauthorizedOnly)
	conf.HTTP.Check.IPAddr = true

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	suite := testsuite.New(&conf)
	suite.SetupMockEnvironment(ctx, t, nil)
	suite.ExpectVersionAndReleaseHold(t)

	session, err := state.Encrypt(testsuite.NewCipher(t), state.State{
		Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "192.0.2.1", IPPort: "12345",
	})
	require.NoError(t, err)

	var (
		resp   *http.Response
		reqErr error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)

		resp, _, reqErr = suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("the failed IP address check sent %q to OpenVPN. Logs:\n\n%s", suite.ReadLine(t), suite.Logs())
	}

	require.NoError(t, reqErr)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, suite.Logs())
	require.Contains(t, suite.Logs(), "openvpn.client-deny is unauthorized-only")
}

// TestClientDenyUnauthorizedOnlyDeniesUnauthorizedUser checks that a user who
// signs in but fails oauth2.validate.groups is still denied with
// openvpn.client-deny=unauthorized-only.
func TestClientDenyUnauthorizedOnlyDeniesUnauthorizedUser(t *testing.T) {
	t.Parallel()

	conf := clientDenyTestConfig(config.OpenVPNClientDenyUnauthorizedOnly)
	conf.OAuth2.UserInfo = true
	conf.OAuth2.Validate.Groups = []string{"group0"}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	suite := testsuite.New(&conf)
	suite.SetupMockEnvironment(ctx, t, nil)
	suite.ExpectVersionAndReleaseHold(t)

	session, err := state.Encrypt(testsuite.NewCipher(t), state.State{
		Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345",
	})
	require.NoError(t, err)

	var (
		resp   *http.Response
		reqErr error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)

		resp, _, reqErr = suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
	}()

	suite.ExpectMessage(t, `client-deny 0 1 "client rejected"`)
	suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for request to finish. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, reqErr)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, suite.Logs())
}
