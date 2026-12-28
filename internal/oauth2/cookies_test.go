package oauth2_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

// TestParallelLogins runs two logins in one browser at the same time.
func TestParallelLogins(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.PKCE = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
	suite.ExpectVersionAndReleaseHold(t)

	t.Cleanup(func() {
		require.NoError(t, suite.GetManagementInterfaceConn().Close())
		require.NoError(t, <-errOpenVPNClientCh)
	})

	httpClient := suite.GetHTTPClient()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	providerURLs := make([]string, 0, 2)

	for cid := range uint64(2) {
		link := suite.IssueSignInLink(t, state.State{Client: state.ClientIdentifier{CID: cid, KID: 1, CommonName: "name"}})

		resp, _, err := suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+link, nil, http.NoBody) //nolint:bodyclose
		require.NoError(t, err)
		require.Equal(t, http.StatusFound, resp.StatusCode, suite.Logs())

		providerURLs = append(providerURLs, resp.Header.Get("Location"))
	}

	httpClient.CheckRedirect = nil

	for cid, providerURL := range providerURLs {
		statusCh := make(chan int, 1)

		go func() {
			resp, _, err := suite.DoHTTPRequest(t, http.MethodGet, providerURL, nil, http.NoBody) //nolint:bodyclose
			if err != nil {
				statusCh <- 0

				return
			}

			statusCh <- resp.StatusCode
		}()

		select {
		case status := <-statusCh:
			t.Fatalf("login %d ended with status %d before the client was accepted. Logs:\n\n%s", cid, status, suite.Logs())
		case line := <-readLine(t, suite):
			require.True(t, strings.HasPrefix(line, "client-auth "), line)
		}

		suite.ExpectMessage(t, `push "auth-token-user bmFtZQ=="`)
		suite.ExpectMessage(t, "END")
		suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

		select {
		case status := <-statusCh:
			require.Equal(t, http.StatusOK, status, suite.Logs())
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for the callback. Logs:\n\n%s", suite.Logs())
		}
	}
}

func readLine(t *testing.T, suite *testsuite.Suite) <-chan string {
	t.Helper()

	lineCh := make(chan string, 1)

	go func() { lineCh <- suite.ReadLine(t) }()

	return lineCh
}
