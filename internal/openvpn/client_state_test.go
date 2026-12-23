package openvpn_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	oauth2types "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

// TestInteractiveAuthStateKeepsUsernameIsDefined checks that the state of an
// interactive login records whether the client sent a username. Without it,
// AcceptClient pushes auth-token-user to clients that already have a username.
func TestInteractiveAuthStateKeepsUsernameIsDefined(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name                      string
		env                       string
		expectedUsernameIsDefined int
	}{
		{
			name:                      "with username",
			env:                       ">CLIENT:ENV,username=alice\r\n",
			expectedUsernameIsDefined: 1,
		},
		{
			name:                      "without username",
			env:                       "",
			expectedUsernameIsDefined: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = false

			suite := testsuite.New(&conf)
			suite.SetupManagementEnvironment(ctx, t, nil)

			oauth2Client := &recordingStateOAuth2Client{}
			suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
			t.Cleanup(func() {
				suite.Close(t)
			})

			suite.ExpectVersionAndReleaseHold(t)
			suite.SendMessagef(
				t,
				">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n"+
					">CLIENT:ENV,common_name=test\r\n"+tc.env+
					">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
			)

			auth, err := readOpenVPNManagementLine(t, suite, time.Second)
			require.NoError(t, err, suite.Logs())
			require.Contains(t, auth, `client-pending-auth 1 2 "WEB_AUTH::`, suite.Logs())
			suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")

			states := oauth2Client.encryptedStates()
			require.Len(t, states, 1)
			require.Equal(t, tc.expectedUsernameIsDefined, states[0].Client.UsernameIsDefined)
		})
	}
}

type recordingStateOAuth2Client struct {
	states []state.State
	mu     sync.Mutex
}

func (c *recordingStateOAuth2Client) RefreshClientAuth(
	context.Context, *slog.Logger, connection.Client,
) (oauth2types.RefreshResult, bool, error) {
	return oauth2types.RefreshResult{}, false, nil
}

func (c *recordingStateOAuth2Client) RegisterClient(
	context.Context, *slog.Logger, state.ClientIdentifier, string, sessionregistry.Identity,
) {
}

func (c *recordingStateOAuth2Client) ResolveClientConfigNames(
	oauth2types.AuthMode, state.State, *idtoken.IDToken, oauth2types.UserInfo,
) ([]string, error) {
	return nil, nil
}

func (c *recordingStateOAuth2Client) ClientDisconnect(context.Context, *slog.Logger, connection.Client) {
}

func (c *recordingStateOAuth2Client) EncryptState(oidcState state.State) (state.EncryptedState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.states = append(c.states, oidcState)

	return "c3RhdGU", nil // any valid raw URL-base64 text
}

func (c *recordingStateOAuth2Client) encryptedStates() []state.State {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]state.State(nil), c.states...)
}
