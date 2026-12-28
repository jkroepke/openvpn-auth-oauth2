package openvpn_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	configtypes "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	oauth2types "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientAuthenticationEventsProcessConcurrently(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = true

	suite := testsuite.New(&conf)
	suite.SetupManagementEnvironment(ctx, t, nil)

	oauth2Client := newBlockingRefreshOAuth2Client()
	suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
	t.Cleanup(func() {
		suite.Close(t)
	})
	t.Cleanup(oauth2Client.release)

	suite.ExpectVersionAndReleaseHold(t)
	suite.SendMessagef(
		t,
		">CLIENT:CONNECT,1,1\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n"+
			">CLIENT:ENV,common_name=first\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
	)

	select {
	case <-oauth2Client.blockedFirst:
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for first refresh to block. Logs:\n\n%s", suite.Logs())
	}

	suite.SendMessagef(
		t,
		">CLIENT:CONNECT,2,1\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n"+
			">CLIENT:ENV,common_name=second\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
	)

	auth, err := readOpenVPNManagementLine(t, suite, time.Second)
	require.NoError(t, err, suite.Logs())
	require.Contains(t, auth, `client-pending-auth 2 1 "WEB_AUTH::`, suite.Logs())
	suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")

	oauth2Client.release()

	auth, err = readOpenVPNManagementLine(t, suite, time.Second)
	require.NoError(t, err, suite.Logs())
	require.Contains(t, auth, `client-pending-auth 1 1 "WEB_AUTH::`, suite.Logs())
	suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")
}

func TestClientAuthenticationEventsKeepSameClientOrder(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = true

	suite := testsuite.New(&conf)
	suite.SetupManagementEnvironment(ctx, t, nil)

	oauth2Client := newBlockingRefreshOAuth2Client()
	suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
	t.Cleanup(func() {
		suite.Close(t)
	})
	t.Cleanup(oauth2Client.release)

	suite.ExpectVersionAndReleaseHold(t)
	suite.SendMessagef(
		t,
		">CLIENT:CONNECT,1,1\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n"+
			">CLIENT:ENV,common_name=first\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
	)

	select {
	case <-oauth2Client.blockedFirst:
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for first refresh to block. Logs:\n\n%s", suite.Logs())
	}

	suite.SendMessagef(
		t,
		">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n"+
			">CLIENT:ENV,common_name=second\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
	)

	_, err := readOpenVPNManagementLine(t, suite, 100*time.Millisecond)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded, suite.Logs())

	oauth2Client.release()

	// The second CONNECT for client 1 replaced the first authentication, so
	// the first event gets no sign-in link.
	auth, err := readOpenVPNManagementLine(t, suite, time.Second)
	require.NoError(t, err, suite.Logs())
	require.Contains(t, auth, `client-pending-auth 1 2 "WEB_AUTH::`, suite.Logs())
	suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")
	require.Contains(t, suite.Logs(), "skipping stale event")
}

func TestSilentAuthenticationEnforcesUniqueUser(t *testing.T) {
	t.Parallel()

	for _, reason := range []string{"CONNECT", "REAUTH"} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = true
			conf.OAuth2.Refresh.ValidateUser = true
			conf.OpenVPN.EnforceUniqueUser = true
			conf.OpenVPN.OverrideUsername = true

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			suite.GetOpenVPNClient().SetOAuth2Client(&storedProfileOAuth2Client{storedProfiles: []string{"selected"}, availableProfiles: []string{"first", "selected"}})
			suite.ExpectVersionAndReleaseHold(t)

			suite.SendMessagef(
				t,
				">CLIENT:%s,10,3\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n"+
					">CLIENT:ENV,session_id=session_id\r\n>CLIENT:ENV,session_state=Authenticated\r\n"+
					">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
				reason,
			)

			suite.ExpectMessage(t, "status 3")
			suite.SendMessagef(
				t,
				"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\t"+
					"Bytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\r\n"+
					"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.2\t\t1\t2\tnow\t1\talice\t7\t0\tAES-256-GCM\r\n"+
					"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.3\t\t1\t2\tnow\t1\talice\t10\t0\tAES-256-GCM\r\nEND",
			)
			suite.ExpectMessage(t, "client-kill 7 HALT")
			suite.SendMessagef(t, "SUCCESS: client-kill command succeeded")
			suite.ExpectMessage(t, "client-auth 10 3\r\noverride-username \"alice\"\r\nEND")
			suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				if err != nil {
					require.ErrorIs(t, err, io.ErrUnexpectedEOF, suite.Logs())
				}
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestSilentReAuthenticationUsesStoredSelectedProfile(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = true
	conf.OpenVPN.AuthTokenUser = false
	conf.OpenVPN.ClientConfig.Enabled = true
	conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
	conf.OpenVPN.ClientConfig.Path = configtypes.FS{
		FS: fstest.MapFS{
			"first.conf": {
				Data: []byte("push \"route 10.1.0.0 255.255.0.0\"\n"),
			},
			"selected.conf": {
				Data: []byte("push \"route 10.2.0.0 255.255.0.0\"\n"),
			},
		},
	}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	oauth2Client := &storedProfileOAuth2Client{storedProfiles: []string{"selected"}, availableProfiles: []string{"first", "selected"}}
	suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
	suite.ExpectVersionAndReleaseHold(t)

	suite.SendMessagef(
		t,
		">CLIENT:REAUTH,1,3\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n"+
			">CLIENT:ENV,session_id=session_id\r\n>CLIENT:ENV,session_state=AuthenticatedEmptyUser\r\n"+
			">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
	)

	suite.ExpectMessage(t, "client-auth 1 3\r\n"+
		"push \"route 10.2.0.0 255.255.0.0\"\r\n"+
		"END")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
	require.EqualValues(t, 1, oauth2Client.resolveCalls.Load())
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		registered := oauth2Client.registeredClients()
		if !assert.Len(collect, registered, 1) {
			return
		}

		assert.Equal(collect, storedProfileIdentity(), registered[0].identity)
		assert.Equal(collect, "alice", registered[0].username)
		assert.Equal(collect, uint64(1), registered[0].client.CID)
		assert.Equal(collect, "session_id", registered[0].client.SessionID)
	}, time.Second, 10*time.Millisecond)

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil {
			require.ErrorIs(t, err, io.ErrUnexpectedEOF, suite.Logs())
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestSilentReAuthenticationAsksForProfile(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		stored    []string
		available []string
		err       error
	}{
		{name: "none is stored", available: []string{"first", "selected"}},
		{name: "stored one is no longer available", stored: []string{"selected"}, available: []string{"first"}},
		{name: "no profile is available", stored: []string{"selected"}},
		{name: "stored one can't be checked", stored: []string{"selected"}, err: errors.New("no such key: profiles")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = true
			conf.OAuth2.Refresh.ValidateUser = true
			conf.OpenVPN.AuthTokenUser = false
			conf.OpenVPN.ClientConfig.Enabled = true
			conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
			conf.OpenVPN.ClientConfig.Path = configtypes.FS{
				FS: fstest.MapFS{
					"first.conf": {
						Data: []byte("push \"route 10.1.0.0 255.255.0.0\"\n"),
					},
					"selected.conf": {
						Data: []byte("push \"route 10.2.0.0 255.255.0.0\"\n"),
					},
				},
			}

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			oauth2Client := &storedProfileOAuth2Client{storedProfiles: tc.stored, availableProfiles: tc.available, resolveErr: tc.err}
			suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
			suite.ExpectVersionAndReleaseHold(t)

			suite.SendMessagef(
				t,
				">CLIENT:REAUTH,1,3\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n"+
					">CLIENT:ENV,session_id=session_id\r\n>CLIENT:ENV,session_state=AuthenticatedEmptyUser\r\n"+
					">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
			)

			line, err := readOpenVPNManagementLine(t, suite, time.Second)
			require.NoError(t, err)
			require.Contains(t, line, `client-pending-auth 1 3 "WEB_AUTH::`)
			suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")
			require.EqualValues(t, 1, oauth2Client.resolveCalls.Load())
			require.Empty(t, oauth2Client.registeredClients())

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				if err != nil {
					require.ErrorIs(t, err, io.ErrUnexpectedEOF, suite.Logs())
				}
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestSignInStateContainsClientIPForExpressions(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		configure func(conf *config.Config)
		expected  string
	}{
		{name: "defaults", configure: func(*config.Config) {}},
		{
			name:      "oauth2.validate.expression",
			configure: func(conf *config.Config) { conf.OAuth2.Validate.Expression = "openvpn.ip != ''" },
			expected:  "127.0.0.1",
		},
		{
			name:      "oauth2.openvpn-username",
			configure: func(conf *config.Config) { conf.OAuth2.OpenVPNUsername = "openvpn.ip" },
			expected:  "127.0.0.1",
		},
		{
			name:      "openvpn.client-config.expression",
			configure: func(conf *config.Config) { conf.OpenVPN.ClientConfig.Expression = "[openvpn.ip]" },
			expected:  "127.0.0.1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.Log.VPNClientIP = false
			tc.configure(&conf)

			suite := testsuite.New(&conf)
			suite.SetupManagementEnvironment(ctx, t, nil)

			oauth2Client := newBlockingRefreshOAuth2Client()
			suite.GetOpenVPNClient().SetOAuth2Client(oauth2Client)
			suite.ExpectVersionAndReleaseHold(t)

			suite.SendMessagef(
				t,
				">CLIENT:CONNECT,2,3\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n"+
					">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END",
			)

			line, err := readOpenVPNManagementLine(t, suite, time.Second)
			require.NoError(t, err)
			require.Contains(t, line, "client-pending-auth 2 3")
			suite.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")

			require.Equal(t, tc.expected, oauth2Client.encrypted.Load().IPAddr)
		})
	}
}

func readOpenVPNManagementLine(t *testing.T, suite *testsuite.Suite, timeout time.Duration) (string, error) {
	t.Helper()

	require.NoError(t, suite.GetManagementInterfaceConn().SetReadDeadline(time.Now().Add(timeout)))

	line, err := suite.GetManagementInterfaceConnReader().ReadString('\n')

	return strings.TrimSpace(line), err
}

type blockingRefreshOAuth2Client struct {
	blockedFirst chan struct{}
	releaseFirst chan struct{}
	encrypted    atomic.Pointer[state.State]
	releaseOnce  sync.Once
	firstBlocked atomic.Bool
}

func newBlockingRefreshOAuth2Client() *blockingRefreshOAuth2Client {
	return &blockingRefreshOAuth2Client{
		blockedFirst: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
}

func (c *blockingRefreshOAuth2Client) RefreshClientAuth(
	ctx context.Context,
	_ *slog.Logger,
	client connection.Client,
) (oauth2types.RefreshResult, bool, error) {
	if client.CID == 1 && c.firstBlocked.CompareAndSwap(false, true) {
		close(c.blockedFirst)

		select {
		case <-ctx.Done():
			return oauth2types.RefreshResult{}, false, ctx.Err()
		case <-c.releaseFirst:
		}
	}

	return oauth2types.RefreshResult{}, false, nil
}

func (c *blockingRefreshOAuth2Client) RegisterClient(
	context.Context, *slog.Logger, state.ClientIdentifier, string, sessionregistry.Identity,
) {
}

func (c *blockingRefreshOAuth2Client) ResolveClientConfigNames(
	_ oauth2types.AuthMode,
	_ state.State,
	_ *idtoken.IDToken,
	_ oauth2types.UserInfo,
) ([]string, error) {
	return nil, nil
}

func (c *blockingRefreshOAuth2Client) ClientDisconnect(context.Context, *slog.Logger, connection.Client) {
}

func (c *blockingRefreshOAuth2Client) EncryptState(session state.State) (state.EncryptedState, error) {
	c.encrypted.Store(&session)

	return "c3RhdGU", nil // any valid raw URL-base64 text
}

func (c *blockingRefreshOAuth2Client) release() {
	c.releaseOnce.Do(func() {
		close(c.releaseFirst)
	})
}

type registeredClient struct {
	identity sessionregistry.Identity
	username string
	client   state.ClientIdentifier
}

type storedProfileOAuth2Client struct {
	resolveErr        error
	registered        []registeredClient
	storedProfiles    []string
	availableProfiles []string
	mu                sync.Mutex
	resolveCalls      atomic.Int32
}

func storedProfileIdentity() sessionregistry.Identity {
	return sessionregistry.Identity{Issuer: "https://idp.example.com", Subject: "alice-sub", SessionID: "sid-1"}
}

func (c *storedProfileOAuth2Client) RefreshClientAuth(
	context.Context,
	*slog.Logger,
	connection.Client,
) (oauth2types.RefreshResult, bool, error) {
	return oauth2types.RefreshResult{
		Tokens:            &idtoken.IDToken{IDTokenClaims: &idtoken.Claims{Claims: map[string]any{}}},
		Identity:          storedProfileIdentity(),
		User:              oauth2types.UserInfo{Username: "alice"},
		ClientConfigNames: c.storedProfiles,
	}, true, nil
}

func (c *storedProfileOAuth2Client) RegisterClient(
	_ context.Context, _ *slog.Logger, client state.ClientIdentifier, username string, identity sessionregistry.Identity,
) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.registered = append(c.registered, registeredClient{identity: identity, username: username, client: client})
}

func (c *storedProfileOAuth2Client) ResolveClientConfigNames(
	_ oauth2types.AuthMode,
	_ state.State,
	_ *idtoken.IDToken,
	_ oauth2types.UserInfo,
) ([]string, error) {
	c.resolveCalls.Add(1)

	return c.availableProfiles, c.resolveErr
}

func (c *storedProfileOAuth2Client) ClientDisconnect(context.Context, *slog.Logger, connection.Client) {
}

func (c *storedProfileOAuth2Client) EncryptState(state.State) (state.EncryptedState, error) {
	return "c3RhdGU", nil // any valid raw URL-base64 text
}

func (c *storedProfileOAuth2Client) registeredClients() []registeredClient {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.registered)
}
