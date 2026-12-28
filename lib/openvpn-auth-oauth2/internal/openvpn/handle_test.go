//go:build (darwin || linux || openbsd || freebsd) && cgo

//nolint:testpackage
package openvpn

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	internalopenvpn "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testlogger"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/c"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/client"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/management"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/nettest"
)

func TestHandlePluginUpListenFailure(t *testing.T) {
	t.Parallel()

	handle := newTestPluginHandle(t)
	handle.listenSocketAddr = "unsupported://management"

	require.Equal(t, c.OpenVPNPluginFuncError, handle.handlePluginUp())
}

// OpenVPN calls PLUGIN_UP again after a SIGUSR1 restart without persist-tun.
func TestHandlePluginUpKeepsRunningListener(t *testing.T) {
	t.Parallel()

	handle, managementConn := newConnectedTestPluginHandle(t)

	require.Equal(t, c.OpenVPNPluginFuncSuccess, handle.handlePluginUp())

	managementConn.SendMessagef(t, "hold release")
	managementConn.ExpectMessage(t, "SUCCESS: hold released")
}

//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyPendingFileWriteFailure(t *testing.T) {
	clientIDCounter.Store(0)
	t.Cleanup(func() {
		clientIDCounter.Store(0)
	})

	const clientID = uint64(1)

	handle, managementConn := newConnectedTestPluginHandle(t)
	clientContext := &ClientContext{}
	statusCh := startTestClientAuth(t, handle, managementConn, clientID, validAuthUserPassVerifyEnv(), clientContext)

	managementConn.SendMessagef(t, `client-pending-auth %d 0 "WEB_AUTH::https://example.com/auth" 300`, clientID)
	managementConn.ExpectMessage(t, "ERROR: client-pending-auth command failed")

	require.Equal(t, c.OpenVPNPluginFuncError, <-statusCh)

	pendingRespCh, err := handle.managementClient.RegisterPendingPoller(clientID, 0)
	require.NoError(t, err)
	require.NotNil(t, pendingRespCh)

	handle.managementClient.CancelPendingPoller(clientID, 0)
}

//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyFinalAuthFileWriteFailure(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		command         string
		expectedCommand string
	}{
		{
			name:            "accept",
			command:         "client-auth-nt %d 0",
			expectedCommand: "ERROR: client-auth command failed",
		},
		{
			name:            "deny",
			command:         `client-deny %d 0 "access denied"`,
			expectedCommand: "ERROR: client-deny command failed",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			clientIDCounter.Store(0)
			t.Cleanup(func() {
				clientIDCounter.Store(0)
			})

			const clientID = uint64(1)

			testDir := t.TempDir()
			authPendingFile := filepath.Join(testDir, "auth-pending")
			authControlFile := filepath.Join(testDir, "missing", "auth-control")

			createOpenVPNFile(t, authPendingFile)
			env := append(
				validAuthUserPassVerifyEnv(),
				"auth_pending_file="+authPendingFile,
				"auth_control_file="+authControlFile,
			)

			handle, managementConn := newConnectedTestPluginHandle(t)
			clientContext := &ClientContext{}
			statusCh := startTestClientAuth(t, handle, managementConn, clientID, env, clientContext)

			managementConn.SendMessagef(t, `client-pending-auth %d 0 "WEB_AUTH::https://example.com/auth" 300`, clientID)
			managementConn.ExpectMessage(t, "SUCCESS: client-pending-auth command succeeded")

			require.Equal(t, c.OpenVPNPluginFuncDeferred, <-statusCh)

			managementConn.SendMessagef(t, testCase.command, clientID)
			managementConn.ExpectMessage(t, testCase.expectedCommand)
			require.NoFileExists(t, authControlFile)

			_, _, reauth := clientContext.startAuthentication()
			require.False(t, reauth, "the client never connected, so its next authentication is no renegotiation")
		})
	}
}

//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyCancelsPendingPoller(t *testing.T) {
	clientIDCounter.Store(0)
	t.Cleanup(func() {
		clientIDCounter.Store(0)
	})

	const clientID = uint64(1)

	authPendingFile := filepath.Join(t.TempDir(), "auth-pending")
	createOpenVPNFile(t, authPendingFile)
	env := append(validAuthUserPassVerifyEnv(), "auth_pending_file="+authPendingFile)

	handle, managementConn := newConnectedTestPluginHandle(t)
	logger := testlogger.New()
	handle.logger = logger.Logger()

	clientContext := &ClientContext{}
	statusCh := startTestClientAuth(t, handle, managementConn, clientID, env, clientContext)

	managementConn.SendMessagef(t, `client-pending-auth %d 0 "WEB_AUTH::https://example.com/auth" 300`, clientID)
	managementConn.ExpectMessage(t, "SUCCESS: client-pending-auth command succeeded")

	require.Equal(t, c.OpenVPNPluginFuncDeferred, <-statusCh)

	handle.cancel()

	require.Eventually(t, func() bool {
		return strings.Contains(logger.String(), "poll deferred auth state")
	}, time.Second, 10*time.Millisecond)
	require.Contains(t, logger.String(), "context canceled")

	pendingRespCh, err := handle.managementClient.RegisterPendingPoller(clientID, 0)
	require.NoError(t, err)
	require.NotNil(t, pendingRespCh)

	handle.managementClient.CancelPendingPoller(clientID, 0)
}

func newConnectedTestPluginHandle(t *testing.T) (*PluginHandle, *testsuite.Conn) {
	t.Helper()

	managementInterface, err := nettest.NewLocalListener("tcp")
	require.NoError(t, err)

	managementAddr := managementInterface.Addr()

	require.NoError(t, managementInterface.Close())

	handle := newTestPluginHandle(t)
	handle.listenSocketAddr = fmt.Sprintf("%s://%s", managementAddr.Network(), managementAddr.String())

	require.Equal(t, c.OpenVPNPluginFuncSuccess, handle.handlePluginUp())
	t.Cleanup(handle.managementClient.Close)

	var dialer net.Dialer

	clientConn, err := dialer.DialContext(t.Context(), managementAddr.Network(), managementAddr.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = clientConn.Close()
	})

	managementConn := testsuite.NewConn(clientConn)
	managementConn.ExpectMessage(t, internalopenvpn.WelcomeBanner)

	return handle, managementConn
}

func startTestClientAuth(
	t *testing.T,
	handle *PluginHandle,
	managementConn *testsuite.Conn,
	clientID uint64,
	env []string,
	clientContext *ClientContext,
) <-chan c.OpenVPNPluginFuncStatus {
	t.Helper()

	envp := newTestEnvp(t, env)
	statusCh := make(chan c.OpenVPNPluginFuncStatus, 1)

	go func() {
		statusCh <- handle.handleAuthUserPassVerify(envp, clientContext)
	}()

	require.Equal(t, fmt.Sprintf(">CLIENT:CONNECT,%d,0", clientID), managementConn.ReadLine(t))
	readTestClientEnv(t, managementConn)

	return statusCh
}

func readTestClientEnv(t *testing.T, managementConn *testsuite.Conn) {
	t.Helper()

	for line := managementConn.ReadLine(t); line != ">CLIENT:ENV,END"; line = managementConn.ReadLine(t) {
		require.Contains(t, line, ">CLIENT:ENV,")
	}
}

// The daemon finds the refresh token of a client by its client ID, so the ID
// must not change when the client renegotiates.
//
//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyKeepsClientIDOnRenegotiation(t *testing.T) {
	clientIDCounter.Store(0)
	t.Cleanup(func() {
		clientIDCounter.Store(0)
	})

	testDir := t.TempDir()
	authControlFile := filepath.Join(testDir, "auth-control")
	authPendingFile := filepath.Join(testDir, "auth-pending")

	createOpenVPNFile(t, authControlFile)
	createOpenVPNFile(t, authPendingFile)

	env := append(
		validAuthUserPassVerifyEnv(),
		"auth_control_file="+authControlFile,
		"auth_pending_file="+authPendingFile,
	)

	handle, managementConn := newConnectedTestPluginHandle(t)
	clientContext := &ClientContext{}

	statusCh := startTestClientAuth(t, handle, managementConn, 1, env, clientContext)

	managementConn.SendMessagef(t, "client-auth-nt 1 0")
	managementConn.ExpectMessage(t, "SUCCESS: client-auth command succeeded")
	require.Equal(t, c.OpenVPNPluginFuncSuccess, <-statusCh)

	reauth := func(keyID int) <-chan c.OpenVPNPluginFuncStatus {
		envp := newTestEnvp(t, env)
		reauthCh := make(chan c.OpenVPNPluginFuncStatus, 1)

		go func() {
			reauthCh <- handle.handleAuthUserPassVerify(envp, clientContext)
		}()

		require.Equal(t, fmt.Sprintf(">CLIENT:REAUTH,1,%d", keyID), managementConn.ReadLine(t))
		readTestClientEnv(t, managementConn)

		return reauthCh
	}

	statusCh = reauth(1)

	managementConn.SendMessagef(t, `client-pending-auth 1 1 "WEB_AUTH::https://example.com/auth" 300`)
	managementConn.ExpectMessage(t, "SUCCESS: client-pending-auth command succeeded")
	require.Equal(t, c.OpenVPNPluginFuncDeferred, <-statusCh)

	// The next renegotiation replaces the pending one, whose answer is refused.
	statusCh = reauth(2)

	managementConn.SendMessagef(t, "client-auth-nt 1 1")
	managementConn.ExpectMessage(t, "ERROR: client-auth command failed")
	managementConn.SendMessagef(t, "client-auth-nt 1 2")
	managementConn.ExpectMessage(t, "SUCCESS: client-auth command succeeded")
	require.Equal(t, c.OpenVPNPluginFuncSuccess, <-statusCh)

	content, err := os.ReadFile(authControlFile)
	require.NoError(t, err)
	require.NotEqual(t, "1", string(content), "the replaced authentication must not be accepted")
}

// TestHandleAuthUserPassVerifyWithoutSessionID covers OpenVPN servers without
// auth-gen-token, which provide no session_id.
//
//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyWithoutSessionID(t *testing.T) {
	clientIDCounter.Store(0)
	t.Cleanup(func() {
		clientIDCounter.Store(0)
	})

	env := slices.DeleteFunc(validAuthUserPassVerifyEnv(), func(entry string) bool {
		return strings.HasPrefix(entry, "session_id=")
	})

	handle, managementConn := newConnectedTestPluginHandle(t)
	statusCh := startTestClientAuth(t, handle, managementConn, 1, env, &ClientContext{})

	managementConn.SendMessagef(t, "client-auth-nt 1 0")
	managementConn.ExpectMessage(t, "SUCCESS: client-auth command succeeded")
	require.Equal(t, c.OpenVPNPluginFuncSuccess, <-statusCh)
}

// createOpenVPNFile creates an empty file at path, as OpenVPN does for
// auth_control_file, auth_pending_file and auth_failed_reason_file before it
// calls the plugin.
func createOpenVPNFile(t *testing.T, path string) {
	t.Helper()

	require.NoError(t, os.WriteFile(path, nil, 0o600))
}

// Without an answer within InitialResponseTimeout, the plugin must hand
// OpenVPN's thread back and decide later through the auth_control_file.
//
//nolint:paralleltest // handleAuthUserPassVerify increments the package-level clientIDCounter.
func TestHandleAuthUserPassVerifyDefersSlowAnswer(t *testing.T) {
	// Start at another ID than the other tests, also to check that the
	// deferred client keeps its own ID.
	clientIDCounter.Store(41)
	t.Cleanup(func() {
		clientIDCounter.Store(0)
	})

	const clientID = uint64(42)

	testDir := t.TempDir()
	authControlFile := filepath.Join(testDir, "auth-control")
	authPendingFile := filepath.Join(testDir, "auth-pending")

	createOpenVPNFile(t, authControlFile)
	createOpenVPNFile(t, authPendingFile)

	env := append(
		validAuthUserPassVerifyEnv(),
		"auth_control_file="+authControlFile,
		"auth_pending_file="+authPendingFile,
	)

	handle, managementConn := newConnectedTestPluginHandle(t)
	clientContext := &ClientContext{}

	started := time.Now()
	statusCh := startTestClientAuth(t, handle, managementConn, clientID, env, clientContext)

	require.Equal(t, c.OpenVPNPluginFuncDeferred, <-statusCh)
	require.Less(t, time.Since(started), management.InitialResponseTimeout+time.Second)

	// Nothing written yet: OpenVPN keeps waiting for the auth_control_file.
	data, err := os.ReadFile(authControlFile)
	require.NoError(t, err)
	require.Empty(t, data)

	managementConn.SendMessagef(t, "client-auth-nt %d 0", clientID)
	managementConn.ExpectMessage(t, "SUCCESS: client-auth command succeeded")

	data, err = os.ReadFile(authControlFile)
	require.NoError(t, err)
	require.Equal(t, "1", string(data))

	clientContext.mu.Lock()
	defer clientContext.mu.Unlock()

	require.Equal(t, clientID, clientContext.clientID)
}

func TestAwaitDeferredDecisionLate(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name           string
		command        string
		expectedReply  string
		expectedAuth   string
		expectedReason string
		cancel         bool
	}{
		{
			name:          "accept",
			command:       "client-auth-nt %d 0",
			expectedReply: "SUCCESS: client-auth command succeeded",
			expectedAuth:  "1",
		},
		{
			name:           "deny",
			command:        `client-deny %d 0 "access denied"`,
			expectedReply:  "SUCCESS: client-deny command succeeded",
			expectedAuth:   "0",
			expectedReason: "access denied",
		},
		{
			// OpenVPN reads the auth_pending_file only right after the
			// plugin call, so a late sign-in link can't reach the client.
			name:           "pending",
			command:        `client-pending-auth %d 0 "WEB_AUTH::https://example.com/auth" 300`,
			expectedReply:  "ERROR: client-pending-auth command failed",
			expectedAuth:   "0",
			expectedReason: "authentication took too long, please reconnect",
		},
		{
			name:           "timeout",
			expectedAuth:   "0",
			expectedReason: "authentication timed out",
		},
		{
			// The plugin is closing: OpenVPN no longer waits, write nothing.
			name:   "plugin closing",
			cancel: true,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			const clientID = uint64(7)

			testDir := t.TempDir()
			authControlFile := filepath.Join(testDir, "auth-control")
			authFailedReasonFile := filepath.Join(testDir, "auth-failed-reason")

			createOpenVPNFile(t, authControlFile)
			createOpenVPNFile(t, authFailedReasonFile)

			openVPNClient, err := client.NewClient(clientID, map[string]string{
				"auth_control_file":       authControlFile,
				"auth_failed_reason_file": authFailedReasonFile,
			})
			require.NoError(t, err)

			handle, managementConn := newConnectedTestPluginHandle(t)

			respCh, err := handle.managementClient.RegisterPendingPoller(clientID, 0)
			require.NoError(t, err)

			timeout := 5 * time.Second
			if testCase.command == "" && !testCase.cancel {
				timeout = 50 * time.Millisecond
			}

			done := make(chan struct{})

			go func() {
				defer close(done)

				handle.awaitDeferredDecision(handle.logger, openVPNClient, &ClientContext{}, timeout, respCh, true)
			}()

			if testCase.command != "" {
				managementConn.SendMessagef(t, testCase.command, clientID)
				managementConn.ExpectMessage(t, testCase.expectedReply)
			}

			if testCase.cancel {
				handle.cancel()
			}

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("awaitDeferredDecision did not return")
			}

			data, err := os.ReadFile(authControlFile)
			require.NoError(t, err)
			require.Equal(t, testCase.expectedAuth, string(data))

			data, err = os.ReadFile(authFailedReasonFile)
			require.NoError(t, err)
			require.Equal(t, testCase.expectedReason, string(data))
		})
	}
}
