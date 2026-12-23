package openvpn_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/deny"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/metrics"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

func TestAcceptClientClosesClientConfigFile(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	file := &closeTrackingFile{Reader: bytes.NewReader([]byte("push route\n"))}
	conf := config.Config{
		HTTP: config.HTTP{
			BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:  testsuite.Secret,
		},
		OpenVPN: config.OpenVPN{
			Bypass:         config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
			CommandTimeout: time.Millisecond * 300,
			ClientConfig: config.OpenVPNConfig{
				Enabled: true,
				Path:    types.FS{FS: singleFileFS{file: file}},
			},
		},
	}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, "user", "client")
	}()

	require.Equal(t, "client-auth 1 2", suite.ReadLine(t))
	require.True(t, file.closed.Load())
	require.Equal(t, "push route", suite.ReadLine(t))
	require.Equal(t, "END", suite.ReadLine(t))

	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	select {
	case err := <-acceptDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestAcceptClientPropagatesCommandRejection(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.ValidateUser = false

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- openVPNClient.AcceptClient(
			ctx,
			suite.GetLogger(),
			state.ClientIdentifier{CID: 10, KID: 2},
			"alice",
		)
	}()

	suite.ExpectMessage(t, "client-auth-nt 10 2")
	suite.SendMessagef(t, "ERROR: client-auth command failed")

	select {
	case err := <-acceptDone:
		require.ErrorIs(t, err, openvpn.ErrErrorResponse)
		require.ErrorContains(t, err, "ERROR: client-auth command failed")
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestAcceptClientReportsClientConfigReasonWithoutDenying(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OpenVPN.ClientConfig.Enabled = true
	conf.OpenVPN.ClientConfig.IgnoreNotFound = false
	conf.OpenVPN.ClientConfig.Path = types.FS{FS: fstest.MapFS{}}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	err := openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, "alice", "missing")
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.Equal(t, deny.ClientConfigUnavailable, deny.ReasonOf(err, deny.AcceptFailed))

	// AcceptClient must not deny on its own; the caller's deny is the next command.
	go openVPNClient.DenyClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, deny.ReasonOf(err, deny.AcceptFailed))

	suite.ExpectMessage(t, `client-deny 1 2 "client configuration not found"`)
	suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

// OpenVPN drops control characters and splits lines longer than 768 bytes, so
// it would read a different client config line than the one in the file.
func TestAcceptClientRejectsClientConfigLineOpenVPNWouldChange(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		content string
		err     error
	}{
		"control character": {content: "push \"echo a\"\nE\x01ND\nclient-kill 999\n", err: openvpn.ErrManagementLineControlByte},
		"tab":               {content: "iroute\t10.0.0.0 255.0.0.0\n", err: openvpn.ErrManagementLineControlByte},
		"long line":         {content: "push \"echo " + strings.Repeat("a", 760) + "\"\n", err: openvpn.ErrManagementLineTooLong},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OpenVPN.ClientConfig.Enabled = true
			conf.OpenVPN.ClientConfig.Path = types.FS{FS: fstest.MapFS{
				"alice.conf": &fstest.MapFile{Data: []byte(tc.content)},
			}}

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			openVPNClient := suite.GetOpenVPNClient()

			suite.ExpectVersionAndReleaseHold(t)

			err := openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, "alice", "alice")
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, deny.ClientConfigUnavailable, deny.ReasonOf(err, deny.AcceptFailed))

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					require.NoError(t, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

// A CCD line that is exactly END would end the client-auth block, and the
// lines after it would run as management commands.
func TestAcceptClientRejectsClientConfigWithEndLine(t *testing.T) {
	t.Parallel()

	for _, content := range []string{
		"push \"route 10.0.0.0 255.0.0.0\"\nEND\nclient-kill 1\n",
		"push \"route 10.0.0.0 255.0.0.0\"\r\n  END  \r\n",
		"END",
	} {
		t.Run(content, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OpenVPN.ClientConfig.Enabled = true
			conf.OpenVPN.ClientConfig.Path = types.FS{FS: fstest.MapFS{
				"alice.conf": &fstest.MapFile{Data: []byte(content)},
			}}

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			openVPNClient := suite.GetOpenVPNClient()

			suite.ExpectVersionAndReleaseHold(t)

			err := openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, "alice", "alice")
			require.ErrorIs(t, err, openvpn.ErrClientConfigEndLine)
			require.Equal(t, deny.ClientConfigUnavailable, deny.ReasonOf(err, deny.AcceptFailed))

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					require.NoError(t, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestAcceptClientEnforcesUniqueUser(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.ValidateUser = false
	conf.OpenVPN.EnforceUniqueUser = true
	conf.OpenVPN.OverrideUsername = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- openVPNClient.AcceptClient(
			ctx,
			suite.GetLogger(),
			state.ClientIdentifier{CID: 10, KID: 2},
			"alice",
		)
	}()

	suite.ExpectMessage(t, "status 3")
	suite.SendMessagef(
		t,
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\t"+
			"Bytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\r\n"+
			"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.2\t\t1\t2\tnow\t1\talice\t7\t0\tAES-256-GCM\r\n"+
			"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.3\t\t1\t2\tnow\t1\tbob\t8\t0\tAES-256-GCM\r\n"+
			"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.4\t\t1\t2\tnow\t1\talice\t10\t0\tAES-256-GCM\r\n"+
			"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.5\t\t1\t2\tnow\t1\talice\t12\t0\tAES-256-GCM\r\nEND",
	)

	suite.ExpectMessage(t, "client-kill 7 HALT")
	suite.SendMessagef(t, "SUCCESS: client-kill command succeeded")
	suite.ExpectMessage(t, "client-kill 12 HALT")
	suite.SendMessagef(t, "ERROR: client-kill command failed")
	suite.ExpectMessage(t, "client-auth 10 2\r\noverride-username \"alice\"\r\nEND")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	select {
	case err := <-acceptDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestAcceptClientFailsClosedWhenStatusFails(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OpenVPN.EnforceUniqueUser = true
	conf.OpenVPN.OverrideUsername = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- openVPNClient.AcceptClient(
			ctx,
			suite.GetLogger(),
			state.ClientIdentifier{CID: 10, KID: 2},
			"alice",
		)
	}()

	suite.ExpectMessage(t, "status 3")
	suite.SendMessagef(t, "ERROR: status command failed")

	select {
	case err := <-acceptDone:
		require.ErrorContains(t, err, "query OpenVPN status")
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	_, err := readOpenVPNManagementLine(t, suite, 100*time.Millisecond)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestAcceptClientSerializesSessionReplacement(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OpenVPN.EnforceUniqueUser = true
	conf.OpenVPN.OverrideUsername = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 1}, "alice")
	}()

	suite.ExpectMessage(t, "status 3")

	secondDone := make(chan error, 1)
	go func() {
		secondDone <- openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 2, KID: 1}, "alice")
	}()

	_, err := readOpenVPNManagementLine(t, suite, 100*time.Millisecond)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	statusHeader := "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\t" +
		"Bytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher"
	suite.SendMessagef(t, statusHeader+"\r\nEND")
	suite.ExpectMessage(t, "client-auth 1 1\r\noverride-username \"alice\"\r\nEND")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	select {
	case err := <-firstDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for first AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	suite.ExpectMessage(t, "status 3")
	suite.SendMessagef(
		t,
		statusHeader+"\r\n"+
			"CLIENT_LIST\tclient\t127.0.0.1:1194\t10.8.0.2\t\t1\t2\tnow\t1\talice\t1\t0\tAES-256-GCM\r\nEND",
	)
	suite.ExpectMessage(t, "client-kill 1 HALT")
	suite.SendMessagef(t, "SUCCESS: client-kill command succeeded")
	suite.ExpectMessage(t, "client-auth 2 1\r\noverride-username \"alice\"\r\nEND")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	select {
	case err := <-secondDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for second AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

type singleFileFS struct {
	file fs.File
}

func (f singleFileFS) Open(string) (fs.File, error) {
	return f.file, nil
}

type closeTrackingFile struct {
	io.Reader

	closed atomic.Bool
}

func (f *closeTrackingFile) Stat() (fs.FileInfo, error) {
	return fileInfo{}, nil
}

func (f *closeTrackingFile) Close() error {
	f.closed.Store(true)

	return nil
}

type fileInfo struct{}

func (fileInfo) Name() string {
	return "client.conf"
}

func (fileInfo) Size() int64 {
	return 0
}

func (fileInfo) Mode() fs.FileMode {
	return 0
}

func (fileInfo) ModTime() time.Time {
	return time.Time{}
}

func (fileInfo) IsDir() bool {
	return false
}

func (fileInfo) Sys() any {
	return nil
}

func TestAcceptAndDenyClientRecordMetrics(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OAuth2.Refresh.ValidateUser = false

	appMetrics := metrics.New("dev", "none")
	suite := testsuite.New(&conf, testsuite.WithMetrics(appMetrics))
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- openVPNClient.AcceptClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 1, KID: 2}, "alice")
	}()

	suite.ExpectMessage(t, "client-auth-nt 1 2")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	select {
	case err := <-acceptDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
	}

	denyDone := make(chan struct{})

	go func() {
		openVPNClient.DenyClient(ctx, suite.GetLogger(), state.ClientIdentifier{CID: 3, KID: 4}, deny.ClientRejected)
		close(denyDone)
	}()

	suite.ExpectMessage(t, `client-deny 3 4 "client rejected"`)
	suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")

	select {
	case <-denyDone:
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for DenyClient. Logs:\n\n%s", suite.Logs())
	}

	var buf bytes.Buffer

	require.NoError(t, appMetrics.Write(&buf))
	require.Contains(t, buf.String(), "openvpn_auth_oauth2_openvpn_client_accepted_total 1\n")
	require.Contains(t, buf.String(), `openvpn_auth_oauth2_openvpn_client_denied_total{reason="client_rejected"} 1`+"\n")
	require.Contains(t, buf.String(), `openvpn_auth_oauth2_openvpn_command_duration_seconds_count{command="client-auth-nt"} 1`+"\n")
	require.Contains(t, buf.String(), `openvpn_auth_oauth2_openvpn_command_duration_seconds_count{command="client-deny"} 1`+"\n")

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestAcceptClientOverrideUsernameWithoutValidateUser(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		username string
		expected string
	}{
		{name: "username", username: "alice", expected: "client-auth 10 2\r\noverride-username \"alice\"\r\nEND"},
		{name: "empty username", username: "", expected: "client-auth-nt 10 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.OAuth2.Refresh.ValidateUser = false
			conf.OpenVPN.EnforceUniqueUser = false
			conf.OpenVPN.OverrideUsername = true

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			openVPNClient := suite.GetOpenVPNClient()

			suite.ExpectVersionAndReleaseHold(t)

			acceptDone := make(chan error, 1)
			go func() {
				acceptDone <- openVPNClient.AcceptClient(
					ctx,
					suite.GetLogger(),
					state.ClientIdentifier{CID: 10, KID: 2},
					tc.username,
				)
			}()

			suite.ExpectMessage(t, tc.expected)
			suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

			select {
			case err := <-acceptDone:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for AcceptClient. Logs:\n\n%s", suite.Logs())
			}

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					require.NoError(t, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

// A sign-in link issued before an OpenVPN restart must not decide the client
// that got the same client ID after the restart.
func TestAcceptPendingClientAfterRestart(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	alice := state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "alice"}}
	oldBinding, err := state.BindingOf(suite.IssueSignInLink(t, alice))
	require.NoError(t, err)

	// OpenVPN restarts: it disconnects alice, and mallory gets client ID 0.
	suite.SendMessagef(t, ">CLIENT:DISCONNECT,0\r\n>CLIENT:ENV,common_name=alice\r\n>CLIENT:ENV,END")

	// The reader handles the DISCONNECT asynchronously.
	require.Eventually(t, func() bool {
		return !openVPNClient.PendingClientMatches(alice.Client, oldBinding)
	}, 5*time.Second, 10*time.Millisecond)

	err = openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), alice.Client, oldBinding, "alice")
	require.ErrorIs(t, err, openvpn.ErrPendingAuthNotFound)
	require.Equal(t, deny.SignInLinkStale, deny.ReasonOf(err, deny.AcceptFailed))

	mallory := state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "mallory"}}
	newBinding, err := state.BindingOf(suite.IssueSignInLink(t, mallory))
	require.NoError(t, err)

	require.False(t, openVPNClient.PendingClientMatches(alice.Client, oldBinding))
	require.ErrorIs(t, openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), alice.Client, oldBinding, "alice"), openvpn.ErrPendingAuthNotFound)
	require.ErrorIs(t, openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), alice.Client, state.Binding{}, "alice"), openvpn.ErrPendingAuthNotFound)
	openVPNClient.DenyPendingClient(ctx, suite.GetLogger(), mallory.Client, oldBinding, deny.ClientRejected)

	// mallory's own link works once. The first line OpenVPN gets is this
	// client-auth, so nothing was sent for the old link.
	errCh := make(chan error, 1)

	go func() {
		errCh <- openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), mallory.Client, newBinding, "mallory")
	}()

	require.Equal(t, "client-auth 0 1", suite.ReadLine(t))

	for line := ""; line != "END"; {
		line = suite.ReadLine(t)
	}

	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
	require.NoError(t, <-errCh)

	require.ErrorIs(t, openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), mallory.Client, newBinding, "mallory"), openvpn.ErrPendingAuthNotFound)
	openVPNClient.DenyPendingClient(ctx, suite.GetLogger(), mallory.Client, newBinding, deny.ClientRejected)
	require.Contains(t, suite.Logs(), "the sign-in link is no longer valid for it")

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			require.NoError(t, err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

// Two callbacks with the same link race: exactly one client-auth is written.
func TestAcceptPendingClientConcurrentSameLink(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret

	suite := testsuite.New(&conf)
	_ = suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	alice := state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "alice"}}
	binding, err := state.BindingOf(suite.IssueSignInLink(t, alice))
	require.NoError(t, err)

	const callbacks = 8

	errCh := make(chan error, callbacks)

	for range callbacks {
		go func() {
			errCh <- openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), alice.Client, binding, "alice")
		}()
	}

	require.Equal(t, "client-auth 0 1", suite.ReadLine(t))

	for line := ""; line != "END"; {
		line = suite.ReadLine(t)
	}

	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	var accepted int

	for range callbacks {
		if err := <-errCh; err == nil {
			accepted++
		} else {
			require.ErrorIs(t, err, openvpn.ErrPendingAuthNotFound)
		}
	}

	require.Equal(t, 1, accepted)

	// A deny for the used link sends nothing: the next line is the pid command.
	openVPNClient.DenyPendingClient(ctx, suite.GetLogger(), alice.Client, binding, deny.ClientRejected)

	go func() {
		_, _ = openVPNClient.SendCommand(ctx, "pid", false)
	}()

	require.Equal(t, "pid", suite.ReadLine(t))
	suite.SendMessagef(t, "SUCCESS: pid=1")
}

// An accept that fails after the link was used leaves the client pending and
// says so.
func TestAcceptPendingClientFailsAfterConsume(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret

	suite := testsuite.New(&conf)
	_ = suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	suite.ExpectVersionAndReleaseHold(t)

	alice := state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "alice"}}
	binding, err := state.BindingOf(suite.IssueSignInLink(t, alice))
	require.NoError(t, err)

	errCh := make(chan error, 1)

	go func() {
		errCh <- openVPNClient.AcceptPendingClient(ctx, suite.GetLogger(), alice.Client, binding, "alice")
	}()

	require.Equal(t, "client-auth 0 1", suite.ReadLine(t))

	for line := ""; line != "END"; {
		line = suite.ReadLine(t)
	}

	suite.SendMessagef(t, "ERROR: client-auth command failed")
	require.Error(t, <-errCh)
	require.Contains(t, suite.Logs(), "the client stays pending until auth-pending-timeout")
	require.False(t, openVPNClient.PendingClientMatches(alice.Client, binding))
}
