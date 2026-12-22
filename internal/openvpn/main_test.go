package openvpn_test

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

func TestClientInvalidServer(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Config{
		HTTP: config.HTTP{
			BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:  testsuite.Secret,
		},
		OpenVPN: config.OpenVPN{
			Addr:   types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:1"}},
			Bypass: config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
		},
	}

	suite := testsuite.New(&conf)
	_, openVPNClient := suite.SetupOpenVPNOAuth2Clients(ctx, t, nil)

	err := openVPNClient.Connect(t.Context())
	require.Error(t, err)
	require.Contains(t, err.Error(), "unable to connect to openvpn management interface tcp://127.0.0.1:1: dial tcp 127.0.0.1:1: connect")
}

func TestClientFull(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		conf   config.Config
		client string
		expect string
		err    error
	}{
		{
			name: "without password",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OAuth2.Validate.Expression = "true"

				return conf
			}(),
			client: ">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			expect: "client-pending-auth 1 2 \"WEB_AUTH::",
		},
		{
			name: "with http ip check and privacy logging disabled",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.Log.VPNClientIP = false
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}

				return conf
			}(),
			client: ">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			expect: "client-pending-auth 1 2 \"WEB_AUTH::",
		},
		{
			"with password",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OpenVPN.Password = testsuite.Password
				conf.OAuth2.Validate.Expression = "true"

				return conf
			}(),
			">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			"client-pending-auth 1 2 \"WEB_AUTH::",
			nil,
		},
		{
			name: "with username",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = "username"
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OAuth2.Validate.Expression = "true"

				return conf
			}(),
			client: ">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,username=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			expect: "client-pending-auth 1 2 \"WEB_AUTH::",
		},
		{
			name: "with invalid state",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = "012345678910111"
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			client: ">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			expect: "",
			err:    nil,
		},
		{
			name: "client without IV_SSO",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			client: ">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,daemon=0\r\n>CLIENT:ENV,END\r\n",
			expect: "client-deny 0 1 \"OpenVPN Client does not support SSO authentication via webauth\"",
			err:    nil,
		},
		{
			"to long base url",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost", Path: strings.Repeat("a", 1024)}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			">CLIENT:CONNECT,1,2\r\n>CLIENT:ENV,untrusted_ip=127.0.0.1\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END\r\n",
			`client-deny 1 2 "internal error"`,
			nil,
		},
		{
			"client bypass",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"client-auth-nt 0 1",
			nil,
		},
		{
			"client bypass username-as-common-name matches certificate CN",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = "username"
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,username=user\r\n>CLIENT:ENV,END\r\n",
			"client-auth-nt 0 1",
			nil,
		},
		{
			// A client-chosen username must never satisfy a bypass rule.
			"client bypass username-as-common-name ignores username",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = "username"
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=client\r\n>CLIENT:ENV,username=bypass\r\n>CLIENT:ENV,END\r\n",
			`client-deny 0 1 "OpenVPN Client does not support SSO authentication via webauth"`,
			nil,
		},
		{
			name: "client password mask",
			conf: func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			client: ">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\nCLIENT:ENV,password=important value\n>CLIENT:ENV,END\r\n",
			expect: "client-auth-nt 0 1",
		},
		{
			"client established",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			">CLIENT:ESTABLISHED,0\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"",
			nil,
		},
		{
			"client disconnected",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			">CLIENT:DISCONNECT,0\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"",
			nil,
		},
		{
			"client invalid reason 1",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password

				return conf
			}(),
			">CLIENT:FOO,0\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"",
			connection.ErrParseErrorClientReason,
		},
		{
			"client invalid reason 2",

			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password

				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			// An unknown reason is logged and ignored; the next event is still processed.
			">CLIENT:CONNECT1,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n" +
				">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"client-auth-nt 0 1",
			nil,
		},
		{
			// A repeated common_name must not satisfy a bypass rule (issue #1370).
			"client duplicate common_name is denied",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=client\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			`client-deny 0 1 "client rejected"`,
			nil,
		},
		{
			// Any client with a TLS session can send a CR_RESPONSE, even before it
			// is authenticated. It must not end the management connection.
			"client cr-response is ignored",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
				conf.HTTP.Secret = testsuite.Secret
				conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
				conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
				conf.OpenVPN.Password = testsuite.Password
				conf.OpenVPN.AuthTokenUser = false

				return conf
			}(),
			">CLIENT:CR_RESPONSE,0,1,eA==\r\n>CLIENT:ENV,common_name=test\r\n>CLIENT:ENV,END\r\n" +
				">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END\r\n",
			"client-auth-nt 0 1",
			nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			suite := testsuite.New(&tc.conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
			t.Cleanup(func() {
				require.NoError(t, suite.GetManagementInterfaceConn().Close())

				select {
				case err := <-errOpenVPNClientCh:
					if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
						if tc.err != nil {
							require.ErrorIs(t, err, tc.err)
						} else {
							require.NoError(t, err)
						}
					}
				case <-time.After(1 * time.Second):
					t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
				}
			})

			if tc.conf.OpenVPN.Password != "" {
				suite.SendAndExpectMessage(t, "ENTER PASSWORD:", tc.conf.OpenVPN.Password.String())
				suite.SendMessagef(t, "SUCCESS: password is correct")
			}

			suite.ExpectVersionAndReleaseHold(t)
			suite.SendMessagef(t, tc.client)

			if tc.err != nil {
				_, _ = suite.GetManagementInterfaceConnReader().ReadString('\n')

				return
			} else if tc.expect == "" {
				return
			}

			auth := suite.ReadLine(t)

			if strings.Contains(tc.expect, "WEB_AUTH") {
				require.Contains(t, auth, tc.expect)
			} else {
				require.Equal(t, tc.expect, auth, suite.Logs())
			}

			if strings.Contains(tc.client, "CLIENT:ENV,password=") {
				require.Contains(t, suite.Logs(), `CLIENT:ENV,password=***`, suite.Logs())
			}

			suite.SendMessagef(t, "SUCCESS: %s command succeeded\r\n", strings.SplitN(auth, " ", 2)[0])

			if strings.Contains(auth, "client-deny") {
				suite.SendMessagef(t, ">CLIENT:DISCONNECT,0\r\n>CLIENT:ENV,END")
			} else if strings.Contains(auth, "WEB_AUTH::") {
				matches := regexp.MustCompile(`state=(.+)"`).FindStringSubmatch(auth)
				require.Len(t, matches, 2)

				sessionState, err := state.Decrypt(testsuite.NewCipher(t), matches[1])
				require.NoError(t, err)

				require.Equal(t, uint64(1), sessionState.Client.CID)
				require.Equal(t, uint64(2), sessionState.Client.KID)
				require.Equal(t, "test", sessionState.Client.CommonName)
				require.Equal(t, "127.0.0.1", sessionState.IPAddr)
			}
		})
	}
}

func TestClientInvalidPassword(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OpenVPN.Password = "invalid"

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
	suite.SendMessagef(t, "ENTER PASSWORD:")
	suite.ExpectMessage(t, conf.OpenVPN.Password.String())
	suite.SendMessagef(t, "ERROR: bad password")

	select {
	case err := <-errOpenVPNClientCh:
		require.ErrorIs(t, err, openvpn.ErrInvalidPassword)
	case <-time.After(1 * time.Second):
		t.Fatal("timeout waiting for connection to close")
	}
}

func TestClientInvalidVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		version string
		err     error
	}{
		{
			name:    "invalid parts",
			version: "OpenVPN Version: OpenVPN Mock\r\nEND\r\n",
			err:     openvpn.ErrUnexpectedResponseFromVersionCommand,
		},
		{
			name:    "empty version line",
			version: "OpenVPN Version: OpenVPN Mock\r\n\r\nEND\r\n",
			err:     openvpn.ErrUnexpectedResponseFromVersionCommand,
		},
		{
			name:    "invalid version",
			version: "OpenVPN Version: OpenVPN Mock\r\nManagement Version: invalid\r\nEND\r\n",
			err:     strconv.ErrSyntax,
		},
		{
			name:    "version too low",
			version: "OpenVPN Version: OpenVPN Mock\r\nManagement Version: 4\r\nEND\r\n",
			err:     openvpn.ErrRequireManagementInterfaceVersion5,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			suite := testsuite.New(new(config.Defaults))
			errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
			suite.SendMessagef(t, openvpn.WelcomeBanner)
			suite.ExpectMessage(t, "version")
			suite.SendMessagef(t, tc.version)

			select {
			case err := <-errOpenVPNClientCh:
				require.ErrorIs(t, err, tc.err)
			case <-time.After(1 * time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestClientMultiDigitManagementVersion(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	suite := testsuite.New(new(config.Defaults))
	errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
	suite.SendMessagef(t, openvpn.WelcomeBanner)
	suite.ExpectMessage(t, "version")
	suite.SendMessagef(
		t,
		"OpenVPN Version: OpenVPN Mock\r\nManagement Version: 10\r\nEND\r\n",
	)
	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestClientEnforceUniqueUserRejectsPluginShim(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.OpenVPN.EnforceUniqueUser = true
	conf.OpenVPN.OverrideUsername = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
	suite.SendMessagef(t, openvpn.WelcomeBanner)
	suite.ExpectMessage(t, "version")
	suite.SendMessagef(
		t,
		"OpenVPN Version: openvpn-auth-oauth2 2.0.0\r\nManagement Version: 5\r\nEND",
	)

	select {
	case err := <-errOpenVPNClientCh:
		require.ErrorIs(t, err, openvpn.ErrEnforceUniqueUserUnsupported)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestClientSSFRejectsPluginShim(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.SSF.Enabled = true

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupMockEnvironment(ctx, t, nil)
	suite.SendMessagef(t, openvpn.WelcomeBanner)
	suite.ExpectMessage(t, "version")
	suite.SendMessagef(
		t,
		"OpenVPN Version: openvpn-auth-oauth2 2.0.0\r\nManagement Version: 5\r\nEND",
	)

	select {
	case err := <-errOpenVPNClientCh:
		require.ErrorIs(t, err, openvpn.ErrSSFUnsupported)
	case <-time.After(time.Second):
		t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
	}
}

func TestHoldRelease(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Config{
		HTTP: config.HTTP{
			BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:  testsuite.Secret,
		},
		OpenVPN: config.OpenVPN{
			Bypass: config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
		},
	}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)

	suite.ExpectVersionAndReleaseHold(t)

	for range 10 {
		suite.SendAndExpectMessage(t, ">HOLD:Waiting for hold release:0", "hold release")
	}

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-errOpenVPNClientCh:
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	case <-time.After(1 * time.Second):
		t.Fatal("timeout waiting for connection to close")
	}
}

func TestCommandTimeout(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Config{
		HTTP: config.HTTP{
			BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:  testsuite.Secret,
		},
		OpenVPN: config.OpenVPN{
			Bypass:         config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
			CommandTimeout: time.Millisecond * 300,
		},
	}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	t.Cleanup(func() {
		openVPNClient.Shutdown(t.Context())

		select {
		case err := <-errOpenVPNClientCh:
			require.ErrorIs(t, err, openvpn.ErrTimeout, suite.Logs())
		case <-time.After(1 * time.Second):
			t.Fatal("timeout waiting for connection to close")
		}
	})

	suite.ExpectVersionAndReleaseHold(t)

	errCh := make(chan error, 1)

	go func() {
		_, err := openVPNClient.SendCommandf(t.Context(), "help")
		errCh <- err
	}()

	suite.ExpectMessage(t, "help")
	require.ErrorIs(t, <-errCh, openvpn.ErrTimeout)
}

func TestCommandErrorResponse(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	t.Cleanup(func() {
		openVPNClient.Shutdown(t.Context())

		select {
		case err := <-errOpenVPNClientCh:
			require.NoError(t, err, suite.Logs())
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for connection to close")
		}
	})

	suite.ExpectVersionAndReleaseHold(t)

	type commandResult struct {
		err      error
		response string
	}

	resultCh := make(chan commandResult, 1)

	go func() {
		response, err := openVPNClient.SendCommandf(t.Context(), "help")
		resultCh <- commandResult{response: response, err: err}
	}()

	suite.ExpectMessage(t, "help")
	suite.SendMessagef(t, "ERROR: help command failed")

	result := <-resultCh
	require.Equal(t, "ERROR: help command failed\r\n", result.response)
	require.ErrorIs(t, result.err, openvpn.ErrErrorResponse)

	commandErr, ok := errors.AsType[*openvpn.ManagementCommandError](result.err)
	require.True(t, ok)
	require.Equal(t, "help", commandErr.Command)
	require.Equal(t, "ERROR: help command failed", commandErr.Response)
}

func TestSendCommandSerializesConcurrentCallers(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Config{
		HTTP: config.HTTP{
			BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:  testsuite.Secret,
		},
		OpenVPN: config.OpenVPN{
			Bypass:         config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
			CommandTimeout: time.Second,
		},
	}

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()
	managementInterfaceConn := suite.GetManagementInterfaceConn()
	reader := suite.GetManagementInterfaceConnReader()

	t.Cleanup(func() {
		openVPNClient.Shutdown(t.Context())

		select {
		case err := <-errOpenVPNClientCh:
			require.NoError(t, err, suite.Logs())
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for connection to close")
		}
	})

	suite.ExpectVersionAndReleaseHold(t)

	firstErrCh := make(chan error, 1)
	secondErrCh := make(chan error, 1)

	go func() {
		_, err := openVPNClient.SendCommandf(t.Context(), "first")
		firstErrCh <- err
	}()

	suite.ExpectMessage(t, "first")

	go func() {
		_, err := openVPNClient.SendCommandf(t.Context(), "second")
		secondErrCh <- err
	}()

	require.NoError(t, managementInterfaceConn.SetReadDeadline(time.Now().Add(100*time.Millisecond)))

	_, err := reader.ReadString('\n')
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	suite.SendMessagef(t, "SUCCESS: first command succeeded")

	select {
	case err := <-firstErrCh:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for first command")
	}

	suite.ExpectMessage(t, "second")
	suite.SendMessagef(t, "SUCCESS: second command succeeded")

	select {
	case err := <-secondErrCh:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for second command")
	}
}

func TestDeadLocks(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		message string
	}{
		{
			name:    "explicit-exit-notify",
			message: ">NOTIFY:info,remote-exit,EXIT",
		},
		{
			name:    "empty-lines",
			message: "\r\n",
		},
		{
			name:    "short event marker",
			message: ">",
		},
		{
			name:    "short hold event",
			message: ">H",
		},
		{
			name:    "short info event",
			message: ">I",
		},
		{
			name:    "short notify event",
			message: ">N",
		},
		{
			name:    "short line",
			message: "S",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Defaults
			conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
			conf.HTTP.Secret = testsuite.Secret
			conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)}

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)

			suite.ExpectVersionAndReleaseHold(t)

			for range 12 {
				suite.SendMessagef(t, tc.message)
			}

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			case <-time.After(1 * time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestInvalidCommandResponses(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		message string
	}{
		{
			name:    "empty SUCCESS",
			message: "SUCCESS:   ",
		},
		{
			name:    "empty ERROR",
			message: "ERROR:    ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			conf := config.Config{
				HTTP: config.HTTP{
					BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:  testsuite.Secret,
				},
				OpenVPN: config.OpenVPN{
					Bypass: config.OpenVPNBypass{CommonNames: make(types.RegexpSlice, 0)},
				},
			}

			suite := testsuite.New(&conf)
			errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)

			suite.ExpectVersionAndReleaseHold(t)
			suite.SendAndExpectMessage(t, ">HOLD:Waiting for hold release:0", "hold release")

			suite.SendMessagef(t, tc.message)

			require.NoError(t, suite.GetManagementInterfaceConn().Close())

			select {
			case err := <-errOpenVPNClientCh:
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				require.Contains(t, suite.Logs(), "command response not accepted")
			case <-time.After(3 * time.Second):
				t.Fatalf("timeout waiting for connection to close. Logs:\n\n%s", suite.Logs())
			}
		})
	}
}

func TestUnexpectedManagementDisconnectReturnsError(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	conf := config.Defaults
	suite := testsuite.New(&conf)
	connectErrCh := suite.SetupManagementEnvironment(ctx, t, nil)
	suite.ExpectVersionAndReleaseHold(t)

	require.NoError(t, suite.GetManagementInterfaceConn().Close())

	select {
	case err := <-connectErrCh:
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	case <-time.After(time.Second):
		t.Fatal("management client did not report unexpected disconnect")
	}
}

func TestManagementMessageFraming(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
	conf.HTTP.Secret = testsuite.Secret
	conf.OpenVPN.CommonName.EnvironmentVariableName = config.CommonName
	conf.OpenVPN.Bypass = config.OpenVPNBypass{CommonNames: types.RegexpSlice{regexp.MustCompile(`^bypass$`)}}
	conf.OpenVPN.AuthTokenUser = false

	suite := testsuite.New(&conf)
	errOpenVPNClientCh := suite.SetupManagementEnvironment(ctx, t, nil)
	openVPNClient := suite.GetOpenVPNClient()

	t.Cleanup(func() {
		openVPNClient.Shutdown(t.Context())

		select {
		case err := <-errOpenVPNClientCh:
			require.NoError(t, err, suite.Logs())
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for connection to close")
		}
	})

	suite.ExpectVersionAndReleaseHold(t)

	// Single-line notifications must not swallow the following client notification.
	suite.SendMessagef(t, ">BYTECOUNT_CLI:1,1024,2048\r\n>FOO:bar\r\n>CLIENT:ADDRESS,invalid")
	suite.SendMessagef(t, ">CLIENT:CONNECT,0,1\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END")
	suite.ExpectMessage(t, "client-auth-nt 0 1")
	suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	// OpenVPN announces the primary VPN addresses (IPv4 first) and iroutes right before ESTABLISHED.
	// An address of another client must not be attached.
	suite.SendMessagef(t, ">CLIENT:ADDRESS,7,10.8.0.9,1\r\n>CLIENT:ADDRESS,0,10.8.0.2,1\r\n>CLIENT:ADDRESS,0,fd00::2,1\r\n"+
		">CLIENT:ADDRESS,0,10.9.0.0/24,0\r\n>CLIENT:ESTABLISHED,0\r\n>CLIENT:ENV,common_name=bypass\r\n>CLIENT:ENV,END")

	// The plugin's management server answers hold release with "SUCCESS: hold released".
	suite.SendAndExpectMessage(t, ">HOLD:Waiting for hold release:0", "hold release")
	suite.SendMessagef(t, "SUCCESS: hold released")

	for _, tc := range []struct {
		command  string
		send     string
		response string
	}{
		{
			command:  "pid",
			send:     ">CLIENT:ADDRESS,1,10.9.0.0/24,0\r\nSUCCESS: pid=7",
			response: "SUCCESS: pid=7\r\n",
		},
		{
			command:  "status",
			send:     "OpenVPN CLIENT LIST\r\nCommon Name,Real Address\r\nENGINEERING,1.2.3.4:1194\r\nSUPPORT,1.2.3.5:1194\r\nEND",
			response: "OpenVPN CLIENT LIST\r\nCommon Name,Real Address\r\nENGINEERING,1.2.3.4:1194\r\nSUPPORT,1.2.3.5:1194\r\nEND\r\n",
		},
		{
			command:  "hold on",
			send:     "SUCCESS: hold flag set to ON",
			response: "SUCCESS: hold flag set to ON\r\n",
		},
	} {
		type commandResult struct {
			err      error
			response string
		}

		resultCh := make(chan commandResult, 1)

		go func() {
			response, err := openVPNClient.SendCommand(t.Context(), tc.command, true)
			resultCh <- commandResult{response: response, err: err}
		}()

		suite.ExpectMessage(t, tc.command)
		suite.SendMessagef(t, tc.send)

		select {
		case result := <-resultCh:
			require.NoError(t, result.err, suite.Logs())
			require.Equal(t, tc.response, result.response, suite.Logs())
		case <-time.After(time.Second):
			t.Fatalf("timeout waiting for %q response. Logs:\n\n%s", tc.command, suite.Logs())
		}
	}

	require.Eventually(t, func() bool {
		return strings.Contains(suite.Logs(), `msg="client established" ip=: cid=0 kid=0 common_name=bypass reason=ESTABLISHED session_id="" session_state="" vpn_ip=10.8.0.2`)
	}, time.Second, 10*time.Millisecond, suite.Logs())

	require.Contains(t, suite.Logs(), "unknown message from OpenVPN management interface")
	require.Contains(t, suite.Logs(), ">FOO:bar")
	require.Contains(t, suite.Logs(), "unable to parse client address message")
}
