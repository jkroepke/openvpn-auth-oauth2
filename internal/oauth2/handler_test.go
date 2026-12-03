package oauth2_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/metrics"
	oauth2types "github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

const invalid = "invalid"

func TestOAuth2StartRejectsStateWithoutNonce(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret
	conf.HTTP.Check.IPAddr = false
	conf.OAuth2.Endpoints = config.OAuth2Endpoints{}

	suite := testsuite.New(&conf)
	suite.SetupMockEnvironment(t.Context(), t, nil)

	// The suite enables oauth2.nonce; a state without a nonce cannot be verified later.
	session, err := state.Encrypt(testsuite.NewCipher(t), state.State{
		Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"},
		IPAddr: "127.0.0.1",
		IPPort: "12345",
	})
	require.NoError(t, err)

	resp, _, err := suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, suite.Logs())
	require.Contains(t, suite.Logs(), "state does not contain a nonce")
}

func TestHandler(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		conf          config.Config
		state         state.State
		invalidState  bool
		xForwardedFor string
		preAllow      bool
		postAllow     bool
	}{
		{
			"default",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OAuth2.Validate.Expression = "user.username == string(token.claims.sub)"

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with username defined",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, UsernameIsDefined: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with template",
			func() config.Config {
				tmpl, err := types.NewTemplate("../../LICENSE.txt")
				require.NoError(t, err)

				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.HTTP.Template = tmpl
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with userinfo enabled",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OAuth2.Validate.Groups = []string{"group1"}
				conf.OAuth2.UserInfo = true
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with userinfo enabled + validate groups",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OAuth2.Validate.Groups = []string{"group0", "group1"}
				conf.OAuth2.UserInfo = true
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with userinfo enabled + missing validate groups",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OAuth2.Validate.Groups = []string{"group0"}
				conf.OAuth2.UserInfo = true
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			false,
		},
		{
			"with ipaddr",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345"},
			false,
			"",
			true,
			true,
		},
		{
			"with ipaddr + forwarded-for",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with ipaddr + disabled forwarded-for",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = false
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			false,
			false,
		},
		{
			"with ipaddr + forwarded-for from trusted proxy",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with ipaddr + forwarded-for ipv6",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "2001:db8::1", IPPort: "12345"},
			false,
			"2001:db8::1",
			true,
			true,
		},
		{
			"with cel validation result false",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OAuth2.Validate.Expression = "false"
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			false,
		},
		{
			"with client config found",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Expression = "[string(token.claims." + testsuite.SubjectClaim + ")]"
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"id1.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config and custom claim",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Expression = "[string(token.claims." + testsuite.SubjectClaim + ")]"
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"id1.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config not found",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = ""
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Expression = "[openvpn.commonName]"
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "client"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + static values",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["static"]`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"static.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + static values + claim string",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["static", string(token.claims.` + testsuite.SubjectClaim + `)]`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"id1.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + static values + claim array",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["aaa"] + token.claims.amr`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"pwd.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + static values + claim invalid",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["static"]`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"static.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + static values + not found",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = ""
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["not found"]`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"static.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "client"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with client config selector + multiple static values",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Strategy = config.OpenVPNConfigStrategyUserSelector
				conf.OpenVPN.ClientConfig.Expression = `["group1", "group2"]`
				conf.OpenVPN.ClientConfig.Path = types.FS{
					FS: fstest.MapFS{
						"group2.conf": &fstest.MapFile{
							Data: []byte("push \"ping 60\"\npush \"ping-restart 180\"\r\npush \"ping-timer-rem\" 0\r\n"),
						},
					},
				}

				return conf
			}(),
			state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.2", IPPort: "12345"},
			false,
			"127.0.0.2",
			true,
			true,
		},
		{
			"with empty state",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{},
			false,
			"127.0.0.1",
			true,
			true,
		},
		{
			"with invalid state",
			func() config.Config {
				conf := config.Defaults
				conf.HTTP.Secret = testsuite.Secret
				conf.HTTP.Check.IPAddr = true
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32"}
				conf.OAuth2.Endpoints = config.OAuth2Endpoints{}
				conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
				conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
				conf.OpenVPN.AuthTokenUser = true
				conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

				return conf
			}(),
			state.State{},
			true,
			"127.0.0.1",
			true,
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			appMetrics := metrics.New("dev", "none")
			suite := testsuite.New(&tc.conf, testsuite.WithMetrics(appMetrics))
			suite.SetupMockEnvironment(ctx, t, nil)
			suite.ExpectVersionAndReleaseHold(t)

			httpClient := suite.GetHTTPClient()
			httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}

			resp, _, err := suite.DoHTTPRequest(t, http.MethodGet, "/ready", nil, http.NoBody) //nolint:bodyclose
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var session string

			switch {
			case tc.invalidState:
				session = invalid
			case tc.state == (state.State{}):
				session = ""
			default:
				sessionState := tc.state
				sessionState.Nonce = "test-nonce"

				session, err = state.Encrypt(testsuite.NewCipher(t), sessionState)
				require.NoError(t, err)
			}

			urlPath := "/oauth2/start?state=" + session

			header := make(http.Header)

			if tc.xForwardedFor != "" {
				header.Set("X-Forwarded-For", tc.xForwardedFor)
			}

			reqErrCh := make(chan error, 1)

			go func() {
				var err error

				resp, _, err = suite.DoHTTPRequest(t, http.MethodGet, urlPath, header, http.NoBody) //nolint:bodyclose

				reqErrCh <- err
			}()

			if !tc.preAllow {
				suite.ExpectMessage(t, `client-deny 0 1 "client rejected"`)
				suite.SendMessagef(t, `SUCCESS: client-deny command succeeded`)
			}

			select {
			case err := <-reqErrCh:
				require.NoError(t, err)
			case <-time.After(1 * time.Second):
				t.Fatalf("timeout waiting for request to finish. Logs:\n\n%s", suite.Logs())
			}

			if tc.state == (state.State{}) {
				require.Equal(t, http.StatusBadRequest, resp.StatusCode, suite.Logs())

				return
			}

			if !tc.preAllow {
				require.Equal(t, http.StatusForbidden, resp.StatusCode, suite.Logs())

				return
			}

			require.Equal(t, http.StatusFound, resp.StatusCode, suite.Logs())
			require.NotEmpty(t, resp.Header.Get("Location"), "Location header is empty")
			require.NotEmpty(t, resp.Header.Get("Set-Cookie"), "Set-Cookie header is empty")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "state=")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "Path=/oauth2/")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "HttpOnly")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "Max-Age=185")

			httpClient.CheckRedirect = nil

			var body []byte

			go func() {
				var err error

				resp, body, err = suite.DoHTTPRequest(t, http.MethodGet, resp.Header.Get("Location"), header, http.NoBody) //nolint:bodyclose
				reqErrCh <- err
			}()

			clientConfigSelectorActive := tc.conf.OpenVPN.ClientConfig.Enabled &&
				tc.conf.OpenVPN.ClientConfig.Strategy == config.OpenVPNConfigStrategyUserSelector &&
				(strings.Contains(tc.conf.OpenVPN.ClientConfig.Expression, ",") ||
					strings.Contains(tc.conf.OpenVPN.ClientConfig.Expression, "+ token.claims"))

			switch {
			case !tc.postAllow:
				suite.ExpectMessage(t, `client-deny 0 1 "client rejected"`)
				suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")
			case tc.state.Client.UsernameIsDefined == 1:
				suite.ExpectMessage(t, "client-auth-nt 0 1")
				suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
			case clientConfigSelectorActive:
				// Expect profile selection
			case tc.conf.OpenVPN.ClientConfig.Enabled:
				if tc.state.Client.CommonName == "name" {
					suite.ExpectMessage(t, "client-auth 0 1\r\n"+
						"push \"ping 60\"\r\n"+
						"push \"ping-restart 180\"\r\n"+
						"push \"ping-timer-rem\" 0\r\n"+
						"push \"auth-token-user aWQx\"\r\n"+
						"END")
					suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
				} else {
					suite.ExpectMessage(t, "client-auth 0 1\r\npush \"auth-token-user Y2xpZW50\"\r\nEND")
					suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
				}
			default:
				suite.ExpectMessage(t, "client-auth 0 1\r\npush \"auth-token-user aWQx\"\r\nEND")
				suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")
			}

			select {
			case err := <-reqErrCh:
				require.NoError(t, err)
			case <-time.After(1 * time.Second):
				t.Fatalf("timeout waiting for request to finish. Logs:\n\n%s", suite.Logs())
			}

			if !tc.postAllow {
				require.Equal(t, http.StatusForbidden, resp.StatusCode, suite.Logs(), string(body))

				return
			}

			require.Equal(t, http.StatusOK, resp.StatusCode, suite.Logs(), string(body))

			var metricsOutput bytes.Buffer

			require.NoError(t, appMetrics.Write(&metricsOutput))
			require.Contains(t, metricsOutput.String(), "openvpn_auth_oauth2_oauth2_code_exchange_duration_seconds_count 1\n")

			require.NotEmpty(t, resp.Header.Get("Set-Cookie"))
			require.Contains(t, resp.Header.Get("Set-Cookie"), "state=")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "Path=/oauth2/")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "HttpOnly")
			require.Contains(t, resp.Header.Get("Set-Cookie"), "Max-Age=0")

			switch {
			case clientConfigSelectorActive:
				require.Contains(t, string(body), "Please select your client configuration profile")

				reInput := regexp.MustCompile(`type="(?:hidden|submit)" name="([^"]+)" value="([^"]+)">`)

				matches := reInput.FindAllStringSubmatch(string(body), -1)
				require.NotEmpty(t, matches, "no input fields found in profile selection form")

				fields := make(map[string]string)

				for _, match := range matches {
					require.Len(t, match, 3, string(body))

					fields[match[1]] = match[2]
				}

				require.Contains(t, fields, "token")

				header := make(http.Header)
				header.Set("Content-Type", "application/x-www-form-urlencoded")

				var body []byte

				go func() {
					var err error

					//nolint:bodyclose
					resp, body, err = suite.DoHTTPRequest(t, http.MethodPost, "/oauth2/profile-submit", header, strings.NewReader(fmt.Sprintf(
						"token=%s&profile=%s",
						url.QueryEscape(fields["token"]),
						url.QueryEscape(fields["profile"]),
					)))

					reqErrCh <- err
				}()

				suite.ExpectMessage(t, "client-auth 0 1\r\n"+
					"push \"ping 60\"\r\n"+
					"push \"ping-restart 180\"\r\n"+
					"push \"ping-timer-rem\" 0\r\n"+
					"push \"auth-token-user aWQx\"\r\n"+
					"END")
				suite.SendMessagef(t, "SUCCESS: client-auth command succeeded")

				select {
				case err := <-reqErrCh:
					require.NoError(t, err)
				case <-time.After(1 * time.Second):
					t.Fatalf("timeout waiting for request to finish. Logs:\n\n%s", suite.Logs())
				}

				require.Equal(t, http.StatusOK, resp.StatusCode, suite.Logs())
				require.Contains(t, string(body), "Access granted")

				//nolint:bodyclose
				replayResp, replayBody, err := suite.DoHTTPRequest(t, http.MethodPost, "/oauth2/profile-submit", header, strings.NewReader(fmt.Sprintf(
					"token=%s&profile=%s",
					url.QueryEscape(fields["token"]),
					url.QueryEscape(fields["profile"]),
				)))
				require.NoError(t, err)
				require.Equal(t, http.StatusBadRequest, replayResp.StatusCode, suite.Logs(), string(replayBody))
			case tc.conf.HTTP.Template != config.Defaults.HTTP.Template:
				require.Contains(t, string(body), "Permission is hereby granted")
			default:
				require.Contains(t, string(body), "Access granted")
			}

			entries := suite.GetSessionRegistry().Lookup(sessionregistry.Identity{
				Issuer:  suite.GetConfig().OAuth2.Issuer.String(),
				Subject: "id1",
			})
			require.Len(t, entries, 1, suite.Logs())
			require.Equal(t, tc.state.Client.CID, entries[0].CID)
			require.True(t, entries[0].Connected)
		})
	}
}

func TestOAuth2ProfileSubmit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		conf          config.Config
		req           func(t *testing.T) *http.Request
		expectedError string
	}{
		{
			"missing token",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/profile-submit", nil)
				require.NoError(t, err)

				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				return req
			},
			"token is empty",
		},
		{
			"invalid encrypted token",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/profile-submit",
					strings.NewReader("token="+url.QueryEscape("-")))

				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				return req
			},
			"illegal base64 data at input",
		},
		{
			"invalid token content",
			config.Defaults,

			func(t *testing.T) *http.Request {
				t.Helper()

				encryptedToken, err := testsuite.NewCipher(t).EncryptStringWithTime([]byte("-"))
				require.NoError(t, err)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/profile-submit",
					strings.NewReader("token="+url.QueryEscape(encryptedToken)))
				require.NoError(t, err)

				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				return req
			},
			"unable to parse token",
		},
		{
			"empty token content",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				encryptedToken, err := testsuite.NewCipher(t).EncryptStringWithTime([]byte(`{}`))
				require.NoError(t, err)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/profile-submit",
					strings.NewReader("token="+url.QueryEscape(encryptedToken)))

				require.NoError(t, err)

				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				return req
			},
			"Invalid State: decrypt state: ciphertext block size is too short",
		},
		{
			"no refresh token in storage",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				sessionState := state.State{Client: state.ClientIdentifier{CID: 1, KID: 2}, IPAddr: "127.0.0.1", IPPort: "12345"}

				encryptedState, err := state.Encrypt(testsuite.NewCipher(t), sessionState)
				require.NoError(t, err)

				encryptedToken, err := testsuite.NewCipher(t).EncryptStringWithTime([]byte(fmt.Sprintf(`{"state": %q}`, encryptedState)))
				require.NoError(t, err)

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/profile-submit",
					strings.NewReader("token="+url.QueryEscape(encryptedToken)))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				return req
			},
			"unable to retrieve refresh token from storage: value does not exist",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			suite := testsuite.New(&tc.conf)
			suite.SetupMockEnvironment(ctx, t, nil)
			suite.ExpectVersionAndReleaseHold(t)

			httpClient := suite.GetHTTPClient()

			request := tc.req(t)
			request.URL.Host = strings.Replace(suite.GetHTTPServerURL(), "http://", "", 1)
			request.URL.Scheme = "http"

			resp, err := httpClient.Do(request)
			require.NoError(t, err)

			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			require.Contains(t, suite.Logs(), tc.expectedError)

			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)

			err = resp.Body.Close()
			require.NoError(t, err)
		})
	}
}

func TestOAuth2Callback(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		conf           config.Config
		req            func(t *testing.T) *http.Request
		expectedStatus int
		expectedError  string
	}{
		{
			"empty state",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth2/callback", nil)
				require.NoError(t, err)

				return req
			},
			http.StatusBadRequest,
			"state is empty",
		},
		{
			"invalid state",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth2/callback?state=invalid*", nil)
				require.NoError(t, err)

				return req
			},
			http.StatusBadRequest,
			"illegal base64 data",
		},
		{
			"invalid state",
			config.Defaults,
			func(t *testing.T) *http.Request {
				t.Helper()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth2/callback?state="+base64.RawURLEncoding.EncodeToString([]byte("invalid")), nil)
				require.NoError(t, err)

				return req
			},
			http.StatusBadRequest,
			"ciphertext block size is too short",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			suite := testsuite.New(&tc.conf)
			suite.SetupMockEnvironment(ctx, t, nil)
			suite.ExpectVersionAndReleaseHold(t)

			httpClient := suite.GetHTTPClient()

			request := tc.req(t)
			request.URL.Host = strings.Replace(suite.GetHTTPServerURL(), "http://", "", 1)
			request.URL.Scheme = "http"

			resp, err := httpClient.Do(request)
			require.NoError(t, err)

			require.Equal(t, tc.expectedStatus, resp.StatusCode)
			require.Contains(t, suite.Logs(), tc.expectedError)

			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err)

			err = resp.Body.Close()
			require.NoError(t, err)
		})
	}
}

// TestOAuth2CallbackProviderUnreachable checks that a token exchange that fails
// in transport, for example on a DNS failure, is reported as an internal error
// and not as a rejected login. See issue #1121.
func TestOAuth2CallbackProviderUnreachable(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	conf := config.Defaults
	conf.HTTP.Secret = testsuite.Secret
	conf.HTTP.Check.IPAddr = false
	conf.OAuth2.Scopes = []string{oauth2types.ScopeOpenID, oauth2types.ScopeProfile}
	conf.OpenVPN.Bypass.CommonNames = make(types.RegexpSlice, 0)
	conf.OAuth2.OpenVPNUsername = "token.claims." + testsuite.SubjectClaim

	errLookup := errors.New("dial tcp: lookup idp.example.com: i/o timeout")

	suite := testsuite.New(&conf, testsuite.WithHTTPTransport(testsuite.NewRoundTripperFunc(http.DefaultTransport,
		func(rt http.RoundTripper, req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/oauth/token" {
				return nil, errLookup
			}

			return rt.RoundTrip(req)
		},
	)))
	suite.SetupMockEnvironment(ctx, t, nil)
	suite.ExpectVersionAndReleaseHold(t)

	sessionState := state.State{Client: state.ClientIdentifier{CID: 0, KID: 1, CommonName: "name"}, IPAddr: "127.0.0.1", IPPort: "12345", Nonce: "test-nonce"}
	session, err := state.Encrypt(testsuite.NewCipher(t), sessionState)
	require.NoError(t, err)

	var (
		resp   *http.Response
		body   []byte
		reqErr error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)

		resp, body, reqErr = suite.DoHTTPRequest(t, http.MethodGet, "/oauth2/start?state="+session, nil, http.NoBody) //nolint:bodyclose
	}()

	suite.ExpectMessage(t, `client-deny 0 1 "identity provider unreachable"`)
	suite.SendMessagef(t, "SUCCESS: client-deny command succeeded")

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for request to finish. Logs:\n\n%s", suite.Logs())
	}

	require.NoError(t, reqErr)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, suite.Logs())
	require.Contains(t, string(body), "Sign-in failed")
	require.Contains(t, string(body), "The identity provider could not be reached. Please try again later.")
	require.NotContains(t, string(body), "Access denied")
	require.NotContains(t, string(body), "i/o timeout", "technical details must not reach the browser")
	require.Contains(t, suite.Logs(), "Identity provider unreachable")
	require.Contains(t, suite.Logs(), "level=ERROR")
}
