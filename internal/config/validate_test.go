package config_test

import (
	"html/template"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestValidate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		conf config.Config
		err  string
	}{
		{
			"missing oauth2 issuer",
			config.Config{},
			"oauth2.issuer is required",
		},
		{
			"missing oauth2 client id",
			config.Config{
				OAuth2: config.OAuth2{
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
			},
			"oauth2.client.id is required",
		},
		{
			"missing http secret",
			config.Config{
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
			},
			"http.secret is required",
		},
		{
			"missing oauth2 client private key and secret",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID"},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
			},
			"one of oauth2.client.private-key or oauth2.client.secret is required",
		},
		{
			"missing http base url",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
			},
			"http.baseurl is required",
		},
		{
			"invalid http template rendering",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: types.Template{Template: template.Must(template.New("index.gohtml").Parse("{{ slice .invalid.error 1 2 }}"))},
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"invalid rendering http.template: template: index.gohtml:1:3: executing \"index.gohtml\" at <slice .invalid.error 1 2>: error calling slice: slice of untyped nil",
		},
		{
			"missing oauth2 issuer after http configured",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{},
				},
			},
			"oauth2.issuer is required",
		},
		{
			"missing openvpn address",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
			},
			"openvpn.addr is required",
		},
		{
			"invalid http secret length",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   "invalid",
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"http.secret requires a length of 16, 24 or 32",
		},
		{
			"invalid http base url scheme",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "invalid", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"http.baseurl: invalid URL. only http:// or https:// scheme supported",
		},
		{
			"invalid openvpn address scheme",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr: types.URL{URL: &url.URL{Scheme: "quic", Host: "127.0.0.1:9000"}},
				},
			},
			"openvpn.addr: invalid URL. only tcp://addr or unix://addr scheme supported",
		},
		{
			"openvpn password too long",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
					Password:           types.Secret(strings.Repeat("a", 769)),
				},
			},
			"openvpn.password must not be longer than 768 bytes",
		},
		{
			"openvpn password with control character",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
					Password:           types.Secret("pass\x01word"),
				},
			},
			"openvpn.password must not contain control characters",
		},
		{
			"valkey refresh storage without url",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled:      true,
						Secret:       testsuite.Secret,
						UseSessionID: true,
						Expires:      time.Hour,
					},
				},
				Storage: config.Storage{Type: "valkey"},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"storage.valkey.url is required when storage.type is valkey",
		},
		{
			"valkey refresh storage without session id",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled: true,
						Secret:  testsuite.Secret,
						Expires: time.Hour,
					},
				},
				Storage: config.Storage{Type: "valkey", Valkey: config.StorageValkey{URL: "valkey://localhost"}},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"oauth2.refresh.use-session-id is required when storage.type is valkey",
		},
		{
			"invalid refresh storage type",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled: true,
						Expires: time.Hour,
						Secret:  testsuite.Secret,
					},
				},
				Storage: config.Storage{Type: "redis"},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"storage.type: invalid value \"redis\", possible values: memory, valkey",
		},
		{
			"valkey refresh storage with invalid url",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled:      true,
						Secret:       testsuite.Secret,
						UseSessionID: true,
						Expires:      time.Hour,
					},
				},
				Storage: config.Storage{Type: "valkey", Valkey: config.StorageValkey{URL: "http://user:secret@localhost"}},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"storage.valkey.url: invalid valkey url",
		},
		{
			"refresh expiry below 5m",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled:      true,
						Secret:       testsuite.Secret,
						UseSessionID: true,
						Expires:      0,
					},
				},
				Storage: config.Storage{Type: "valkey", Valkey: config.StorageValkey{URL: "valkey://localhost"}},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"oauth2.refresh.expires must be at least 5m0s",
		},
		{
			"valid valkey refresh storage",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled:      true,
						Secret:       testsuite.Secret,
						UseSessionID: true,
						Expires:      time.Hour,
					},
				},
				Storage: config.Storage{Type: "valkey", Valkey: config.StorageValkey{URL: "valkeys://user:secret@localhost:6379/0?master_set=main"}},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"",
		},
		{
			"invalid oauth2 refresh secret length",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled: true,
						Expires: time.Hour,
					},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"oauth2.refresh.secret requires a length of 16, 24 or 32",
		},
		{
			"missing trusted proxies with proxy headers enabled",
			func() config.Config {
				conf := validConfig()
				conf.HTTP.EnableProxyHeaders = true

				return conf
			}(),
			"http.trusted-proxies is required when http.enable-proxy-headers is true",
		},
		{
			"invalid trusted proxy cidr",
			func() config.Config {
				conf := validConfig()
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1"}

				return conf
			}(),
			`http.trusted-proxies: invalid CIDR "127.0.0.1": netip.ParsePrefix("127.0.0.1"): no '/'`,
		},
		{
			"valid trusted proxies",
			func() config.Config {
				conf := validConfig()
				conf.HTTP.EnableProxyHeaders = true
				conf.HTTP.TrustedProxies = types.StringSlice{"127.0.0.1/32", "2001:db8::/64"}

				return conf
			}(),
			"",
		},
		{
			"valid refresh discovery endpoint",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled: true,
						Expires: time.Hour,
						Secret:  testsuite.Secret,
					},
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"",
		},
		{
			"userinfo conflicts with auth and token endpoints",
			config.Config{
				HTTP: config.HTTP{
					BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Secret:   testsuite.Secret,
					Template: config.Defaults.HTTP.Template,
				},
				OAuth2: config.OAuth2{
					Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
					Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					Refresh: config.OAuth2Refresh{
						Enabled: true,
						Expires: time.Hour,
						Secret:  testsuite.Secret,
					},
					UserInfo: true,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
						Auth:      types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
						Token:     types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
					},
				},
				OpenVPN: config.OpenVPN{
					Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
					AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
					CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
				},
			},
			"oauth2.userinfo: cannot be used if oauth2.endpoint.auth and oauth2.endpoint.token is set",
		},
		{
			"missing client config expression",
			func() config.Config {
				conf := validConfig()
				conf.OpenVPN.ClientConfig.Enabled = true
				conf.OpenVPN.ClientConfig.Path = types.FS{FS: fstest.MapFS{}}

				return conf
			}(),
			"openvpn.client-config.expression is required when openvpn.client-config.enabled is true",
		},
		{
			"valid single active session configuration",
			func() config.Config {
				conf := validConfig()
				conf.OpenVPN.EnforceUniqueUser = true
				conf.OpenVPN.OverrideUsername = true

				return conf
			}(),
			"",
		},
		{
			"valid openvpn passthrough",
			func() config.Config {
				conf := validConfig()
				conf.OpenVPN.Passthrough.Enabled = true

				return conf
			}(),
			"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := config.Validate(config.ManagementClient, &tc.conf)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)

				if tc.err != "-" {
					assert.EqualError(t, err, tc.err)
				}
			}
		})
	}
}

func validConfig() config.Config {
	return config.Config{
		HTTP: config.HTTP{
			BaseURL:  types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
			Secret:   testsuite.Secret,
			Template: config.Defaults.HTTP.Template,
		},
		OAuth2: config.OAuth2{
			Client: config.OAuth2Client{ID: "ID", Secret: testsuite.Secret},
			Issuer: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
		},
		OpenVPN: config.OpenVPN{
			Addr:               types.URL{URL: &url.URL{Scheme: "tcp", Host: "127.0.0.1:9000"}},
			AuthPendingTimeout: config.Defaults.OpenVPN.AuthPendingTimeout,
			CommandTimeout:     config.Defaults.OpenVPN.CommandTimeout,
		},
	}
}

func TestValidateEnforceUniqueUserRequiresManagementClient(t *testing.T) {
	t.Parallel()

	conf := validConfig()
	conf.OpenVPN.EnforceUniqueUser = true
	conf.OpenVPN.OverrideUsername = true

	err := config.Validate(config.Plugin, &conf)

	require.EqualError(t, err, "openvpn.enforce-unique-user requires the OpenVPN management interface")
}

func validSSFConfig() config.Config {
	conf := validConfig()
	conf.SSF = config.Defaults.SSF
	conf.SSF.Enabled = true
	conf.SSF.Issuer = types.URL{URL: &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/realms/vpn"}}
	conf.SSF.Poll.Token = "token"

	return conf
}

func TestValidateSSF(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		modify func(conf *config.Config)
		err    string
	}{
		{
			"valid",
			func(*config.Config) {},
			"",
		},
		{
			"disabled ignores missing settings",
			func(conf *config.Config) {
				conf.SSF = config.SSF{}
			},
			"",
		},
		{
			"issuer falls back to oauth2.issuer",
			func(conf *config.Config) {
				conf.SSF.Issuer = types.URL{}
				conf.OAuth2.Issuer = types.URL{URL: &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/realms/vpn"}}
			},
			"",
		},
		{
			"issuer falls back to http oauth2.issuer",
			func(conf *config.Config) {
				conf.SSF.Issuer = types.URL{}
			},
			"ssf.issuer is empty, falling back to oauth2.issuer: invalid URL. only https:// scheme supported",
		},
		{
			"http issuer",
			func(conf *config.Config) {
				conf.SSF.Issuer = types.URL{URL: &url.URL{Scheme: "http", Host: "idp.example.com"}}
			},
			"ssf.issuer: invalid URL. only https:// scheme supported",
		},
		{
			"issuer without host",
			func(conf *config.Config) {
				conf.SSF.Issuer = types.URL{URL: &url.URL{Scheme: "https", Path: "/realms/vpn"}}
			},
			"ssf.issuer: invalid URL. host is missing",
		},
		{
			"client credentials instead of a poll token",
			func(conf *config.Config) {
				conf.SSF.Poll.Token = ""
			},
			"",
		},
		{
			"poll interval below 1s",
			func(conf *config.Config) {
				conf.SSF.Poll.Interval = 500 * time.Millisecond
			},
			"ssf.poll.interval must be at least 1s",
		},
		{
			"zero poll max events",
			func(conf *config.Config) {
				conf.SSF.Poll.MaxEvents = 0
			},
			"ssf.poll.max-events must be greater than 0",
		},
		{
			"negative max age",
			func(conf *config.Config) {
				conf.SSF.MaxAge = -time.Second
			},
			"ssf.max-age must be greater than 0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := validSSFConfig()
			tc.modify(&conf)

			err := config.Validate(config.ManagementClient, &conf)
			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.EqualError(t, err, tc.err)
		})
	}
}

func TestValidateSSFRequiresManagementClient(t *testing.T) {
	t.Parallel()

	conf := validSSFConfig()

	err := config.Validate(config.Plugin, &conf)

	require.EqualError(t, err, "ssf.enabled requires the OpenVPN management interface")
}

func TestValidateRejectsUnusableValues(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		modify func(conf *config.Config)
		err    string
	}{
		{
			"zero auth pending timeout",
			func(conf *config.Config) { conf.OpenVPN.AuthPendingTimeout = 0 },
			"openvpn.auth-pending-timeout must be at least 1s",
		},
		{
			"auth pending timeout below 1s",
			func(conf *config.Config) { conf.OpenVPN.AuthPendingTimeout = 500 * time.Millisecond },
			"openvpn.auth-pending-timeout must be at least 1s",
		},
		{
			"negative command timeout",
			func(conf *config.Config) { conf.OpenVPN.CommandTimeout = -10 * time.Second },
			"openvpn.command-timeout must be greater than 0",
		},
		{
			"private key with auth style header",
			func(conf *config.Config) {
				conf.OAuth2.Client.Secret = ""
				conf.OAuth2.Client.PrivateKey = "key"
				conf.OAuth2.AuthStyle = config.OAuth2AuthStyle(oauth2.AuthStyleInHeader)
			},
			"oauth2.auth-style=header can't be used with oauth2.client.private-key",
		},
		{
			"base URL with query",
			func(conf *config.Config) { conf.HTTP.BaseURL.RawQuery = "x=1" },
			"http.baseurl must not have a query or a fragment",
		},
		{
			"base URL with fragment",
			func(conf *config.Config) { conf.HTTP.BaseURL.Fragment = "login" },
			"http.baseurl must not have a query or a fragment",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := validConfig()
			tc.modify(&conf)

			require.EqualError(t, config.Validate(config.ManagementClient, &conf), tc.err)
		})
	}
}
