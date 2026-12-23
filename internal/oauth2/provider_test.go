package oauth2_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/generic"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/github"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/google"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testlogger"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/nettest"
)

func TestNewProvider(t *testing.T) {
	t.Parallel()

	clientListener, err := nettest.NewLocalListener("tcp")
	require.NoError(t, err)

	conf := config.Config{}
	_, resourceServerURL, clientCredentials := testsuite.New(&conf).SetupOIDCServer(t, clientListener, nil)

	tests := []struct {
		name string
		conf config.Config
		err  string
	}{
		{
			"default",
			config.Config{
				HTTP: config.HTTP{BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}},
				OAuth2: config.OAuth2{
					Issuer:    resourceServerURL,
					Provider:  generic.Name,
					Client:    clientCredentials,
					Endpoints: config.OAuth2Endpoints{},
				},
			},
			"",
		},
		{
			"with custom discovery",
			config.Config{
				HTTP: config.HTTP{BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}},
				OAuth2: config.OAuth2{
					Issuer:   resourceServerURL,
					Provider: generic.Name,
					Client:   clientCredentials,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/.well-known/openid-configuration"}},
					},
				},
			},
			"",
		},
		{
			"with invalid custom discovery",
			config.Config{
				HTTP: config.HTTP{BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}},
				OAuth2: config.OAuth2{
					Issuer:   resourceServerURL,
					Provider: generic.Name,
					Client:   clientCredentials,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/.well-known/openid-config"}},
					},
				},
			},
			"error OIDC provider: OpenID Provider Configuration Discovery has failed\nhttp status not ok: 404 Not Found 404 page not found",
		},
		{
			"with custom endpoints",
			config.Config{
				HTTP: config.HTTP{BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}},
				OAuth2: config.OAuth2{
					Issuer:   resourceServerURL,
					Provider: generic.Name,
					Client:   clientCredentials,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/.well-known/openid-configuration"}},
						Auth:      types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/authorize"}},
						Token:     types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/token"}},
					},
				},
			},
			"",
		},
		{
			name: "with missing custom endpoints",
			conf: config.Config{
				HTTP: config.HTTP{
					BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}},
				},
				OAuth2: config.OAuth2{
					Issuer:   resourceServerURL,
					Provider: generic.Name,
					Client:   clientCredentials,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/.well-known/openid-configuration"}},
						Auth:      types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/authorize"}},
					},
				},
			},
			err: "error fetch configuration for provider generic: both oauth2.endpoints.tokenUrl and oauth2.endpoints.authUrl are required",
		},
		{
			name: "with pkce",
			conf: config.Config{
				HTTP: config.HTTP{BaseURL: types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}},
				OAuth2: config.OAuth2{
					Issuer:   resourceServerURL,
					Provider: generic.Name,
					PKCE:     true,
					Client:   clientCredentials,
					Endpoints: config.OAuth2Endpoints{
						Discovery: types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/.well-known/openid-configuration"}},
						Auth:      types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/authorize"}},
						Token:     types.URL{URL: &url.URL{Scheme: resourceServerURL.Scheme, Host: resourceServerURL.Host, Path: "/token"}},
					},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			logger := testlogger.New()

			var (
				err      error
				provider oauth2.Provider
			)

			switch tc.conf.OAuth2.Provider {
			case generic.Name:
				provider, err = generic.NewProvider(ctx, &tc.conf, http.DefaultClient)
			case github.Name:
				provider, err = github.NewProvider(ctx, &tc.conf, http.DefaultClient)
			case google.Name:
				provider, err = google.NewProvider(ctx, &tc.conf, http.DefaultClient)
			default:
				t.Fatal("unknown oauth2 provider: " + tc.conf.OAuth2.Provider)
			}

			require.NoError(t, err)

			oAuth2Client, err := oauth2.New(
				ctx,
				logger.Logger(),
				&tc.conf,
				http.DefaultClient,
				testsuite.NewFakeStorage(),
				testsuite.NewCipher(t),
				provider,
				testsuite.NewFakeOpenVPNClient(),
				nil,
			)
			if tc.err != "" {
				require.Error(t, err)
				assert.Equal(t, tc.err, strings.TrimSpace(err.Error()))

				return
			}

			assert.Equal(t, oAuth2Client.OAuthConfig().ClientID, tc.conf.OAuth2.Client.ID)
			assert.Equal(t, oAuth2Client.OAuthConfig().ClientSecret, tc.conf.OAuth2.Client.Secret.String())

			if !tc.conf.OAuth2.Endpoints.Auth.IsEmpty() {
				assert.Equal(t, oAuth2Client.OAuthConfig().Endpoint.AuthURL, tc.conf.OAuth2.Endpoints.Auth.String())
			} else {
				assert.NotEmpty(t, oAuth2Client.OAuthConfig().Endpoint.AuthURL)
			}

			if !tc.conf.OAuth2.Endpoints.Token.IsEmpty() {
				assert.Equal(t, oAuth2Client.OAuthConfig().Endpoint.TokenURL, tc.conf.OAuth2.Endpoints.Token.String())
			} else {
				assert.NotEmpty(t, oAuth2Client.OAuthConfig().Endpoint.TokenURL)
			}
		})
	}
}

func TestNewGitHubProviderWarnsWithoutValidation(t *testing.T) {
	t.Parallel()

	const warning = "every GitHub account can sign in"

	for _, tc := range []struct {
		name     string
		validate config.OAuth2Validate
		warn     bool
	}{
		{name: "no validation", warn: true},
		{name: "groups", validate: config.OAuth2Validate{Groups: types.StringSlice{"my-org"}}},
		{name: "expression", validate: config.OAuth2Validate{Expression: "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := config.Defaults
			conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: "http", Host: "localhost"}}
			conf.HTTP.Secret = testsuite.Secret
			conf.OAuth2.Provider = github.Name
			conf.OAuth2.Client = config.OAuth2Client{ID: "id", Secret: "secret"}
			conf.OAuth2.Validate = tc.validate

			provider, err := github.NewProvider(t.Context(), &conf, http.DefaultClient)
			require.NoError(t, err)

			logger := testlogger.New()

			_, err = oauth2.New(
				t.Context(),
				logger.Logger(),
				&conf,
				http.DefaultClient,
				testsuite.NewFakeStorage(),
				testsuite.NewCipher(t),
				provider,
				testsuite.NewFakeOpenVPNClient(),
				nil,
			)
			require.NoError(t, err)

			if tc.warn {
				assert.Contains(t, logger.String(), warning)
			} else {
				assert.NotContains(t, logger.String(), warning)
			}
		})
	}
}
