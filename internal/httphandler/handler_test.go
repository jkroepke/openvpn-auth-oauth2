package httphandler_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/httphandler"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/generic"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testlogger"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/stretchr/testify/require"
)

func TestAssets(t *testing.T) {
	t.Parallel()

	logger := testlogger.New()

	conf := config.Defaults
	conf.OAuth2.Issuer = types.URL{URL: &url.URL{Scheme: config.SchemeHTTP, Host: "localhost"}}
	conf.OAuth2.Endpoints.Discovery = conf.OAuth2.Issuer
	conf.OAuth2.Endpoints.Auth = conf.OAuth2.Issuer
	conf.OAuth2.Endpoints.Token = conf.OAuth2.Issuer
	conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: config.SchemeHTTP, Host: "localhost:9000"}}

	provider, err := generic.NewProvider(t.Context(), &conf, http.DefaultClient)
	require.NoError(t, err)

	stateCrypto, err := crypto.New(conf.HTTP.Secret.String())
	require.NoError(t, err)
	oAuth2Client, err := oauth2.New(
		t.Context(),
		logger.Logger(),
		&conf,
		http.DefaultClient,
		testsuite.NewFakeStorage(),
		stateCrypto,
		provider,
		testsuite.NewFakeOpenVPNClient(),
		nil,
	)
	require.NoError(t, err)

	ready := false
	handler := httphandler.New(&conf, oAuth2Client, func() bool { return ready })

	require.HTTPStatusCode(t, handler.ServeHTTP, http.MethodGet, "/ready", nil, http.StatusServiceUnavailable)

	ready = true

	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/ready", nil)
	require.HTTPStatusCode(t, handler.ServeHTTP, http.MethodGet, "/", nil, http.StatusNotFound)
	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/assets/favicon.svg", nil)
	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/assets/i18n/de.json", nil)
	// i18n.js asks for the language code, not the country code.
	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/assets/i18n/uk.json", nil)
}

func TestCustomAssets(t *testing.T) {
	t.Parallel()

	logger := testlogger.New()

	conf := config.Defaults
	conf.OAuth2.Issuer = types.URL{URL: &url.URL{Scheme: config.SchemeHTTP, Host: "localhost"}}
	conf.OAuth2.Endpoints.Discovery = conf.OAuth2.Issuer
	conf.OAuth2.Endpoints.Auth = conf.OAuth2.Issuer
	conf.OAuth2.Endpoints.Token = conf.OAuth2.Issuer
	conf.HTTP.BaseURL = types.URL{URL: &url.URL{Scheme: config.SchemeHTTP, Host: "localhost:9000"}}
	conf.HTTP.BaseURL.Path = "/custom"

	provider, err := generic.NewProvider(t.Context(), &conf, http.DefaultClient)
	require.NoError(t, err)

	stateCrypto, err := crypto.New(conf.HTTP.Secret.String())
	require.NoError(t, err)
	oAuth2Client, err := oauth2.New(
		t.Context(),
		logger.Logger(),
		&conf,
		http.DefaultClient,
		testsuite.NewFakeStorage(),
		stateCrypto,
		provider,
		testsuite.NewFakeOpenVPNClient(),
		nil,
	)
	require.NoError(t, err)

	conf.HTTP.AssetPath = types.FS{
		FS: fstest.MapFS{
			"index.txt": &fstest.MapFile{
				Data: []byte("index"),
			},
			"style.css": &fstest.MapFile{
				Data: []byte("custom-style"),
			},
		},
	}

	handler := httphandler.New(&conf, oAuth2Client)

	require.HTTPBodyContains(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/index.txt", nil, "index")
	require.HTTPBodyContains(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/style.css", nil, "custom-style")
	require.HTTPBodyNotContains(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/style.css", nil, "--color-primary")

	// Files missing in http.assets-path fall back to the embedded assets.
	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/favicon.svg", nil)
	require.HTTPSuccess(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/i18n/de.json", nil)
	require.HTTPStatusCode(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/missing.txt", nil, http.StatusNotFound)

	for _, path := range []string{"/custom/assets/style.css", "/custom/oauth2/start", "/custom/"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))

		require.Equal(t, "nosniff", recorder.Header().Get("X-Content-Type-Options"), path)
		require.Equal(t, "DENY", recorder.Header().Get("X-Frame-Options"), path)
		require.Equal(t, "no-referrer", recorder.Header().Get("Referrer-Policy"), path)
		require.Equal(t, "frame-ancestors 'none'", recorder.Header().Get("Content-Security-Policy"), path)
	}

	// Directories are not listed, neither from http.assets-path nor from the embedded assets.
	require.HTTPStatusCode(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/", nil, http.StatusNotFound)
	require.HTTPStatusCode(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/i18n/", nil, http.StatusNotFound)
	require.HTTPBodyNotContains(t, handler.ServeHTTP, http.MethodGet, "/custom/assets/i18n/", nil, "de.json")
}
