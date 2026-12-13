package config_test

import (
	"encoding/json"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestOpenVPNConfigStrategyUnmarshalText(t *testing.T) {
	t.Parallel()

	var strategy config.OpenVPNConfigStrategy

	require.NoError(t, strategy.UnmarshalText([]byte("")))
	assert.Equal(t, config.OpenVPNConfigStrategyMerge, strategy)

	require.NoError(t, strategy.UnmarshalText([]byte("merge")))
	assert.Equal(t, config.OpenVPNConfigStrategyMerge, strategy)

	require.NoError(t, strategy.UnmarshalText([]byte("user-selector")))
	assert.Equal(t, config.OpenVPNConfigStrategyUserSelector, strategy)

	require.Error(t, strategy.UnmarshalText([]byte("selector")))
	require.Error(t, strategy.UnmarshalText([]byte("single")))
}

func TestOpenVPNConfigStrategyMarshalText(t *testing.T) {
	t.Parallel()

	strategy, err := config.OpenVPNConfigStrategyMerge.MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("merge"), strategy)

	strategy, err = config.OpenVPNConfigStrategyUserSelector.MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("user-selector"), strategy)

	_, err = config.OpenVPNConfigStrategy(-1).MarshalText()

	require.Error(t, err)
}

func TestOpenVPNConfigStrategyString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "merge", config.OpenVPNConfigStrategyMerge.String())
	assert.Equal(t, "user-selector", config.OpenVPNConfigStrategyUserSelector.String())

	assert.Panics(t, func() { _ = config.OpenVPNConfigStrategy(-1).String() }, "The code did not panic")
}

func TestOAuth2AuthStyleUnmarshalText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		value     string
		expected  config.OAuth2AuthStyle
		wantError bool
	}{
		{name: "auto", value: "auto", expected: config.OAuth2AuthStyle(oauth2.AuthStyleAutoDetect)},
		{name: "params", value: "params", expected: config.OAuth2AuthStyle(oauth2.AuthStyleInParams)},
		{name: "header", value: "header", expected: config.OAuth2AuthStyle(oauth2.AuthStyleInHeader)},
		{name: "unknown", value: "unknown", wantError: true},
		{name: "legacy auto", value: "AuthStyleAutoDetect", wantError: true},
		{name: "legacy params", value: "AuthStyleInParams", wantError: true},
		{name: "legacy header", value: "AuthStyleInHeader", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var actual config.OAuth2AuthStyle

			err := actual.UnmarshalText([]byte(tc.value))

			if tc.wantError {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestOAuth2AuthStyleMarshalText(t *testing.T) {
	t.Parallel()

	oAuth2AuthStyle, err := config.OAuth2AuthStyle(oauth2.AuthStyleInHeader).MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("header"), oAuth2AuthStyle)

	oAuth2AuthStyle, err = config.OAuth2AuthStyle(oauth2.AuthStyleInParams).MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("params"), oAuth2AuthStyle)

	oAuth2AuthStyle, err = config.OAuth2AuthStyle(oauth2.AuthStyleAutoDetect).MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("auto"), oAuth2AuthStyle)

	_, err = config.OAuth2AuthStyle(-1).MarshalText()

	require.Error(t, err)
}

func TestOAuth2AuthStyleString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "header", config.OAuth2AuthStyle(oauth2.AuthStyleInHeader).String())
	assert.Equal(t, "params", config.OAuth2AuthStyle(oauth2.AuthStyleInParams).String())
	assert.Equal(t, "auto", config.OAuth2AuthStyle(oauth2.AuthStyleAutoDetect).String())

	assert.Panics(t, func() { _ = config.OAuth2AuthStyle(-1).String() }, "The code did not panic")
}

func TestOAuth2AuthStyleGetAuthStyle(t *testing.T) {
	t.Parallel()

	oAuth2AuthStyle := config.OAuth2AuthStyle(oauth2.AuthStyleInHeader).AuthStyle()
	assert.Equal(t, oauth2.AuthStyleInHeader, oAuth2AuthStyle)

	oAuth2AuthStyle = config.OAuth2AuthStyle(oauth2.AuthStyleInParams).AuthStyle()
	assert.Equal(t, oauth2.AuthStyleInParams, oAuth2AuthStyle)

	oAuth2AuthStyle = config.OAuth2AuthStyle(oauth2.AuthStyleAutoDetect).AuthStyle()
	assert.Equal(t, oauth2.AuthStyleAutoDetect, oAuth2AuthStyle)
}

func TestOAuth2RefreshNonceUnmarshalText(t *testing.T) {
	t.Parallel()

	var refreshNonce config.OAuth2RefreshNonce

	require.NoError(t, refreshNonce.UnmarshalText([]byte("auto")))
	assert.Equal(t, config.OAuth2RefreshNonceAuto, refreshNonce)

	require.NoError(t, refreshNonce.UnmarshalText([]byte("empty")))
	assert.Equal(t, config.OAuth2RefreshNonceEmpty, refreshNonce)

	require.NoError(t, refreshNonce.UnmarshalText([]byte("equal")))
	assert.Equal(t, config.OAuth2RefreshNonceEqual, refreshNonce)

	require.Error(t, refreshNonce.UnmarshalText([]byte("unknown")))
}

func TestOAuth2RefreshNonceMarshalText(t *testing.T) {
	t.Parallel()

	refreshNonce, err := config.OAuth2RefreshNonceAuto.MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("auto"), refreshNonce)

	refreshNonce, err = config.OAuth2RefreshNonceEmpty.MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("empty"), refreshNonce)

	refreshNonce, err = config.OAuth2RefreshNonceEqual.MarshalText()

	require.NoError(t, err)
	assert.Equal(t, []byte("equal"), refreshNonce)

	refreshNonce, err = config.OAuth2RefreshNonceUnset.MarshalText()
	require.NoError(t, err)
	assert.Empty(t, refreshNonce)

	_, err = config.OAuth2RefreshNonce(-1).MarshalText()

	require.Error(t, err)
}

func TestOAuth2RefreshNonceString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "auto", config.OAuth2RefreshNonceAuto.String())
	assert.Equal(t, "empty", config.OAuth2RefreshNonceEmpty.String())
	assert.Equal(t, "equal", config.OAuth2RefreshNonceEqual.String())

	assert.Panics(t, func() { _ = config.OAuth2RefreshNonce(-1).String() }, "The code did not panic")
}

func TestConfigString(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	conf.HTTP.Secret = "HTTP_SECRET"
	conf.OpenVPN.Password = "OPENVPN_SECRET"
	conf.OAuth2.Client.Secret = "OAUTH_SECRET"
	conf.SSF.Poll.Token = "SSF_POLL_TOKEN"

	body := conf.String()

	require.JSONEq(t, `"***"`, extractJSONValue(t, body, "http", "secret"))
	require.JSONEq(t, `"***"`, extractJSONValue(t, body, "openvpn", "password"))
	require.JSONEq(t, `"***"`, extractJSONValue(t, body, "oauth2", "client", "secret"))
	require.NotContains(t, body, "HTTP_SECRET")
	require.NotContains(t, body, "OPENVPN_SECRET")
	require.JSONEq(t, `"***"`, extractJSONValue(t, body, "ssf", "poll", "token"))
	require.NotContains(t, body, "OAUTH_SECRET")
	require.NotContains(t, body, "SSF_POLL_TOKEN")
}

func TestHTTPMarshalJSON(t *testing.T) {
	t.Parallel()

	httpConfig := config.Defaults.HTTP
	httpConfig.Secret = "HTTP_SECRET"

	body, err := json.Marshal(httpConfig)
	require.NoError(t, err)

	require.JSONEq(t, `"***"`, extractJSONValue(t, string(body), "secret"))
	require.NotContains(t, string(body), "HTTP_SECRET")
}

func extractJSONValue(t *testing.T, body string, path ...string) string {
	t.Helper()

	var value any
	require.NoError(t, json.Unmarshal([]byte(body), &value))

	for _, key := range path {
		object, ok := value.(map[string]any)
		require.True(t, ok)

		value = object[key]
	}

	encodedValue, err := json.Marshal(value)
	require.NoError(t, err)

	return string(encodedValue)
}

func TestOpenVPNClientDenyText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		value    string
		expected config.OpenVPNClientDeny
	}{
		{value: "always", expected: config.OpenVPNClientDenyAlways},
		{value: "unauthorized-only", expected: config.OpenVPNClientDenyUnauthorizedOnly},
		{value: "UNAUTHORIZED-ONLY", expected: config.OpenVPNClientDenyUnauthorizedOnly},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Parallel()

			var actual config.OpenVPNClientDeny

			require.NoError(t, actual.UnmarshalText([]byte(tc.value)))
			assert.Equal(t, tc.expected, actual)
		})
	}

	var clientDeny config.OpenVPNClientDeny

	require.Error(t, clientDeny.UnmarshalText([]byte("")))
	require.Error(t, clientDeny.UnmarshalText([]byte("ignore")))

	assert.Equal(t, "always", config.OpenVPNClientDenyAlways.String())
	assert.Equal(t, "unauthorized-only", config.OpenVPNClientDenyUnauthorizedOnly.String())
	assert.Equal(t, config.OpenVPNClientDenyAlways, config.Defaults.OpenVPN.ClientDeny)

	_, err := config.OpenVPNClientDeny(-1).MarshalText()
	require.Error(t, err)
	assert.Panics(t, func() { _ = config.OpenVPNClientDeny(-1).String() })
}
