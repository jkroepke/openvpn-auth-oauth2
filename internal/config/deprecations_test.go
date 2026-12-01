package config_test

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/stretchr/testify/require"
)

func TestDeprecationsDefaults(t *testing.T) {
	t.Parallel()

	require.Empty(t, config.Defaults.Deprecations())
}

func TestDeprecationsRefreshNonceFlag(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"auto", "empty", "equal"} {
		t.Run(value, func(t *testing.T) {
			t.Parallel()

			conf := config.Defaults
			require.NoError(t, conf.ReadFromFlagAndEnvironment(
				[]string{"openvpn-auth-oauth2", "--oauth2.refresh-nonce=" + value}, io.Discard,
			))

			warnings := conf.Deprecations()
			require.Len(t, warnings, 1)
			require.Contains(t, warnings[0], "oauth2.refresh-nonce is deprecated")
		})
	}
}

func TestDeprecationsRefreshNonceEnvironment(t *testing.T) {
	t.Setenv("OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_NONCE", "auto")

	conf := config.Defaults
	require.NoError(t, conf.ReadFromFlagAndEnvironment([]string{"openvpn-auth-oauth2"}, io.Discard))
	require.Len(t, conf.Deprecations(), 1)
}

func TestDeprecationsRefreshNonceConfigFile(t *testing.T) {
	t.Parallel()

	configFile := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configFile, []byte("oauth2:\n  refresh-nonce: auto\n"), 0o600))

	conf := config.Defaults
	require.NoError(t, conf.ReadFromConfigFile(configFile))
	require.Len(t, conf.Deprecations(), 1)
}
