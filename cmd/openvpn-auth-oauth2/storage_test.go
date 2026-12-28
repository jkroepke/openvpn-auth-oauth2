package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTokenStorage(t *testing.T) {
	t.Parallel()

	newConfig := func(storageType, serverURL string) *config.Config {
		conf := config.Defaults
		conf.OAuth2.Refresh.Enabled = true
		conf.OAuth2.Refresh.Secret = testsuite.Secret
		conf.OAuth2.Refresh.Expires = time.Hour
		conf.Storage.Type = storageType
		conf.Storage.Valkey.URL = types.Secret("redis://" + serverURL)

		return &conf
	}

	t.Run("memory", func(t *testing.T) {
		t.Parallel()

		storage, err := newTokenStorage(newConfig(config.StorageTypeMemory, ""))
		require.NoError(t, err)

		t.Cleanup(func() { require.NoError(t, storage.Close()) })

		require.IsType(t, &tokenstorage.InMemory{}, storage)
	})

	t.Run("valkey", func(t *testing.T) {
		t.Parallel()

		server := miniredis.RunT(t)

		storage, err := newTokenStorage(newConfig(config.StorageTypeValkey, server.Addr()))
		require.NoError(t, err)

		t.Cleanup(func() { require.NoError(t, storage.Close()) })

		require.IsType(t, &tokenstorage.Valkey{}, storage)
		require.NoError(t, storage.Set(context.Background(), "client", "token"))
		require.Len(t, server.Keys(), 1)
		assert.True(t, strings.HasPrefix(server.Keys()[0], "openvpn-auth-oauth2:refresh:"))
	})

	t.Run("valkey unreachable", func(t *testing.T) {
		t.Parallel()

		server := miniredis.RunT(t)
		addr := server.Addr()
		server.Close()

		_, err := newTokenStorage(newConfig(config.StorageTypeValkey, addr))
		require.Error(t, err)
	})
}
