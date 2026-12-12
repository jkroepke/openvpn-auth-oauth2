package tokenstorage_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const valkeyKeyPrefix = "openvpn-auth-oauth2:"

func newValkey(tb testing.TB, expires time.Duration) (*tokenstorage.Valkey, *miniredis.Miniredis) {
	tb.Helper()

	server := miniredis.RunT(tb)

	storage, err := tokenstorage.NewValkey(testsuite.Secret, expires, "redis://"+server.Addr(), valkeyKeyPrefix)
	require.NoError(tb, err)

	tb.Cleanup(func() {
		require.NoError(tb, storage.Close())
	})

	return storage, server
}

func TestValkey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "client", "token"))

	stored, err := server.Get(storage.ServerKey("client"))
	require.NoError(t, err)
	assert.NotContains(t, stored, "token", "the token must be encrypted before it leaves the process")
	assert.Equal(t, time.Hour, server.TTL(storage.ServerKey("client")))

	token, err := storage.Get(ctx, "client")
	require.NoError(t, err)
	assert.Equal(t, "token", token)

	require.NoError(t, storage.Delete(ctx, "client"))

	_, err = storage.Get(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyHashedKeys(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "session-id", "token"))

	keys := server.Keys()
	require.Len(t, keys, 1)
	assert.True(t, strings.HasPrefix(keys[0], valkeyKeyPrefix))
	assert.NotContains(t, keys[0], "session-id", "the server must not learn session IDs from its keys")
}

func TestValkeyConsume(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "client", "token"))

	token, err := storage.Consume(ctx, "client")
	require.NoError(t, err)
	assert.Equal(t, "token", token)
	assert.False(t, server.Exists(storage.ServerKey("client")))

	_, err = storage.Consume(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyExpired(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Minute)

	require.NoError(t, storage.Set(ctx, "client", "token"))
	server.FastForward(time.Minute)

	_, err := storage.Get(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyExpiryInsideValue(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, 100*time.Millisecond)

	require.NoError(t, storage.Set(ctx, "client", "token"))

	// Someone with write access removes the TTL on the server.
	server.SetTTL(storage.ServerKey("client"), 0)
	time.Sleep(200 * time.Millisecond)

	require.True(t, server.Exists(storage.ServerKey("client")))

	_, err := storage.Get(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeySharedBetweenInstances(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first, server := newValkey(t, time.Hour)

	second, err := tokenstorage.NewValkey(testsuite.Secret, time.Hour, "redis://"+server.Addr(), valkeyKeyPrefix)
	require.NoError(t, err)

	t.Cleanup(func() {
		require.NoError(t, second.Close())
	})

	require.NoError(t, first.Set(ctx, "client", "token"))

	token, err := second.Get(ctx, "client")
	require.NoError(t, err)
	assert.Equal(t, "token", token)
}

func TestValkeyWrongSecret(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	other, err := tokenstorage.NewValkey("another-secret-1", time.Hour, "redis://"+server.Addr(), valkeyKeyPrefix)
	require.NoError(t, err)

	t.Cleanup(func() {
		require.NoError(t, other.Close())
	})

	require.NoError(t, storage.Set(ctx, "client", "token"))

	// The keys are hashed with the secret, so an instance with another
	// secret does not see the entry at all.
	_, err = other.Get(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyMovedValue(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "victim", "token"))

	stored, err := server.Get(storage.ServerKey("victim"))
	require.NoError(t, err)
	require.NoError(t, server.Set(storage.ServerKey("attacker"), stored))

	_, err = storage.Get(ctx, "attacker")
	require.ErrorIs(t, err, crypto.ErrAuthenticationFailed, "a value must only decrypt under its own key")

	_, err = storage.Consume(ctx, "attacker")
	require.ErrorIs(t, err, crypto.ErrAuthenticationFailed)
}

func TestValkeyUnavailable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "client", "token"))
	storage.SetTimeout(100 * time.Millisecond)
	server.Close()

	_, err := storage.Get(ctx, "client")
	require.Error(t, err)
	require.NotErrorIs(t, err, tokenstorage.ErrNotExists, "an unreachable server must not look like a missing token")
}

func TestNewValkeyInvalidURL(t *testing.T) {
	t.Parallel()

	_, err := tokenstorage.NewValkey(testsuite.Secret, time.Hour, "http://user:secret@localhost", valkeyKeyPrefix)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret")
}

func TestValkeyUnavailableFailsFast(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	server.Close()

	start := time.Now()
	_, err := storage.Get(ctx, "client")
	require.Error(t, err)
	assert.Less(t, time.Since(start), time.Second, "a read must not be retried until the timeout")
}

func TestParseValkeyURL(t *testing.T) {
	t.Parallel()

	t.Run("standalone", func(t *testing.T) {
		t.Parallel()

		option, err := tokenstorage.ParseValkeyURL("valkeys://user:secret@valkey.example.com:6379/2")
		require.NoError(t, err)

		assert.Equal(t, []string{"valkey.example.com:6379"}, option.InitAddress)
		assert.Equal(t, 2, option.SelectDB)
		assert.Equal(t, "valkey.example.com", option.TLSConfig.ServerName)
		assert.True(t, option.DisableCache)
		assert.True(t, option.DisableRetry)
		assert.Empty(t, option.Sentinel.MasterSet)
	})

	t.Run("sentinel gets tls and credentials", func(t *testing.T) {
		t.Parallel()

		option, err := tokenstorage.ParseValkeyURL(
			"valkeys://user:secret@sentinel-0.example.com:26379?master_set=main&addr=sentinel-1.example.com:26379",
		)
		require.NoError(t, err)

		assert.Equal(t, []string{"sentinel-0.example.com:26379", "sentinel-1.example.com:26379"}, option.InitAddress)
		assert.Equal(t, "main", option.Sentinel.MasterSet)
		assert.Equal(t, "user", option.Sentinel.Username)
		assert.Equal(t, "secret", option.Sentinel.Password)
		require.NotNil(t, option.Sentinel.TLSConfig)
		assert.Empty(t, option.Sentinel.TLSConfig.ServerName, "each sentinel is verified against its own address")
		assert.Empty(t, option.TLSConfig.ServerName, "the master is verified against the address sentinel returns")
	})

	t.Run("invalid url hides the password", func(t *testing.T) {
		t.Parallel()

		_, err := tokenstorage.ParseValkeyURL("http://user:secret@localhost")
		require.ErrorIs(t, err, tokenstorage.ErrInvalidValkeyURL)
		assert.NotContains(t, err.Error(), "secret")
	})
}
