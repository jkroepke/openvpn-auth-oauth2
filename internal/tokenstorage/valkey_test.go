package tokenstorage_test

import (
	"context"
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

	stored, err := server.Get(valkeyKeyPrefix + "client")
	require.NoError(t, err)
	assert.NotContains(t, stored, "token", "the token must be encrypted before it leaves the process")
	assert.Equal(t, time.Hour, server.TTL(valkeyKeyPrefix+"client"))

	token, err := storage.Get(ctx, "client")
	require.NoError(t, err)
	assert.Equal(t, "token", token)

	require.NoError(t, storage.Delete(ctx, "client"))

	_, err = storage.Get(ctx, "client")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyConsume(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "client", "token"))

	token, err := storage.Consume(ctx, "client")
	require.NoError(t, err)
	assert.Equal(t, "token", token)
	assert.False(t, server.Exists(valkeyKeyPrefix+"client"))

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
	server.SetTTL(valkeyKeyPrefix+"client", 0)
	time.Sleep(200 * time.Millisecond)

	require.True(t, server.Exists(valkeyKeyPrefix+"client"))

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

	_, err = other.Get(ctx, "client")
	require.Error(t, err)
	require.NotErrorIs(t, err, tokenstorage.ErrNotExists)
}

func TestValkeyMovedValue(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	storage, server := newValkey(t, time.Hour)

	require.NoError(t, storage.Set(ctx, "victim", "token"))

	stored, err := server.Get(valkeyKeyPrefix + "victim")
	require.NoError(t, err)
	require.NoError(t, server.Set(valkeyKeyPrefix+"attacker", stored))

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
