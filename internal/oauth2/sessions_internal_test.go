package oauth2

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
)

const testIssuer = "https://idp.example.com"

func newTestTokens(sid, email string) *idtoken.IDToken {
	claims := map[string]any{}
	if sid != "" {
		claims["sid"] = sid
	}

	return &idtoken.IDToken{
		IDTokenClaims: &idtoken.Claims{
			Issuer:  testIssuer,
			Subject: "alice-sub",
			EMail:   email,
			Claims:  claims,
		},
	}
}

func TestIdentityFromTokens(t *testing.T) {
	t.Parallel()

	user := types.UserInfo{Email: "userinfo@example.com"}

	for _, tc := range []struct {
		name     string
		tokens   *idtoken.IDToken
		expected sessionregistry.Identity
	}{
		{
			name:     "no tokens",
			expected: sessionregistry.Identity{Email: "userinfo@example.com"},
		},
		{
			name:     "no ID token",
			tokens:   &idtoken.IDToken{},
			expected: sessionregistry.Identity{Email: "userinfo@example.com"},
		},
		{
			name:   "all claims",
			tokens: newTestTokens("sid-1", "alice@example.com"),
			expected: sessionregistry.Identity{
				Issuer: testIssuer, Subject: "alice-sub", SessionID: "sid-1", Email: "alice@example.com",
			},
		},
		{
			name:     "email from UserInfo",
			tokens:   newTestTokens("", ""),
			expected: sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub", Email: "userinfo@example.com"},
		},
		{
			name: "sid is not a string",
			tokens: &idtoken.IDToken{IDTokenClaims: &idtoken.Claims{
				Issuer:  testIssuer,
				Subject: "alice-sub",
				Claims:  map[string]any{"sid": 1},
			}},
			expected: sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub", Email: "userinfo@example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, identityFromTokens(tc.tokens, user))
		})
	}
}

func TestRegisterClient(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	identity := sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub"}

	t.Run("records identity", func(t *testing.T) {
		t.Parallel()

		client := Client{sessions: sessionregistry.New()}
		client.RegisterClient(ctx, logger, state.ClientIdentifier{CID: 3, SessionID: "ovpn-1"}, "alice", identity)

		entries := client.sessions.Lookup(identity)
		require.Len(t, entries, 1)
		assert.Equal(t, uint64(3), entries[0].CID)
		assert.Equal(t, "ovpn-1", entries[0].OpenVPNSessionID)
		assert.Equal(t, "alice", entries[0].Username)
		assert.WithinDuration(t, time.Now(), entries[0].AuthenticatedAt, time.Minute)
	})

	t.Run("skips client without identity", func(t *testing.T) {
		t.Parallel()

		client := Client{sessions: sessionregistry.New()}
		client.RegisterClient(ctx, logger, state.ClientIdentifier{CID: 3}, "alice", sessionregistry.Identity{})

		assert.Equal(t, 0, client.sessions.Len())
	})

	t.Run("without registry", func(t *testing.T) {
		t.Parallel()

		conf := config.Defaults
		client := Client{conf: &conf}

		client.RegisterClient(ctx, logger, state.ClientIdentifier{CID: 3}, "alice", identity)
		client.ClientDisconnect(ctx, logger, connection.Client{CID: 3})
	})
}

func TestClientDisconnectRetainsSessionWithUseSessionID(t *testing.T) {
	t.Parallel()

	identity := sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub"}

	for _, tc := range []struct {
		name         string
		refresh      bool
		useSessionID bool
		dormant      bool
	}{
		{name: "refresh disabled"},
		{name: "refresh by CID", refresh: true},
		{name: "refresh by session ID", refresh: true, useSessionID: true, dormant: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = tc.refresh
			conf.OAuth2.Refresh.ValidateUser = false
			conf.OAuth2.Refresh.UseSessionID = tc.useSessionID

			client := Client{conf: &conf, storage: newInMemoryStorage(t), sessions: sessionregistry.New()}
			client.RegisterClient(t.Context(), slog.New(slog.DiscardHandler), state.ClientIdentifier{CID: 3, SessionID: "ovpn-1"}, "alice", identity)
			client.ClientDisconnect(t.Context(), slog.New(slog.DiscardHandler), connection.Client{CID: 3, SessionID: "ovpn-1"})

			entries := client.sessions.Lookup(identity)
			if !tc.dormant {
				assert.Empty(t, entries)

				return
			}

			require.Len(t, entries, 1)
			assert.False(t, entries[0].Connected)
			assert.Equal(t, "ovpn-1", entries[0].OpenVPNSessionID)
		})
	}
}

func TestAcceptOAuth2ClientRegistersAndStoresIdentity(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = false

	storage := newInMemoryStorage(t)
	client := Client{conf: &conf, openvpn: &failingOpenVPNClient{}, storage: storage, sessions: sessionregistry.New()}

	client.acceptOAuth2Client(ctx, httptest.NewRecorder(), codeExchangeRequest{
		logger:   slog.New(slog.DiscardHandler),
		clientID: "1",
		session:  state.State{Client: state.ClientIdentifier{CID: 1, KID: 2}},
		tokens:   newTestTokens("sid-1", "alice@example.com"),
		username: "alice",
	}, "profile")

	identity := sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub", SessionID: "sid-1", Email: "alice@example.com"}

	entries := client.sessions.Lookup(identity)
	require.Len(t, entries, 1)
	assert.Equal(t, uint64(1), entries[0].CID)

	refreshToken, err := storage.Get(ctx, "1")
	require.NoError(t, err)

	token, err := decodeInternalRefreshToken(refreshToken)
	require.NoError(t, err)
	assert.Equal(t, internalRefreshToken{Identity: identity, Username: "alice", ClientConfigNames: []string{"profile"}}, token)

	// A silent re-authentication restores the identity without a provider round trip.
	result, ok, err := client.RefreshClientAuth(ctx, slog.New(slog.DiscardHandler), connection.Client{CID: 1, Reason: "REAUTH"})
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, identity, result.Identity)
	assert.Equal(t, "alice", result.User.Username)
}

func TestAcceptOAuth2ClientDoesNotRegisterOnAcceptError(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	client := Client{
		conf:     &conf,
		openvpn:  &failingOpenVPNClient{acceptErr: context.Canceled},
		storage:  newInMemoryStorage(t),
		sessions: sessionregistry.New(),
	}

	client.acceptOAuth2Client(t.Context(), httptest.NewRecorder(), codeExchangeRequest{
		logger:  slog.New(slog.DiscardHandler),
		session: state.State{Client: state.ClientIdentifier{CID: 1, KID: 2}},
		tokens:  newTestTokens("", ""),
	})

	assert.Equal(t, 0, client.sessions.Len())
}

func TestRefreshClientAuthProviderTokenKeepsIdentity(t *testing.T) {
	t.Parallel()

	stored := sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub", SessionID: "sid-1", Email: "alice@example.com"}

	for _, tc := range []struct {
		refreshed *idtoken.IDToken
		expected  sessionregistry.Identity
		name      string
	}{
		{
			name:      "refresh without ID token",
			refreshed: &idtoken.IDToken{},
			expected:  stored,
		},
		{
			name:      "refresh with new sid",
			refreshed: newTestTokens("sid-2", ""),
			expected:  sessionregistry.Identity{Issuer: testIssuer, Subject: "alice-sub", SessionID: "sid-2", Email: "alice@example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = true
			conf.OAuth2.Refresh.ValidateUser = true
			conf.OAuth2.Nonce = false
			conf.OAuth2.UserInfo = false
			conf.OAuth2.OpenVPNUsername = ""

			storage := newInMemoryStorage(t)
			storedToken, err := encodeProviderRefreshToken(providerRefreshToken{RefreshToken: "refresh-1", Identity: stored})
			require.NoError(t, err)
			require.NoError(t, storage.Set(ctx, "7", storedToken))

			client := Client{conf: &conf, storage: storage, provider: &refreshProvider{tokens: tc.refreshed}}

			result, ok, err := client.RefreshClientAuth(ctx, slog.New(slog.DiscardHandler), connection.Client{CID: 7, CommonName: "alice", Reason: "REAUTH"})
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, tc.expected, result.Identity)

			rotatedToken, err := storage.Get(ctx, "7")
			require.NoError(t, err)

			rotated, err := decodeProviderRefreshToken(rotatedToken)
			require.NoError(t, err)
			assert.Equal(t, providerRefreshToken{RefreshToken: "refresh-2", Identity: tc.expected}, rotated)
		})
	}
}

// refreshProvider is a [Provider] whose refresh returns a fixed token set.
type refreshProvider struct {
	tokens *idtoken.IDToken
}

func (p *refreshProvider) CheckUser(context.Context, state.State, types.UserInfo, *idtoken.IDToken) error {
	return nil
}

func (p *refreshProvider) GetProviderConfig() (types.ProviderConfig, error) {
	return types.ProviderConfig{}, nil
}

func (p *refreshProvider) GetName() string {
	return "refresh"
}

func (p *refreshProvider) GetRefreshToken(*idtoken.IDToken) (string, error) {
	return "refresh-2", nil
}

func (p *refreshProvider) GetUser(context.Context, *slog.Logger, *idtoken.IDToken, *types.UserInfo) (types.UserInfo, error) {
	return types.UserInfo{}, nil
}

func (p *refreshProvider) Refresh(context.Context, rp.RelyingParty, string) (*idtoken.IDToken, error) {
	return p.tokens, nil
}

func (p *refreshProvider) RevokeRefreshToken(context.Context, rp.RelyingParty, string) error {
	return nil
}

func TestRevokeRefreshState(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		entry        sessionregistry.Entry
		storedKey    string
		expectErr    bool
		refresh      bool
		useSessionID bool
	}{
		{name: "refresh disabled", entry: sessionregistry.Entry{CID: 7, Connected: true}, storedKey: "7"},
		{name: "by CID", refresh: true, entry: sessionregistry.Entry{CID: 7, Connected: true}, storedKey: "7"},
		{
			name: "by session ID", refresh: true, useSessionID: true,
			entry: sessionregistry.Entry{CID: 7, OpenVPNSessionID: "ovpn-1", Connected: true}, storedKey: "ovpn-1",
		},
		{
			name: "dormant by session ID", refresh: true, useSessionID: true,
			entry: sessionregistry.Entry{OpenVPNSessionID: "ovpn-1"}, storedKey: "ovpn-1",
		},
		{
			name: "dormant without session ID", refresh: true, useSessionID: true,
			entry: sessionregistry.Entry{}, storedKey: "0", expectErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			conf := config.Defaults
			conf.OAuth2.Refresh.Enabled = tc.refresh
			conf.OAuth2.Refresh.ValidateUser = false
			conf.OAuth2.Refresh.UseSessionID = tc.useSessionID

			storage := newInMemoryStorage(t)
			require.NoError(t, storage.Set(ctx, tc.storedKey, types.EmptyToken))

			client := Client{conf: &conf, storage: storage}
			err := client.RevokeRefreshState(ctx, slog.New(slog.DiscardHandler), tc.entry)

			_, getErr := storage.Get(ctx, tc.storedKey)

			switch {
			case tc.expectErr:
				require.Error(t, err)
				require.NoError(t, getErr)
			case !tc.refresh:
				require.NoError(t, err)
				require.NoError(t, getErr, "refresh state is kept when refresh is disabled")
			default:
				require.NoError(t, err)
				require.ErrorIs(t, getErr, tokenstorage.ErrNotExists)
			}

			// Deleting again is not an error.
			if !tc.expectErr {
				require.NoError(t, client.RevokeRefreshState(ctx, slog.New(slog.DiscardHandler), tc.entry))
			}
		})
	}
}

// slowRevocationProvider is a [refreshProvider] whose token revocation does not
// return before its context ends.
type slowRevocationProvider struct {
	refreshProvider

	revoked chan string
	release chan struct{}
}

func (p *slowRevocationProvider) RevokeRefreshToken(ctx context.Context, _ rp.RelyingParty, refreshToken string) error {
	select {
	case <-p.release:
		p.revoked <- refreshToken

		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestClientDisconnectDoesNotWaitForTheProvider(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = true

	storage := newInMemoryStorage(t)
	require.NoError(t, storage.Set(t.Context(), "7", "refresh-1"))

	provider := &slowRevocationProvider{revoked: make(chan string, 1), release: make(chan struct{})}
	client := Client{conf: &conf, storage: storage, provider: provider, revocations: make(chan struct{}, 1)}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		defer close(done)

		client.ClientDisconnect(ctx, slog.New(slog.DiscardHandler), connection.Client{CID: 7})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for ClientDisconnect")
	}

	_, err := storage.Get(t.Context(), "7")
	require.ErrorIs(t, err, tokenstorage.ErrNotExists)

	// The revocation goes on after the event was handled.
	cancel()
	close(provider.release)

	select {
	case refreshToken := <-provider.revoked:
		require.Equal(t, "refresh-1", refreshToken)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the revocation")
	}
}

// countingRevocationProvider is a [refreshProvider] that counts the token
// revocations running at the same time.
type countingRevocationProvider struct {
	refreshProvider

	running atomic.Int32
	total   atomic.Int32
	release chan struct{}
}

func (p *countingRevocationProvider) RevokeRefreshToken(context.Context, rp.RelyingParty, string) error {
	p.running.Add(1)
	defer p.running.Add(-1)

	p.total.Add(1)
	<-p.release

	return nil
}

func TestClientDisconnectLimitsParallelRevocations(t *testing.T) {
	t.Parallel()

	const clients = 3 * maxParallelRevocations

	conf := config.Defaults
	conf.OAuth2.Refresh.Enabled = true
	conf.OAuth2.Refresh.ValidateUser = true

	storage := newInMemoryStorage(t)

	synctest.Test(t, func(t *testing.T) {
		provider := &countingRevocationProvider{release: make(chan struct{})}
		client := Client{
			conf: &conf, storage: storage, provider: provider,
			revocations: make(chan struct{}, maxParallelRevocations),
		}

		for cid := range uint64(clients) {
			require.NoError(t, storage.Set(t.Context(), strconv.FormatUint(cid, 10), "refresh"))
			client.ClientDisconnect(t.Context(), slog.New(slog.DiscardHandler), connection.Client{CID: cid})
		}

		synctest.Wait()
		require.EqualValues(t, maxParallelRevocations, provider.running.Load())

		close(provider.release)
		synctest.Wait()
		require.EqualValues(t, clients, provider.total.Load())
	})
}
