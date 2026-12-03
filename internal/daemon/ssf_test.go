//nolint:testpackage // Tests exercise the unexported SSF receiver setup.
package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/ssf"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/ssf/ssftest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"
)

type eventRecorder struct {
	events []ssf.Event
	mu     sync.Mutex
}

func (r *eventRecorder) HandleEvent(_ context.Context, event ssf.Event) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.events = append(r.events, event)

	return 1, nil
}

func (r *eventRecorder) handled() []ssf.Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]ssf.Event(nil), r.events...)
}

func ssfConfig(t *testing.T, transmitter *ssftest.Transmitter) *config.Config {
	t.Helper()

	issuer, err := types.NewURL(transmitter.Issuer())
	require.NoError(t, err)

	conf := config.Defaults
	conf.SSF.Enabled = true
	conf.SSF.Issuer = issuer
	conf.SSF.Poll.Token = types.Secret(transmitter.Token())
	conf.SSF.Poll.Interval = 10 * time.Millisecond

	return &conf
}

func TestSetupSSFReceiver(t *testing.T) {
	t.Parallel()

	transmitter := ssftest.New(t, ssftest.WithIssuerPath("/realms/vpn"))
	recorder := &eventRecorder{}

	conf := ssfConfig(t, transmitter)

	receiver, err := setupSSFReceiver(t.Context(), slog.New(slog.DiscardHandler), conf, transmitter.Client(), ssfTokenSource(conf, nil), recorder, nil)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- receiver.Run(ctx) }()

	jti := transmitter.EmitSessionRevoked(t, ssftest.IssSub("https://idp.example.com", "user-1"))

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Contains(collect, transmitter.Acked(), jti)
	}, 5*time.Second, 10*time.Millisecond)

	cancel()
	require.NoError(t, <-done)

	events := recorder.handled()
	require.Len(t, events, 1)
	assert.Equal(t, ssf.Subject{Issuer: "https://idp.example.com", Subject: "user-1"}, events[0].Subject)
}

func TestSetupSSFReceiverDiscoveryError(t *testing.T) {
	t.Parallel()

	transmitter := ssftest.New(t)
	conf := ssfConfig(t, transmitter)
	conf.SSF.Poll.Token = "wrong"

	_, err := setupSSFReceiver(t.Context(), slog.New(slog.DiscardHandler), conf, transmitter.Client(), ssfTokenSource(conf, nil), &eventRecorder{}, nil)
	require.ErrorContains(t, err, "discover SSF transmitter")
	require.ErrorContains(t, err, "401")
}

type credentialsRecorder struct {
	scopes []string
	calls  int
}

func (r *credentialsRecorder) ClientCredentialsToken(_ context.Context, scopes ...string) (*xoauth2.Token, error) {
	r.calls++
	r.scopes = scopes

	return &xoauth2.Token{AccessToken: "client-credentials", Expiry: time.Now().Add(time.Hour)}, nil
}

func TestSSFTokenSource(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	conf.SSF.Poll.Token = "static"

	token, err := ssfTokenSource(&conf, nil).Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "static", token.AccessToken)

	recorder := &credentialsRecorder{}
	tokens := ssfTokenSource(&config.Defaults, recorder)

	for range 3 {
		token, err = tokens.Token(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "client-credentials", token.AccessToken)
	}

	assert.Equal(t, 1, recorder.calls, "a token is reused until it expires")
	assert.Equal(t, []string{"ssf.read"}, recorder.scopes)
}

// failingTransport fails the first failures requests, like a transmitter
// that is unreachable for a moment.
type failingTransport struct {
	next     http.RoundTripper
	failures int
	mu       sync.Mutex
}

func (f *failingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	failing := f.failures > 0
	f.failures--
	f.mu.Unlock()

	if failing {
		return nil, errors.New("connection refused")
	}

	return f.next.RoundTrip(req)
}

func TestSSFReceiverService(t *testing.T) {
	t.Parallel()

	t.Run("first start fails on discovery errors", func(t *testing.T) {
		t.Parallel()

		transmitter := ssftest.New(t)
		client := *transmitter.Client()
		client.Transport = &failingTransport{next: client.Transport, failures: 1}
		conf := ssfConfig(t, transmitter)

		_, err := ssfReceiverService(t.Context(), slog.New(slog.DiscardHandler), conf, nil, false,
			func(ctx context.Context) (*ssf.Receiver, error) {
				return setupSSFReceiver(ctx, slog.New(slog.DiscardHandler), conf, &client, ssf.StaticToken(transmitter.Token()), &eventRecorder{}, nil)
			},
		)
		require.ErrorContains(t, err, "connection refused")
	})

	t.Run("reload retries discovery", func(t *testing.T) {
		t.Parallel()

		transmitter := ssftest.New(t)
		client := *transmitter.Client()
		client.Transport = &failingTransport{next: client.Transport, failures: 3}
		conf := ssfConfig(t, transmitter)
		recorder := &eventRecorder{}

		run, err := ssfReceiverService(t.Context(), slog.New(slog.DiscardHandler), conf, nil, true,
			func(ctx context.Context) (*ssf.Receiver, error) {
				return setupSSFReceiver(ctx, slog.New(slog.DiscardHandler), conf, &client, ssf.StaticToken(transmitter.Token()), recorder, nil)
			},
		)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)

		go func() { done <- run(ctx) }()

		jti := transmitter.EmitSessionRevoked(t, ssftest.IssSub("https://idp.example.com", "user-1"))

		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			assert.Contains(collect, transmitter.Acked(), jti)
		}, 5*time.Second, 10*time.Millisecond)

		cancel()
		require.NoError(t, <-done)
		assert.Len(t, recorder.handled(), 1)
	})
}

func TestSSFKeySetDropsRetiredKeys(t *testing.T) {
	t.Parallel()

	const ttl = 100 * time.Millisecond

	transmitter := ssftest.New(t)
	verifier := ssf.NewVerifier(ssf.VerifierConfig{
		KeySet:   newSSFKeySet(transmitter.Client(), transmitter.JWKSURI(), ttl),
		Issuer:   transmitter.Issuer(),
		Audience: transmitter.Audience(),
		MaxAge:   time.Hour,
	})

	oldToken := transmitter.Sign(t, transmitter.NewSessionRevoked(ssftest.IssSub("https://idp.example.com", "user-1")))

	_, err := verifier.Verify(t.Context(), oldToken)
	require.NoError(t, err)

	transmitter.RotateKey(t)
	transmitter.RetireKeys()

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		_, err := verifier.Verify(t.Context(), oldToken)

		var verifyErr *ssf.Error
		if assert.ErrorAs(collect, err, &verifyErr) {
			assert.Equal(collect, ssf.ErrorCodeInvalidKey, verifyErr.Code)
		}
	}, 5*time.Second, ttl/2, "a SET signed with a retired key must be rejected once the cache expired")

	_, err = verifier.Verify(t.Context(), transmitter.Sign(t, transmitter.NewSessionRevoked(ssftest.IssSub("https://idp.example.com", "user-1"))))
	require.NoError(t, err)
}
