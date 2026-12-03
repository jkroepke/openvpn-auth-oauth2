package oauth2

import (
	"context"
	"net/http"
	"sync"
)

// providerErrors records the transport errors of the requests to the OIDC
// provider made while one callback request is handled.
//
// rp.CodeExchangeHandler passes a failed token exchange or userinfo request to
// the UnauthorizedHandler only as text, so the cause cannot be classified from
// the error. Recording transport errors where they happen tells an unreachable
// provider apart from a rejected login without matching message strings. See
// https://github.com/jkroepke/openvpn-auth-oauth2/issues/1121 and
// https://github.com/zitadel/oidc/issues/961.
type providerErrors struct {
	err error
	mu  sync.Mutex
}

type ctxProviderErrors struct{}

// withProviderErrors returns a context in which providerErrorTransport records
// transport errors.
func withProviderErrors(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxProviderErrors{}, &providerErrors{})
}

// providerError returns the first transport error recorded in ctx, or nil.
func providerError(ctx context.Context) error {
	recorder, ok := ctx.Value(ctxProviderErrors{}).(*providerErrors)
	if !ok {
		return nil
	}

	recorder.mu.Lock()
	defer recorder.mu.Unlock()

	return recorder.err
}

func (p *providerErrors) record(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.err == nil {
		p.err = err
	}
}

// providerErrorTransport records the errors of its round trips in the request
// context, if the context was prepared with withProviderErrors.
type providerErrorTransport struct {
	next http.RoundTripper
}

func (t providerErrorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		if recorder, ok := req.Context().Value(ctxProviderErrors{}).(*providerErrors); ok {
			recorder.record(err)
		}
	}

	return resp, err //nolint:wrapcheck // a RoundTripper must return the error unchanged
}

// withProviderErrorRecording returns a copy of httpClient whose transport
// records errors with providerErrorTransport.
func withProviderErrorRecording(httpClient *http.Client) *http.Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	next := httpClient.Transport
	if next == nil {
		next = http.DefaultTransport
	}

	recording := *httpClient
	recording.Transport = providerErrorTransport{next: next}

	return &recording
}
