package oauth2

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

type failingTransport struct {
	err error
}

func (t failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, t.err
}

func TestProviderErrorTransport(t *testing.T) {
	t.Parallel()

	errFirst := errors.New("first")
	transport := &failingTransport{err: errFirst}
	httpClient := withProviderErrorRecording(&http.Client{Transport: transport})

	// Without a recorder in the context, nothing is recorded.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://idp.example.com", http.NoBody)
	require.NoError(t, err)

	_, err = httpClient.Transport.RoundTrip(req) //nolint:bodyclose // the transport returns no response
	require.ErrorIs(t, err, errFirst)
	require.NoError(t, providerError(req.Context()))

	// With a recorder, the first error is kept.
	ctx := withProviderErrors(t.Context())
	req = req.WithContext(ctx)

	_, err = httpClient.Transport.RoundTrip(req) //nolint:bodyclose // the transport returns no response
	require.ErrorIs(t, err, errFirst)

	transport.err = errors.New("second")

	_, err = httpClient.Transport.RoundTrip(req) //nolint:bodyclose // the transport returns no response
	require.Error(t, err)
	require.ErrorIs(t, providerError(ctx), errFirst)
}

func TestWithProviderErrorRecordingKeepsClientSettings(t *testing.T) {
	t.Parallel()

	checkRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	original := &http.Client{CheckRedirect: checkRedirect}

	recording := withProviderErrorRecording(original)
	require.NotSame(t, original, recording)
	require.Nil(t, original.Transport, "the original client must not be changed")
	require.NotNil(t, recording.CheckRedirect)
	require.IsType(t, providerErrorTransport{}, recording.Transport)

	require.IsType(t, providerErrorTransport{}, withProviderErrorRecording(nil).Transport)
}
