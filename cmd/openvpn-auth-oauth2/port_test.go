package main

import (
	"math/rand/v2"
	"net"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// freeListener returns a closed listener whose address the daemon can use. Its
// port is outside the range that the operating system assigns, so no parallel
// test gets it before the daemon starts.
func freeListener(t *testing.T) net.Listener {
	t.Helper()

	const firstPort, lastPort = 10000, 30000

	for range 100 {
		port := firstPort + rand.IntN(lastPort-firstPort) //nolint:gosec // A test port needs no secure random number.

		listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}

		require.NoError(t, listener.Close())

		return listener
	}

	t.Fatal("no free port found")

	return nil
}
