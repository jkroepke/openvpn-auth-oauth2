//go:build unix

package httpserver_test

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/httpserver"
	"github.com/stretchr/testify/require"
)

const systemdSocketAddrEnv = "TEST_SYSTEMD_SOCKET_ADDR"

// TestSystemdSocketSurvivesReload runs itself in a child process, because
// systemd passes the socket as file descriptor 3.
//
//nolint:paralleltest // the child process sets LISTEN_PID
func TestSystemdSocketSurvivesReload(t *testing.T) {
	if addr := os.Getenv(systemdSocketAddrEnv); addr != "" {
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))

		// A reload creates a new server in the same process.
		for range 3 {
			serveSystemdSocketOnce(t, addr)
		}

		return
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	tcpListener, ok := listener.(*net.TCPListener)
	require.True(t, ok)

	socket, err := tcpListener.File()
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = socket.Close()
		_ = listener.Close()
	})

	//nolint:gosec // runs this test binary
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSystemdSocketSurvivesReload$", "-test.timeout=30s")

	cmd.Env = append(os.Environ(), systemdSocketAddrEnv+"="+listener.Addr().String())
	cmd.ExtraFiles = []*os.File{socket}

	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
}

func serveSystemdSocketOnce(t *testing.T, addr string) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	server := httpserver.NewHTTPServer(
		httpserver.ServerNameDefault, slog.New(slog.DiscardHandler), config.HTTP{}, http.NewServeMux(),
	)

	errCh := make(chan error, 1)

	go func() {
		errCh <- server.Listen(ctx)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr, nil)
	require.NoError(t, err)

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		require.NoError(t, <-errCh)
		require.NoError(t, err)
	}

	require.NoError(t, resp.Body.Close())

	cancel()
	require.NoError(t, <-errCh)
}
