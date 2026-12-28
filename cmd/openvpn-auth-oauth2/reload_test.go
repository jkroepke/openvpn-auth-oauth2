package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/daemon"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testlogger"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testsuite"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/utils"
	"github.com/madflojo/testcerts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/nettest"
)

func TestReload(t *testing.T) {
	t.Parallel()

	managementInterface, err := nettest.NewLocalListener("tcp")
	require.NoError(t, err)

	httpListener := freeListener(t)

	conf := config.Config{}
	resourceServer, _, clientCredentials := testsuite.New(&conf).SetupOIDCServer(t, httpListener, nil)

	var providerDown atomic.Bool

	providerHandler := resourceServer.Config.Handler
	resourceServer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if providerDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		providerHandler.ServeHTTP(w, r)
	})

	buf := testlogger.NewSyncBuffer()

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	httpTransport := &http.Transport{}
	protocol := "http"

	httpClient := &http.Client{Transport: utils.NewUserAgentTransport(httpTransport)}
	httpClient.Jar = jar

	// Use an unbuffered channel so each signal is received before sending the next.
	termCh := make(chan os.Signal)
	runDone := make(chan struct{})

	var returnCode int

	go func() {
		args := []string{
			"openvpn-auth-oauth2",
			"--log.level=debug",
			"--debug.pprof",
			"--debug.listen=127.0.0.1:0",
			fmt.Sprintf("--http.baseurl=%s://%s", protocol, httpListener.Addr().String()),
			"--http.secret=" + testsuite.Secret,
			"--http.listen=" + httpListener.Addr().String(),
			"--http.assets-path=../../internal/ui/assets",
			"--openvpn.addr=tcp://" + managementInterface.Addr().String(),
			"--oauth2.openvpn-username=token.claims.sub",
			"--oauth2.issuer", resourceServer.URL,
			"--oauth2.client.id", clientCredentials.ID,
			"--oauth2.client.secret", clientCredentials.Secret.String(),
			"--oauth2.refresh.enabled=true",
			"--oauth2.refresh.secret=" + testsuite.Secret,
			"--oauth2.nonce=false",
		}

		returnCode = runLoop(args, buf, termCh)

		close(runDone)
	}()

	// Fail with the daemon logs instead of blocking if it exits before receiving a signal.
	sendSignal := func(sig os.Signal) {
		t.Helper()

		select {
		case <-runDone:
			t.Fatalf("daemon exited before receiving %s (code %d):\n%s", sig, returnCode, buf.String())
		case termCh <- sig:
		case <-time.After(5 * time.Second):
			t.Fatalf("daemon did not receive %s:\n%s", sig, buf.String())
		}
	}

	stopDaemon := func() {
		select {
		case <-runDone:
		case termCh <- syscall.SIGTERM:
		case <-time.After(5 * time.Second):
			t.Errorf("daemon did not receive SIGTERM:\n%s", buf.String())

			return
		}

		select {
		case <-runDone:
			require.Equal(t, ReturnCodeOK, returnCode, buf.String())
		case <-time.After(5 * time.Second):
			t.Errorf("daemon did not terminate after SIGTERM:\n%s", buf.String())
		}
	}

	t.Cleanup(stopDaemon)

	managementInterfaceConn, err := managementInterface.Accept()
	require.NoError(t, err)
	closeOnCleanup(t, managementInterfaceConn)

	managementConn := testsuite.NewConn(managementInterfaceConn)

	managementConn.ExpectVersionAndReleaseHold(t)

	httpReadyConn, err := testsuite.WaitUntilListening(t.Context(), t, httpListener.Addr().Network(), httpListener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, httpReadyConn.Close())

	msg := strings.Join([]string{
		">CLIENT:CONNECT,0,1",
		">CLIENT:ENV,n_clients=0",
		">CLIENT:ENV,password=",
		">CLIENT:ENV,untrusted_port=17016",
		">CLIENT:ENV,untrusted_ip=192.168.65.1",
		">CLIENT:ENV,common_name=user@example.com",
		">CLIENT:ENV,username=",
		">CLIENT:ENV,IV_BS64DL=1",
		">CLIENT:ENV,IV_SSO=webauth,openurl,crtext",
		">CLIENT:ENV,IV_GUI_VER=OCmacOS_3.4.4-4629",
		">CLIENT:ENV,IV_AUTO_SESS=1",
		">CLIENT:ENV,IV_CIPHERS=AES-128-GCM:AES-192-GCM:AES-256-GCM:CHACHA20-POLY1305",
		">CLIENT:ENV,IV_MTU=1600",
		">CLIENT:ENV,IV_PROTO=990",
		">CLIENT:ENV,IV_TCPNL=1",
		">CLIENT:ENV,IV_NCP=2",
		">CLIENT:ENV,IV_PLAT=mac",
		">CLIENT:ENV,IV_VER=3.8.1",
		">CLIENT:ENV,tls_serial_hex_0=51:b3:55:90:65:af:71:5c:d5:52:2b:0b:00:14:8d:ee",
		">CLIENT:ENV,tls_serial_0=108598624241397715647038806614705737198",
		">CLIENT:ENV,tls_digest_sha256_0=d3:6d:1d:96:f8:bd:7e:e8:db:c4:0f:53:a1:76:f0:ca:9e:78:63:bf:c6:4a:ac:b9:e6:ed:84:62:f5:ac:5d:b8",
		">CLIENT:ENV,tls_digest_0=b7:73:bd:6c:31:31:49:63:0d:0c:11:6d:0c:13:d0:b4:8f:97:33:7d",
		">CLIENT:ENV,tls_id_0=CN=user@example.com",
		">CLIENT:ENV,X509_0_CN=user@example.com",
		">CLIENT:ENV,tls_serial_hex_1=01:b3:95:f8:1a:9f:9f:fe:7c:27:ad:29:c1:93:23:ae:08:7f:ab:36",
		">CLIENT:ENV,tls_serial_1=9713888317380397892476539918183380788698917686",
		">CLIENT:ENV,tls_digest_sha256_1=75:1a:a1:63:bb:e9:c7:f3:e3:bf:e1:08:f1:36:b7:36:90:04:da:dd:b8:78:b1:cf:d5:ac:09:b6:36:31:a7:db",
		">CLIENT:ENV,tls_digest_1=d4:bc:00:89:e5:01:0c:27:3d:ea:4a:b5:42:8b:f7:3d:19:7a:a2:25",
		">CLIENT:ENV,tls_id_1=CN=Easy-RSA CA",
		">CLIENT:ENV,X509_1_CN=Easy-RSA CA",
		">CLIENT:ENV,remote_port_1=1194",
		">CLIENT:ENV,local_port_1=1194",
		">CLIENT:ENV,proto_1=udp",
		">CLIENT:ENV,daemon_pid=7",
		">CLIENT:ENV,daemon_start_time=1703401559",
		">CLIENT:ENV,daemon_log_redirect=0",
		">CLIENT:ENV,daemon=0",
		">CLIENT:ENV,verb=3",
		">CLIENT:ENV,config=/etc/openvpn/openvpn.conf",
		">CLIENT:ENV,ifconfig_local=100.64.0.1",
		">CLIENT:ENV,ifconfig_netmask=255.255.255.0",
		">CLIENT:ENV,script_context=init",
		">CLIENT:ENV,tun_mtu=1500",
		">CLIENT:ENV,dev=tun0",
		">CLIENT:ENV,dev_type=tun",
		">CLIENT:ENV,redirect_gateway=0",
		">CLIENT:ENV,END",
	}, "\r\n")

	managementConn.SendMessagef(t, msg+"\r\n")

	authURL := managementConn.ReadLine(t)
	managementConn.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")

	_, authURL, _ = strings.Cut(authURL, `"`)
	authURL, _, _ = strings.Cut(authURL, `"`)
	authURL = strings.TrimPrefix(authURL, "WEB_AUTH::")

	var resp *http.Response

	wg := sync.WaitGroup{}
	wg.Go(func() {
		resp, _, err = testsuite.DoHTTPRequest(t, httpClient, "", http.MethodGet, authURL, nil, http.NoBody) //nolint:bodyclose
	})

	managementConn.ReadLine(t)
	managementConn.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	wg.Wait()

	require.NoError(t, err, buf.String())
	require.Equal(t, http.StatusOK, resp.StatusCode, buf.String())

	sendSignal(syscall.SIGHUP)

	// A provider that can't be reached must not stop the running daemon.
	providerDown.Store(true)
	sendSignal(SIGUSR1)

	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), "configuration reload failed, keeping current configuration")
	}, 5*time.Second, 10*time.Millisecond, buf.String())

	providerDown.Store(false)
	sendSignal(SIGUSR1)

	// An unexpected restart failure must report the daemon logs, not hang in Accept.
	tcpListener, ok := managementInterface.(*net.TCPListener)
	require.True(t, ok, "expected TCP listener")
	require.NoError(t, tcpListener.SetDeadline(time.Now().Add(5*time.Second)))

	managementInterfaceConn, err = managementInterface.Accept()
	require.NoError(t, err, buf.String())
	closeOnCleanup(t, managementInterfaceConn)

	managementConn = testsuite.NewConn(managementInterfaceConn)

	managementConn.ExpectVersionAndReleaseHold(t)

	httpReadyConn, err = testsuite.WaitUntilListening(t.Context(), t, httpListener.Addr().Network(), httpListener.Addr().String())
	require.NoError(t, err, buf.String())
	require.NoError(t, httpReadyConn.Close())

	msg = strings.Join([]string{
		">CLIENT:REAUTH,0,2",
		">CLIENT:ENV,n_clients=0",
		">CLIENT:ENV,password=",
		">CLIENT:ENV,untrusted_port=17016",
		">CLIENT:ENV,untrusted_ip=192.168.65.1",
		">CLIENT:ENV,common_name=user@example.com",
		">CLIENT:ENV,username=",
		">CLIENT:ENV,IV_BS64DL=1",
		">CLIENT:ENV,IV_SSO=webauth,openurl,crtext",
		">CLIENT:ENV,IV_GUI_VER=OCmacOS_3.4.4-4629",
		">CLIENT:ENV,IV_AUTO_SESS=1",
		">CLIENT:ENV,IV_CIPHERS=AES-128-GCM:AES-192-GCM:AES-256-GCM:CHACHA20-POLY1305",
		">CLIENT:ENV,IV_MTU=1600",
		">CLIENT:ENV,IV_PROTO=990",
		">CLIENT:ENV,IV_TCPNL=1",
		">CLIENT:ENV,IV_NCP=2",
		">CLIENT:ENV,IV_PLAT=mac",
		">CLIENT:ENV,IV_VER=3.8.1",
		">CLIENT:ENV,tls_serial_hex_0=51:b3:55:90:65:af:71:5c:d5:52:2b:0b:00:14:8d:ee",
		">CLIENT:ENV,tls_serial_0=108598624241397715647038806614705737198",
		">CLIENT:ENV,tls_digest_sha256_0=d3:6d:1d:96:f8:bd:7e:e8:db:c4:0f:53:a1:76:f0:ca:9e:78:63:bf:c6:4a:ac:b9:e6:ed:84:62:f5:ac:5d:b8",
		">CLIENT:ENV,tls_digest_0=b7:73:bd:6c:31:31:49:63:0d:0c:11:6d:0c:13:d0:b4:8f:97:33:7d",
		">CLIENT:ENV,tls_id_0=CN=user@example.com",
		">CLIENT:ENV,X509_0_CN=user@example.com",
		">CLIENT:ENV,tls_serial_hex_1=01:b3:95:f8:1a:9f:9f:fe:7c:27:ad:29:c1:93:23:ae:08:7f:ab:36",
		">CLIENT:ENV,tls_serial_1=9713888317380397892476539918183380788698917686",
		">CLIENT:ENV,tls_digest_sha256_1=75:1a:a1:63:bb:e9:c7:f3:e3:bf:e1:08:f1:36:b7:36:90:04:da:dd:b8:78:b1:cf:d5:ac:09:b6:36:31:a7:db",
		">CLIENT:ENV,tls_digest_1=d4:bc:00:89:e5:01:0c:27:3d:ea:4a:b5:42:8b:f7:3d:19:7a:a2:25",
		">CLIENT:ENV,tls_id_1=CN=Easy-RSA CA",
		">CLIENT:ENV,X509_1_CN=Easy-RSA CA",
		">CLIENT:ENV,remote_port_1=1194",
		">CLIENT:ENV,local_port_1=1194",
		">CLIENT:ENV,proto_1=udp",
		">CLIENT:ENV,daemon_pid=7",
		">CLIENT:ENV,daemon_start_time=1703401559",
		">CLIENT:ENV,daemon_log_redirect=0",
		">CLIENT:ENV,daemon=0",
		">CLIENT:ENV,verb=3",
		">CLIENT:ENV,config=/etc/openvpn/openvpn.conf",
		">CLIENT:ENV,ifconfig_local=100.64.0.1",
		">CLIENT:ENV,ifconfig_netmask=255.255.255.0",
		">CLIENT:ENV,script_context=init",
		">CLIENT:ENV,tun_mtu=1500",
		">CLIENT:ENV,dev=tun0",
		">CLIENT:ENV,dev_type=tun",
		">CLIENT:ENV,redirect_gateway=0",
		">CLIENT:ENV,END",
	}, "\r\n")

	managementConn.SendMessagef(t, msg+"\r\n")

	response := managementConn.ReadLine(t)
	require.Equal(t, "client-auth 0 2", response, buf.String())

	for response != "END" {
		response = managementConn.ReadLine(t)
	}

	managementConn.SendMessagef(t, "SUCCESS: client-auth command succeeded")

	// OpenVPN gave the client ID to another client, and the daemon missed the disconnect.
	managementConn.SendMessagef(t, strings.Replace(msg, ">CLIENT:REAUTH,0,2", ">CLIENT:CONNECT,0,3", 1)+"\r\n")

	require.Contains(t, managementConn.ReadLine(t), "client-pending-auth 0 3 ", buf.String())
	managementConn.SendMessagef(t, "SUCCESS: client-pending-auth command succeeded")

	// Stop the daemon before the cleanups close the management connection.
	stopDaemon()
}

// TestReloadKeepsQueuedSignal checks that a signal that arrives while the next
// daemon is being prepared is left for that daemon.
func TestReloadKeepsQueuedSignal(t *testing.T) {
	t.Parallel()

	for _, sig := range []os.Signal{syscall.SIGTERM, SIGUSR1} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()

			// The order in which select picks ready channels is random.
			for range 20 {
				termCh := make(chan os.Signal, 1)
				termCh <- SIGUSR1

				appRuntime := &daemon.Runtime{}
				appRuntime.Start(t.Context())

				prepared := &preparedDaemon{}

				returnCode, next := handleSignalsAndShutdown(
					t.Context(), termCh, slog.New(slog.DiscardHandler), appRuntime,
					func() (*preparedDaemon, error) {
						termCh <- sig

						return prepared, nil
					},
				)

				require.Equal(t, ReturnCodeReload, returnCode)
				require.Same(t, prepared, next)
				require.Len(t, termCh, 1)
				require.Equal(t, sig, <-termCh)
			}
		})
	}
}

func TestReloadKeepsRunningOnInvalidConfig(t *testing.T) {
	t.Parallel()

	managementInterface, err := nettest.NewLocalListener("tcp")
	require.NoError(t, err)

	t.Cleanup(func() {
		require.NoError(t, managementInterface.Close())
	})

	certFile, keyFile, err := testcerts.GenerateCertsToTempFile(t.TempDir())
	require.NoError(t, err)

	configFile := filepath.Join(t.TempDir(), "config.yaml")
	validConfig := []byte("log:\n  level: debug\n")
	require.NoError(t, os.WriteFile(configFile, validConfig, 0o600))

	buf := testlogger.NewSyncBuffer()

	// Use an unbuffered channel so each signal is received before sending the next.
	termCh := make(chan os.Signal)
	runDone := make(chan struct{})

	var returnCode int

	go func() {
		args := []string{
			"openvpn-auth-oauth2",
			"--config=" + configFile,
			"--log.format=console",
			"--http.baseurl=https://127.0.0.1:9000",
			"--http.tls=true",
			"--http.cert=" + certFile,
			"--http.key=" + keyFile,
			"--http.secret=" + testsuite.Secret,
			"--http.listen=127.0.0.1:0",
			"--http.assets-path=../../internal/ui/assets",
			"--openvpn.addr=tcp://" + managementInterface.Addr().String(),
			"--oauth2.issuer=http://127.0.0.1:10000",
			"--oauth2.client.id=client",
			"--oauth2.client.secret=" + testsuite.Secret,
			"--oauth2.endpoint.auth=http://127.0.0.1:10000/auth",
			"--oauth2.endpoint.token=http://127.0.0.1:10000/token",
		}

		returnCode = runLoop(args, buf, termCh)

		close(runDone)
	}()

	sendSignal := func(sig os.Signal) {
		t.Helper()

		select {
		case <-runDone:
			t.Fatalf("daemon exited before receiving %s (code %d):\n%s", sig, returnCode, buf.String())
		case termCh <- sig:
		case <-time.After(5 * time.Second):
			t.Fatalf("daemon did not receive %s:\n%s", sig, buf.String())
		}
	}

	stopDaemon := func() {
		select {
		case <-runDone:
		case termCh <- syscall.SIGTERM:
		case <-time.After(5 * time.Second):
			t.Errorf("daemon did not receive SIGTERM:\n%s", buf.String())

			return
		}

		select {
		case <-runDone:
			assert.Equal(t, ReturnCodeOK, returnCode, buf.String())
		case <-time.After(5 * time.Second):
			t.Errorf("daemon did not terminate after SIGTERM:\n%s", buf.String())
		}
	}

	t.Cleanup(stopDaemon)

	tcpListener, ok := managementInterface.(*net.TCPListener)
	require.True(t, ok, "expected TCP listener")
	require.NoError(t, tcpListener.SetDeadline(time.Now().Add(5*time.Second)))

	managementInterfaceConn, err := managementInterface.Accept()
	require.NoError(t, err, buf.String())
	closeOnCleanup(t, managementInterfaceConn)

	managementConn := testsuite.NewConn(managementInterfaceConn)
	managementConn.ExpectVersionAndReleaseHold(t)

	// A broken configuration must not stop the running daemon.
	require.NoError(t, os.WriteFile(configFile, []byte("log: [\n"), 0o600))
	sendSignal(SIGUSR1)

	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), "configuration reload failed, keeping current configuration")
	}, 5*time.Second, 10*time.Millisecond, buf.String())

	// The same goes for a certificate that is not completely written yet.
	validKey, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, validKey[:len(validKey)/2], 0o600))
	sendSignal(syscall.SIGHUP)

	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), "TLS certificate reload failed, keeping current certificate")
	}, 5*time.Second, 10*time.Millisecond, buf.String())

	require.NoError(t, os.WriteFile(keyFile, validKey, 0o600))

	// The daemon still serves the existing management connection.
	managementConn.SendMessagef(t, ">INFO:still connected")
	require.NoError(t, tcpListener.SetDeadline(time.Now().Add(200*time.Millisecond)))

	_, err = managementInterface.Accept()
	require.Error(t, err, "daemon must not reconnect after a failed reload:\n%s", buf.String())

	// Once the configuration is fixed, the reload is applied.
	require.NoError(t, os.WriteFile(configFile, validConfig, 0o600))
	sendSignal(SIGUSR1)

	require.NoError(t, tcpListener.SetDeadline(time.Now().Add(5*time.Second)))

	managementInterfaceConn, err = managementInterface.Accept()
	require.NoError(t, err, buf.String())
	closeOnCleanup(t, managementInterfaceConn)

	managementConn = testsuite.NewConn(managementInterfaceConn)
	managementConn.ExpectVersionAndReleaseHold(t)

	// Stop the daemon before the cleanups close the management connection.
	stopDaemon()
}

// closeOnCleanup closes conn when the test ends. The cleanup keeps conn reachable,
// so the garbage collector cannot close the socket while the daemon still uses it.
// Cleanups run in reverse order, so it closes conn before an earlier
// t.Cleanup(stopDaemon) sends SIGTERM. A daemon that loses its management
// connection exits with an error, so tests stop the daemon themselves first.
func closeOnCleanup(tb testing.TB, conn net.Conn) {
	tb.Helper()

	tb.Cleanup(func() {
		_ = conn.Close()
	})
}
