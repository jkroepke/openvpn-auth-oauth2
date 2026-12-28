//go:build (darwin || linux || openbsd || freebsd) && cgo

package management

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/managementauth"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/utils"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/version"
)

const (
	writeTimeout = 1000 * time.Millisecond
	// InitialResponseTimeout is how long AUTH_USER_PASS_VERIFY waits for the
	// daemon's first answer. OpenVPN runs the plugin call on its only thread,
	// so no client gets any packet forwarded while it waits. The daemon answers
	// a new sign-in at once; a token refresh with a slow provider takes the
	// deferred path, see LateResponseTimeout.
	InitialResponseTimeout = 2 * time.Second
	// LateResponseTimeout is how long the plugin waits in the background for
	// an answer that did not arrive within InitialResponseTimeout. It covers the
	// daemon's 30-second OAuth2 request budget plus local processing.
	// InitialResponseTimeout plus LateResponseTimeout must stay below OpenVPN's
	// hand-window (60 seconds by default), after which OpenVPN gives up.
	LateResponseTimeout = 35 * time.Second
	newline             = "\r\n"
)

// ErrNoInitialResponse reports that the daemon did not answer within
// InitialResponseTimeout. The response channel stays registered.
var ErrNoInitialResponse = errors.New("no answer from openvpn-auth-oauth2 yet")

// ErrSuperseded reports that the client started another authentication, so the
// answer to this one no longer matters.
var ErrSuperseded = errors.New("client started another authentication")

// ErrResponseTimeout reports that the daemon did not answer in time.
var ErrResponseTimeout = errors.New("timeout waiting for client response")

type Server struct {
	listenSocket net.Listener
	connection   net.Conn
	logger       *slog.Logger
	pollers      map[uint64]poller
	password     string
	connected    atomic.Int64
	respChMu     sync.Mutex
	connectionMu sync.Mutex
}

// poller waits for the answer to the authentication keyID of a client.
type poller struct {
	respCh chan *Response
	keyID  uint64
}

type Response struct {
	acknowledge  func(error)
	Message      string
	Timeout      string
	ClientConfig string
	KeyID        uint64
	ClientAuth   ClientAuth
	ClientID     uint32
}

// Acknowledge reports whether the plugin applied the response successfully.
// Every response delivered by the server must be acknowledged exactly once.
func (r *Response) Acknowledge(err error) {
	if r.acknowledge != nil {
		r.acknowledge(err)
	}
}

type ClientAuth int

const (
	ClientAuthAccept ClientAuth = iota
	ClientAuthDeny
	ClientAuthPending
)

func (ca ClientAuth) String() string {
	switch ca {
	case ClientAuthAccept:
		return "ACCEPT"
	case ClientAuthDeny:
		return "DENY"
	case ClientAuthPending:
		return "PENDING"
	default:
		return "UNKNOWN"
	}
}

func NewServer(logger *slog.Logger, password string) *Server {
	return &Server{
		logger:   logger,
		password: password,
		pollers:  make(map[uint64]poller, 1),
	}
}

func (s *Server) RegisterPendingPoller(clientID, keyID uint64) (chan *Response, error) {
	return s.registerResponseChannel(clientID, keyID)
}

func (s *Server) WaitPendingPoller(ctx context.Context, clientID, keyID uint64, timeout time.Duration, respCh <-chan *Response) (*Response, error) {
	return s.waitForResponse(ctx, clientID, keyID, timeout, respCh)
}

func (s *Server) CancelPendingPoller(clientID, keyID uint64) {
	s.unregisterResponseChannel(clientID, keyID)
}

// ClientAuth sends the CONNECT or REAUTH message of client clientID and key keyID to the daemon and
// waits up to InitialResponseTimeout for its answer. Without an answer in time,
// it returns ErrNoInitialResponse and the channel that will receive the answer;
// the caller must then wait on it with WaitPendingPoller or cancel it with
// CancelPendingPoller.
func (s *Server) ClientAuth(ctx context.Context, clientID, keyID uint64, message string) (*Response, <-chan *Response, error) {
	respCh, err := s.registerResponseChannel(clientID, keyID)
	if err != nil {
		return nil, nil, err
	}

	s.connectionMu.Lock()

	if s.connection == nil {
		s.connectionMu.Unlock()
		s.unregisterResponseChannel(clientID, keyID)

		return nil, nil, errors.New("no client connected")
	}

	s.connectionMu.Unlock()

	if err := s.writeToClient(message); err != nil {
		s.unregisterResponseChannel(clientID, keyID)

		return nil, nil, err
	}

	timer := time.NewTimer(InitialResponseTimeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		s.unregisterResponseChannel(clientID, keyID)

		return nil, nil, ctx.Err() //nolint:wrapcheck
	case <-timer.C:
		return nil, respCh, ErrNoInitialResponse
	case resp, ok := <-respCh:
		if !ok {
			return nil, nil, ErrSuperseded
		}

		return resp, nil, nil
	}
}

func (s *Server) ClientDisconnect(message string) error {
	s.connectionMu.Lock()

	if s.connection == nil {
		s.connectionMu.Unlock()

		return errors.New("no client connected")
	}

	s.connectionMu.Unlock()

	return s.writeToClient(message)
}

//nolint:cyclop
func (s *Server) Listen(ctx context.Context, addr string) error {
	parsedURL, err := url.Parse(addr)
	if err != nil {
		return fmt.Errorf("invalid listen socket address '%s': %w", addr, err)
	}

	var listenConfig net.ListenConfig

	switch parsedURL.Scheme {
	case "tcp":
		s.connectionMu.Lock()
		s.listenSocket, err = listenConfig.Listen(ctx, parsedURL.Scheme, parsedURL.Host)
		s.connectionMu.Unlock()
	case "unix":
		if err = utils.PrepareUnixSocket(ctx, parsedURL.Path); err != nil {
			return fmt.Errorf("failed to prepare %s: %w", addr, err)
		}

		s.connectionMu.Lock()
		s.listenSocket, err = listenConfig.Listen(ctx, parsedURL.Scheme, parsedURL.Path)
		s.connectionMu.Unlock()
	default:
		return fmt.Errorf("unsupported scheme: %s", parsedURL.Scheme)
	}

	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	go func() {
		for {
			s.connectionMu.Lock()
			listenSocket := s.listenSocket
			s.connectionMu.Unlock()

			if listenSocket == nil {
				return
			}

			connection, err := listenSocket.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					s.logger.WarnContext(
						ctx, "error accepting connection",
						slog.Any("error", err),
					)
				}

				return
			}

			s.logger.InfoContext(
				ctx, "accepted new management client connection",
				slog.String("remote_addr", connection.RemoteAddr().String()),
			)

			if err := s.handleManagementClient(ctx, connection); err != nil &&
				!errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
				s.logger.WarnContext(
					ctx, "error handling management client",
					slog.Any("error", err),
					slog.String("remote_addr", connection.RemoteAddr().String()),
				)
			}

			s.logger.InfoContext(
				ctx, "management client disconnected",
				slog.String("remote_addr", connection.RemoteAddr().String()),
			)
		}
	}()

	return nil
}

// Listening reports whether the server has an open listener.
func (s *Server) Listening() bool {
	s.connectionMu.Lock()
	defer s.connectionMu.Unlock()

	return s.listenSocket != nil
}

func (s *Server) Close() {
	s.connectionMu.Lock()
	defer s.connectionMu.Unlock()

	if s.connection != nil {
		_ = s.connection.Close()

		s.connection = nil
		s.connected.Store(0)
	}

	if s.listenSocket != nil {
		// A Unix listener unlinks its socket during Close, but Go does not report an unlink error.
		// OpenVPN may create the socket as root and then drop privileges, so the runtime user must
		// be allowed to remove entries from the parent directory. In particular, a root-owned socket
		// in a sticky directory such as /tmp cannot be removed after OpenVPN changes to another user.
		if err := s.listenSocket.Close(); err != nil {
			s.logger.Error(fmt.Errorf("unable to close listen socket: %w", err).Error())
		}

		s.listenSocket = nil
	}
}

// registerResponseChannel registers the channel for the answer to the
// authentication keyID of client clientID. A client keeps its ID when it
// renegotiates; a poller for an earlier key of the client is superseded.
func (s *Server) registerResponseChannel(clientID, keyID uint64) (chan *Response, error) {
	s.respChMu.Lock()
	defer s.respChMu.Unlock()

	if previous, exists := s.pollers[clientID]; exists {
		if previous.keyID == keyID {
			return nil, fmt.Errorf("poller for client ID %d and key ID %d already exists", clientID, keyID)
		}

		// Senders remove the poller from the map under the same lock before
		// they send, so nobody sends on this channel any more.
		close(previous.respCh)
	}

	respCh := make(chan *Response, 1)
	s.pollers[clientID] = poller{respCh: respCh, keyID: keyID}

	return respCh, nil
}

func (s *Server) unregisterResponseChannel(clientID, keyID uint64) {
	s.respChMu.Lock()
	defer s.respChMu.Unlock()

	if current, exists := s.pollers[clientID]; exists && current.keyID == keyID {
		delete(s.pollers, clientID)
	}
}

// takeResponseChannel removes and returns the channel that waits for the answer
// to the authentication keyID of client clientID.
func (s *Server) takeResponseChannel(clientID, keyID uint64) (chan<- *Response, bool) {
	s.respChMu.Lock()
	defer s.respChMu.Unlock()

	current, exists := s.pollers[clientID]
	if !exists || current.keyID != keyID {
		return nil, false
	}

	delete(s.pollers, clientID)

	return current.respCh, true
}

func (s *Server) waitForResponse(
	ctx context.Context, clientID, keyID uint64, timeout time.Duration, respCh <-chan *Response,
) (*Response, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		s.unregisterResponseChannel(clientID, keyID)

		return nil, ctx.Err() //nolint:wrapcheck
	case <-timer.C:
		s.unregisterResponseChannel(clientID, keyID)

		return nil, ErrResponseTimeout
	case resp, ok := <-respCh:
		if !ok {
			return nil, ErrSuperseded
		}

		return resp, nil
	}
}

// handleManagementClient handles a single management client connection.
//
//nolint:cyclop
func (s *Server) handleManagementClient(ctx context.Context, conn net.Conn) error {
	defer func() {
		_ = conn.Close()

		s.connectionMu.Lock()
		if s.connection == conn {
			s.connection = nil
			s.connected.Store(0)
		}
		s.connectionMu.Unlock()
	}()

	scanner := bufio.NewScanner(conn)
	scanner.Split(bufio.ScanLines)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), bufio.MaxScanTokenSize)

	if err := s.handleManagementClientAuth(ctx, conn, scanner); err != nil {
		return err
	}

	s.connectionMu.Lock()
	s.connection = conn
	s.connected.Store(1)
	s.connectionMu.Unlock()

	// https://github.com/OpenVPN/openvpn/blame/d988ef4508e63b28c8e3efcb9f62eb8c836907fe/src/openvpn/manage.c#L208
	_ = s.writeToClient(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")

scan:
	for scanner.Scan() {
		var cmd string

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		switch {
		case strings.HasPrefix(line, "quit"):
			fallthrough
		case strings.HasPrefix(line, "exit"):
			_ = s.writeToClient("SUCCESS: exiting")

			break scan
		case strings.HasPrefix(line, "hold release"):
			_ = s.writeToClient("SUCCESS: hold released")

			continue
		case strings.HasPrefix(line, "version"):
			_ = s.writeToClient(fmt.Sprintf("OpenVPN Version: openvpn-auth-oauth2 %s\nManagement Version: 5\nEND", version.Version))

			continue
		case strings.HasPrefix(line, "help"):
			_ = s.writeToClient("SUCCESS: help")

			continue
		case strings.HasPrefix(line, "client-auth-nt"):
			cmd = "client-auth"
		case strings.HasPrefix(line, "client-pending-auth"):
			cmd = "client-pending-auth"
		case strings.HasPrefix(line, "client-deny"):
			cmd = "client-deny"
		case strings.HasPrefix(line, "client-auth"):
			complete := false

			var block strings.Builder

			block.WriteString(line)

			for scanner.Scan() {
				configLine := strings.TrimSpace(scanner.Text())

				block.WriteString(newline)
				block.WriteString(configLine)

				// Like OpenVPN, only a line that is exactly END ends the
				// block, not a config line that merely ends with END.
				if configLine == "END" {
					complete = true

					break
				}
			}

			if !complete {
				break scan // client disconnected mid-multiline command
			}

			line = block.String()

			cmd = "client-auth"
		default:
			_ = s.writeToClient("ERROR: unknown command, enter 'help' for more options")

			continue
		}

		s.logger.DebugContext(ctx, line)
		s.handleClientResponse(ctx, line, cmd)
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}

		return err //nolint:wrapcheck
	}

	return nil
}

func (s *Server) handleClientResponse(ctx context.Context, line, command string) {
	resp, parseErr := s.parseResponse(line)
	if parseErr != nil {
		s.logger.ErrorContext(
			ctx, "unable to parse client response",
			slog.Any("err", parseErr),
			slog.String("response", line),
		)
	}

	if resp == nil {
		s.writeCommandResult(command, parseErr)

		return
	}

	respCh, exists := s.takeResponseChannel(uint64(resp.ClientID), resp.KeyID)
	if !exists {
		if parseErr == nil {
			parseErr = fmt.Errorf("no response poller for client ID %d and key ID %d", resp.ClientID, resp.KeyID)
			s.logger.ErrorContext(ctx, "unable to handle client response", slog.Any("err", parseErr))
		}

		s.writeCommandResult(command, parseErr)

		return
	}

	if parseErr != nil {
		s.writeCommandResult(command, parseErr)

		respCh <- resp

		return
	}

	var acknowledgeOnce sync.Once

	resp.acknowledge = func(err error) {
		acknowledgeOnce.Do(func() {
			if err != nil {
				s.logger.ErrorContext(ctx, "unable to handle client response", slog.Any("err", err))
			}

			s.writeCommandResult(command, err)
		})
	}

	respCh <- resp
}

func (s *Server) handleManagementClientAuth(_ context.Context, conn net.Conn, scanner *bufio.Scanner) error {
	if err := managementauth.Authenticate(conn, scanner, s.password, writeTimeout); err != nil {
		return fmt.Errorf("unable to authenticate management client: %w", err)
	}

	return nil
}

// parseResponseIDs parses "<cid> <kid>[ ...]". The returned message starts with
// the key ID.
func parseResponseIDs(text string) (uint32, uint64, string, error) {
	clientIDStr, message, _ := strings.Cut(text, " ")

	clientID, err := strconv.ParseUint(clientIDStr, 10, 32)
	if err != nil {
		return 0, 0, "", fmt.Errorf("invalid client ID: %w", err)
	}

	// The key ID ends at a space or, in a multi-line client-auth, at the line end.
	keyIDStr := message
	if end := strings.IndexAny(message, " \r\n"); end >= 0 {
		keyIDStr = message[:end]
	}

	keyID, err := strconv.ParseUint(keyIDStr, 10, 64)
	if err != nil {
		return 0, 0, "", fmt.Errorf("invalid key ID: %w", err)
	}

	return uint32(clientID), keyID, message, nil
}

func (s *Server) parseResponse(response string) (*Response, error) {
	cmd, rest, _ := strings.Cut(response, " ")

	clientID, keyID, message, err := parseResponseIDs(rest)
	if err != nil {
		return nil, err
	}

	switch cmd {
	case "client-auth-nt":
		// client-auth-nt 0 1
		return &Response{
			ClientID:   clientID,
			KeyID:      keyID,
			ClientAuth: ClientAuthAccept,
		}, nil
	case "client-auth":
		// client-auth 0 1
		// override-username "user"
		// END
		clientConfig := strings.Split(response, newline)

		return &Response{
			ClientID:     clientID,
			KeyID:        keyID,
			ClientAuth:   ClientAuthAccept,
			ClientConfig: strings.Join(clientConfig[1:len(clientConfig)-1], newline),
		}, nil
	case "client-deny":
		// client-deny 0 1 "OpenVPN Client does not support SSO authentication via webauth"
		parts := strings.SplitN(message, " ", 2)

		var denyReason string
		if len(parts) == 2 {
			denyReason = strings.Trim(parts[1], `"`)
		} else {
			denyReason = "access denied"
		}

		return &Response{
			ClientID:   clientID,
			KeyID:      keyID,
			ClientAuth: ClientAuthDeny,
			Message:    denyReason,
		}, nil
	case "client-pending-auth":
		// client-pending-auth 0 1 "WEB_AUTH::https://example.com/..." 300
		parts := strings.SplitN(message, " ", 3)
		if len(parts) != 3 {
			return &Response{
				ClientID:   clientID,
				KeyID:      keyID,
				ClientAuth: ClientAuthDeny,
				Message:    "internal error",
			}, fmt.Errorf("invalid client-pending-auth message: %s", message)
		}

		return &Response{
			ClientID:   clientID,
			KeyID:      keyID,
			ClientAuth: ClientAuthPending,
			Message:    strings.Trim(parts[1], `"`),
			Timeout:    parts[2],
		}, nil
	default:
		return &Response{
			ClientID:   clientID,
			KeyID:      keyID,
			ClientAuth: ClientAuthDeny,
			Message:    "internal error",
		}, fmt.Errorf("unknown response command: %s", cmd)
	}
}

func (s *Server) writeToClient(message string) error {
	s.connectionMu.Lock()
	defer s.connectionMu.Unlock()

	if s.connected.Load() == 0 || s.connection == nil {
		return errors.New("no client connected")
	}

	if err := s.connection.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return fmt.Errorf("unable to set writeToClient deadline: %w", err)
	}

	if _, err := s.connection.Write([]byte(message + "\r\n")); err != nil {
		return fmt.Errorf("unable to writeToClient to client: %w", err)
	}

	return nil
}

func (s *Server) writeCommandResult(command string, err error) {
	if err != nil {
		_ = s.writeToClient(fmt.Sprintf("ERROR: %s command failed", command))

		return
	}

	_ = s.writeToClient(fmt.Sprintf("SUCCESS: %s command succeeded", command))
}
