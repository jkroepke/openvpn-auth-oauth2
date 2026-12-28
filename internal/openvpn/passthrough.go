package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/managementauth"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/utils"
)

const writeTimeout = 1 * time.Second

// handlePassThrough starts a listener for the passthrough interface. This allows the management interface to be
// accessed from a different network interface or even from a different machine.
// The passthrough interface is a simple text-based protocol that allows the client to send commands to the management
// interface and receive the responses.
// The passthrough interface is disabled by default. To enable it, set the passthrough.enabled option to true in the
// configuration file.
//
//nolint:cyclop,gocognit
func (c *Client) handlePassThrough(ctx context.Context, errCh chan<- error) {
	var conn net.Conn

	listener, closer, err := c.setupPassThroughListener(ctx)
	if err != nil {
		errCh <- fmt.Errorf("error setup openvpn management pass-through listener: %w", err)

		return
	}

	c.logger.LogAttrs(ctx, slog.LevelInfo, fmt.Sprintf("start pass-through listener on %s://%s", listener.Addr().Network(), listener.Addr().String()))

	defer func() {
		defer closer()

		if r := recover(); r != nil {
			errCh <- fmt.Errorf("panic: %v; stack %s", r, debug.Stack())
		}
	}()

	connMu := sync.Mutex{}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				c.logger.LogAttrs(
					ctx, slog.LevelError, "panic in handlePassThrough",
					slog.Any("err", r),
					slog.String("stack", string(debug.Stack())),
				)
			}
		}()

		var (
			err     error
			message string
			ok      bool
		)

		for {
			select {
			case <-ctx.Done():
				c.logger.LogAttrs(ctx, slog.LevelInfo, "shutdown OpenVPN pass-through connection")
				closer()

				return // Error somewhere, terminate
			case message, ok = <-c.passThroughCh:
				if !ok || message == "" || message == "\r\n" {
					continue
				}

				connMu.Lock()

				if conn == nil || c.passThroughConnected.Load() == 0 {
					connMu.Unlock()

					continue
				}

				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))

				if _, err = conn.Write([]byte(message + "\r\n")); err != nil {
					remoteAddr := "<unknown>"
					if conn != nil {
						remoteAddr = conn.RemoteAddr().String()
					}

					c.logger.LogAttrs(ctx, slog.LevelWarn, fmt.Errorf("unable to write message to client %w", err).Error(), slog.String("client", remoteAddr))
				}

				connMu.Unlock()
			}
		}
	}()

	for {
		// Listen for an incoming connection.
		conn, err = listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil || c.closed.Load() == 1 {
				return
			}

			errCh <- fmt.Errorf("error accepting: %w", err)

			return
		}

		c.handlePassThroughClient(ctx, conn)

		c.passThroughConnected.Store(0)

		connMu.Lock()

		conn = nil

		connMu.Unlock()
	}
}

func (c *Client) writeToPassThroughClient(message string) {
	if c.conf.OpenVPN.Passthrough.Enabled {
		c.passThroughCh <- message
	}
}

func (c *Client) handlePassThroughClient(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	var (
		err    error
		logger *slog.Logger
	)

	switch c.conf.OpenVPN.Passthrough.Address.Scheme {
	case SchemeTCP:
		logger = c.logger.With(slog.String("client", conn.RemoteAddr().String()))
	case SchemeUnix:
		logger = c.logger.With(slog.String("client", conn.RemoteAddr().Network()))
	default:
		c.logger.LogAttrs(ctx, slog.LevelError, fmt.Errorf("%w %s", ErrUnknownProtocol, c.conf.OpenVPN.Passthrough.Address.Scheme).Error())

		return
	}

	logger.LogAttrs(ctx, slog.LevelInfo, "pass-through: accepted connection")

	scanner := bufio.NewScanner(conn)
	scanner.Split(bufio.ScanLines)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), bufio.MaxScanTokenSize)

	if err = c.handlePassThroughClientAuth(ctx, conn, scanner); err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())

		return
	}

	c.passThroughConnected.CompareAndSwap(0, 1)
	c.writeToPassThroughClient(WelcomeBanner)

	if err = c.handlePassThroughClientCommands(ctx, conn, logger, scanner); err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())
	}

	logger.LogAttrs(ctx, slog.LevelInfo, "pass-through: closed connection")
}

func (c *Client) handlePassThroughClientCommands(ctx context.Context, conn net.Conn, logger *slog.Logger, scanner *bufio.Scanner) error {
	var (
		err  error
		line string
		resp string
	)

	for scanner.Scan() {
		line = strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		params, reason := checkPassThroughLine(line)
		if reason != "" {
			c.writeToPassThroughClient("ERROR: command not allowed")
			logger.LogAttrs(ctx, slog.LevelWarn, "pass-through: "+reason)

			continue
		}

		commandName := params[0]

		logger.LogAttrs(ctx, slog.LevelDebug, "received command", slog.String("command", commandName))

		switch {
		case line == "hold", commandName == "hold" && len(params) > 1 && params[1] == "release":
			// openvpn-auth-oauth2 releases every hold itself. It does not match the
			// response of "hold release" to a command, so waiting for it would time out.
			c.writeToPassThroughClient("SUCCESS: hold release succeeded")

			continue
		case commandName == "exit", commandName == "quit":
			// Forwarding would close openvpn-auth-oauth2's own management connection.
			_ = conn.Close()

			return nil
		}

		resp, err = c.sendCommandResponses(ctx, line, true, openVPNResponseCount(params), nil)
		if err != nil {
			logger.LogAttrs(
				ctx,
				slog.LevelWarn,
				"pass-through: command failed",
				slog.String("command", commandName),
				slog.String("err", err.Error()),
			)
		} else {
			c.writeToPassThroughClient(strings.TrimSpace(resp))
		}
	}

	if err = scanner.Err(); err != nil {
		return fmt.Errorf("pass-through: unable to read from client: %w", err)
	}

	return nil
}

// checkPassThroughLine decides whether a pass-through line may be forwarded to
// OpenVPN. It returns the parameters as OpenVPN reads them, or the reason why
// the line is rejected.
func checkPassThroughLine(line string) ([]string, string) {
	// OpenVPN would drop control bytes and split an over-long line, so the
	// command it runs could differ from the one checked below.
	if err := checkManagementLine(line); err != nil {
		return nil, "line rejected: " + err.Error()
	}

	// Decide on the command the way OpenVPN does. Comparing the raw first
	// field would let '"client-auth-nt" CID KID' through.
	params, ok := openVPNParseLine(line)

	switch {
	case !ok:
		// OpenVPN does not answer a line without a command, for example a
		// comment. Waiting for its response would time out and drop the
		// management connection. A line that parse_line rejects gets an error
		// response, but there is no reason to forward it.
		return nil, "line without a valid command rejected"
	case !isPlainCommandName(line, params[0]):
		return nil, "command name must be lower-case letters, digits and hyphens"
	case passThroughCommandReserved(params[0]):
		return nil, "reserved command rejected: " + params[0]
	}

	return params, ""
}

// passThroughCommandReserved reports whether a pass-through client must not
// run the command. commandName must come from openVPNCommandName.
func passThroughCommandReserved(commandName string) bool {
	switch strings.ToLower(commandName) {
	// OpenVPN's debug command "test" prints lines without a terminating END,
	// which would block the management message stream.
	// "env-filter" applies to openvpn-auth-oauth2's own management connection.
	// With a level above 0, OpenVPN prints the client's peer-info and drops the
	// real common_name, so a client could choose its common_name.
	// "certificate", "rsa-sig" and "pk-sig" switch OpenVPN to multi-line input
	// without a response, so the next command of openvpn-auth-oauth2 would be
	// read as their input.
	case "client-auth", "client-auth-nt", "client-deny", "client-pending-auth", "env-filter", "test",
		"certificate", "rsa-sig", "pk-sig":
		return true
	default:
		return false
	}
}

func (c *Client) handlePassThroughClientAuth(_ context.Context, conn net.Conn, scanner *bufio.Scanner) error {
	err := managementauth.Authenticate(conn, scanner, c.conf.OpenVPN.Passthrough.Password.String(), writeTimeout)
	if err != nil {
		return fmt.Errorf("pass-through: %w", err)
	}

	return nil
}

func (c *Client) setupPassThroughListener(ctx context.Context) (net.Listener, func(), error) {
	var (
		err          error
		listenConfig net.ListenConfig
		listener     net.Listener
		closer       func()
	)

	switch c.conf.OpenVPN.Passthrough.Address.Scheme {
	case SchemeTCP:
		listener, err = listenConfig.Listen(ctx, c.conf.OpenVPN.Passthrough.Address.Scheme, c.conf.OpenVPN.Passthrough.Address.Host)
		if err != nil {
			return nil, nil, fmt.Errorf("error listen: %w", err)
		}

		closer = func() { _ = listener.Close() }
	case SchemeUnix:
		if err = utils.PrepareUnixSocket(ctx, c.conf.OpenVPN.Passthrough.Address.Path); err != nil {
			return nil, nil, fmt.Errorf("error prepare unix socket: %w", err)
		}

		listener, err = listenConfig.Listen(ctx, c.conf.OpenVPN.Passthrough.Address.Scheme, c.conf.OpenVPN.Passthrough.Address.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("error listen: %w", err)
		}

		if err = c.setupUNIXSocketPermissions(); err != nil {
			_ = listener.Close()

			return nil, nil, err
		}

		closer = func() { _ = listener.Close() }
	default:
		return nil, nil, fmt.Errorf("%w %s", ErrUnknownProtocol, c.conf.OpenVPN.Addr.Scheme)
	}

	return listener, closer, nil
}

func (c *Client) setupUNIXSocketPermissions() error {
	if c.conf.OpenVPN.Passthrough.SocketGroup != "" {
		gid, err := utils.LookupGroup(c.conf.OpenVPN.Passthrough.SocketGroup)
		if err != nil {
			return fmt.Errorf("error lookup group: %w", err)
		}

		if err = os.Chown(c.conf.OpenVPN.Passthrough.Address.Path, -1, gid); err != nil {
			return fmt.Errorf("error chown: %w", err)
		}
	}

	if err := os.Chmod(c.conf.OpenVPN.Passthrough.Address.Path, os.FileMode(c.conf.OpenVPN.Passthrough.SocketMode)); err != nil {
		return fmt.Errorf("error chmod: %w", err)
	}

	return nil
}

// isPlainCommandName reports whether the first field of line, split on spaces
// only, is commandName and consists of lower-case letters, digits and hyphens.
// All OpenVPN management commands have such names, so any quoting or escaping
// in the command name is rejected instead of being interpreted.
func isPlainCommandName(line, commandName string) bool {
	firstField, _, _ := strings.Cut(line, " ")
	if firstField == "" || firstField != commandName {
		return false
	}

	for i := range len(firstField) {
		char := firstField[i]
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}

	return true
}

// openVPNResponseCount returns how many responses OpenVPN sends for the
// command params. state, log and echo handle their first and their second
// parameter one after the other (man_dispatch_command in manage.c), and each
// prints one response, for example "log on all".
func openVPNResponseCount(params []string) int {
	if len(params) < 3 {
		return 1
	}

	switch params[0] {
	case "state", "log", "echo":
		return 2
	default:
		return 1
	}
}
