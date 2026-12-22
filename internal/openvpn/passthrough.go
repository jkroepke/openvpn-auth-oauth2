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

		// Decide on the command name the way OpenVPN does. Comparing the raw
		// first field would let '"client-auth-nt" CID KID' through.
		commandName, ok := openVPNCommandName(line)

		logger.LogAttrs(ctx, slog.LevelDebug, "received command", slog.String("command", commandName))

		switch {
		case !ok:
			// OpenVPN does not answer a line without a command, for example
			// a comment. Waiting for its response would time out and drop the
			// management connection.
			c.writeToPassThroughClient("ERROR: command not allowed")
			logger.LogAttrs(ctx, slog.LevelWarn, "pass-through: line without a valid command rejected")

			continue
		case passThroughCommandReserved(commandName):
			c.writeToPassThroughClient("ERROR: command not allowed")
			logger.LogAttrs(ctx, slog.LevelWarn, "pass-through: reserved command rejected", slog.String("command", commandName))

			continue
		case line == "hold":
			c.writeToPassThroughClient("SUCCESS: hold release succeeded")

			continue
		case commandName == "exit", commandName == "quit":
			// Forwarding would close openvpn-auth-oauth2's own management connection.
			_ = conn.Close()

			return nil
		}

		resp, err = c.SendCommand(ctx, line, true)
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

// passThroughCommandReserved reports whether a pass-through client must not
// run the command. commandName must come from openVPNCommandName.
func passThroughCommandReserved(commandName string) bool {
	switch strings.ToLower(commandName) {
	// OpenVPN's debug command "test" prints lines without a terminating END,
	// which would block the management message stream.
	// "env-filter" applies to openvpn-auth-oauth2's own management connection.
	// With a level above 0, OpenVPN prints the client's peer-info and drops the
	// real common_name, so a client could choose its common_name.
	case "client-auth", "client-auth-nt", "client-deny", "client-pending-auth", "env-filter", "test":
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

// openVPNCommandName returns the command name that the OpenVPN management
// interface dispatches for line. ok is false if OpenVPN dispatches no command,
// for an empty line, a comment or a line it cannot parse.
//
// It mirrors OpenVPN: command_line_add() in manage.c drops every byte that is
// neither printable (>= 32, except DEL) nor a newline, then parse_line() in
// options_parse.c splits the line into parameters, resolving double quotes,
// single quotes and backslash escapes. So '"client-auth-nt"' and
// "client\x01-auth-nt" both name the command client-auth-nt.
//
//nolint:cyclop // keeps the order of checks in OpenVPN's parse_line.
func openVPNCommandName(line string) (string, bool) {
	var (
		name      strings.Builder
		backslash bool
		state     = parseStateInitial
	)

	// parse_line also processes the terminating NUL, which counts as space.
	for i := 0; i <= len(line); i++ {
		var char byte

		if i < len(line) {
			char = line[i]
			if char < 32 || char == 127 {
				continue // dropped by command_line_add
			}
		}

		if !backslash && char == '\\' && state != parseStateSingleQuoted {
			backslash = true

			continue
		}

		out, next := parseLineStep(state, char, backslash)

		if next == parseStateDone {
			return name.String(), true
		}

		if next == parseStateInvalid {
			return "", false
		}

		// parse_line rejects the whole line on a backslash before any other
		// character than a backslash, a double quote or a space.
		if backslash && out != 0 && out != '\\' && out != '"' && !isOpenVPNSpace(out) {
			return "", false
		}

		backslash = false
		state = next

		if out != 0 {
			name.WriteByte(out)
		}
	}

	// Empty line or unterminated quote.
	return "", false
}

type parseLineState int

const (
	parseStateInitial parseLineState = iota
	parseStateUnquoted
	parseStateQuoted
	parseStateSingleQuoted
	parseStateDone
	parseStateInvalid
)

// parseLineStep is one step of the state machine of OpenVPN's parse_line() for
// the first parameter. It returns the byte to append to the parameter, if any,
// and the next state. parseStateInvalid means that the line is a comment.
//
//nolint:cyclop // a direct port of the parse_line state machine.
func parseLineStep(state parseLineState, char byte, backslash bool) (byte, parseLineState) {
	switch state {
	case parseStateInitial:
		switch {
		case isOpenVPNSpace(char):
			return 0, parseStateInitial
		case char == ';' || char == '#':
			return 0, parseStateInvalid
		case !backslash && char == '"':
			return 0, parseStateQuoted
		case !backslash && char == '\'':
			return 0, parseStateSingleQuoted
		default:
			return char, parseStateUnquoted
		}
	case parseStateUnquoted:
		if !backslash && isOpenVPNSpace(char) {
			return 0, parseStateDone
		}
	case parseStateQuoted:
		if !backslash && char == '"' {
			return 0, parseStateDone
		}
	case parseStateSingleQuoted:
		if char == '\'' {
			return 0, parseStateDone
		}
	case parseStateDone, parseStateInvalid:
		return 0, parseStateInvalid
	}

	return char, state
}

// isOpenVPNSpace mirrors space() in OpenVPN's options_parse.c for the bytes
// that remain after command_line_add.
func isOpenVPNSpace(c byte) bool {
	return c == 0 || c == ' '
}
