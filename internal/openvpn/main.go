package openvpn

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/metrics"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
)

// minManagementInterfaceVersion defines the minimum supported version of the
// OpenVPN management interface.
const minManagementInterfaceVersion = 5

const (
	managementVersionPrefix       = "Management Version: "
	managementPluginVersionPrefix = "OpenVPN Version: openvpn-auth-oauth2"
)

const WelcomeBanner = ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info"

// New creates a new Client configured with the provided logger and
// configuration. appMetrics may be nil to disable metrics.
func New(logger *slog.Logger, conf *config.Config, appMetrics *metrics.Metrics) *Client {
	client := &Client{
		conf:    conf,
		logger:  logger,
		metrics: appMetrics,

		connMu: sync.Mutex{},

		commandsBuffer: bytes.Buffer{},

		clientsCh:         make(chan connection.Client, 10),
		commandLock:       make(chan struct{}, 1),
		commandResponseCh: make(chan string),
		commandTimer:      time.NewTimer(conf.OpenVPN.CommandTimeout),
		commandsCh:        make(chan string, 10),
		passThroughCh:     make(chan string, 10),
		shutdownCh:        make(chan struct{}),
		// A sign-in link is valid for openvpn.auth-pending-timeout.
		pendingAuth: newPendingAuthTable(conf.OpenVPN.AuthPendingTimeout + time.Minute),
	}

	client.commandsBuffer.Grow(512)

	client.commandLock <- struct{}{}

	client.commandTimer.Stop()

	return client
}

// SetOAuth2Client assigns the OAuth2 client used for token refresh and
// disconnect callbacks.
func (c *Client) SetOAuth2Client(client oauth2Client) {
	c.oauth2 = client
}

// Connect establishes the management interface connection and starts the
// internal handlers. The call blocks until the context is cancelled or the
// connection terminates.
//
//nolint:cyclop
func (c *Client) Connect(ctx context.Context) error {
	var err error

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer c.ready.Store(false)

	c.ctxCancel = cancel

	c.logger.LogAttrs(ctx, slog.LevelInfo, "connect to openvpn management interface "+c.conf.OpenVPN.Addr.String())

	if err = c.setupConnection(ctx); err != nil {
		return fmt.Errorf("unable to connect to openvpn management interface %s: %w", c.conf.OpenVPN.Addr.String(), err)
	}

	c.scanner = bufio.NewScanner(c.conn)
	c.scanner.Split(bufio.ScanLines)
	c.scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), bufio.MaxScanTokenSize)

	if err = c.handlePassword(ctx); err != nil {
		_ = c.conn.Close()

		return fmt.Errorf("unable to authenticate with OpenVPN management interface: %w", err)
	}

	defer c.Shutdown(ctx)

	errChMessages := make(chan error, 1)
	errChCommands := make(chan error, 1)
	errChPassThrough := make(chan error, 1)

	go c.handleMessages(ctx, errChMessages)
	go c.handleClients(ctx)
	go c.handleCommands(ctx, errChCommands)

	c.logger.LogAttrs(ctx, slog.LevelInfo, "connection to OpenVPN management interface established")

	if c.conf.OpenVPN.Passthrough.Enabled {
		go c.handlePassThrough(ctx, errChPassThrough)
	}

	if err := c.checkManagementInterfaceVersion(ctx); err != nil {
		if c.commandTimedOut.Load() {
			return ErrTimeout
		}

		if errors.Is(err, ErrConnectionTerminated) && ctx.Err() != nil {
			return nil
		}

		return fmt.Errorf("unable to check OpenVPN management interface version: %w", err)
	}

	c.ready.Store(true)

	select {
	case <-ctx.Done():
		c.Shutdown(ctx)
	case err = <-errChMessages:
		if err == nil && ctx.Err() == nil && c.closed.Load() == 0 {
			err = io.ErrUnexpectedEOF
		}

		if err != nil {
			err = fmt.Errorf("error handling messages: %w", err)
		}
	case err = <-errChCommands:
		if err != nil {
			err = fmt.Errorf("error handling commands: %w", err)
		}
	case err = <-errChPassThrough:
		if err != nil {
			err = fmt.Errorf("error handling passthrough: %w", err)
		}
	}

	if c.commandTimedOut.Load() {
		return fmt.Errorf("openvpn management error: %w", ErrTimeout)
	}

	if err != nil {
		return fmt.Errorf("openvpn management error: %w", err)
	}

	return nil
}

// setupConnection dials the OpenVPN management interface and stores the
// resulting connection on the Client.
func (c *Client) setupConnection(ctx context.Context) error {
	c.connMu.Lock()
	defer c.connMu.Unlock()

	var err error

	dialer := &net.Dialer{Timeout: 1 * time.Second}

	switch c.conf.OpenVPN.Addr.Scheme {
	case SchemeTCP:
		c.conn, err = dialer.DialContext(ctx, c.conf.OpenVPN.Addr.Scheme, c.conf.OpenVPN.Addr.Host)
	case SchemeUnix:
		c.conn, err = dialer.DialContext(ctx, c.conf.OpenVPN.Addr.Scheme, c.conf.OpenVPN.Addr.Path)
	default:
		err = fmt.Errorf("unable to connect to openvpn management interface: %w %s", ErrUnknownProtocol, c.conf.OpenVPN.Addr.Scheme)
	}

	return err
}

// checkManagementInterfaceVersion verifies that the management interface meets
// the minimum required version.
func (c *Client) checkManagementInterfaceVersion(ctx context.Context) error {
	resp, err := c.SendCommand(ctx, "version", false)
	if resp == "" {
		return nil
	}

	if err != nil {
		return fmt.Errorf("error from version command: %w", err)
	}

	if !strings.HasPrefix(resp, "OpenVPN Version: ") {
		return fmt.Errorf("error from version command: %w: %s", ErrErrorResponse, resp)
	}

	versionParts := strings.Split(resp, "\r\n")

	if len(versionParts) != 4 {
		return fmt.Errorf("%w: %s", ErrUnexpectedResponseFromVersionCommand, resp)
	}

	c.logger.LogAttrs(ctx, slog.LevelInfo, strings.Join(versionParts[0:1], " - "))

	if strings.HasPrefix(versionParts[0], managementPluginVersionPrefix) {
		// The plugin shim can't kill clients.
		if c.conf.OpenVPN.EnforceUniqueUser {
			return ErrEnforceUniqueUserUnsupported
		}

		if c.conf.SSF.Enabled {
			return ErrSSFUnsupported
		}
	}

	managementInterfaceVersion, err := parseManagementInterfaceVersion(versionParts[1])
	if err != nil {
		return err
	}

	// Management Interface Version 5 is required at minimum
	// ref: https://github.com/OpenVPN/openvpn/commit/a261e173341f8e68505a6ab5a413d09b0797a459
	if managementInterfaceVersion < minManagementInterfaceVersion {
		return ErrRequireManagementInterfaceVersion5
	}

	return nil
}

func parseManagementInterfaceVersion(versionLine string) (int, error) {
	prefix, version, found := strings.Cut(versionLine, managementVersionPrefix)
	if !found || prefix != "" {
		return 0, fmt.Errorf("%w: %s", ErrUnexpectedResponseFromVersionCommand, versionLine)
	}

	managementInterfaceVersion, err := strconv.Atoi(version)
	if err != nil {
		return 0, fmt.Errorf("unable to parse openvpn management interface version: %w", err)
	}

	return managementInterfaceVersion, nil
}

// checkClientSsoCapabilities reports whether the given client supports SSO via
// the webauth protocol.
func (c *Client) checkClientSsoCapabilities(client connection.Client) bool {
	return strings.Contains(client.IvSSO, "webauth")
}

// Ready reports whether OpenVPN management negotiation completed successfully.
func (c *Client) Ready() bool {
	return c.ready.Load() && c.closed.Load() == 0
}

// Shutdown closes the management connection and stops command processing.
func (c *Client) Shutdown(ctx context.Context) {
	if !c.closed.CompareAndSwap(0, 1) {
		return
	}

	c.ready.Store(false)

	// commandsCh has multiple producers and is intentionally left open;
	// shutdownCh owns lifecycle signaling.
	close(c.shutdownCh)

	c.logger.LogAttrs(ctx, slog.LevelInfo, "shutdown OpenVPN management connection")

	c.connMu.Lock()
	defer c.connMu.Unlock()

	if c.conn != nil {
		_ = c.conn.Close()
	}
}

// SendCommand sends a command to the management interface and waits for its
// response. When passthrough is true the raw response is returned without any
// validation. A rejected command returns the raw response together with a
// [ManagementCommandError].
func (c *Client) SendCommand(ctx context.Context, cmd string, passthrough bool) (string, error) {
	return c.sendCommandResponses(ctx, cmd, passthrough, 1, nil)
}

// sendCommandResponses sends cmd and waits for the given number of responses
// from OpenVPN. The management commands state, log and echo with two
// parameters answer twice. The responses are joined by CR LF.
//
// precheck, if not nil, runs after the command lock is taken, right before cmd
// is queued for writing. If it returns an error, cmd is not sent.
func (c *Client) sendCommandResponses(
	ctx context.Context, cmd string, passthrough bool, responses int, precheck func() error,
) (string, error) {
	if cmd == "\x00" || c.closed.Load() == 1 {
		return "", nil
	}

	commandName := managementCommandForError(cmd, passthrough)

	if err := c.waitForCommandLock(ctx); err != nil {
		return "", fmt.Errorf("command error '%s': %w", commandName, err)
	}

	releaseCommandLock := true
	defer func() {
		if releaseCommandLock {
			c.commandLock <- struct{}{}
		}
	}()

	if c.closed.Load() == 1 {
		return "", ErrConnectionTerminated
	}

	if err := c.enqueueCommand(ctx, cmd, precheck); err != nil {
		return "", fmt.Errorf("command error '%s': %w", commandName, err)
	}

	commandStart := time.Now()

	// commandLock serializes resets and receives on the reusable timer.
	c.commandTimer.Reset(c.conf.OpenVPN.CommandTimeout)

	stopCommandTimer := true
	defer func() {
		if stopCommandTimer {
			c.commandTimer.Stop()
		}
	}()

	resp, received, canceled, err := c.waitForCommandResponses(ctx, commandName, passthrough, responses)

	c.observeCommand(cmd, commandStart, passthrough || canceled, err)

	if canceled {
		releaseCommandLock = false
		stopCommandTimer = false

		go c.discardCommandResponses(responses - received)
	}

	return resp, err
}

// observeCommand records the duration of a command that OpenVPN answered.
// Passthrough commands come from external management clients and are not
// observed, so the command label only holds names issued by this daemon.
// skip is true for passthrough and canceled commands.
func (c *Client) observeCommand(cmd string, start time.Time, skip bool, err error) {
	if skip || errors.Is(err, ErrTimeout) || errors.Is(err, ErrConnectionTerminated) {
		return
	}

	c.metrics.ObserveCommand(managementCommandName(cmd), time.Since(start))
}

func (c *Client) waitForCommandLock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("wait for command lock: %w", err)
	}

	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for command lock: %w", ctx.Err())
	case <-c.shutdownCh:
		return ErrConnectionTerminated
	case <-c.commandLock:
		return nil
	}
}

func (c *Client) enqueueCommand(ctx context.Context, cmd string, precheck func() error) error {
	if err := checkManagementCommand(cmd); err != nil {
		return err
	}

	if precheck != nil {
		if err := precheck(); err != nil {
			return err
		}
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("enqueue command: %w", err)
	}

	select {
	case <-ctx.Done():
		return fmt.Errorf("enqueue command: %w", ctx.Err())
	case <-c.shutdownCh:
		return ErrConnectionTerminated
	case c.commandsCh <- cmd:
		return nil
	}
}

// waitForCommandResponses waits for count responses and joins them by CR LF.
// received is the number of responses that arrived.
func (c *Client) waitForCommandResponses(
	ctx context.Context, commandName string, passthrough bool, count int,
) (string, int, bool, error) {
	var (
		resp     string
		received int
	)

	for received < count {
		part, canceled, err := c.waitForCommandResponse(ctx, commandName, passthrough)
		if canceled {
			return resp, received, true, err
		}

		if received > 0 {
			resp = strings.TrimRight(resp, "\r\n") + "\r\n"
		}

		resp += part
		received++

		if err != nil {
			return resp, received, false, err
		}

		// OpenVPN answers a line that parse_line rejects with exactly one
		// error. Do not wait for a second response that never comes, should
		// the count ever disagree with OpenVPN.
		if strings.HasPrefix(part, openVPNOptionsError) {
			break
		}
	}

	return resp, received, false, nil
}

func (c *Client) waitForCommandResponse(
	ctx context.Context, commandName string, passthrough bool,
) (string, bool, error) {
	select {
	case resp, ok := <-c.commandResponseCh:
		if !ok {
			return "", false, ErrConnectionTerminated
		}

		response, err := validateCommandResponse(commandName, resp, passthrough)

		return response, false, err
	case <-ctx.Done():
		return "", true, fmt.Errorf("command error '%s': %w", commandName, ctx.Err())
	case <-c.shutdownCh:
		return "", false, ErrConnectionTerminated
	case <-c.commandTimer.C:
		// The late reply cannot be matched reliably to future commands.
		// Drop this management connection instead of releasing it for reuse.
		c.commandTimedOut.Store(true)
		c.Shutdown(ctx)

		return "", false, fmt.Errorf("command error '%s': %w", commandName, ErrTimeout)
	}
}

func validateCommandResponse(commandName, resp string, passthrough bool) (string, error) {
	if passthrough {
		return resp, nil
	}

	if resp == "" {
		return "", fmt.Errorf("command error '%s': %w", commandName, ErrEmptyResponse)
	}

	if strings.HasPrefix(resp, "ERROR:") {
		return resp, &ManagementCommandError{
			Command:  commandName,
			Response: strings.TrimSpace(resp),
		}
	}

	return resp, nil
}

// discardCommandResponses preserves command-response ordering after the caller
// stops waiting for a command that was already sent. count is the number of
// responses that are still outstanding.
func (c *Client) discardCommandResponses(count int) {
	defer func() {
		c.commandTimer.Stop()

		c.commandLock <- struct{}{}
	}()

	for range count {
		select {
		case <-c.commandResponseCh:
		case <-c.shutdownCh:
			return
		case <-c.commandTimer.C:
			return
		}
	}
}

// SendCommandf formats a command using fmt.Sprintf and then calls SendCommand.
func (c *Client) SendCommandf(ctx context.Context, format string, a ...any) (string, error) {
	return c.SendCommand(ctx, fmt.Sprintf(format, a...), false)
}

// rawCommand writes a command followed by CRLF to the management interface.
func (c *Client) rawCommand(ctx context.Context, cmd, logCommand string) error {
	// Every write to the management interface passes this check, also the
	// constant commands and the password.
	if err := checkManagementCommand(cmd); err != nil {
		return err
	}

	if c.logger.Enabled(ctx, slog.LevelDebug) {
		c.logger.LogAttrs(ctx, slog.LevelDebug, "send command", slog.String("command", logCommand))
	}

	c.commandsBuffer.Reset()
	c.commandsBuffer.WriteString(cmd)
	c.commandsBuffer.WriteString("\r\n")

	if err := c.conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return fmt.Errorf("unable to set read deadline: %w", err)
	}

	if _, err := c.commandsBuffer.WriteTo(c.conn); err != nil {
		return fmt.Errorf("unable to write into OpenVPN management connection: %w", err)
	}

	return nil
}

func managementCommandForError(cmd string, passthrough bool) string {
	if passthrough {
		return managementCommandName(cmd)
	}

	return strings.SplitN(cmd, "\r\n", 2)[0]
}

func managementCommandName(cmd string) string {
	cmdFirstLine, _, _ := strings.Cut(cmd, "\r\n")
	for field := range strings.FieldsSeq(cmdFirstLine) {
		return field
	}

	return ""
}

// readMessage reads the next complete message from the management interface.
func (c *Client) readMessage(buf *bytes.Buffer) (connection.MessageType, error) {
	messageType, err := connection.ReadMessage(c.scanner, buf)
	if err != nil && !errors.Is(err, io.EOF) && c.closed.Load() == 1 {
		return messageType, io.EOF
	}

	return messageType, err //nolint:wrapcheck // errors are wrapped by connection.ReadMessage
}
