//go:build (darwin || linux || openbsd || freebsd) && cgo

package openvpn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/c"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/client"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/management"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/util"
)

const (
	defaultPendingPollerTimeout    = 5 * time.Minute
	maxPendingPollerTimeoutSeconds = uint64(1<<63-1) / uint64(time.Second)
)

// handlePluginUp handles the OPENVPN_PLUGIN_UP event, which is triggered after
// OpenVPN has completed its initialization and the daemon is ready.
// This function starts the management interface listener.
//
// OpenVPN triggers the event again after a SIGUSR1 restart without persist-tun.
// The plugin stays loaded during such a restart, so the listener and the
// connection of openvpn-auth-oauth2 are kept. An error here would stop OpenVPN.
//
// Returns:
//   - c.OpenVPNPluginFuncSuccess if the listener starts successfully or already runs
//   - c.OpenVPNPluginFuncError if the listener fails to start
func (p *PluginHandle) handlePluginUp() c.OpenVPNPluginFuncStatus {
	if p.managementClient.Listening() {
		p.logger.InfoContext(
			p.ctx, "listener is already running",
			slog.Any("addr", p.listenSocketAddr),
		)

		return c.OpenVPNPluginFuncSuccess
	}

	if err := p.managementClient.Listen(p.ctx, p.listenSocketAddr); err != nil {
		p.logger.ErrorContext(
			p.ctx, "failed to start management client",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	p.logger.InfoContext(
		p.ctx, "listener started",
		slog.Any("addr", p.listenSocketAddr),
	)

	return c.OpenVPNPluginFuncSuccess
}

// handleAuthUserPassVerify handles the OPENVPN_PLUGIN_AUTH_USER_PASS_VERIFY event,
// which is triggered when a client attempts to authenticate.
//
// This function:
//  1. Parses client environment variables from OpenVPN
//  2. Creates a client context with session information
//  3. Sends authentication request to the management interface
//  4. Handles the authentication response (accept, deny, or pending)
//  5. For pending auth, starts a background poller to wait for completion
//
// Parameters:
//   - clientEnvList: Unsafe pointer to OpenVPN environment variables
//   - perClientContext: Per-client context for storing authentication state
//
// Returns:
//   - c.OpenVPNPluginFuncSuccess if authentication succeeds immediately
//   - c.OpenVPNPluginFuncError if authentication fails or an error occurs
//   - C.OPENVPN_PLUGIN_FUNC_DEFERRED if authentication is pending (OAuth2 flow in progress)
//
//nolint:cyclop
func (p *PluginHandle) handleAuthUserPassVerify(clientEnvList **c.Char, perClientContext *ClientContext) c.OpenVPNPluginFuncStatus {
	if perClientContext == nil {
		p.logger.ErrorContext(p.ctx, "AUTH_USER_PASS_VERIFY: missing perClientContext")

		return c.OpenVPNPluginFuncError
	}

	envArray, err := util.NewEnvList(clientEnvList)
	if err != nil {
		p.logger.ErrorContext(
			p.ctx, "parse env vars",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	sessionID, ok := envArray["session_id"]
	if !ok {
		p.logger.ErrorContext(p.ctx, "missing session_id in env vars")

		return c.OpenVPNPluginFuncError
	}

	currentClientID, currentKeyID, reauth := perClientContext.startAuthentication()

	logger := p.logger.With(
		slog.Uint64("client_id", currentClientID),
		slog.Uint64("key_id", currentKeyID),
		slog.String("session_id", sessionID),
		slog.String("client_ip", fmt.Sprintf("%s:%s", envArray["untrusted_ip"], envArray["untrusted_port"])),
	)

	openVPNClient, err := client.NewClient(currentClientID, envArray)
	if err != nil {
		logger.ErrorContext(
			p.ctx, "create OpenVPN client from env vars",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	openVPNClient.KeyID = currentKeyID

	message := openVPNClient.GetConnectMessage()
	if reauth {
		message = openVPNClient.GetReauthMessage()
	}

	logger.DebugContext(p.ctx, "env", slog.Any("env", redactedEnvList(envArray)))

	resp, lateRespCh, err := p.managementClient.ClientAuth(p.ctx, currentClientID, currentKeyID, message)
	if errors.Is(err, management.ErrNoInitialResponse) {
		// Do not hold OpenVPN's only thread any longer. Deferred auth without
		// an auth_pending_file is plain deferred auth: OpenVPN waits for the
		// auth_control_file, which the poller writes.
		logger.InfoContext(p.ctx, "no answer yet, deferring authentication")

		go p.awaitDeferredDecision(logger, openVPNClient, perClientContext, management.LateResponseTimeout, lateRespCh, true)

		return c.OpenVPNPluginFuncDeferred
	}

	if err != nil {
		logger.ErrorContext(
			p.ctx, "send client to management interface",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	logger.InfoContext(p.ctx, "client auth response: "+resp.ClientAuth.String())

	switch resp.ClientAuth {
	case management.ClientAuthAccept:
		perClientContext.setClientConfig(resp.ClientConfig)
		perClientContext.markAccepted()
		resp.Acknowledge(nil)

		logger.InfoContext(p.ctx, "authentication accepted")

		return c.OpenVPNPluginFuncSuccess
	case management.ClientAuthDeny:
		handleAuthDenied(p.ctx, logger, openVPNClient, resp)
		resp.Acknowledge(nil)

		return c.OpenVPNPluginFuncError
	case management.ClientAuthPending:
		pendingTimeout := parsePendingPollerTimeout(resp.Timeout)

		pendingRespCh, err := p.managementClient.RegisterPendingPoller(currentClientID, currentKeyID)
		if err != nil {
			resp.Acknowledge(err)
			logger.ErrorContext(
				p.ctx, "register deferred auth poller",
				slog.Any("err", err),
			)

			return c.OpenVPNPluginFuncError
		}

		// Write "2" to auth control file to indicate deferred auth
		if err := openVPNClient.WriteAuthPending(resp); err != nil {
			p.managementClient.CancelPendingPoller(currentClientID, currentKeyID)
			resp.Acknowledge(err)
			logger.ErrorContext(
				p.ctx, "write to auth file",
				slog.Any("err", err),
			)

			return c.OpenVPNPluginFuncError
		}

		logger.InfoContext(p.ctx, "authentication pending")

		// The goroutine waits for the final auth decision from openvpn-auth-oauth2
		// and writes the result to the auth control file.
		go p.awaitDeferredDecision(logger, openVPNClient, perClientContext, pendingTimeout, pendingRespCh, false)

		resp.Acknowledge(nil)

		return c.OpenVPNPluginFuncDeferred
	default:
		err := fmt.Errorf("unknown client auth response from management interface: %s", resp.ClientAuth)
		resp.Acknowledge(err)
		p.logger.ErrorContext(p.ctx, "unknown client auth response from management interface", slog.Any("err", err))

		return c.OpenVPNPluginFuncError
	}
}

// awaitDeferredDecision waits for the final auth decision from
// openvpn-auth-oauth2 and writes it to the auth control file. It observes p.ctx
// so that it ends promptly on plugin shutdown.
//
// late is true when the daemon did not answer within the initial wait and
// AUTH_USER_PASS_VERIFY returned without an auth_pending_file. OpenVPN reads
// that file only right after the call, so a late client-pending-auth cannot be
// shown to the client any more and the client is denied instead.
//
// The file paths come from this call's environment. OpenVPN creates new files
// for every authentication and deletes the old ones, and the writes never
// create a file, so a late answer cannot land in a later authentication.
func (p *PluginHandle) awaitDeferredDecision(
	logger *slog.Logger, openVPNClient *client.Client, perClientContext *ClientContext,
	timeout time.Duration, respCh <-chan *management.Response, late bool,
) {
	resp, err := p.managementClient.WaitPendingPoller(p.ctx, openVPNClient.ClientID, openVPNClient.KeyID, timeout, respCh)
	if errors.Is(err, management.ErrSuperseded) {
		logger.InfoContext(p.ctx, "client started another authentication, stop waiting for this one")

		return
	}

	if err != nil {
		p.handleDeferredWaitError(logger, openVPNClient, err, late)

		return
	}

	switch resp.ClientAuth {
	case management.ClientAuthAccept:
		// Publish the client config before signaling authentication success.
		// OpenVPN may invoke CLIENT_CONNECT_V2 as soon as it observes the
		// auth control file change.
		perClientContext.setClientConfig(resp.ClientConfig)

		if err := openVPNClient.WriteToAuthFile("1"); err != nil {
			resp.Acknowledge(err)
			logger.ErrorContext(
				p.ctx, "write to auth file; OpenVPN may have given up on the client already",
				slog.Any("err", err),
			)

			return
		}

		// OpenVPN never learns about a failed write, so only now is the next
		// authentication of the client a renegotiation.
		perClientContext.markAccepted()
		resp.Acknowledge(nil)
		logger.InfoContext(p.ctx, "authentication accepted")
	case management.ClientAuthDeny:
		handleAuthDenied(p.ctx, logger, openVPNClient, resp)

		if err := openVPNClient.WriteToAuthFile("0"); err != nil {
			resp.Acknowledge(err)
			logger.ErrorContext(
				p.ctx, "write to auth file; OpenVPN may have given up on the client already",
				slog.Any("err", err),
			)

			return
		}

		resp.Acknowledge(nil)
	case management.ClientAuthPending:
		// A deferred auth decision must be final; a second pending response is a protocol error.
		err := fmt.Errorf("unexpected auth state while waiting for deferred auth: %s", resp.ClientAuth)
		if late {
			err = errors.New("client-pending-auth arrived after OpenVPN stopped waiting for the sign-in link")

			writeAuthFailedReason(p.ctx, logger, openVPNClient, "authentication took too long, please reconnect")
			p.writeAuthControl(logger, openVPNClient, "0")
		}

		resp.Acknowledge(err)
		logger.ErrorContext(p.ctx, "unexpected auth state", slog.Any("err", err))
	default:
		err := fmt.Errorf("unknown auth state: %s", resp.ClientAuth)
		resp.Acknowledge(err)
		logger.ErrorContext(p.ctx, "unknown auth state", slog.Any("err", err))
	}
}

func (p *PluginHandle) handleDeferredWaitError(logger *slog.Logger, openVPNClient *client.Client, err error, late bool) {
	logger.ErrorContext(
		p.ctx, "poll deferred auth state",
		slog.Any("err", err),
	)

	// Deny only on a timeout. A canceled context means the plugin is
	// closing, and OpenVPN no longer waits for this file.
	if late && errors.Is(err, management.ErrResponseTimeout) {
		// OpenVPN also gives up after hand-window; answer before that.
		writeAuthFailedReason(p.ctx, logger, openVPNClient, "authentication timed out")
		p.writeAuthControl(logger, openVPNClient, "0")
	}
}

func (p *PluginHandle) writeAuthControl(logger *slog.Logger, openVPNClient *client.Client, auth string) {
	if err := openVPNClient.WriteToAuthFile(auth); err != nil {
		logger.ErrorContext(p.ctx, "write to auth file", slog.Any("err", err))
	}
}

// startAuthentication returns the client ID and the key ID of a new
// authentication, and whether the client was accepted before. Like OpenVPN, it
// keeps the client ID when the client renegotiates, because the daemon finds the
// refresh token by it.
func (ctx *ClientContext) startAuthentication() (uint64, uint64, bool) {
	ctx.mu.Lock()
	defer ctx.mu.Unlock()

	if ctx.clientID == 0 {
		ctx.clientID = clientIDCounter.Add(1)
	} else {
		ctx.keyID++
	}

	return ctx.clientID, ctx.keyID, ctx.accepted
}

func (ctx *ClientContext) setClientConfig(clientConfig string) {
	ctx.mu.Lock()
	ctx.clientConfig = clientConfig
	ctx.mu.Unlock()
}

func (ctx *ClientContext) markAccepted() {
	ctx.mu.Lock()
	ctx.accepted = true
	ctx.mu.Unlock()
}

func handleAuthDenied(ctx context.Context, logger *slog.Logger, openVPNClient *client.Client, resp *management.Response) {
	reason := authDeniedReason(resp)

	logger.InfoContext(
		ctx, "authentication denied",
		slog.String("reason", reason),
	)

	writeAuthFailedReason(ctx, logger, openVPNClient, reason)
}

func authDeniedReason(resp *management.Response) string {
	if resp.Message != "" {
		return resp.Message
	}

	return "authentication failed"
}

func writeAuthFailedReason(ctx context.Context, logger *slog.Logger, openVPNClient *client.Client, reason string) {
	if err := openVPNClient.WriteAuthFailedReason(reason); err != nil {
		logger.ErrorContext(
			ctx, "write to failed reason file",
			slog.Any("err", err),
		)
	}
}

func parsePendingPollerTimeout(timeout string) time.Duration {
	seconds, err := strconv.ParseUint(timeout, 10, 64)
	if err != nil || seconds == 0 || seconds > maxPendingPollerTimeoutSeconds {
		return defaultPendingPollerTimeout
	}

	return time.Duration(seconds) * time.Second
}

// handleClientConnect handles the OPENVPN_PLUGIN_CLIENT_CONNECT_V2 event,
// which is triggered when a client attempts to establish a connection after authentication.
//
// This function checks the authentication state and:
//   - Returns DEFERRED if authentication is still pending
//   - Returns SUCCESS and optionally provides client-specific configuration if authenticated
//   - Returns ERROR if authentication was denied or state is invalid
//
// Parameters:
//   - perClientContext: Per-client context containing authentication state and config
//   - ret: Return structure where client-specific configuration can be set
//
// Returns:
//   - c.OpenVPNPluginFuncSuccess if client is authenticated and can connect
//   - c.OpenVPNPluginFuncError if authentication failed or context is invalid
//   - C.OPENVPN_PLUGIN_FUNC_DEFERRED if authentication is still pending
func (p *PluginHandle) handleClientConnect(perClientContext *ClientContext, ret *c.OpenVPNPluginArgsFuncReturn) c.OpenVPNPluginFuncStatus {
	if perClientContext == nil {
		p.logger.ErrorContext(p.ctx, "CLIENT_CONNECT_V2: missing perClientContext")

		return c.OpenVPNPluginFuncError
	}

	perClientContext.mu.Lock()
	defer perClientContext.mu.Unlock()

	if perClientContext.clientConfig == "" {
		return c.OpenVPNPluginFuncSuccess
	}

	if ret == nil || ret.ReturnList == nil {
		p.logger.ErrorContext(p.ctx, "CLIENT_CONNECT_V2: missing return_list")

		return c.OpenVPNPluginFuncError
	}

	returnList, err := c.NewOpenVPNPluginStringList()
	if err != nil {
		p.logger.ErrorContext(
			p.ctx, "create return list",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	if err := returnList.Add("config", perClientContext.clientConfig); err != nil {
		p.logger.ErrorContext(
			p.ctx, "add return list item",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	*ret.ReturnList = returnList

	return c.OpenVPNPluginFuncSuccess
}

func (p *PluginHandle) handleClientDisconnect(clientEnvList **c.Char, perClientContext *ClientContext) c.OpenVPNPluginFuncStatus {
	if perClientContext == nil {
		p.logger.ErrorContext(p.ctx, "CLIENT_DISCONNECT: missing perClientContext")

		return c.OpenVPNPluginFuncError
	}

	perClientContext.mu.Lock()
	defer perClientContext.mu.Unlock()

	envArray, err := util.NewEnvList(clientEnvList)
	if err != nil {
		p.logger.ErrorContext(
			p.ctx, "parse env vars",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	openVPNClient, err := client.NewClient(perClientContext.clientID, envArray)
	if err != nil {
		p.logger.ErrorContext(
			p.ctx, "create OpenVPN client from env vars",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	err = p.managementClient.ClientDisconnect(openVPNClient.GetDisconnectMessage())
	if err != nil {
		p.logger.ErrorContext(
			p.ctx, "send client to management interface",
			slog.Any("err", err),
		)

		return c.OpenVPNPluginFuncError
	}

	return c.OpenVPNPluginFuncSuccess
}
