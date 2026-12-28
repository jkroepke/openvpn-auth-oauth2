package openvpn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/deny"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/metrics"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
)

const (
	// openVPNManagementParameterLimit is the longest single parameter OpenVPN
	// accepts on the management interface. parse_line() copies each parameter
	// into a fixed buffer of OPTION_PARM_SIZE (256, see options.h) bytes and
	// rejects longer ones with "Parameter at TCP:0 is too long". The quoted "WEB_AUTH::<url>"
	// argument of client-pending-auth is one parameter, so this is the effective
	// URL limit. The whole command line may be up to 1023 bytes
	// (command_line_new(1024) in manage.c), but a command whose WEB_AUTH
	// parameter fits is always far below that.
	openVPNManagementParameterLimit = 256

	// usernameEnv is the environment variable holding the username sent by the client.
	usernameEnv = "username"
)

func (c *Client) processClient(ctx context.Context, client connection.Client) {
	logger := c.clientLogger(client)

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if client.DuplicateEnv != "" {
		c.rejectDuplicateEnv(ctx, logger, client)

		return
	}

	switch client.Reason {
	case clientReasonReauth:
		if !c.conf.OpenVPN.ReAuthentication {
			logger.LogAttrs(ctx, slog.LevelInfo, "client re-authentication not enabled")
			c.DenyClient(ctx, logger, state.ClientIdentifier{CID: client.CID, KID: client.KID}, deny.ReAuthenticationDisabled)

			return
		}

		c.handleClientAuthentication(ctx, logger, client)
	case clientReasonConnect:
		c.forgetPreviousClient(ctx, logger, client)
		c.handleClientAuthentication(ctx, logger, client)
	case "ESTABLISHED":
		c.clientEstablished(ctx, logger, client)
	case "DISCONNECT":
		c.clientDisconnect(ctx, logger, client)
	case "CR_RESPONSE":
		// OpenVPN forwards a CR_RESPONSE control message from any client with
		// an established TLS session, whatever its authentication state.
		// openvpn-auth-oauth2 never sends CR_TEXT, so there is nothing to answer.
		logger.LogAttrs(ctx, slog.LevelDebug, "ignoring client challenge response")
	default:
		// Client events are triggered by remote VPN clients. An event we do
		// not know must never end the management connection.
		logger.LogAttrs(ctx, slog.LevelWarn, "ignoring client event with unknown reason")
	}
}

// clientLogger returns a logger with the attributes of client. The address is
// left out if log.vpn-client-ip is false.
func (c *Client) clientLogger(client connection.Client) *slog.Logger {
	attrs := make([]slog.Attr, 0, 7)

	if c.conf.Log.VPNClientIP {
		attrs = append(attrs, slog.String("ip", client.IPAddr+":"+client.IPPort))
	}

	return slog.New(c.logger.Handler().WithAttrs(append(attrs,
		slog.Uint64("cid", client.CID),
		slog.Uint64("kid", client.KID),
		slog.String("common_name", client.CommonName),
		slog.String("reason", client.Reason),
		slog.String("session_id", client.SessionID),
		slog.String("session_state", client.SessionState),
	)))
}

// rejectDuplicateEnv handles a client event in which a security-relevant
// environment variable appeared more than once. OpenVPN never sends that, so
// the values cannot be trusted: an authentication request is denied and any
// other event is ignored.
func (c *Client) rejectDuplicateEnv(ctx context.Context, logger *slog.Logger, client connection.Client) {
	logger.LogAttrs(ctx, slog.LevelWarn, "client event with duplicate environment variable rejected",
		slog.String("env", client.DuplicateEnv),
	)

	if client.Reason == "CONNECT" || client.Reason == "REAUTH" {
		c.DenyClient(ctx, logger, state.ClientIdentifier{CID: client.CID, KID: client.KID}, deny.ClientRejected)
	}
}

// forgetPreviousClient removes what is stored for an earlier client with the
// same client ID. OpenVPN numbers clients from 0 again after a restart, and the
// DISCONNECT of the earlier client is lost if the daemon was not connected at
// that time, for example during a configuration reload.
func (c *Client) forgetPreviousClient(ctx context.Context, logger *slog.Logger, client connection.Client) {
	if c.oauth2 != nil {
		c.oauth2.ClientDisconnect(ctx, logger, client)
	}
}

// handleClientAuthentication holds the shared authentication logic for CONNECT and REAUTH events.
func (c *Client) handleClientAuthentication(ctx context.Context, logger *slog.Logger, client connection.Client) {
	logger.LogAttrs(ctx, slog.LevelInfo, "new client authentication")

	// Check if the client is allowed to bypass authentication. If so, accept the client.
	if c.checkAuthBypass(client) {
		c.acceptBypassedClient(ctx, logger, client)

		return
	}

	// Check if the client supports SSO authentication via webauth.
	if !c.checkClientSsoCapabilities(client) {
		logger.LogAttrs(ctx, deny.SSONotSupported.LogLevel(), deny.SSONotSupported.String())
		c.DenyClient(ctx, logger, state.ClientIdentifier{CID: client.CID, KID: client.KID}, deny.SSONotSupported)

		return
	}

	// Check if the client is already authenticated and refresh the client's authentication if enabled.
	// If the client is successfully re-authenticated, accept the client.
	result, ok, err := c.silentReAuthentication(ctx, logger, client)
	if err != nil {
		reason := deny.InternalError
		if errors.Is(err, ErrClientSessionStateInvalidOrExpired) {
			reason = deny.SessionStateInvalid
		}

		c.DenyClient(ctx, logger, state.ClientIdentifier{CID: client.CID, KID: client.KID}, reason)

		logger.LogAttrs(
			ctx, reason.LogLevel(), "error refreshing client auth",
			slog.Any("err", err),
		)

		return
	}

	if ok {
		c.acceptSilentlyReAuthenticatedClient(ctx, logger, client, result)

		return
	}

	c.startInteractiveAuth(ctx, logger, client)
}

// startInteractiveAuth starts the sign-in in the browser and denies the client
// if that fails.
func (c *Client) startInteractiveAuth(ctx context.Context, logger *slog.Logger, client connection.Client) {
	if err := c.startClientAuth(ctx, logger, client); err != nil {
		// Deny the client if an error occurred during the authentication process.
		logger.LogAttrs(
			ctx, deny.InternalError.LogLevel(), "error starting client auth",
			slog.Any("err", err),
		)

		c.DenyClient(ctx, logger, state.ClientIdentifier{CID: client.CID, KID: client.KID}, deny.InternalError)
	}
}

func (c *Client) acceptBypassedClient(ctx context.Context, logger *slog.Logger, client connection.Client) {
	logger.LogAttrs(ctx, slog.LevelInfo, "client bypass authentication")

	clientIdentifier := stateClientIdentifier(client)
	if err := c.AcceptClient(ctx, logger, clientIdentifier, client.CommonName, ""); err != nil {
		reason := deny.ReasonOf(err, deny.AcceptFailed)
		logger.LogAttrs(ctx, reason.LogLevel(), "failed to accept bypassed client", slog.Any("err", err))
		c.DenyClient(ctx, logger, clientIdentifier, reason)
	}
}

func (c *Client) acceptSilentlyReAuthenticatedClient(
	ctx context.Context,
	logger *slog.Logger,
	client connection.Client,
	result types.RefreshResult,
) {
	clientConfigNames, ok, err := c.refreshedClientConfigNames(client, result)
	if err != nil && len(result.ClientConfigNames) > 0 {
		// The ID token of a refresh may lack a claim that the sign-in had.
		// Only a new sign-in can tell if the user still has the profile.
		logger.LogAttrs(ctx, slog.LevelWarn, "unable to check the selected profile", slog.Any("err", err))
		c.startInteractiveAuth(ctx, logger, client)

		return
	}

	if err != nil {
		logger.LogAttrs(ctx, deny.InvalidClientConfig.LogLevel(), "failed to resolve client config", slog.Any("err", err))
		c.DenyClient(ctx, logger, stateClientIdentifier(client), deny.InvalidClientConfig)

		return
	}

	if !ok {
		logger.LogAttrs(ctx, slog.LevelInfo, "client has to select a profile; interactive authentication is required")
		c.startInteractiveAuth(ctx, logger, client)

		return
	}

	clientIdentifier := stateClientIdentifier(client)
	if err := c.AcceptClient(ctx, logger, clientIdentifier, result.User.Username, clientConfigNames...); err != nil {
		reason := deny.ReasonOf(err, deny.AcceptFailed)
		logger.LogAttrs(ctx, reason.LogLevel(), "failed to accept silently re-authenticated client", slog.Any("err", err))
		c.DenyClient(ctx, logger, clientIdentifier, reason)

		return
	}

	c.oauth2.RegisterClient(ctx, logger, clientIdentifier, result.User.Username, result.Identity)
}

// refreshedClientConfigNames returns the client config names for a silently
// re-authenticated client. It returns false if the user has to select a
// profile, because there are several now or the selected one is no longer
// available to them.
func (c *Client) refreshedClientConfigNames(client connection.Client, result types.RefreshResult) ([]string, bool, error) {
	selected := result.ClientConfigNames
	userSelector := c.conf.OpenVPN.ClientConfig.Enabled &&
		c.conf.OpenVPN.ClientConfig.Strategy == config.OpenVPNConfigStrategyUserSelector

	if result.Tokens == nil {
		return selected, true, nil
	}

	// Providers may omit the ID token on refresh. The available profiles are
	// unknown then, so the selected one stays.
	if len(selected) > 0 && (!userSelector || result.Tokens.IDTokenClaims == nil) {
		return selected, true, nil
	}

	available, err := c.oauth2.ResolveClientConfigNames(
		types.AuthModeNonInteractive,
		state.State{
			Client:       stateClientIdentifier(client),
			IPAddr:       client.IPAddr,
			IPPort:       client.IPPort,
			SessionState: client.SessionState,
		},
		result.Tokens,
		result.User,
	)
	if err != nil {
		return nil, false, fmt.Errorf("resolve client config names: %w", err)
	}

	if len(selected) == 0 {
		return available, !userSelector || len(available) <= 1, nil
	}

	lost := slices.ContainsFunc(selected, func(name string) bool { return !slices.Contains(available, name) })

	return selected, !lost, nil
}

func stateClientIdentifier(client connection.Client) state.ClientIdentifier {
	return state.ClientIdentifier{
		SessionID:         client.SessionID,
		CommonName:        client.CommonName,
		CID:               client.CID,
		KID:               client.KID,
		UsernameIsDefined: client.UsernameIsDefined,
	}
}

// hasCustomCELExpression reports whether an expression that can use openvpn.ip
// is configured. The default of oauth2.openvpn-username does not use it.
func (c *Client) hasCustomCELExpression() bool {
	return c.conf.OAuth2.Validate.Expression != "" ||
		c.conf.OpenVPN.ClientConfig.Expression != "" ||
		(c.conf.OAuth2.OpenVPNUsername != "" && c.conf.OAuth2.OpenVPNUsername != config.Defaults.OAuth2.OpenVPNUsername)
}

// startClientAuth initiates the authentication process for the client.
// The openvpn-auth-oauth2 plugin will send a client-pending-auth command to the OpenVPN management interface.
func (c *Client) startClientAuth(ctx context.Context, logger *slog.Logger, client connection.Client) error {
	clientIdentifier := state.ClientIdentifier{
		CID:               client.CID,
		KID:               client.KID,
		CommonName:        client.CommonName,
		UsernameIsDefined: client.UsernameIsDefined,
	}

	if c.conf.OAuth2.Refresh.UseSessionID {
		clientIdentifier.SessionID = client.SessionID
	}

	var (
		ipAddr string
		ipPort string
	)

	if c.conf.Log.VPNClientIP || c.conf.HTTP.Check.IPAddr || c.hasCustomCELExpression() {
		ipAddr = client.IPAddr
	}

	if c.conf.Log.VPNClientIP {
		ipPort = client.IPPort
	}

	encryptedOIDCState, err := c.oauth2.EncryptState(state.State{
		Client:       clientIdentifier,
		IPAddr:       ipAddr,
		IPPort:       ipPort,
		SessionState: client.SessionState,
	})
	if err != nil {
		return fmt.Errorf("error encoding state: %w", err)
	}

	startURL := buildOAuth2StartURL(c.conf.HTTP.BaseURL.String(), encryptedOIDCState)

	command, err := buildClientPendingAuthCommand(client, startURL, c.conf.OpenVPN.AuthPendingTimeout)
	if err != nil {
		return err
	}

	return c.sendSignInLink(ctx, logger, client, encryptedOIDCState, command)
}

// sendSignInLink records the sign-in link for the authentication of client and
// then sends command, the client-pending-auth that shows it. Recording first
// means a fast browser cannot finish the sign-in before the link is known. If
// the client has started another authentication or disconnected since this
// event, the event is stale and nothing is sent.
func (c *Client) sendSignInLink(
	ctx context.Context, logger *slog.Logger, client connection.Client, encryptedState state.EncryptedState, command string,
) error {
	binding, err := state.BindingOf(encryptedState)
	if err != nil {
		return fmt.Errorf("bind the sign-in link: %w", err)
	}

	if !c.pendingAuth.bind(client.CID, client.PendingAuthSlot, binding) {
		logger.LogAttrs(ctx, slog.LevelInfo, "client changed before the sign-in link was issued, skipping stale event")

		return nil
	}

	logger.LogAttrs(ctx, slog.LevelInfo, "sent client-pending-auth command")

	if _, err = c.SendCommand(ctx, command, false); err != nil {
		return fmt.Errorf("error sending client-pending-auth command: %w", err)
	}

	return nil
}

func buildOAuth2StartURL(baseURL string, encryptedOIDCState state.EncryptedState) string {
	return strings.TrimSuffix(baseURL, "/") + "/oauth2/start?state=" + encryptedOIDCState
}

func buildClientPendingAuthCommand(client connection.Client, startURL string, timeout time.Duration) (string, error) {
	const (
		commandPrefix = "client-pending-auth "
		webAuthPrefix = ` "WEB_AUTH::`
		webAuthExtra  = "WEB_AUTH::"
		commandSuffix = `" `
	)

	if parameterSize := len(webAuthExtra) + len(startURL); parameterSize > openVPNManagementParameterLimit {
		return "", fmt.Errorf(
			"client-pending-auth parameter WEB_AUTH::<url> is %d characters; OpenVPN accepts at most %d characters per parameter. "+
				"Shorten http.baseurl or the data stored in the state, such as the common name",
			parameterSize,
			openVPNManagementParameterLimit,
		)
	}

	// Keep the numeric fields in stack-backed scratch buffers so building a valid
	// command requires only the returned string's allocation.
	var (
		cidBuffer     [20]byte
		kidBuffer     [20]byte
		timeoutBuffer [20]byte
	)

	cid := strconv.AppendUint(cidBuffer[:0], client.CID, 10)
	kid := strconv.AppendUint(kidBuffer[:0], client.KID, 10)
	timeoutSeconds := strconv.AppendFloat(timeoutBuffer[:0], timeout.Seconds(), 'f', 0, 64)
	commandSize := len(commandPrefix) + len(cid) + 1 + len(kid) + len(webAuthPrefix) +
		len(startURL) + len(commandSuffix) + len(timeoutSeconds)

	var command strings.Builder
	command.Grow(commandSize)
	command.WriteString(commandPrefix)
	_, _ = command.Write(cid)
	_ = command.WriteByte(' ')
	_, _ = command.Write(kid)
	command.WriteString(webAuthPrefix)
	command.WriteString(startURL)
	command.WriteString(commandSuffix)
	_, _ = command.Write(timeoutSeconds)

	return command.String(), nil
}

// checkAuthBypass checks if the client is allowed to bypass authentication based on its common name.
// It returns true if the client is allowed to bypass authentication, false otherwise.
func (c *Client) checkAuthBypass(client connection.Client) bool {
	if len(c.conf.OpenVPN.Bypass.CommonNames) == 0 {
		return false
	}

	commonName := c.bypassCommonName(client)
	if commonName == "" {
		return false
	}

	for _, pattern := range c.conf.OpenVPN.Bypass.CommonNames {
		if pattern.MatchString(commonName) {
			return true
		}
	}

	return false
}

// bypassCommonName returns the name that openvpn.bypass.common-names is matched against.
//
// Bypass rules must only match values that come from the client certificate.
// With openvpn.common-name.environment-variable-name=username, client.CommonName
// is the username typed by the connecting client, which any certificate holder
// can choose freely. In that mode the certificate common name is used instead,
// so a client cannot skip authentication by sending a matching username.
func (c *Client) bypassCommonName(client connection.Client) string {
	if c.conf.OpenVPN.CommonName.EnvironmentVariableName == usernameEnv {
		return client.CertificateCommonName
	}

	return client.CommonName
}

// silentReAuthentication attempts to silently re-authenticate the client using a refresh token if available.
// It returns true if the client was successfully re-authenticated, false otherwise.
func (c *Client) silentReAuthentication(
	ctx context.Context, logger *slog.Logger, client connection.Client,
) (types.RefreshResult, bool, error) {
	if !c.conf.OAuth2.Refresh.Enabled {
		logger.LogAttrs(ctx, slog.LevelDebug, "silent re-authentication disabled by configuration")

		return types.RefreshResult{}, false, nil
	}

	if c.conf.OAuth2.Refresh.UseSessionID {
		if client.SessionID == "" || !slices.Contains([]string{"Initial", "AuthenticatedEmptyUser", "Authenticated"}, client.SessionState) {
			return types.RefreshResult{}, false, ErrClientSessionStateInvalidOrExpired
		}
	} else if client.SessionID != "" {
		logger.LogAttrs(ctx, slog.LevelWarn, "detected client session ID but not configured to use it. Please enable --oauth2.refresh.use-session-id")
	}

	if c.oauth2 == nil {
		return types.RefreshResult{}, false, errors.New("oauth2 client not set")
	}

	result, ok, err := c.oauth2.RefreshClientAuth(ctx, logger, client)
	c.recordSilentReAuth(ctx, logger, ok, err)

	if errors.Is(err, types.ErrSessionNotContinued) {
		return types.RefreshResult{}, false, fmt.Errorf("%w: %w", ErrClientSessionStateInvalidOrExpired, err)
	}

	logger.LogAttrs(ctx, slog.LevelDebug, "silent re-authentication", slog.Bool("result", ok))

	return result, ok, nil
}

// recordSilentReAuth logs and counts the result of a silent re-authentication.
func (c *Client) recordSilentReAuth(ctx context.Context, logger *slog.Logger, ok bool, err error) {
	switch {
	case err != nil:
		logger.LogAttrs(ctx, slog.LevelWarn, "error refreshing client auth", slog.Any("err", err))
		c.metrics.SilentReAuth(metrics.SilentReAuthError)
	case ok:
		c.metrics.SilentReAuth(metrics.SilentReAuthSuccess)
	default:
		c.metrics.SilentReAuth(metrics.SilentReAuthFallback)
	}
}

func (c *Client) clientEstablished(ctx context.Context, logger *slog.Logger, client connection.Client) {
	logger.LogAttrs(
		ctx, slog.LevelInfo, "client established",
		slog.String("vpn_ip", client.VPNAddress),
	)
}

func (c *Client) clientDisconnect(ctx context.Context, logger *slog.Logger, client connection.Client) {
	logger.LogAttrs(ctx, slog.LevelInfo, "client disconnected")

	c.oauth2.ClientDisconnect(ctx, logger, client)
}
