package openvpn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/deny"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
)

// AcceptClient accepts an OpenVPN client connection.
// It reads the client configuration from the CCD path if enabled.
// AcceptClient never denies the client; on error, the caller must deny it with
// [deny.ReasonOf] applied to the returned error.
func (c *Client) AcceptClient(ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, username string, clientConfigNames ...string) error {
	return c.acceptClientWithCheck(ctx, logger, client, nil, username, clientConfigNames)
}

// AcceptPendingClient accepts the OpenVPN client that is waiting for the
// sign-in link with binding, see [pendingAuthTable]. It consumes the link and
// returns [ErrPendingAuthNotFound] without sending anything if the link is not
// the one recorded for client, for example after an OpenVPN restart.
//
// AcceptPendingClient never denies the client; on error, the caller must deny
// it with [Client.DenyPendingClient].
func (c *Client) AcceptPendingClient(
	ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, binding state.Binding, username string, clientConfigNames ...string,
) error {
	// Check early, so that openvpn.enforce-unique-user does not end other
	// sessions for a link that cannot be used.
	if !c.pendingAuth.matches(client.CID, client.KID, binding) {
		return deny.Wrap(deny.SignInLinkStale, ErrPendingAuthNotFound)
	}

	consumed := false
	consume := c.consumePendingAuth(client, binding)

	err := c.acceptClientWithCheck(ctx, logger, client, func() error {
		if err := consume(); err != nil {
			return err
		}

		consumed = true

		return nil
	}, username, clientConfigNames)
	if err != nil && consumed {
		// The link is used up before the command is written, so it cannot
		// decide the client a second time. The deny that follows finds no
		// link either and sends nothing: the client waits until
		// openvpn.auth-pending-timeout. Fail closed, and say so.
		logger.LogAttrs(ctx, slog.LevelWarn,
			"accepting the client failed after its sign-in link was used; the client stays pending until auth-pending-timeout",
			slog.Uint64("cid", client.CID),
			slog.Uint64("kid", client.KID),
			slog.Any("err", err),
		)
	}

	return err
}

// PendingClientMatches reports whether the sign-in link with binding is the
// one recorded for client. It does not consume the link.
func (c *Client) PendingClientMatches(client state.ClientIdentifier, binding state.Binding) bool {
	return c.pendingAuth.matches(client.CID, client.KID, binding)
}

// consumePendingAuth returns the check that runs right before the command for
// a state-bound decision is written: the link must still be recorded for
// client, and is consumed.
func (c *Client) consumePendingAuth(client state.ClientIdentifier, binding state.Binding) func() error {
	return func() error {
		if !c.pendingAuth.consume(client.CID, client.KID, binding) {
			return deny.Wrap(deny.SignInLinkStale, ErrPendingAuthNotFound)
		}

		return nil
	}
}

func (c *Client) acceptClientWithCheck(
	ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, precheck func() error, username string, clientConfigNames []string,
) error {
	logger.LogAttrs(ctx, slog.LevelInfo, "client authentication")

	clientConfig, err := c.loadClientConfig(ctx, logger, client, clientConfigNames, username)
	if err != nil {
		logger.LogAttrs(
			ctx, slog.LevelWarn, "failed to load client config",
			slog.Any("error", err),
		)

		return deny.Wrap(deny.ClientConfigUnavailable, err)
	}

	if c.conf.OpenVPN.EnforceUniqueUser {
		c.acceptMu.Lock()
		defer c.acceptMu.Unlock()

		if err = c.enforceUniqueUser(ctx, logger, client.CID, username); err != nil {
			logger.LogAttrs(
				ctx, slog.LevelWarn, "failed to terminate existing OpenVPN sessions",
				slog.Any("error", err),
			)

			return err
		}
	}

	err = c.sendClientAuth(ctx, client, clientConfig, precheck)
	if err != nil {
		logger.LogAttrs(
			ctx, slog.LevelWarn, "failed to accept client",
			slog.Any("error", err),
		)

		return err
	}

	c.metrics.ClientAccepted()

	return nil
}

// loadClientConfig reads the client configuration from CCD and logs the result.
func (c *Client) loadClientConfig(
	ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, clientConfigNames []string, username string,
) ([]string, error) {
	var clientConfig []string

	if !c.conf.OpenVPN.ClientConfig.Enabled {
		return c.applyUsernameConfig(clientConfig, client, username), nil
	}

	if len(clientConfigNames) == 0 {
		clientConfigNames = []string{"DEFAULT"}
	}

	if c.conf.OpenVPN.ClientConfig.Strategy != config.OpenVPNConfigStrategyMerge {
		clientConfigNames = clientConfigNames[:1]
	}

	clientConfig, err := c.readClientConfigs(ctx, logger, clientConfigNames)
	if err != nil {
		return nil, err
	}

	return c.applyUsernameConfig(clientConfig, client, username), nil
}

func (c *Client) applyUsernameConfig(clientConfig []string, client state.ClientIdentifier, username string) []string {
	if c.conf.OpenVPN.OverrideUsername {
		// The resolved username is available on every path, including
		// non-interactive reconnects with oauth2.refresh.validate-user=false,
		// where it comes from the stored refresh state. An empty
		// override-username would clear the username OpenVPN already has.
		if username != "" {
			clientConfig = append(clientConfig, fmt.Sprintf(`override-username %q`, username))
		}

		return clientConfig
	}

	// Without a username, a client can't use its auth-token, so every reconnect
	// would start a new session.
	if c.conf.OpenVPN.AuthTokenUser && client.UsernameIsDefined == 0 {
		if len(username) == 0 {
			username = "username"
		}

		clientConfig = append(clientConfig, fmt.Sprintf(`push "auth-token-user %s"`, base64.StdEncoding.EncodeToString([]byte(username))))
	}

	return clientConfig
}

func (c *Client) readClientConfigs(ctx context.Context, logger *slog.Logger, clientConfigNames []string) ([]string, error) {
	if c.conf.OpenVPN.ClientConfig.Strategy != config.OpenVPNConfigStrategyMerge {
		return c.readSingleClientConfig(ctx, logger, clientConfigNames[0])
	}

	seenConfigNames := make(map[string]struct{}, len(clientConfigNames))
	seenLines := make(map[string]struct{})
	clientConfig := make([]string, 0, len(clientConfigNames))

	for _, clientConfigName := range clientConfigNames {
		if _, ok := seenConfigNames[clientConfigName]; ok {
			continue
		}

		seenConfigNames[clientConfigName] = struct{}{}

		configLines, err := c.readClientConfig(clientConfigName)
		if err != nil {
			skip, err := c.handleClientConfigReadError(ctx, logger, clientConfigName, err)
			if err != nil {
				return nil, err
			}

			if skip {
				continue
			}
		} else {
			c.logClientConfigRead(ctx, logger, clientConfigName, configLines, nil)
		}

		if len(configLines) == 0 {
			continue
		}

		for _, line := range configLines {
			if _, ok := seenLines[line]; ok {
				continue
			}

			seenLines[line] = struct{}{}
			clientConfig = append(clientConfig, line)
		}
	}

	return clientConfig, nil
}

func (c *Client) readSingleClientConfig(ctx context.Context, logger *slog.Logger, clientConfigName string) ([]string, error) {
	clientConfig, err := c.readClientConfig(clientConfigName)
	if err != nil {
		_, err := c.handleClientConfigReadError(ctx, logger, clientConfigName, err)
		if err != nil {
			return nil, err
		}

		return nil, nil
	}

	c.logClientConfigRead(ctx, logger, clientConfigName, clientConfig, nil)

	return clientConfig, nil
}

func (c *Client) handleClientConfigReadError(ctx context.Context, logger *slog.Logger, clientConfigName string, err error) (bool, error) {
	if errors.Is(err, fs.ErrNotExist) {
		logger.LogAttrs(
			ctx, slog.LevelDebug, "client config file not found",
			slog.String("config", clientConfigName),
		)

		if c.conf.OpenVPN.ClientConfig.IgnoreNotFound {
			return true, nil
		}
	}

	return false, fmt.Errorf("read client config %q: %w", clientConfigName, err)
}

func (c *Client) logClientConfigRead(ctx context.Context, logger *slog.Logger, clientConfigName string, clientConfig []string, err error) {
	switch {
	case err != nil:
		logger.LogAttrs(
			ctx, slog.LevelDebug, "failed to read client config",
			slog.String("config", clientConfigName),
			slog.Any("error", err),
		)
	case len(clientConfig) > 0:
		logger.LogAttrs(
			ctx, slog.LevelDebug, "applying client config from CCD",
			slog.String("config", clientConfigName),
			slog.Any("content", clientConfig),
		)
	default:
		logger.LogAttrs(
			ctx, slog.LevelInfo, "no client config found in CCD",
			slog.String("config", clientConfigName),
		)
	}
}

// sendClientAuth sends the appropriate client-auth or client-auth-nt command.
func (c *Client) sendClientAuth(ctx context.Context, client state.ClientIdentifier, clientConfig []string, precheck func() error) error {
	if len(clientConfig) == 0 {
		_, err := c.sendCommandResponses(ctx, fmt.Sprintf(`client-auth-nt %d %d`, client.CID, client.KID), false, 1, precheck)

		return err
	}

	sb := strings.Builder{}
	_, _ = fmt.Fprintf(&sb, "client-auth %d %d\r\n", client.CID, client.KID)

	for _, line := range clientConfig {
		sb.WriteString(strings.TrimSpace(line))
		sb.WriteString("\r\n")
	}

	sb.WriteString("END")

	_, err := c.sendCommandResponses(ctx, sb.String(), false, 1, precheck)

	return err
}

// DenyClient denies an OpenVPN client connection with the text of reason.
func (c *Client) DenyClient(ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, reason deny.Reason) {
	c.denyClientWithCheck(ctx, logger, client, reason, nil)
}

// DenyPendingClient denies the OpenVPN client that is waiting for the sign-in
// link with binding, see [pendingAuthTable]. It consumes the link. If the link
// is not the one recorded for client, it sends nothing: the client ID may
// belong to another client by now, or the client was already decided.
func (c *Client) DenyPendingClient(
	ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, binding state.Binding, reason deny.Reason,
) {
	if !c.pendingAuth.matches(client.CID, client.KID, binding) {
		logger.LogAttrs(
			ctx, slog.LevelInfo, fmt.Sprintf("not denying OpenVPN client cid %d, kid %d: the sign-in link is no longer valid for it", client.CID, client.KID),
			slog.String("deny_reason", reason.String()),
		)

		return
	}

	c.denyClientWithCheck(ctx, logger, client, reason, c.consumePendingAuth(client, binding))
}

func (c *Client) denyClientWithCheck(ctx context.Context, logger *slog.Logger, client state.ClientIdentifier, reason deny.Reason, precheck func() error) {
	logger.LogAttrs(
		ctx, slog.LevelInfo, fmt.Sprintf("deny OpenVPN client cid %d, kid %d", client.CID, client.KID),
		slog.String("deny_reason", reason.String()),
	)

	cmd := fmt.Sprintf(`client-deny %d %d "%s"`, client.CID, client.KID, reason.String())

	_, err := c.sendCommandResponses(ctx, cmd, false, 1, precheck)
	if err != nil {
		logger.LogAttrs(
			ctx, slog.LevelWarn, "failed to deny client",
			slog.Any("error", err),
		)

		return
	}

	c.metrics.ClientDenied(reason.String())
}

func (c *Client) readClientConfig(username string) ([]string, error) {
	if !c.conf.OpenVPN.ClientConfig.Enabled || c.conf.OpenVPN.ClientConfig.Path.IsEmpty() || len(username) == 0 {
		return make([]string, 0, 1), nil
	}

	clientConfigPath := username + ".conf"
	if !fs.ValidPath(clientConfigPath) {
		return nil, fmt.Errorf("invalid client config path %q", clientConfigPath)
	}

	clientConfigFile, err := c.conf.OpenVPN.ClientConfig.Path.Open(clientConfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open client config file: %w", err)
	}
	defer clientConfigFile.Close()

	clientConfigBytes, err := io.ReadAll(clientConfigFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read client config file: %w", err)
	}

	content := strings.TrimSpace(strings.ReplaceAll(string(clientConfigBytes), "\r", ""))

	// Pre-allocate with exact line count + 1 spare capacity for applyUsernameConfig.
	n := strings.Count(content, "\n") + 1
	result := make([]string, 0, n+1)

	for {
		line, rest, found := strings.Cut(content, "\n")

		if err := checkClientConfigLine(line); err != nil {
			return nil, fmt.Errorf("client config file %q: %w", clientConfigPath, err)
		}

		result = append(result, line)

		if !found {
			break
		}

		content = rest
	}

	return result, nil
}

// checkClientConfigLine reports whether line can be sent inside a client-auth
// block as it is.
func checkClientConfigLine(line string) error {
	line = strings.TrimSpace(line)

	// The lines are sent inside a client-auth block, which a line that is
	// exactly END ends. The lines after it would run as management commands.
	if line == "END" {
		return ErrClientConfigEndLine
	}

	// OpenVPN drops control characters, a TAB included, and splits over-long
	// lines, so it would read a different line than this one.
	return checkManagementLine(line)
}
