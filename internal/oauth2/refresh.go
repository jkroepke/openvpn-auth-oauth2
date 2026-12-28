package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/openvpn/connection"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
)

const (
	internalRefreshTokenPrefix = types.EmptyToken + "client-config:"
	providerRefreshTokenPrefix = types.EmptyToken + "refresh-token:"

	// revokeRefreshTokenTimeout limits a revocation that runs in the background.
	revokeRefreshTokenTimeout = 30 * time.Second

	// maxParallelRevocations keeps the provider from being flooded when OpenVPN
	// restarts and all clients disconnect at once.
	maxParallelRevocations = 10
)

// internalRefreshToken is the state stored for non-interactive authentication
// when oauth2.refresh.validate-user is false.
type internalRefreshToken struct {
	Identity          sessionregistry.Identity `json:"identity,omitzero"`
	Username          string                   `json:"username,omitempty"`
	ClientConfigNames []string                 `json:"client-config-names,omitempty"`
}

// providerRefreshToken wraps a provider refresh token with the state that
// cannot be read from a refreshed token set.
type providerRefreshToken struct {
	Identity     sessionregistry.Identity `json:"identity,omitzero"`
	RefreshToken string                   `json:"refresh-token"`
	// Nonce is the nonce of the interactive login that issued the refresh
	// token. A refreshed ID token that carries a nonce must carry this one.
	Nonce             string   `json:"nonce,omitempty"`
	ClientConfigNames []string `json:"client-config-names,omitempty"`
}

// RefreshClientAuth initiates non-interactive authentication against the SSO provider.
// ok is false when the client has to authenticate interactively.
func (c *Client) RefreshClientAuth(
	ctx context.Context, logger *slog.Logger, client connection.Client,
) (types.RefreshResult, bool, error) {
	clientID := c.getRefreshClientID(client)

	refreshToken, hasRefreshToken, err := c.loadRefreshToken(ctx, logger, client, clientID)
	if err != nil {
		return types.RefreshResult{}, false, err
	}

	if !hasRefreshToken {
		return types.RefreshResult{}, false, nil
	}

	if !c.conf.OAuth2.Refresh.ValidateUser {
		token, err := decodeInternalRefreshToken(refreshToken)
		if err != nil {
			return types.RefreshResult{}, false, err
		}

		if c.conf.OpenVPN.EnforceUniqueUser && token.Username == "" {
			logger.LogAttrs(ctx, slog.LevelInfo, "stored internal token has no username; interactive authentication is required")

			return types.RefreshResult{}, false, nil
		}

		logger.LogAttrs(ctx, slog.LevelInfo, "successful non-interactive authentication via internal token")

		return types.RefreshResult{
			User:              types.UserInfo{Username: token.Username},
			Identity:          token.Identity,
			ClientConfigNames: token.ClientConfigNames,
		}, true, nil
	}

	storedToken, err := decodeProviderRefreshToken(refreshToken)
	if err != nil {
		return types.RefreshResult{}, false, err
	}

	ctx = c.withRefreshNonce(ctx, storedToken.Nonce)

	tokens, err := c.refreshTokens(ctx, logger, storedToken.RefreshToken)
	if err != nil {
		return types.RefreshResult{}, false, err
	}

	oAuth2State := refreshOAuth2State(client)

	user, err := c.validateRefreshedUser(ctx, logger, oAuth2State, tokens)
	if err != nil {
		return types.RefreshResult{}, false, err
	}

	logger.LogAttrs(ctx, slog.LevelInfo, "successful authenticate via refresh token")

	// A refresh response may omit the ID token or some of its claims;
	// the identity stored at login fills the gaps.
	identity := identityFromTokens(tokens, user).Merge(storedToken.Identity)

	c.storeRotatedRefreshToken(ctx, logger, oAuth2State, clientID, tokens, providerRefreshToken{
		Identity:          identity,
		Nonce:             storedToken.Nonce,
		ClientConfigNames: storedToken.ClientConfigNames,
	})

	return types.RefreshResult{
		Tokens:            tokens,
		User:              user,
		Identity:          identity,
		ClientConfigNames: storedToken.ClientConfigNames,
	}, true, nil
}

func encodeInternalRefreshToken(token internalRefreshToken) (string, error) {
	if token.Username == "" && len(token.ClientConfigNames) == 0 && token.Identity.IsZero() {
		return types.EmptyToken, nil
	}

	tokenBytes, err := json.Marshal(token)
	if err != nil {
		return "", fmt.Errorf("unable to marshal internal refresh token: %w", err)
	}

	return internalRefreshTokenPrefix + string(tokenBytes), nil
}

func decodeInternalRefreshToken(refreshToken string) (internalRefreshToken, error) {
	if !strings.HasPrefix(refreshToken, internalRefreshTokenPrefix) {
		return internalRefreshToken{}, nil
	}

	var token internalRefreshToken
	if err := json.Unmarshal([]byte(strings.TrimPrefix(refreshToken, internalRefreshTokenPrefix)), &token); err != nil {
		return internalRefreshToken{}, fmt.Errorf("unable to parse internal refresh token: %w", err)
	}

	clientConfigNames, err := validateClientConfigNames(token.ClientConfigNames)
	if err != nil {
		return internalRefreshToken{}, err
	}

	token.ClientConfigNames = clientConfigNames

	return token, nil
}

// encodeProviderRefreshToken returns token.RefreshToken as is when there is no
// state to wrap with it.
func encodeProviderRefreshToken(token providerRefreshToken) (string, error) {
	if len(token.ClientConfigNames) == 0 && token.Identity.IsZero() && token.Nonce == "" {
		return token.RefreshToken, nil
	}

	tokenBytes, err := json.Marshal(token)
	if err != nil {
		return "", fmt.Errorf("unable to marshal provider refresh token: %w", err)
	}

	return providerRefreshTokenPrefix + string(tokenBytes), nil
}

func decodeProviderRefreshToken(refreshToken string) (providerRefreshToken, error) {
	if !strings.HasPrefix(refreshToken, providerRefreshTokenPrefix) {
		return providerRefreshToken{RefreshToken: refreshToken}, nil
	}

	var token providerRefreshToken
	if err := json.Unmarshal([]byte(strings.TrimPrefix(refreshToken, providerRefreshTokenPrefix)), &token); err != nil {
		return providerRefreshToken{}, fmt.Errorf("unable to parse provider refresh token: %w", err)
	}

	if token.RefreshToken == "" {
		return providerRefreshToken{}, errors.New("provider refresh token is empty")
	}

	clientConfigNames, err := validateClientConfigNames(token.ClientConfigNames)
	if err != nil {
		return providerRefreshToken{}, err
	}

	token.ClientConfigNames = clientConfigNames

	return token, nil
}

// getRefreshClientID returns the token storage key for a reconnecting OpenVPN client.
func (c *Client) getRefreshClientID(client connection.Client) string {
	if c.usesSessionID(client) {
		return client.SessionID
	}

	return strconv.FormatUint(client.CID, 10)
}

// usesSessionID reports whether the refresh token of client is stored under its
// OpenVPN session ID instead of its client ID.
func (c *Client) usesSessionID(client connection.Client) bool {
	return c.conf.OAuth2.Refresh.UseSessionID && client.SessionID != ""
}

// loadRefreshToken returns the refresh token stored under clientID and whether
// client can use it.
func (c *Client) loadRefreshToken(
	ctx context.Context, logger *slog.Logger, client connection.Client, clientID string,
) (string, bool, error) {
	// A client ID identifies a client only while it is connected: OpenVPN
	// numbers clients from 0 again after a restart. A CONNECT is always a new
	// client, so refresh state stored under its client ID belongs to another one.
	if client.Reason != "REAUTH" && !c.usesSessionID(client) {
		logger.LogAttrs(ctx, slog.LevelDebug, "new client without session ID; interactive authentication is required")

		return "", false, nil
	}

	// OpenVPN gives a new client the client ID and the session ID of an earlier
	// one, and reports a REAUTH, if it connects from the same address and port
	// before the earlier client timed out. A client that continues its session
	// presents its auth-token, so its state is neither Initial nor Invalid. The
	// new client must not log in either, even if no token is stored: its login
	// would be stored for the earlier client.
	if client.Reason == "REAUTH" && (client.SessionState == "Initial" || client.SessionState == "Invalid") {
		return "", false, types.ErrSessionNotContinued
	}

	refreshToken, err := c.storage.Get(ctx, clientID)
	if err != nil {
		if errors.Is(err, tokenstorage.ErrNotExists) {
			logger.LogAttrs(ctx, slog.LevelDebug, "no refresh token found for client "+clientID)

			return "", false, nil
		}

		return "", false, fmt.Errorf("error from token store: %w", err)
	}

	if refreshToken == "" {
		logger.LogAttrs(ctx, slog.LevelWarn, "stored refresh token is empty. This should not happen. Please report this issue.")

		return "", false, nil
	}

	return refreshToken, true, nil
}

// withRefreshNonce adds the nonce of the initial login to the refresh context
// when nonce validation is configured.
func (c *Client) withRefreshNonce(ctx context.Context, nonce string) context.Context {
	if !c.conf.OAuth2.Nonce {
		return ctx
	}

	return context.WithValue(ctx, types.CtxNonce{}, nonce)
}

// refreshTokens exchanges a stored refresh token for fresh OAuth2 tokens.
func (c *Client) refreshTokens(ctx context.Context, logger *slog.Logger, refreshToken string) (*idtoken.IDToken, error) {
	logger.LogAttrs(ctx, slog.LevelInfo, "initiate non-interactive authentication via refresh token")

	tokens, err := c.provider.Refresh(ctx, c.relyingParty, refreshToken)
	if err != nil {
		return nil, fmt.Errorf("error from non-interactive authentication via refresh token: %w", err)
	}

	return tokens, nil
}

// refreshOAuth2State converts an OpenVPN client into the OAuth2 state used for validation.
func refreshOAuth2State(client connection.Client) state.State {
	return state.State{
		Client: state.ClientIdentifier{
			CID:        client.CID,
			KID:        client.KID,
			SessionID:  client.SessionID,
			CommonName: client.CommonName,
		},
		IPAddr:       client.IPAddr,
		IPPort:       client.IPPort,
		SessionState: client.SessionState,
	}
}

// validateRefreshedUser resolves and validates user data for a refreshed token set.
func (c *Client) validateRefreshedUser(
	ctx context.Context,
	logger *slog.Logger,
	oAuth2State state.State,
	tokens *idtoken.IDToken,
) (types.UserInfo, error) {
	userInfo, err := c.refreshedUserInfo(ctx, tokens)
	if err != nil {
		return types.UserInfo{}, err
	}

	user, err := c.resolveUser(ctx, logger, CELAuthModeNonInteractive, oAuth2State, tokens, userInfo)
	if err != nil {
		return types.UserInfo{}, fmt.Errorf("error fetch user data: %w", err)
	}

	if err := c.provider.CheckUser(ctx, oAuth2State, user, tokens); err != nil {
		return types.UserInfo{}, fmt.Errorf("error check user data: %w", err)
	}

	if err = c.CheckIdentityCEL(CELAuthModeNonInteractive, oAuth2State, tokens, user); err != nil {
		return types.UserInfo{}, fmt.Errorf("error cel validation: %w", err)
	}

	return user, nil
}

// refreshedUserInfo fetches UserInfo for refreshed tokens when UserInfo support is enabled.
func (c *Client) refreshedUserInfo(ctx context.Context, tokens *idtoken.IDToken) (*types.UserInfo, error) {
	if !c.conf.OAuth2.UserInfo {
		return nil, nil //nolint:nilnil // UserInfo is optional and absent when disabled.
	}

	if tokens.IDTokenClaims == nil {
		return nil, fmt.Errorf("user info subject unavailable: %w", rp.ErrMissingIDToken)
	}

	userInfo, err := rp.Userinfo[*types.UserInfo](ctx, tokens.AccessToken, tokens.TokenType, tokens.IDTokenClaims.GetSubject(), c.relyingParty)
	if err != nil {
		return nil,
			fmt.Errorf("error during UserInfo request (subject: %s, token type: %s): %w", tokens.IDTokenClaims.GetSubject(), tokens.TokenType, err)
	}

	return userInfo, nil
}

// storeRotatedRefreshToken stores the newest refresh token returned by the provider.
func (c *Client) storeRotatedRefreshToken(
	ctx context.Context,
	logger *slog.Logger,
	oAuth2State state.State,
	clientID string,
	tokens *idtoken.IDToken,
	storedToken providerRefreshToken,
) {
	refreshToken, err := c.provider.GetRefreshToken(tokens)
	if err != nil {
		c.logRefreshTokenError(ctx, logger, oAuth2State, err)

		return
	}

	if refreshToken == "" {
		logger.LogAttrs(ctx, slog.LevelWarn, "refresh token is empty")

		return
	}

	storedToken.RefreshToken = refreshToken

	refreshToken, err = encodeProviderRefreshToken(storedToken)
	if err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())

		return
	}

	if err = c.storage.Set(ctx, clientID, refreshToken); err != nil {
		logger.LogAttrs(
			ctx, slog.LevelWarn, "unable to store refresh token",
			slog.Any("err", err),
		)
	}
}

// logRefreshTokenError logs missing refresh-token errors at a lower level for already authenticated sessions.
func (c *Client) logRefreshTokenError(ctx context.Context, logger *slog.Logger, oAuth2State state.State, err error) {
	logLevel := slog.LevelWarn

	if errors.Is(err, ErrNoRefreshToken) {
		if oAuth2State.SessionState == "AuthenticatedEmptyUser" || oAuth2State.SessionState == "Authenticated" {
			logLevel = slog.LevelDebug
		}
	}

	logger.LogAttrs(ctx, logLevel, fmt.Errorf("oauth2.refresh is enabled, but %w", err).Error())
}

// ClientDisconnect removes the client from the session registry and purges
// the refresh token from the [tokenstorage.Storage]. The token is revoked at
// the provider in the background, because the next event of the client must not
// wait for the provider.
func (c *Client) ClientDisconnect(ctx context.Context, logger *slog.Logger, client connection.Client) {
	c.unregisterClient(ctx, logger, client)

	// A token stored under an OpenVPN session ID stays for the next connection.
	if !c.conf.OAuth2.Refresh.Enabled || c.usesSessionID(client) {
		return
	}

	refreshToken, err := c.removeRefreshToken(ctx, logger, strconv.FormatUint(client.CID, 10))
	if err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())
	}

	if refreshToken == "" {
		return
	}

	ctx = context.WithoutCancel(ctx)

	go func() {
		c.revocations <- struct{}{}
		defer func() { <-c.revocations }()

		ctx, cancel := context.WithTimeout(ctx, revokeRefreshTokenTimeout)
		defer cancel()

		c.revokeRefreshToken(ctx, logger, refreshToken)
	}()
}

// deleteRefreshToken deletes the refresh token stored under clientID and,
// with oauth2.refresh.validate-user, revokes it at the provider.
// A missing token is not an error. A failed provider revocation is logged,
// because the token is gone locally either way.
func (c *Client) deleteRefreshToken(ctx context.Context, logger *slog.Logger, clientID string) error {
	refreshToken, err := c.removeRefreshToken(ctx, logger, clientID)
	if err != nil {
		return err
	}

	if refreshToken != "" {
		c.revokeRefreshToken(ctx, logger, refreshToken)
	}

	return nil
}

// removeRefreshToken deletes the refresh token stored under clientID. It
// returns the token if it has to be revoked at the provider.
func (c *Client) removeRefreshToken(ctx context.Context, logger *slog.Logger, clientID string) (string, error) {
	refreshToken, err := c.storage.Get(ctx, clientID)
	if err != nil {
		if errors.Is(err, tokenstorage.ErrNotExists) {
			logger.LogAttrs(ctx, slog.LevelDebug, fmt.Errorf("error from token store: %w", err).Error())

			return "", nil
		}

		// The token can't be read or revoked at the provider, but it must
		// not stay in the store either.
		if deleteErr := c.storage.Delete(ctx, clientID); deleteErr != nil {
			return "", errors.Join(fmt.Errorf("error from token store: %w", err), deleteErr)
		}

		logger.LogAttrs(ctx, slog.LevelWarn, fmt.Errorf("deleted unreadable refresh token: %w", err).Error())

		return "", nil
	}

	if err = c.storage.Delete(ctx, clientID); err != nil {
		return "", fmt.Errorf("error delete refresh token from storage: %w", err)
	}

	if !c.conf.OAuth2.Refresh.ValidateUser {
		return "", nil
	}

	storedToken, err := decodeProviderRefreshToken(refreshToken)
	if err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())

		return "", nil
	}

	return storedToken.RefreshToken, nil
}

// revokeRefreshToken revokes refreshToken at the provider. A failure is logged,
// because the token is gone locally either way.
func (c *Client) revokeRefreshToken(ctx context.Context, logger *slog.Logger, refreshToken string) {
	logger.LogAttrs(ctx, slog.LevelDebug, "revoke refresh token")

	if err := c.provider.RevokeRefreshToken(ctx, c.relyingParty, refreshToken); err != nil {
		logger.LogAttrs(ctx, slog.LevelWarn, err.Error())
	}
}
