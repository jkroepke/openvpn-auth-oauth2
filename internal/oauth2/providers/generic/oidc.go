package generic

import (
	"context"
	"errors"
	"fmt"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
)

// GetRefreshToken returns the provider refresh token from the OAuth2 token response.
func (p Provider) GetRefreshToken(tokens *idtoken.IDToken) (string, error) {
	if tokens == nil {
		return "", oauth2.ErrMissingToken
	}

	if tokens.RefreshToken == "" {
		return "", oauth2.ErrNoRefreshToken
	}

	return tokens.RefreshToken, nil
}

// Refresh initiates a non-interactive authentication against the sso provider.
//
// The nonce of the initial login is expected in the context. A refreshed ID
// token SHOULD NOT carry a nonce, so zitadel/oidc accepts a missing one and
// still checks a present one; see
// https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse.
// The refresh token is sent only once, which matters for providers that rotate
// refresh tokens.
func (p Provider) Refresh(ctx context.Context, relyingParty rp.RelyingParty, refreshToken string) (*idtoken.IDToken, error) {
	tokens, err := rp.RefreshTokens[*idtoken.Claims](ctx, relyingParty, refreshToken, "", "")
	if isInvalidClient(err) {
		if basicAuth, ok := withBasicAuth(relyingParty); ok {
			tokens, err = rp.RefreshTokens[*idtoken.Claims](ctx, basicAuth, refreshToken, "", "")
		}
	}

	if err != nil {
		return nil, fmt.Errorf("error from token exchange via refresh token: %w", err)
	}

	return tokens, nil
}

// RevokeRefreshToken revokes a refresh token when the relying party supports token revocation.
func (p Provider) RevokeRefreshToken(ctx context.Context, relyingParty rp.RelyingParty, refreshToken string) error {
	err := rp.RevokeToken(ctx, relyingParty, refreshToken, "refresh_token")
	if err == nil || errors.Is(err, rp.ErrRelyingPartyNotSupportRevokeCaller) {
		return nil
	}

	// The library does not say why the provider refused the revocation.
	if basicAuth, ok := withBasicAuth(relyingParty); ok {
		err = rp.RevokeToken(ctx, basicAuth, refreshToken, "refresh_token")
	}

	if err != nil {
		return fmt.Errorf("error revoke refresh token: %w", err)
	}

	return nil
}
