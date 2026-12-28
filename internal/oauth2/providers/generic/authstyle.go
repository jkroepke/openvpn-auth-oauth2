package generic

import (
	"errors"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

// basicAuthRelyingParty is a relying party that sends the client credentials in
// the Authorization header.
type basicAuthRelyingParty struct {
	rp.RelyingParty

	config *oauth2.Config
}

func (r basicAuthRelyingParty) OAuthConfig() *oauth2.Config {
	return r.config
}

// GetRevokeEndpoint implements [client.RevokeCaller].
func (r basicAuthRelyingParty) GetRevokeEndpoint() string {
	if caller, ok := r.RelyingParty.(client.RevokeCaller); ok {
		return caller.GetRevokeEndpoint()
	}

	return ""
}

// withBasicAuth returns relyingParty with the client credentials in the
// Authorization header, if oauth2.auth-style is auto. The login detects the
// style itself, but the refresh and the revocation of a token always send the
// credentials in the body then.
func withBasicAuth(relyingParty rp.RelyingParty) (rp.RelyingParty, bool) {
	if relyingParty.Signer() != nil || relyingParty.OAuthConfig().Endpoint.AuthStyle != oauth2.AuthStyleAutoDetect {
		return nil, false
	}

	oauthConfig := *relyingParty.OAuthConfig()
	oauthConfig.Endpoint.AuthStyle = oauth2.AuthStyleInHeader

	return basicAuthRelyingParty{RelyingParty: relyingParty, config: &oauthConfig}, true
}

// isInvalidClient reports whether the provider refused the client credentials.
func isInvalidClient(err error) bool {
	var oidcErr *oidc.Error

	return errors.As(err, &oidcErr) && oidcErr.ErrorType == oidc.InvalidClient
}
