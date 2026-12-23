package oauth2

import "errors"

var (
	ErrMissingClaim = errors.New("missing claim")

	ErrMissingRequiredGroup         = errors.New("missing required group")
	ErrMissingToken                 = errors.New("no tokens provided")
	ErrAuthAndTokenEndpointRequired = errors.New("both oauth2.endpoints.tokenUrl and oauth2.endpoints.authUrl are required")
	ErrNoRefreshToken               = errors.New("no refresh token received from provider")

	ErrCELValidationFailed = errors.New("cel validation failed")
	ErrCELNoBooleanResult  = errors.New("cel expression did not evaluate to a boolean value")

	ErrClientRejected = errors.New("client rejected")

	ErrInvalidUsername = errors.New("invalid username")

	ErrSignInLinkStale = errors.New(
		"this sign-in link is no longer valid. It was already used, or the VPN connection it belongs to has ended. " +
			"Reconnect the VPN to get a new link",
	)
)
