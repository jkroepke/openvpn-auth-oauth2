package types

import (
	"errors"
)

var ErrInvalidClaimType = errors.New("invalid claim type")

// ErrSessionNotContinued means that a client renegotiates the session of a
// signed-in client without the auth-token of that session.
var ErrSessionNotContinued = errors.New("client did not present the auth-token of the session")
