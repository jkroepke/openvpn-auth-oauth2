package openvpn

import (
	"errors"
	"fmt"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/deny"
)

var (
	ErrTimeout                              = errors.New("timeout")
	ErrEmptyResponse                        = errors.New("empty response")
	ErrUnknownProtocol                      = errors.New("unknown protocol")
	ErrInvalidPassword                      = errors.New("invalid password")
	ErrErrorResponse                        = errors.New("error response")
	ErrConnectionTerminated                 = errors.New("openvpn management interface connection terminated")
	ErrPendingAuthNotFound                  = errors.New("the sign-in link is not the one issued for this client, or it was already used")
	ErrClientConfigEndLine                  = errors.New("client config must not contain a line that is exactly END")
	ErrManagementLineTooLong                = errors.New("line for the OpenVPN management interface is too long")
	ErrManagementLineControlByte            = errors.New("line for the OpenVPN management interface contains a control character")
	ErrUnexpectedResponseFromVersionCommand = errors.New("unexpected response from version command")
	ErrRequireManagementInterfaceVersion5   = errors.New("openvpn-auth-oauth2 requires OpenVPN management interface version 5 or higher")
	ErrEnforceUniqueUserUnsupported         = errors.New(
		"openvpn.enforce-unique-user requires a direct OpenVPN management interface; the OpenVPN plugin shim is not supported",
	)
	ErrSSFUnsupported = errors.New(
		"ssf.enabled requires a direct OpenVPN management interface; the OpenVPN plugin shim is not supported",
	)
	ErrClientSessionStateInvalidOrExpired = errors.New(deny.SessionStateInvalid.String())
)

// ManagementCommandError reports a rejected OpenVPN management command.
type ManagementCommandError struct {
	Command  string
	Response string
}

func (e *ManagementCommandError) Error() string {
	return fmt.Sprintf("command error %q: %s", e.Command, e.Response)
}

func (e *ManagementCommandError) Unwrap() error {
	return ErrErrorResponse
}
