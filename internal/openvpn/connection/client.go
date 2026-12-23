package connection

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
)

// certificateCommonNameEnv is the environment variable OpenVPN sets to the
// common name of the client certificate.
const certificateCommonNameEnv = "common_name"

// usernameEnv is the environment variable holding the username sent by the client.
const usernameEnv = "username"

type Client struct {
	Reason     string
	IPAddr     string
	IPPort     string
	VPNAddress string
	// CommonName is the value of the environment variable configured by
	// openvpn.common-name.environment-variable-name.
	CommonName string
	// CertificateCommonName is the common_name environment variable: the
	// common name of the client certificate. Unlike CommonName, a client
	// cannot choose it, so it is the value authentication bypass rules match.
	CertificateCommonName string
	SessionID             string
	SessionState          string
	IvSSO                 string
	// DuplicateEnv is the first security-relevant environment variable that
	// appeared more than once in the message. OpenVPN never sends a variable
	// twice, so a non-empty value means the message must not be trusted.
	DuplicateEnv string
	KID          uint64
	CID          uint64
	// PendingAuthSlot is the slot that the management reader opened for this
	// CONNECT or REAUTH event in the table of pending sign-ins.
	PendingAuthSlot   uint64
	UsernameIsDefined int
}

// NewClient parses a multi-line message from the OpenVPN management interface
// and returns the extracted information. The message contains several
// `>CLIENT:` records separated by CRLF. Each line is inspected to collect the
// connection reason with its CID/KID and to read environment variables such as
// untrusted IP address, port and session identifiers. Unsupported or empty
// environment lines are ignored. If no valid reason line is found,
// ErrParseErrorClientReason is returned.
func NewClient(conf *config.Config, message string) (Client, error) { //nolint:cyclop
	client := Client{}

	var (
		err  error
		line string
	)

	ok := true
	clientMessage := message
	seen := make(map[string]struct{}, 8)

	for ok {
		line, clientMessage, ok = strings.Cut(clientMessage, "\r\n")
		line = strings.TrimSpace(line)

		switch {
		case strings.HasPrefix(line, ">CLIENT:ENV,"):
			envKey, envValue := parseClientEnv(line)
			if envKey == "" {
				continue
			}

			client.trackDuplicateEnv(conf, seen, envKey)

			if envValue == "" {
				continue
			}

			if envKey == certificateCommonNameEnv {
				client.CertificateCommonName = envValue
			}

			switch envKey {
			case "untrusted_ip", "untrusted_ip6":
				client.IPAddr = envValue
			case "untrusted_port":
				client.IPPort = envValue
			case conf.OpenVPN.CommonName.EnvironmentVariableName:
				client.CommonName = envValue
				if conf.OpenVPN.CommonName.EnvironmentVariableName == usernameEnv {
					client.UsernameIsDefined = 1
				}
			case "IV_SSO":
				client.IvSSO = envValue
			case "session_id":
				client.SessionID = envValue
			case "session_state":
				client.SessionState = envValue
			case usernameEnv:
				client.UsernameIsDefined = 1
			}
		case client.Reason == "" && isClientReason(line):
			client.Reason, client.CID, client.KID, err = parseClientReason(line)
			if err != nil {
				return Client{}, err
			}
		}
	}

	if client.Reason == "" {
		return Client{}, fmt.Errorf("%w: %s", ErrParseErrorClientReason, message)
	}

	return client, nil
}

func parseClientEnv(line string) (string, string) {
	comma := strings.Index(line, ",") + 1
	key, value, ok := strings.Cut(line[comma:], "=")

	if value == "END" {
		return "", ""
	}

	if !ok {
		return key, ""
	}

	return key, value
}

func parseClientReason(line string) (string, uint64, uint64, error) {
	reason, clientIDs, ok := strings.Cut(line, ",")
	if !ok {
		return "", 0, 0, fmt.Errorf("unable to parse line '%s': %w", line, ErrInvalidMessage)
	}

	_, reason, ok = strings.Cut(reason, ":")
	if !ok || reason == "" {
		return "", 0, 0, fmt.Errorf("unable to parse client reason: %w", ErrEmptyClientReasons)
	}

	cidString, kidString, _ := strings.Cut(clientIDs, ",")

	cid, err := strconv.ParseUint(cidString, 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("unable to parse cid: %w", err)
	}

	var kid uint64

	if reason == "DISCONNECT" || reason == "ESTABLISHED" {
		return reason, cid, kid, nil
	}

	// kidString could contain a CR_RESPONSE, cut it again
	kidString, _, _ = strings.Cut(kidString, ",")

	kid, err = strconv.ParseUint(kidString, 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("unable to parse kid: %w", err)
	}

	return reason, cid, kid, nil
}

func isClientReason(line string) bool {
	return strings.HasPrefix(line, ">CLIENT:CONNECT") ||
		strings.HasPrefix(line, ">CLIENT:REAUTH") ||
		strings.HasPrefix(line, ">CLIENT:DISCONNECT") ||
		strings.HasPrefix(line, ">CLIENT:ESTABLISHED") ||
		strings.HasPrefix(line, ">CLIENT:CR_RESPONSE")
}

// isSecurityRelevantEnv reports whether the value of the environment variable
// key decides who the client is or how it is authenticated.
func isSecurityRelevantEnv(conf *config.Config, key string) bool {
	switch key {
	case certificateCommonNameEnv, usernameEnv, "untrusted_ip", "untrusted_ip6", "untrusted_port", "session_id", "session_state":
		return true
	default:
		return key == conf.OpenVPN.CommonName.EnvironmentVariableName
	}
}

// trackDuplicateEnv records the first security-relevant environment variable
// that appears more than once in DuplicateEnv.
func (client *Client) trackDuplicateEnv(conf *config.Config, seen map[string]struct{}, key string) {
	if client.DuplicateEnv != "" || !isSecurityRelevantEnv(conf, key) {
		return
	}

	if _, ok := seen[key]; ok {
		client.DuplicateEnv = key
	}

	seen[key] = struct{}{}
}
