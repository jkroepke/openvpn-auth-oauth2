package testsuite

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/stretchr/testify/require"
)

// IssueSignInLink sends a CONNECT for a client described by session to the
// daemon, answers its client-pending-auth and returns the encrypted state of
// the sign-in link. The daemon only accepts or denies clients for states it
// issued itself, so tests that open a sign-in link must get it this way.
//
// The client ID, key ID, common name, IP address and port, whether a username
// is defined, session ID and session state come from session. The daemon decides which of them go into
// the state.
func (s *Suite) IssueSignInLink(tb testing.TB, session state.State) state.EncryptedState {
	tb.Helper()

	ipAddr := session.IPAddr
	if ipAddr == "" {
		ipAddr = "127.0.0.1"
	}

	var message strings.Builder

	fmt.Fprintf(&message, ">CLIENT:CONNECT,%d,%d\r\n", session.Client.CID, session.Client.KID)
	fmt.Fprintf(&message, ">CLIENT:ENV,untrusted_ip=%s\r\n", ipAddr)

	if session.IPPort != "" {
		fmt.Fprintf(&message, ">CLIENT:ENV,untrusted_port=%s\r\n", session.IPPort)
	}

	if session.Client.CommonName != "" {
		fmt.Fprintf(&message, ">CLIENT:ENV,common_name=%s\r\n", session.Client.CommonName)
	}

	if session.Client.UsernameIsDefined != 0 {
		message.WriteString(">CLIENT:ENV,username=user\r\n")
	}

	if session.Client.SessionID != "" {
		fmt.Fprintf(&message, ">CLIENT:ENV,session_id=%s\r\n", session.Client.SessionID)
	}

	if session.SessionState != "" {
		fmt.Fprintf(&message, ">CLIENT:ENV,session_state=%s\r\n", session.SessionState)
	}

	message.WriteString(">CLIENT:ENV,IV_SSO=webauth\r\n>CLIENT:ENV,END")

	s.SendMessagef(tb, "%s", message.String())

	line := s.ReadLine(tb)
	prefix := fmt.Sprintf("client-pending-auth %d %d ", session.Client.CID, session.Client.KID)
	require.True(tb, strings.HasPrefix(line, prefix), "unexpected command %q\n\n%s", line, s.Logs())

	s.SendMessagef(tb, "SUCCESS: client-pending-auth command succeeded")

	_, rest, found := strings.Cut(line, "state=")
	require.True(tb, found, "no state in %q", line)

	encryptedState, _, _ := strings.Cut(rest, `"`)

	encryptedState, err := url.QueryUnescape(encryptedState)
	require.NoError(tb, err)

	return encryptedState
}
