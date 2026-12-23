package management_test

import (
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/management"
)

// The plugin must not reject an authentication attempt before the daemon's
// single-request 30-second OAuth2 HTTP timeout can elapse.
func TestLateAuthResponseTimeoutCoversOAuth2Request(t *testing.T) {
	t.Parallel()

	if management.LateResponseTimeout <= 30*time.Second {
		t.Fatalf("late auth response timeout %s must exceed the outbound OAuth2 request timeout", management.LateResponseTimeout)
	}
}

// OpenVPN gives up on a client after hand-window (60 seconds by default).
func TestAuthResponseTimeoutsStayBelowHandWindow(t *testing.T) {
	t.Parallel()

	if total := management.InitialResponseTimeout + management.LateResponseTimeout; total >= 60*time.Second {
		t.Fatalf("auth response timeouts add up to %s, must stay below the default hand-window of 60s", total)
	}
}
