package testsuite

import (
	"context"
	"log/slog"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/deny"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
)

// FakeOpenVPNClient implements the parts of the OpenVPN client interface used
// in tests. It does not perform any actions.
type FakeOpenVPNClient struct{}

// NewFakeOpenVPNClient returns a FakeOpenVPNClient.
func NewFakeOpenVPNClient() FakeOpenVPNClient {
	return FakeOpenVPNClient{}
}

// AcceptPendingClient is a no-op implementation of the real method.
func (FakeOpenVPNClient) AcceptPendingClient(
	_ context.Context, _ *slog.Logger, _ state.ClientIdentifier, _ state.Binding, _ string, _ ...string,
) error {
	return nil
}

// DenyPendingClient is a no-op implementation of the real method.
func (FakeOpenVPNClient) DenyPendingClient(_ context.Context, _ *slog.Logger, _ state.ClientIdentifier, _ state.Binding, _ deny.Reason) {
}

// PendingClientMatches accepts every sign-in link.
func (FakeOpenVPNClient) PendingClientMatches(_ state.ClientIdentifier, _ state.Binding) bool {
	return true
}
