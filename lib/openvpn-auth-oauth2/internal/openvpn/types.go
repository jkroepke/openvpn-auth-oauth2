//go:build (darwin || linux || openbsd || freebsd) && cgo

package openvpn

import (
	"context"
	"log/slog"
	"sync"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/management"
)

type PluginHandle struct {
	ctx              context.Context //nolint:containedctx
	cancel           context.CancelFunc
	logger           *slog.Logger
	managementClient *management.Server
	listenSocketAddr string
}

type ClientContext struct {
	clientConfig string
	// clientID stays the same for all renegotiations of the client. It is 0
	// before the first authentication.
	clientID uint64
	// keyID is the number of the current authentication, starting at 0.
	keyID uint64
	// accepted is true once an authentication of the client succeeded.
	accepted bool
	mu       sync.Mutex
}
