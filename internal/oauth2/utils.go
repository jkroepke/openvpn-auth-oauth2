package oauth2

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"
)

// checkClientIPAddr verifies that the HTTP client address matches the VPN client address from the OAuth2 state.
func checkClientIPAddr(r *http.Request, conf *config.Config, session state.State) error {
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return fmt.Errorf("unable to split remote address %s: %w", r.RemoteAddr, err)
	}

	if conf.HTTP.EnableProxyHeaders && addrTrustedProxy(clientIP, conf.HTTP.TrustedProxies) {
		if forwardedFor := r.Header.Values("X-Forwarded-For"); len(forwardedFor) != 0 {
			clientIP = clientIPFromForwardedChain(clientIP, forwardedFor, conf.HTTP.TrustedProxies)
		}
	}

	if !sameIPAddr(clientIP, session.IPAddr) {
		return fmt.Errorf("%w: http client ip %s and vpn ip %s is different", ErrClientRejected, clientIP, session.IPAddr)
	}

	return nil
}

// sameIPAddr reports whether both texts are the same IP address, whatever
// notation they use. A text that is not an IP address is never the same.
func sameIPAddr(left, right string) bool {
	leftAddr, leftErr := parseIPAddr(left)
	rightAddr, rightErr := parseIPAddr(right)

	return leftErr == nil && rightErr == nil && leftAddr == rightAddr
}

// parseIPAddr parses an IP address with an optional port, which some proxies
// append in X-Forwarded-For. An IPv4-mapped IPv6 address becomes the IPv4 address.
func parseIPAddr(text string) (netip.Addr, error) {
	if addrPort, err := netip.ParseAddrPort(text); err == nil {
		return addrPort.Addr().Unmap(), nil
	}

	// An IPv6 address without a port may still be in brackets.
	if inner, ok := strings.CutPrefix(text, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok {
			text = inner
		}
	}

	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse IP address: %w", err)
	}

	return addr.Unmap(), nil
}

func clientIPFromForwardedChain(remoteAddr string, forwardedForHeaders, trustedProxies []string) string {
	currentAddr := remoteAddr

	for _, forwardedFor := range slices.Backward(forwardedForHeaders) {
		for {
			if !addrTrustedProxy(currentAddr, trustedProxies) {
				return currentAddr
			}

			comma := strings.LastIndexByte(forwardedFor, ',')
			forwardedAddr := forwardedFor[comma+1:]
			forwardedAddr = strings.TrimSpace(forwardedAddr)

			if forwardedAddr != "" {
				currentAddr = forwardedAddr
			}

			if comma < 0 {
				break
			}

			forwardedFor = forwardedFor[:comma]
		}
	}

	return currentAddr
}

func addrTrustedProxy(addrText string, trustedProxies []string) bool {
	addr, err := parseIPAddr(addrText)
	if err != nil {
		return false
	}

	for _, trustedProxy := range trustedProxies {
		trustedProxy = strings.TrimSpace(trustedProxy)

		prefix, err := netip.ParsePrefix(trustedProxy)
		if err != nil {
			continue
		}

		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

// getAuthorizeParams parses the authorizeParams string and returns a slice of rp.URLParamOpt.
func getAuthorizeParams(authorizeParams string) ([]rp.URLParamOpt, error) {
	authorizeParamsQuery, err := url.ParseQuery(authorizeParams)
	if err != nil {
		return nil, fmt.Errorf("unable to parse '%s': %w", authorizeParams, err)
	}

	params := make([]rp.URLParamOpt, 0, len(authorizeParamsQuery))

	for key, value := range authorizeParamsQuery {
		if len(value) == 0 {
			return nil, fmt.Errorf("authorize param %s does not have values", key)
		}

		// The OAuth2 library keeps only one value for each key.
		if len(value) > 1 {
			return nil, fmt.Errorf("authorize param %s is set %d times, but only one value is supported", key, len(value))
		}

		params = append(params, rp.WithURLParam(key, value[0]))
	}

	return params, nil
}

// OAuthConfig returns the underlying [oauth2.Config] used by the relying party.
// It is primarily exposed for tests that need direct access to the client
// configuration.
func (c *Client) OAuthConfig() *oauth2.Config {
	return c.relyingParty.OAuthConfig()
}

// EncryptState encrypts an OAuth2 state payload for use in authorization redirects.
func (c *Client) EncryptState(oidcState state.State) (state.EncryptedState, error) {
	encryptedState, err := state.Encrypt(c.stateCrypto, oidcState)
	if err != nil {
		return "", fmt.Errorf("encrypt state: %w", err)
	}

	return encryptedState, nil
}

// decryptState authenticates and decodes an OAuth2 state. The state carries
// the OIDC nonce of its login only when oauth2.nonce is enabled.
func (c *Client) decryptState(encryptedState state.EncryptedState) (state.State, error) {
	session, err := state.Decrypt(c.stateCrypto, encryptedState)
	if err != nil {
		return state.State{}, err //nolint:wrapcheck // callers show the state error as is
	}

	if !c.conf.OAuth2.Nonce {
		session.Nonce = ""
	}

	// An early check for a clear error page. The decision itself checks again,
	// see [openvpnManagementClient].
	if !c.openvpn.PendingClientMatches(session.Client, session.Binding) {
		return state.State{}, ErrSignInLinkStale
	}

	return session, nil
}
