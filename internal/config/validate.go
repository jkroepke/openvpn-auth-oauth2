package config

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"golang.org/x/oauth2"
)

// minRefreshExpires is the shortest accepted oauth2.refresh.expires. A shorter
// lifetime expires refresh state before most reconnects or renegotiations.
const minRefreshExpires = 5 * time.Minute

// Validate validates the config.
func Validate(mode int, conf *Config) error {
	if err := validateOAuth2Config(conf); err != nil {
		return err
	}

	if err := validateHTTPConfig(conf); err != nil {
		return err
	}

	if err := validateOpenVPNConfig(mode, conf); err != nil {
		return err
	}

	if err := validateStorage(conf); err != nil {
		return err
	}

	return validateSSFConfig(mode, conf)
}

// validateSSFConfig validates the OpenID Shared Signals Framework receiver configuration.
func validateSSFConfig(mode int, conf *Config) error {
	if !conf.SSF.Enabled {
		return nil
	}

	if mode != ManagementClient {
		return errors.New("ssf.enabled requires the OpenVPN management interface")
	}

	if err := validateHTTPSURL(conf.SSFIssuer()); err != nil {
		if conf.SSF.Issuer.IsEmpty() {
			return fmt.Errorf("ssf.issuer is empty, falling back to oauth2.issuer: %w", err)
		}

		return fmt.Errorf("ssf.issuer: %w", err)
	}

	if conf.SSF.Poll.Interval < time.Second {
		return errors.New("ssf.poll.interval must be at least 1s")
	}

	if conf.SSF.Poll.MaxEvents <= 0 {
		return errors.New("ssf.poll.max-events must be greater than 0")
	}

	if conf.SSF.MaxAge <= 0 {
		return errors.New("ssf.max-age must be greater than 0")
	}

	return nil
}

func validateOpenVPNConfig(mode int, conf *Config) error {
	if conf.OpenVPN.EnforceUniqueUser && mode != ManagementClient {
		return errors.New("openvpn.enforce-unique-user requires the OpenVPN management interface")
	}

	if mode != ManagementClient {
		return nil
	}

	if conf.OpenVPN.Addr.IsEmpty() {
		return fmt.Errorf("openvpn.addr is %w", ErrRequired)
	}

	if !slices.Contains([]string{SchemeTCP, SchemeUNIX}, conf.OpenVPN.Addr.Scheme) {
		return errors.New("openvpn.addr: invalid URL. only tcp://addr or unix://addr scheme supported")
	}

	if err := validateOpenVPNPassword(conf.OpenVPN.Password.String()); err != nil {
		return err
	}

	return validateOpenVPNTimeouts(conf)
}

// validateOpenVPNTimeouts rejects timeouts that let every login fail.
func validateOpenVPNTimeouts(conf *Config) error {
	// OpenVPN takes this timeout in whole seconds.
	if conf.OpenVPN.AuthPendingTimeout < time.Second {
		return errors.New("openvpn.auth-pending-timeout must be at least 1s")
	}

	if conf.OpenVPN.CommandTimeout <= 0 {
		return errors.New("openvpn.command-timeout must be greater than 0")
	}

	return nil
}

// OpenVPNManagementLineLimit is the longest line, in bytes without the CR LF,
// that the daemon writes to the OpenVPN management interface. See
// managementLineLimit in internal/openvpn for why it is 1024 - 256.
const OpenVPNManagementLineLimit = 1024 - 256

// validateOpenVPNPassword rejects a management password that the daemon would
// refuse to send. OpenVPN drops control characters from management input.
func validateOpenVPNPassword(password string) error {
	if len(password) > OpenVPNManagementLineLimit {
		return fmt.Errorf("openvpn.password must not be longer than %d bytes", OpenVPNManagementLineLimit)
	}

	if strings.ContainsFunc(password, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("openvpn.password must not contain control characters")
	}

	return nil
}

// validateHTTPConfig validates the HTTP configuration.
func validateHTTPConfig(conf *Config) error {
	if conf.HTTP.Secret.String() == "" {
		return fmt.Errorf("http.secret is %w", ErrRequired)
	}

	if err := validateEncryptionSecret(conf.HTTP.Secret); err != nil {
		return fmt.Errorf("http.secret %w", err)
	}

	if err := validateBaseURL(conf.HTTP.BaseURL); err != nil {
		return err
	}

	if conf.HTTP.EnableProxyHeaders {
		if len(conf.HTTP.TrustedProxies) == 0 {
			return fmt.Errorf("http.trusted-proxies is %w when http.enable-proxy-headers is true", ErrRequired)
		}

		for _, trustedProxy := range conf.HTTP.TrustedProxies {
			trustedProxy = strings.TrimSpace(trustedProxy)
			if _, err := netip.ParsePrefix(trustedProxy); err != nil {
				return fmt.Errorf("http.trusted-proxies: invalid CIDR %q: %w", trustedProxy, err)
			}
		}
	}

	if err := conf.HTTP.Template.Execute(io.Discard, map[string]string{
		"title":   "",
		"message": "",
		"errorID": "",
	}); err != nil {
		return fmt.Errorf("invalid rendering http.template: %w", err)
	}

	return nil
}

// validateBaseURL validates http.baseurl.
func validateBaseURL(baseURL types.URL) error {
	if baseURL.IsEmpty() {
		return fmt.Errorf("http.baseurl is %w", ErrRequired)
	}

	if err := validateURL(baseURL); err != nil {
		return fmt.Errorf("http.baseurl: %w", err)
	}

	// Paths are appended to the base URL, for example for the sign-in link.
	if baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return errors.New("http.baseurl must not have a query or a fragment")
	}

	return nil
}

// validateOAuth2Config validates the OAuth2 configuration.
//
//nolint:cyclop
func validateOAuth2Config(conf *Config) error {
	if conf.OAuth2.Issuer.IsEmpty() {
		return fmt.Errorf("oauth2.issuer is %w", ErrRequired)
	}

	if err := validateURL(conf.OAuth2.Issuer); err != nil {
		return fmt.Errorf("oauth2.issuer: %w", err)
	}

	if conf.OAuth2.Client.ID == "" {
		return fmt.Errorf("oauth2.client.id is %w", ErrRequired)
	}

	if conf.OAuth2.Client.Secret.String() == "" && conf.OAuth2.Client.PrivateKey.String() == "" {
		return fmt.Errorf("one of oauth2.client.private-key or oauth2.client.secret is %w", ErrRequired)
	}

	if conf.OAuth2.Client.Secret.String() != "" && conf.OAuth2.Client.PrivateKey.String() != "" {
		return errors.New("only one of oauth2.client.private-key or oauth2.client.secret is allowed")
	}

	if conf.OAuth2.Client.PrivateKey.String() != "" && conf.OAuth2.AuthStyle.AuthStyle() == oauth2.AuthStyleInHeader {
		return errors.New("oauth2.auth-style=header can't be used with oauth2.client.private-key")
	}

	if err := validateURL(conf.OAuth2.Endpoints.Discovery); err != nil {
		return fmt.Errorf("oauth2.endpoint.discovery: %w", err)
	}

	if err := validateURL(conf.OAuth2.Endpoints.Token); err != nil {
		return fmt.Errorf("oauth2.endpoint.token: %w", err)
	}

	if err := validateURL(conf.OAuth2.Endpoints.Auth); err != nil {
		return fmt.Errorf("oauth2.endpoint.auth: %w", err)
	}

	if conf.OAuth2.Refresh.Enabled {
		if err := validateEncryptionSecret(conf.OAuth2.Refresh.Secret); err != nil {
			return fmt.Errorf("oauth2.refresh.secret %w", err)
		}

		if conf.OAuth2.Refresh.Expires < minRefreshExpires {
			return fmt.Errorf("oauth2.refresh.expires must be at least %s", minRefreshExpires)
		}
	}

	if conf.OpenVPN.ClientConfig.Enabled {
		if conf.OpenVPN.ClientConfig.Expression == "" {
			return errors.New("openvpn.client-config.expression is required when openvpn.client-config.enabled is true")
		}

		file, err := conf.OpenVPN.ClientConfig.Path.Open(".")
		if err != nil {
			return fmt.Errorf("openvpn.client-config.path: %w", err)
		}

		_ = file.Close()
	}

	if !conf.OAuth2.Endpoints.Auth.IsEmpty() && !conf.OAuth2.Endpoints.Token.IsEmpty() {
		if conf.OAuth2.UserInfo {
			return errors.New("oauth2.userinfo: cannot be used if oauth2.endpoint.auth and oauth2.endpoint.token is set")
		}
	}

	return nil
}

func validateStorage(conf *Config) error {
	storage := conf.Storage

	switch storage.Type {
	case "", StorageTypeMemory:
		return nil
	case StorageTypeValkey:
		if storage.Valkey.URL == "" {
			return errors.New("storage.valkey.url is required when storage.type is valkey")
		}

		// Checked here, so a configuration reload with a broken URL keeps
		// the running configuration instead of stopping the daemon.
		if _, err := tokenstorage.ParseValkeyURL(storage.Valkey.URL.String()); err != nil {
			return fmt.Errorf("storage.valkey.url: %w", err)
		}

		// OpenVPN client IDs start again at 0 after a restart and repeat
		// between servers, so they must never become keys of a shared storage.
		if conf.OAuth2.Refresh.Enabled && !conf.OAuth2.Refresh.UseSessionID {
			return errors.New("oauth2.refresh.use-session-id is required when storage.type is valkey")
		}

		return nil
	default:
		return fmt.Errorf("storage.type: invalid value %q, possible values: %s, %s",
			storage.Type, StorageTypeMemory, StorageTypeValkey)
	}
}

func validateURL(uri types.URL) error {
	if uri.IsEmpty() {
		return nil
	}

	if !slices.Contains([]string{SchemeHTTP, SchemeHTTPS}, uri.Scheme) {
		return errors.New("invalid URL. only http:// or https:// scheme supported")
	}

	return nil
}

// validateHTTPSURL accepts an empty URL or an absolute https:// URL with a host.
func validateHTTPSURL(uri types.URL) error {
	if uri.IsEmpty() {
		return nil
	}

	if uri.Scheme != SchemeHTTPS {
		return errors.New("invalid URL. only https:// scheme supported")
	}

	if uri.Host == "" {
		return errors.New("invalid URL. host is missing")
	}

	return nil
}

func validateEncryptionSecret(secret types.Secret) error {
	if !slices.Contains([]int{16, 24, 32}, len(secret.String())) {
		return errors.New("requires a length of 16, 24 or 32")
	}

	return nil
}
