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

	if conf.HTTP.BaseURL.IsEmpty() {
		return fmt.Errorf("http.baseurl is %w", ErrRequired)
	}

	if err := validateURL(conf.HTTP.BaseURL); err != nil {
		return fmt.Errorf("http.baseurl: %w", err)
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

		if err := validateRefreshStorage(conf.OAuth2.Refresh); err != nil {
			return err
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

func validateRefreshStorage(refresh OAuth2Refresh) error {
	storage := refresh.Storage

	switch storage.Type {
	case "", RefreshStorageMemory:
		return nil
	case RefreshStorageValkey:
		if storage.Valkey.URL == "" {
			return errors.New("oauth2.refresh.storage.valkey.url is required when oauth2.refresh.storage.type is valkey")
		}

		// Checked here, so a configuration reload with a broken URL keeps
		// the running configuration instead of stopping the daemon.
		if _, err := tokenstorage.ParseValkeyURL(storage.Valkey.URL.String()); err != nil {
			return fmt.Errorf("oauth2.refresh.storage.valkey.url: %w", err)
		}

		// OpenVPN client IDs start again at 0 after a restart and repeat
		// between servers, so they must never become keys of a shared storage.
		if !refresh.UseSessionID {
			return errors.New("oauth2.refresh.use-session-id is required when oauth2.refresh.storage.type is valkey")
		}

		return nil
	default:
		return fmt.Errorf("oauth2.refresh.storage.type: invalid value %q, possible values: %s, %s",
			storage.Type, RefreshStorageMemory, RefreshStorageValkey)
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
