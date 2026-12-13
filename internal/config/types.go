package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"golang.org/x/oauth2"
)

//goland:noinspection GoUnusedConst
const (
	Plugin = iota
	ManagementClient
)

type Config struct {
	Debug    Debug    `json:"debug"    yaml:"debug"`
	HTTP     HTTP     `json:"http"     yaml:"http"`
	Log      Log      `json:"log"      yaml:"log"`
	SSF      SSF      `json:"ssf"      yaml:"ssf"`
	Storage  Storage  `json:"storage"  yaml:"storage"`
	OAuth2   OAuth2   `json:"oauth2"   yaml:"oauth2"`
	OpenVPN  OpenVPN  `json:"openvpn"  yaml:"openvpn"`
	Provider Provider `json:"provider" yaml:"provider"`
}

// Provider holds provider-specific configuration that is not shared across all
// OAuth2 providers. The active provider is selected via OAuth2.Provider.
type Provider struct {
	Google ProviderGoogle `json:"google" yaml:"google"`
}

type ProviderGoogle struct {
	Validate ProviderGoogleValidate `json:"validate" yaml:"validate"`
}

type ProviderGoogleValidate struct {
	// GroupsTransitive enables transitive (direct or nested) group membership
	// resolution via the Google Cloud Identity API instead of direct-only checks.
	GroupsTransitive bool `json:"groups-transitive" yaml:"groups-transitive"`
}

type HTTP struct {
	BaseURL            types.URL         `json:"baseurl"              yaml:"baseurl"`
	AssetPath          types.FS          `json:"assets-path"          yaml:"assets-path"`
	Template           types.Template    `json:"template"             yaml:"template"`
	Listen             string            `json:"listen"               yaml:"listen"`
	CertFile           string            `json:"cert"                 yaml:"cert"`
	KeyFile            string            `json:"key"                  yaml:"key"`
	Secret             types.Secret      `json:"secret"               yaml:"secret"`
	TrustedProxies     types.StringSlice `json:"trusted-proxies"      yaml:"trusted-proxies"`
	TLS                bool              `json:"tls"                  yaml:"tls"`
	Check              HTTPCheck         `json:"check"                yaml:"check"`
	EnableProxyHeaders bool              `json:"enable-proxy-headers" yaml:"enable-proxy-headers"`
}

type HTTPCheck struct {
	IPAddr bool `json:"ipaddr" yaml:"ipaddr"`
}

type Log struct {
	Format      string     `json:"format"        yaml:"format"`
	Level       slog.Level `json:"level"         yaml:"level"`
	VPNClientIP bool       `json:"vpn-client-ip" yaml:"vpn-client-ip"`
}

type OpenVPN struct {
	Addr               types.URL          `json:"addr"                 yaml:"addr"`
	Password           types.Secret       `json:"password"             yaml:"password"`
	Bypass             OpenVPNBypass      `json:"bypass"               yaml:"bypass"`
	CommonName         OpenVPNCommonName  `json:"common-name"          yaml:"common-name"`
	Passthrough        OpenVPNPassthrough `json:"pass-through"         yaml:"pass-through"`
	ClientConfig       OpenVPNConfig      `json:"client-config"        yaml:"client-config"`
	AuthPendingTimeout time.Duration      `json:"auth-pending-timeout" yaml:"auth-pending-timeout"`
	CommandTimeout     time.Duration      `json:"command-timeout"      yaml:"command-timeout"`
	EnforceUniqueUser  bool               `json:"enforce-unique-user"  yaml:"enforce-unique-user"`
	OverrideUsername   bool               `json:"override-username"    yaml:"override-username"`
	ReAuthentication   bool               `json:"reauthentication"     yaml:"reauthentication"`
	AuthTokenUser      bool               `json:"auth-token-user"      yaml:"auth-token-user"`
	ClientDeny         OpenVPNClientDeny  `json:"client-deny"          yaml:"client-deny"`
}

type OpenVPNBypass struct {
	CommonNames types.RegexpSlice `json:"common-names" yaml:"common-names"`
}
type OpenVPNConfig struct {
	Path           types.FS              `json:"path"             yaml:"path"`
	Expression     string                `json:"expression"       yaml:"expression"`
	Strategy       OpenVPNConfigStrategy `json:"strategy"         yaml:"strategy"`
	Enabled        bool                  `json:"enabled"          yaml:"enabled"`
	IgnoreNotFound bool                  `json:"ignore-not-found" yaml:"ignore-not-found"`
}

type OpenVPNCommonName struct {
	EnvironmentVariableName string `json:"environment-variable-name" yaml:"environment-variable-name"`
}

type OAuth2 struct {
	Endpoints       OAuth2Endpoints    `json:"endpoint"         yaml:"endpoint"`
	Issuer          types.URL          `json:"issuer"           yaml:"issuer"`
	Client          OAuth2Client       `json:"client"           yaml:"client"`
	OpenVPNUsername string             `json:"openvpn-username" yaml:"openvpn-username"`
	GroupsClaim     string             `json:"groups-claim"     yaml:"groups-claim"`
	AuthorizeParams string             `json:"authorize-params" yaml:"authorize-params"`
	Provider        string             `json:"provider"         yaml:"provider"`
	Scopes          types.StringSlice  `json:"scopes"           yaml:"scopes"`
	Validate        OAuth2Validate     `json:"validate"         yaml:"validate"`
	Refresh         OAuth2Refresh      `json:"refresh"          yaml:"refresh"`
	RefreshNonce    OAuth2RefreshNonce `json:"refresh-nonce"    yaml:"refresh-nonce"`
	AuthStyle       OAuth2AuthStyle    `json:"auth-style"       yaml:"auth-style"`
	Nonce           bool               `json:"nonce"            yaml:"nonce"`
	PKCE            bool               `json:"pkce"             yaml:"pkce"`
	UserInfo        bool               `json:"user-info"        yaml:"user-info"`
}

type OAuth2Client struct {
	ID           string       `json:"id"             yaml:"id"`
	Secret       types.Secret `json:"secret"         yaml:"secret"`
	PrivateKey   types.Secret `json:"private-key"    yaml:"private-key"`
	PrivateKeyID string       `json:"private-key-id" yaml:"private-key-id"`
}

type OAuth2Endpoints struct {
	Discovery types.URL `json:"discovery" yaml:"discovery"`
	Auth      types.URL `json:"auth"      yaml:"auth"`
	Token     types.URL `json:"token"     yaml:"token"`
}

type OAuth2Validate struct {
	Expression string            `json:"expression" yaml:"expression"`
	Groups     types.StringSlice `json:"groups"     yaml:"groups"`
}

type OAuth2Refresh struct {
	Secret       types.Secret         `json:"secret"         yaml:"secret"`
	Expires      time.Duration        `json:"expires"        yaml:"expires"`
	Enabled      bool                 `json:"enabled"        yaml:"enabled"`
	UseSessionID bool                 `json:"use-session-id" yaml:"use-session-id"`
	ValidateUser bool                 `json:"validate-user"  yaml:"validate-user"`
}

// Storage selects where state that outlives a single request is kept, such
// as the encrypted refresh tokens. It is not specific to one feature, so
// other features can share the same backend.
type Storage struct {
	Type   string        `json:"type"   yaml:"type"`
	Valkey StorageValkey `json:"valkey" yaml:"valkey"`
}

// StorageValkey configures the Valkey or Redis server used with
// storage.type=valkey.
type StorageValkey struct {
	// URL may contain credentials, so it is a secret.
	URL       types.Secret `json:"url"        yaml:"url"`
	KeyPrefix string       `json:"key-prefix" yaml:"key-prefix"`
}

type OpenVPNPassthrough struct {
	Address     types.URL      `json:"address"      yaml:"address"`
	Password    types.Secret   `json:"password"     yaml:"password"`
	SocketGroup string         `json:"socket-group" yaml:"socket-group"`
	SocketMode  types.FileMode `json:"socket-mode"  yaml:"socket-mode"`
	Enabled     bool           `json:"enabled"      yaml:"enabled"`
}

// SSF configures the OpenID Shared Signals Framework (SSF) receiver.
type SSF struct {
	Issuer              types.URL     `json:"issuer"                yaml:"issuer"`
	Poll                SSFPoll       `json:"poll"                  yaml:"poll"`
	MaxAge              time.Duration `json:"max-age"               yaml:"max-age"`
	Subject             SSFSubject    `json:"subject"               yaml:"subject"`
	Enabled             bool          `json:"enabled"               yaml:"enabled"`
	UserLevelRevocation bool          `json:"user-level-revocation" yaml:"user-level-revocation"`
}

// SSFPoll configures RFC 8936 poll delivery from the SSF transmitter.
type SSFPoll struct {
	Token     types.Secret      `json:"token"      yaml:"token"`
	Scopes    types.StringSlice `json:"scopes"     yaml:"scopes"`
	Interval  time.Duration     `json:"interval"   yaml:"interval"`
	MaxEvents int               `json:"max-events" yaml:"max-events"`
}

// SSFSubject configures which subject identifier formats are accepted.
type SSFSubject struct {
	AllowEmail bool `json:"allow-email" yaml:"allow-email"`
}

type Debug struct {
	Listen  string `json:"listen"  yaml:"listen"`
	Pprof   bool   `json:"pprof"   yaml:"pprof"`
	Metrics bool   `json:"metrics" yaml:"metrics"`
}

type OpenVPNConfigStrategy int

const (
	OpenVPNConfigStrategyMerge OpenVPNConfigStrategy = iota
	OpenVPNConfigStrategyUserSelector
)

// String returns the string representation of the client config strategy.
//
//goland:noinspection GoMixedReceiverTypes
func (s OpenVPNConfigStrategy) String() string {
	text, err := s.MarshalText()
	if err != nil {
		panic(err)
	}

	return string(text)
}

// MarshalText implements the [encoding.TextMarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s OpenVPNConfigStrategy) MarshalText() ([]byte, error) {
	switch s {
	case OpenVPNConfigStrategyMerge:
		return []byte("merge"), nil
	case OpenVPNConfigStrategyUserSelector:
		return []byte("user-selector"), nil
	default:
		return nil, fmt.Errorf("unknown client config strategy %d", s)
	}
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s *OpenVPNConfigStrategy) UnmarshalText(text []byte) error {
	strategy := strings.ToLower(string(text))
	switch strategy {
	case "", "merge":
		*s = OpenVPNConfigStrategyMerge
	case "user-selector":
		*s = OpenVPNConfigStrategyUserSelector
	default:
		return fmt.Errorf("invalid value %s", strategy)
	}

	return nil
}

// OpenVPNClientDeny controls which failed sign-ins in the browser deny the
// OpenVPN client.
type OpenVPNClientDeny int

const (
	// OpenVPNClientDenyAlways sends client-deny for every failed sign-in.
	OpenVPNClientDenyAlways OpenVPNClientDeny = iota
	// OpenVPNClientDenyUnauthorizedOnly sends client-deny only if the user
	// signed in but is not allowed by oauth2.validate.* or the provider checks.
	// On other failures, OpenVPN denies a client that is still pending after
	// openvpn.auth-pending-timeout.
	OpenVPNClientDenyUnauthorizedOnly
)

// String returns the string representation of the client-deny setting.
//
//goland:noinspection GoMixedReceiverTypes
func (m OpenVPNClientDeny) String() string {
	text, err := m.MarshalText()
	if err != nil {
		panic(err)
	}

	return string(text)
}

// MarshalText implements the [encoding.TextMarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (m OpenVPNClientDeny) MarshalText() ([]byte, error) {
	switch m {
	case OpenVPNClientDenyAlways:
		return []byte("always"), nil
	case OpenVPNClientDenyUnauthorizedOnly:
		return []byte("unauthorized-only"), nil
	default:
		return nil, fmt.Errorf("unknown client-deny %d", m)
	}
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (m *OpenVPNClientDeny) UnmarshalText(text []byte) error {
	switch strings.ToLower(string(text)) {
	case "always":
		*m = OpenVPNClientDenyAlways
	case "unauthorized-only":
		*m = OpenVPNClientDenyUnauthorizedOnly
	default:
		return fmt.Errorf("unknown client-deny: %s", text)
	}

	return nil
}

type OAuth2AuthStyle oauth2.AuthStyle

// String returns the string representation of the auth style.
//
//goland:noinspection GoMixedReceiverTypes
func (s OAuth2AuthStyle) String() string {
	text, err := s.MarshalText()
	if err != nil {
		panic(err)
	}

	return string(text)
}

// AuthStyle converts the wrapper type to [oauth2.AuthStyle].
//
//goland:noinspection GoMixedReceiverTypes
func (s OAuth2AuthStyle) AuthStyle() oauth2.AuthStyle {
	return oauth2.AuthStyle(s)
}

// MarshalText implements the [encoding.TextMarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s OAuth2AuthStyle) MarshalText() ([]byte, error) {
	switch s {
	case OAuth2AuthStyle(oauth2.AuthStyleAutoDetect):
		return []byte("auto"), nil
	case OAuth2AuthStyle(oauth2.AuthStyleInParams):
		return []byte("params"), nil
	case OAuth2AuthStyle(oauth2.AuthStyleInHeader):
		return []byte("header"), nil
	default:
		return nil, fmt.Errorf("unknown auth-style: %d", s)
	}
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s *OAuth2AuthStyle) UnmarshalText(text []byte) error {
	switch strings.ToLower(string(text)) {
	case "auto":
		*s = OAuth2AuthStyle(oauth2.AuthStyleAutoDetect)
	case "params":
		*s = OAuth2AuthStyle(oauth2.AuthStyleInParams)
	case "header":
		*s = OAuth2AuthStyle(oauth2.AuthStyleInHeader)
	default:
		return fmt.Errorf("unknown auth-style: %s", text)
	}

	return nil
}

// OAuth2RefreshNonce is the value of the deprecated oauth2.refresh-nonce option.
//
// Deprecated: the option has no effect. A refresh always expects the nonce of
// the initial login, and a refreshed ID token without a nonce is accepted.
type OAuth2RefreshNonce int

const (
	OAuth2RefreshNonceAuto  OAuth2RefreshNonce = iota // Kept for config compatibility; no effect.
	OAuth2RefreshNonceEmpty                           // Kept for config compatibility; no effect.
	OAuth2RefreshNonceEqual                           // Kept for config compatibility; no effect.
	OAuth2RefreshNonceUnset                           // Default: the option is not set.
)

// String returns the string representation of the refresh nonce mode.
//
//goland:noinspection GoMixedReceiverTypes
func (s OAuth2RefreshNonce) String() string {
	text, err := s.MarshalText()
	if err != nil {
		panic(err)
	}

	return string(text)
}

// MarshalText implements the [encoding.TextMarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s OAuth2RefreshNonce) MarshalText() ([]byte, error) {
	switch s {
	case OAuth2RefreshNonceAuto:
		return []byte("auto"), nil
	case OAuth2RefreshNonceEmpty:
		return []byte("empty"), nil
	case OAuth2RefreshNonceEqual:
		return []byte("equal"), nil
	case OAuth2RefreshNonceUnset:
		return make([]byte, 0), nil
	default:
		return nil, fmt.Errorf("unknown refresh-nonce %d", s)
	}
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
//
//goland:noinspection GoMixedReceiverTypes
func (s *OAuth2RefreshNonce) UnmarshalText(text []byte) error {
	config := strings.ToLower(string(text))
	switch config {
	case "auto":
		*s = OAuth2RefreshNonceAuto
	case "empty":
		*s = OAuth2RefreshNonceEmpty
	case "equal":
		*s = OAuth2RefreshNonceEqual
	default:
		return fmt.Errorf("invalid value %s", config)
	}

	return nil
}

// SSFIssuer returns ssf.issuer, or oauth2.issuer if ssf.issuer is empty.
//
//goland:noinspection GoMixedReceiverTypes
func (c Config) SSFIssuer() types.URL {
	if c.SSF.Issuer.IsEmpty() {
		return c.OAuth2.Issuer
	}

	return c.SSF.Issuer
}

//goland:noinspection GoMixedReceiverTypes
func (c Config) String() string {
	jsonString, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}

	return string(jsonString)
}

func (h HTTP) MarshalJSON() ([]byte, error) {
	type Alias HTTP

	//nolint:wrapcheck
	return json.Marshal(&struct {
		Alias
	}{
		Alias: Alias(h),
	})
}
