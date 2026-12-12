package config

import (
	"html/template"
	"log/slog"
	"net/url"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/ui"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/ui/assets"
	"golang.org/x/oauth2"
)

const (
	CommonName  = "common_name"
	SchemeHTTP  = "http"
	SchemeHTTPS = "https"
	SchemeTCP   = "tcp"
	SchemeUNIX  = "unix"

	// RefreshStorageMemory keeps refresh tokens in the process.
	RefreshStorageMemory = "memory"
	// RefreshStorageValkey keeps refresh tokens on a Valkey or Redis server.
	RefreshStorageValkey = "valkey"
)

//nolint:gochecknoglobals
var Defaults = Config{
	Debug: Debug{
		Listen: "127.0.0.1:9001",
	},
	Log: Log{
		Format:      "console",
		Level:       slog.LevelInfo,
		VPNClientIP: true,
	},
	HTTP: HTTP{
		AssetPath: types.FS{FS: assets.FS},
		BaseURL: types.URL{URL: &url.URL{
			Scheme: SchemeHTTP,
			Host:   "localhost:9000",
		}},
		Listen: ":9000",
		TLS:    false,
		Check: HTTPCheck{
			IPAddr: false,
		},
		TrustedProxies: types.StringSlice{},
		Template:       types.Template{Template: template.Must(template.New("index.gohtml").ParseFS(ui.Template, "index.gohtml"))},
	},
	OpenVPN: OpenVPN{
		Addr: types.URL{URL: &url.URL{
			Scheme:   SchemeUNIX,
			Path:     "/run/openvpn/server.sock",
			OmitHost: true,
		}},
		AuthTokenUser:      true,
		AuthPendingTimeout: 3 * time.Minute,
		ClientConfig: OpenVPNConfig{
			Enabled:        false,
			Path:           types.NewRootFS("/etc/openvpn-auth-oauth2/client-config/"),
			IgnoreNotFound: true,
		},
		CommonName: OpenVPNCommonName{
			EnvironmentVariableName: "common_name",
		},
		EnforceUniqueUser: false,
		OverrideUsername:  false,
		Bypass: OpenVPNBypass{
			CommonNames: types.RegexpSlice{},
		},
		Passthrough: OpenVPNPassthrough{
			Enabled: false,
			Address: types.URL{URL: &url.URL{
				Scheme:   SchemeUNIX,
				Path:     "/run/openvpn-auth-oauth2/server.sock",
				OmitHost: true,
			}},
			SocketMode:  0o660,
			SocketGroup: "",
		},
		CommandTimeout:   10 * time.Second,
		ReAuthentication: true,
	},
	OAuth2: OAuth2{
		AuthStyle: OAuth2AuthStyle(oauth2.AuthStyleInParams),
		Client:    OAuth2Client{},
		Endpoints: OAuth2Endpoints{
			Auth:      types.URL{URL: &url.URL{Scheme: "", Host: ""}},
			Discovery: types.URL{URL: &url.URL{Scheme: "", Host: ""}},
			Token:     types.URL{URL: &url.URL{Scheme: "", Host: ""}},
		},
		Issuer:          types.URL{URL: &url.URL{Scheme: "", Host: ""}},
		Nonce:           true,
		RefreshNonce:    OAuth2RefreshNonceUnset,
		PKCE:            true,
		UserInfo:        false,
		GroupsClaim:     "groups",
		Provider:        "generic",
		OpenVPNUsername: "user.username",
		Refresh: OAuth2Refresh{
			Expires:      time.Hour * 8,
			ValidateUser: true,
			Storage: OAuth2RefreshStorage{
				Type: RefreshStorageMemory,
				Valkey: OAuth2RefreshStorageValkey{
					KeyPrefix: "openvpn-auth-oauth2:",
				},
			},
		},
		Scopes: make([]string, 0),
		Validate: OAuth2Validate{
			Groups: make([]string, 0),
		},
	},
	SSF: SSF{
		Enabled: false,
		Poll: SSFPoll{
			Scopes:    types.StringSlice{"ssf.read"},
			Interval:  30 * time.Second,
			MaxEvents: 100,
		},
		MaxAge:              time.Hour,
		UserLevelRevocation: true,
		Subject: SSFSubject{
			AllowEmail: false,
		},
	},
	Provider: Provider{
		Google: ProviderGoogle{
			Validate: ProviderGoogleValidate{
				GroupsTransitive: false,
			},
		},
	},
}
