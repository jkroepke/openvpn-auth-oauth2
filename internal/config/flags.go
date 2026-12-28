package config

import (
	"flag"
)

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetDebug(flagSet *flag.FlagSet) {
	flagSet.BoolVar(
		&c.Debug.Pprof,
		"debug.pprof",
		c.Debug.Pprof,
		"Enables go profiling endpoint. This should be never exposed.",
	)
	flagSet.BoolVar(
		&c.Debug.Metrics,
		"debug.metrics",
		c.Debug.Metrics,
		"Enables the Prometheus metrics endpoint /metrics on the debug listener.",
	)
	flagSet.StringVar(
		&c.Debug.Listen,
		"debug.listen",
		c.Debug.Listen,
		"listen address for go profiling and metrics endpoints",
	)
}

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetLog(flagSet *flag.FlagSet) {
	flagSet.BoolVar(
		&c.Log.VPNClientIP,
		"log.vpn-client-ip",
		c.Log.VPNClientIP,
		"log IP of VPN client. Useful to have an identifier between OpenVPN and openvpn-auth-oauth2. "+
			"Without it, the IP still appears in the message of a failed http.check.ipaddr and in the debug log.",
	)
	flagSet.StringVar(
		&c.Log.Format,
		"log.format",
		c.Log.Format,
		"log format: json, console, or syslog (local syslog, daemon facility)",
	)
	flagSet.TextVar(
		&c.Log.Level,
		"log.level",
		c.Log.Level,
		"log level. Can be one of: debug, info, warn, error",
	)
}

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetHTTP(flagSet *flag.FlagSet) {
	flagSet.StringVar(
		&c.HTTP.Listen,
		"http.listen",
		c.HTTP.Listen,
		"listen addr for client listener",
	)
	flagSet.BoolVar(
		&c.HTTP.TLS,
		"http.tls",
		c.HTTP.TLS,
		"enable TLS listener",
	)
	flagSet.TextVar(
		&c.HTTP.BaseURL,
		"http.baseurl",
		c.HTTP.BaseURL,
		"listen addr for client listener",
	)
	flagSet.Var(
		newSecretFlagValue(&c.HTTP.Secret),
		"http.secret",
		"Random generated secret for cookie encryption. Must be 16, 24 or 32 characters. "+
			"If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.StringVar(
		&c.HTTP.KeyFile,
		"http.key",
		c.HTTP.KeyFile,
		"Path to tls server key used for TLS listener.",
	)
	flagSet.StringVar(
		&c.HTTP.CertFile,
		"http.cert",
		c.HTTP.CertFile,
		"Path to tls server certificate used for TLS listener.",
	)
	flagSet.TextVar(
		&c.HTTP.Template,
		"http.template",
		c.HTTP.Template,
		"Path to a HTML file which is displayed at the end of the screen. "+
			"See https://github.com/jkroepke/openvpn-auth-oauth2/wiki/Layout-Customization for more information.",
	)
	flagSet.BoolVar(
		&c.HTTP.Check.IPAddr,
		"http.check.ipaddr",
		c.HTTP.Check.IPAddr,
		"Check if client IP in http and VPN is equal",
	)
	flagSet.BoolVar(
		&c.HTTP.EnableProxyHeaders,
		"http.enable-proxy-headers",
		c.HTTP.EnableProxyHeaders,
		"Use X-Forwarded-For http header for client ips",
	)
	flagSet.TextVar(
		&c.HTTP.TrustedProxies,
		"http.trusted-proxies",
		c.HTTP.TrustedProxies,
		"Trusted reverse proxy CIDRs allowed to set X-Forwarded-For. Multiple values can be provided as a comma-separated list.",
	)
	flagSet.TextVar(
		&c.HTTP.AssetPath,
		"http.assets-path",
		c.HTTP.AssetPath,
		"Custom path to the assets directory. Files in this directory will be served under /assets/ and having an higher priority than the embedded assets.",
	)
}

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetOpenVPN(flagSet *flag.FlagSet) {
	flagSet.TextVar(
		&c.OpenVPN.Addr,
		"openvpn.addr",
		c.OpenVPN.Addr,
		"openvpn management interface addr. Must start with unix:// or tcp://",
	)
	flagSet.Var(
		newSecretFlagValue(&c.OpenVPN.Password),
		"openvpn.password",
		"openvpn management interface password. If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.BoolVar(
		&c.OpenVPN.AuthTokenUser,
		"openvpn.auth-token-user",
		c.OpenVPN.AuthTokenUser,
		"Override the username of a session with the username from the token by using auth-token-user, if the client username is empty",
	)
	flagSet.DurationVar(
		&c.OpenVPN.AuthPendingTimeout,
		"openvpn.auth-pending-timeout",
		c.OpenVPN.AuthPendingTimeout,
		"How long OpenVPN server wait until user is authenticated. "+
			"OpenVPN limits this time to its hand-window or half of its reneg-sec, whichever is longer.",
	)
	flagSet.TextVar(
		&c.OpenVPN.ClientDeny,
		"openvpn.client-deny",
		c.OpenVPN.ClientDeny,
		"When openvpn-auth-oauth2 sends client-deny after a failed sign-in in the browser. "+
			"Possible values: always, unauthorized-only. "+
			"always denies the client on every failure. "+
			"unauthorized-only denies the client only if the user is not allowed by oauth2.validate.* or the provider checks; "+
			"on other failures, OpenVPN denies a client that is still waiting after openvpn.auth-pending-timeout.",
	)
	flagSet.DurationVar(
		&c.OpenVPN.CommandTimeout,
		"openvpn.command-timeout",
		c.OpenVPN.CommandTimeout,
		"Maximum time to wait for a response to an OpenVPN management command.",
	)
	flagSet.TextVar(
		&c.OpenVPN.Bypass.CommonNames,
		"openvpn.bypass.common-names",
		c.OpenVPN.Bypass.CommonNames,
		"Skip OAuth authentication for client certificate common names (CNs) matching any of the given regular expressions. "+
			"The patterns are matched against the value of openvpn.common-name.environment-variable-name, "+
			"except when that is 'username': the username is chosen by the client, so the certificate common name is used instead. "+
			"Multiple expressions can be provided as a comma-separated list. "+
			"Regular expressions are automatically anchored (^…$) by default, so \"client\" matches only \"client\". "+
			"To allow partial matches, specify explicitly (e.g. \"client.*\").",
	)
	flagSet.BoolVar(
		&c.OpenVPN.ClientConfig.Enabled,
		"openvpn.client-config.enabled",
		c.OpenVPN.ClientConfig.Enabled,
		"If true, openvpn-auth-oauth2 will read the CCD directory for additional configuration. This function mimic the client-config-dir directive in OpenVPN.",
	)
	flagSet.TextVar(
		&c.OpenVPN.ClientConfig.Path,
		"openvpn.client-config.path",
		c.OpenVPN.ClientConfig.Path,
		"Path to the CCD directory. openvpn-auth-oauth2 will look for an file with an .conf suffix and returns the content back.",
	)
	flagSet.BoolVar(
		&c.OpenVPN.ClientConfig.IgnoreNotFound,
		"openvpn.client-config.ignore-not-found",
		c.OpenVPN.ClientConfig.IgnoreNotFound,
		"Ignore missing client configuration files.",
	)
	flagSet.TextVar(
		&c.OpenVPN.ClientConfig.Strategy,
		"openvpn.client-config.strategy",
		c.OpenVPN.ClientConfig.Strategy,
		"Client config selection strategy. Values: [merge,user-selector].",
	)
	flagSet.StringVar(
		&c.OpenVPN.ClientConfig.Expression,
		"openvpn.client-config.expression",
		c.OpenVPN.ClientConfig.Expression,
		"CEL expression that returns an ordered list of client configuration names.",
	)
	flagSet.StringVar(
		&c.OpenVPN.CommonName.EnvironmentVariableName,
		"openvpn.common-name.environment-variable-name",
		c.OpenVPN.CommonName.EnvironmentVariableName,
		"Name of the environment variable in the OpenVPN management interface which contains the common name. "+
			"If username-as-common-name is enabled, this should be set to 'username' to use the username as common name. "+
			"Other values like 'X509_0_emailAddress' are supported. "+
			"See https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/#environmental-variables for more information.",
	)
	flagSet.BoolVar(
		&c.OpenVPN.OverrideUsername,
		"openvpn.override-username",
		c.OpenVPN.OverrideUsername,
		"Requires OpenVPN Server 2.7! "+
			"If true, openvpn-auth-oauth2 use the override-username command to set the username in OpenVPN connection. "+
			"This is useful to use real usernames in OpenVPN statistics. The username will be set after client configs are read. "+
			"Read OpenVPN man page for limitations of the override-username.",
	)
	flagSet.BoolVar(
		&c.OpenVPN.EnforceUniqueUser,
		"openvpn.enforce-unique-user",
		c.OpenVPN.EnforceUniqueUser,
		"Enforces one active OpenVPN session for the username resolved by oauth2.openvpn-username. "+
			"Requires a direct OpenVPN management-interface connection; the OpenVPN plugin is not supported.",
	)
	flagSet.BoolVar(
		&c.OpenVPN.Passthrough.Enabled,
		"openvpn.pass-through.enabled",
		c.OpenVPN.Passthrough.Enabled,
		"If true, openvpn-auth-oauth2 will setup a pass-through socket for the OpenVPN management interface.",
	)
	flagSet.TextVar(
		&c.OpenVPN.Passthrough.Address,
		"openvpn.pass-through.address",
		c.OpenVPN.Passthrough.Address,
		"The address of the pass-through socket. Must start with unix:// or tcp://",
	)
	flagSet.Var(
		newSecretFlagValue(&c.OpenVPN.Passthrough.Password),
		"openvpn.pass-through.password",
		"The password for the pass-through socket. If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.StringVar(
		&c.OpenVPN.Passthrough.SocketGroup,
		"openvpn.pass-through.socket-group",
		c.OpenVPN.Passthrough.SocketGroup,
		"The group for the pass-through socket. Used only, if openvpn.pass-through.address starts with unix:// "+
			"If empty, the group of the process is used.",
	)
	flagSet.TextVar(
		&c.OpenVPN.Passthrough.SocketMode,
		"openvpn.pass-through.socket-mode",
		c.OpenVPN.Passthrough.SocketMode,
		"The explicit four-digit octal unix file permission mode for the pass-through socket. "+
			"Used only, if openvpn.pass-through.address starts with unix://",
	)
	flagSet.BoolVar(
		&c.OpenVPN.ReAuthentication,
		"openvpn.reauthentication",
		c.OpenVPN.ReAuthentication,
		"If set to false, openvpn-auth-oauth2 rejects all re-authentication requests.",
	)
}

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetOAuth2(flagSet *flag.FlagSet) {
	flagSet.TextVar(
		&c.OAuth2.Issuer,
		"oauth2.issuer",
		c.OAuth2.Issuer,
		"oauth2 issuer",
	)
	flagSet.StringVar(
		&c.OAuth2.Provider,
		"oauth2.provider",
		c.OAuth2.Provider,
		"oauth2 provider",
	)
	flagSet.StringVar(
		&c.OAuth2.AuthorizeParams,
		"oauth2.authorize-params",
		c.OAuth2.AuthorizeParams,
		"additional url query parameter to authorize endpoint. Each parameter can be set only once.",
	)
	flagSet.TextVar(
		&c.OAuth2.Endpoints.Discovery,
		"oauth2.endpoint.discovery",
		c.OAuth2.Endpoints.Discovery,
		"The flag is used to set a custom OAuth2 discovery URL. This URL retrieves the provider's configuration details.",
	)
	flagSet.TextVar(
		&c.OAuth2.Endpoints.Auth,
		"oauth2.endpoint.auth",
		c.OAuth2.Endpoints.Auth,
		"The flag is used to specify a custom OAuth2 authorization endpoint.",
	)
	flagSet.TextVar(
		&c.OAuth2.Endpoints.Token,
		"oauth2.endpoint.token",
		c.OAuth2.Endpoints.Token,
		"The flag is used to specify a custom OAuth2 token endpoint.",
	)
	flagSet.StringVar(
		&c.OAuth2.Client.ID,
		"oauth2.client.id",
		c.OAuth2.Client.ID,
		"oauth2 client id",
	)
	flagSet.Var(
		newSecretFlagValue(&c.OAuth2.Client.PrivateKey),
		"oauth2.client.private-key",
		"oauth2 client private key. Secure alternative to oauth2.client.secret. If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.StringVar(
		&c.OAuth2.Client.PrivateKeyID,
		"oauth2.client.private-key-id",
		c.OAuth2.Client.PrivateKeyID,
		"oauth2 client private key id. If specified, JWT assertions will be generated with the specific kid header.",
	)
	flagSet.Var(
		newSecretFlagValue(&c.OAuth2.Client.Secret),
		"oauth2.client.secret",
		"oauth2 client secret. If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.BoolVar(
		&c.OAuth2.PKCE,
		"oauth2.pkce",
		c.OAuth2.PKCE,
		"If true, Proof Key for Code Exchange (PKCE) RFC 7636 is used for token exchange.",
	)
	flagSet.BoolVar(
		&c.OAuth2.UserInfo,
		"oauth2.user-info",
		c.OAuth2.UserInfo,
		"If true, openvpn-auth-oauth2 uses the OIDC UserInfo endpoint to fetch additional information about the user (e.g. groups).",
	)
	flagSet.StringVar(
		&c.OAuth2.GroupsClaim,
		"oauth2.groups-claim",
		c.OAuth2.GroupsClaim,
		"Defines the claim name in the ID Token which contains the user groups.",
	)
	flagSet.BoolVar(
		&c.OAuth2.Nonce,
		"oauth2.nonce",
		c.OAuth2.Nonce,
		"If true, a nonce will be defined on the auth URL which is expected inside the token.",
	)
	flagSet.TextVar(
		&c.OAuth2.RefreshNonce,
		"oauth2.refresh-nonce",
		c.OAuth2.RefreshNonce,
		"Deprecated, has no effect, and logs a warning when set. "+
			"A refresh always expects the nonce of the initial login and accepts a refreshed ID token without a nonce.",
	)
	flagSet.TextVar(
		&c.OAuth2.AuthStyle,
		"oauth2.auth-style",
		c.OAuth2.AuthStyle,
		"Auth style represents how requests for tokens are authenticated to the server. "+
			"Possible values: auto, params, header. "+
			"See https://pkg.go.dev/golang.org/x/oauth2#AuthStyle",
	)
	flagSet.BoolVar(
		&c.OAuth2.Refresh.Enabled,
		"oauth2.refresh.enabled",
		c.OAuth2.Refresh.Enabled,
		"If true, openvpn-auth-oauth2 stores refresh tokens and will use it do an non-interaction reauth.",
	)
	flagSet.DurationVar(
		&c.OAuth2.Refresh.Expires,
		"oauth2.refresh.expires",
		c.OAuth2.Refresh.Expires,
		"TTL of stored oauth2 token. Must be at least 5m.",
	)
	flagSet.Var(
		newSecretFlagValue(&c.OAuth2.Refresh.Secret),
		"oauth2.refresh.secret",
		"Required, if oauth2.refresh.enabled=true. Random generated secret for token encryption. "+
			"Must be 16, 24 or 32 characters. If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.BoolVar(
		&c.OAuth2.Refresh.UseSessionID,
		"oauth2.refresh.use-session-id",
		c.OAuth2.Refresh.UseSessionID,
		"If true, openvpn-auth-oauth2 will use the session_id to refresh sessions on initial auth. "+
			"Requires 'auth-token-gen [lifetime] external-auth' on OpenVPN server.",
	)
	flagSet.BoolVar(
		&c.OAuth2.Refresh.ValidateUser,
		"oauth2.refresh.validate-user",
		c.OAuth2.Refresh.ValidateUser,
		"If true, openvpn-auth-oauth2 will validate the user against the OIDC provider on each refresh. "+
			"Usefully, if API limits are exceeded or OIDC provider can't deliver an refresh token.",
	)
	flagSet.TextVar(
		&c.OAuth2.Validate.Groups,
		"oauth2.validate.groups",
		c.OAuth2.Validate.Groups,
		"oauth2 required user groups. If multiple groups are configured, the user needs to be least in one group. "+
			"Comma separated list. Example: group1,group2,group3",
	)
	flagSet.StringVar(
		&c.OAuth2.Validate.Expression,
		"oauth2.validate.expression",
		c.OAuth2.Validate.Expression,
		"CEL expression for custom identity validation. "+
			"The expression must evaluate to a boolean value. "+
			"Example: openvpn.commonName == user.username",
	)
	flagSet.TextVar(
		&c.OAuth2.Scopes,
		"oauth2.scopes",
		c.OAuth2.Scopes,
		"oauth2 token scopes. Defaults depends on oauth2.provider. Comma separated list. "+
			"Example: openid,profile,email",
	)

	flagSet.StringVar(
		&c.OAuth2.OpenVPNUsername,
		"oauth2.openvpn-username",
		c.OAuth2.OpenVPNUsername,
		"CEL expression to resolve the username from the normalized identity. The expression must evaluate to a string value. "+
			"Example: string(token.claims.sub). If empty, the common name is used.",
	)
}

func (c *Config) flagSetProvider(flagSet *flag.FlagSet) {
	flagSet.BoolVar(
		&c.Provider.Google.Validate.GroupsTransitive,
		"provider.google.validate.groups-transitive",
		c.Provider.Google.Validate.GroupsTransitive,
		"If true, required group membership for the Google provider is matched transitively: "+
			"nested sub-groups of a configured group in oauth2.validate.groups are accepted. "+
			"Requires the cloud-identity.groups.readonly scope and a Google Workspace/Cloud Identity plan "+
			"that supports the Cloud Identity checkTransitiveMembership API.",
	)
}

//goland:noinspection GoMixedReceiverTypes
func (c *Config) flagSetSSF(flagSet *flag.FlagSet) {
	flagSet.BoolVar(
		&c.SSF.Enabled,
		"ssf.enabled",
		c.SSF.Enabled,
		"If true, openvpn-auth-oauth2 receives OpenID Shared Signals Framework (SSF) events "+
			"and terminates OpenVPN sessions that the identity provider revoked. "+
			"Requires a direct OpenVPN management-interface connection; the OpenVPN plugin is not supported.",
	)
	flagSet.TextVar(
		&c.SSF.Issuer,
		"ssf.issuer",
		c.SSF.Issuer,
		"Issuer URL of the SSF transmitter. The transmitter configuration is read from "+
			"<issuer>/.well-known/ssf-configuration. If empty, oauth2.issuer is used. Must start with https://",
	)
	flagSet.Var(
		newSecretFlagValue(&c.SSF.Poll.Token),
		"ssf.poll.token",
		"Static bearer token for the SSF poll and stream configuration endpoints. "+
			"If empty, an access token is requested with the client credentials grant of oauth2.client and ssf.poll.scopes. "+
			"If argument starts with file:// it reads the secret from a file.",
	)
	flagSet.TextVar(
		&c.SSF.Poll.Scopes,
		"ssf.poll.scopes",
		c.SSF.Poll.Scopes,
		"Scopes of the client credentials access token for the SSF transmitter, if ssf.poll.token is empty. Comma separated list.",
	)
	flagSet.DurationVar(
		&c.SSF.Poll.Interval,
		"ssf.poll.interval",
		c.SSF.Poll.Interval,
		"Time to wait between polls when the SSF transmitter returns without events. Must be at least 1s.",
	)
	flagSet.IntVar(
		&c.SSF.Poll.MaxEvents,
		"ssf.poll.max-events",
		c.SSF.Poll.MaxEvents,
		"Maximum number of Security Event Tokens requested per poll.",
	)
	flagSet.DurationVar(
		&c.SSF.MaxAge,
		"ssf.max-age",
		c.SSF.MaxAge,
		"Rejects Security Event Tokens issued longer ago than this. Also bounds the replay protection window.",
	)
	flagSet.BoolVar(
		&c.SSF.UserLevelRevocation,
		"ssf.user-level-revocation",
		c.SSF.UserLevelRevocation,
		"If true, events whose subject identifies a user without a session revoke all OpenVPN sessions of that user. "+
			"If false, such events are logged and ignored.",
	)
	flagSet.BoolVar(
		&c.SSF.Subject.AllowEmail,
		"ssf.subject.allow-email",
		c.SSF.Subject.AllowEmail,
		"If true, events with an email subject identifier are accepted. "+
			"Email addresses are not stable identifiers; prefer iss_sub subjects.",
	)
}

func (c *Config) flagSetStorage(flagSet *flag.FlagSet) {
	flagSet.StringVar(
		&c.Storage.Type,
		"storage.type",
		c.Storage.Type,
		"Where state that must outlive a request is stored, such as refresh tokens. Possible values: memory, valkey. "+
			"memory keeps it in the process and loses it on restart. "+
			"valkey stores it on a Valkey or Redis server, so it survives restarts and can be shared between instances.",
	)
	flagSet.Var(
		newSecretFlagValue(&c.Storage.Valkey.URL),
		"storage.valkey.url",
		"Required, if storage.type=valkey. URL of the Valkey or Redis server, "+
			"e.g. valkeys://user:password@valkey:6379/0. Add ?master_set=<name> to connect through Sentinel. "+
			"If argument starts with file:// it reads the URL from a file.",
	)
	flagSet.StringVar(
		&c.Storage.Valkey.KeyPrefix,
		"storage.valkey.key-prefix",
		c.Storage.Valkey.KeyPrefix,
		"Prefix of all keys on the Valkey server. Instances that share state need the same prefix.",
	)
}
