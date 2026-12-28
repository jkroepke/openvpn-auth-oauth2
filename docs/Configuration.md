# Configuration

For a first deployment, follow [Getting Started](Getting%20Started). This page
is the complete configuration reference.

To configure openvpn-auth-oauth2, the recommended approach uses a YAML file.
If installed through a Linux package,
the file `/etc/sysconfig/openvpn-auth-oauth2` allows configuration of openvpn-auth-oauth2 through environment variables.

Take a look at the [FAQ](./FAQ) section, for common questions, issues and solutions.

## Configuration file

openvpn-auth-oauth2 supports configuration via a YAML file. Pass the file with
the `--config` flag or the `OPENVPN_AUTH_OAUTH2_CONFIG_FILE` environment
variable.

See the [example configuration file](https://github.com/jkroepke/openvpn-auth-oauth2/blob/main/packaging/etc/openvpn-auth-oauth2/config.yaml).

## Configuration precedence

When an option is configured in more than one place, openvpn-auth-oauth2 uses
the following order, from lowest to highest priority:

1. Built-in default
2. YAML configuration file
3. Environment variable
4. Command-line flag

Environment variable names use the `OPENVPN_AUTH_OAUTH2_` prefix. Dots and
dashes in the corresponding flag name both become single underscores. For
example, `openvpn.command-timeout` becomes
`OPENVPN_AUTH_OAUTH2_OPENVPN_COMMAND_TIMEOUT`.

Environment values are validated at startup. Boolean values must be exactly
`true` or `false`, and malformed values or unknown
`OPENVPN_AUTH_OAUTH2_` environment variables stop startup with an error.
Command-line positional arguments are not supported.

## Logging

The systemd service defaults to `syslog` logging, sending messages to the local
syslog socket (typically handled by systemd-journald). This allows logs to be
managed and forwarded through the system's existing logging infrastructure.

Logs can be viewed with:

```sh
journalctl -u openvpn-auth-oauth2
```

To use a different format, set `OPENVPN_AUTH_OAUTH2_LOG_FORMAT` in
`/etc/sysconfig/openvpn-auth-oauth2` to `console` or `json`.

When running outside systemd, the default format remains `console`.

## Reload the configuration

Send `SIGUSR1` to reload the configuration without restarting the process. The
packaged systemd unit does this on `systemctl reload openvpn-auth-oauth2`.

openvpn-auth-oauth2 parses and validates the new configuration and contacts the
identity provider before it stops the running services. If the new configuration
is invalid or the identity provider can't be reached, it logs the error and keeps
running with the current configuration. Refresh tokens stored in memory survive
the reload.

A listen address or an OpenVPN management interface that can't be used is only
noticed after the running services stopped, and openvpn-auth-oauth2 exits then.

`SIGHUP` only reloads the TLS certificate of the [HTTPS listener](HTTPS%20Listener).

## Supported configuration properties

<details>
<summary>Expand</summary>

<!-- BEGIN USAGE -->
```
Documentation available at https://github.com/jkroepke/openvpn-auth-oauth2/wiki

Usage of openvpn-auth-oauth2:

  --config string
        path to one .yaml config file (env: OPENVPN_AUTH_OAUTH2_CONFIG_FILE)
  --debug.listen string
        listen address for go profiling and metrics endpoints (env: OPENVPN_AUTH_OAUTH2_DEBUG_LISTEN) (default "127.0.0.1:9001")
  --debug.metrics
        Enables the Prometheus metrics endpoint /metrics on the debug listener. (env: OPENVPN_AUTH_OAUTH2_DEBUG_METRICS)
  --debug.pprof
        Enables go profiling endpoint. This should be never exposed. (env: OPENVPN_AUTH_OAUTH2_DEBUG_PPROF)
  --http.assets-path value
        Custom path to the assets directory. Files in this directory will be served under /assets/ and having an higher priority than the embedded assets. (env: OPENVPN_AUTH_OAUTH2_HTTP_ASSETS_PATH)
  --http.baseurl value
        listen addr for client listener (env: OPENVPN_AUTH_OAUTH2_HTTP_BASEURL) (default http://localhost:9000)
  --http.cert string
        Path to tls server certificate used for TLS listener. (env: OPENVPN_AUTH_OAUTH2_HTTP_CERT)
  --http.check.ipaddr
        Check if client IP in http and VPN is equal (env: OPENVPN_AUTH_OAUTH2_HTTP_CHECK_IPADDR)
  --http.enable-proxy-headers
        Use X-Forwarded-For http header for client ips (env: OPENVPN_AUTH_OAUTH2_HTTP_ENABLE_PROXY_HEADERS)
  --http.key string
        Path to tls server key used for TLS listener. (env: OPENVPN_AUTH_OAUTH2_HTTP_KEY)
  --http.listen string
        listen addr for client listener (env: OPENVPN_AUTH_OAUTH2_HTTP_LISTEN) (default ":9000")
  --http.secret value
        Random generated secret for cookie encryption. Must be 16, 24 or 32 characters. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_HTTP_SECRET)
  --http.template value
        Path to a HTML file which is displayed at the end of the screen. See https://github.com/jkroepke/openvpn-auth-oauth2/wiki/Layout-Customization for more information. (env: OPENVPN_AUTH_OAUTH2_HTTP_TEMPLATE)
  --http.tls
        enable TLS listener (env: OPENVPN_AUTH_OAUTH2_HTTP_TLS)
  --http.trusted-proxies value
        Trusted reverse proxy CIDRs allowed to set X-Forwarded-For. Multiple values can be provided as a comma-separated list. (env: OPENVPN_AUTH_OAUTH2_HTTP_TRUSTED_PROXIES)
  --log.format string
        log format: json, console, or syslog (local syslog, daemon facility) (env: OPENVPN_AUTH_OAUTH2_LOG_FORMAT) (default "console")
  --log.level value
        log level. Can be one of: debug, info, warn, error (env: OPENVPN_AUTH_OAUTH2_LOG_LEVEL) (default INFO)
  --log.vpn-client-ip
        log IP of VPN client. Useful to have an identifier between OpenVPN and openvpn-auth-oauth2. Without it, the IP still appears in the message of a failed http.check.ipaddr and in the debug log. (env: OPENVPN_AUTH_OAUTH2_LOG_VPN_CLIENT_IP) (default true)
  --oauth2.auth-style value
        Auth style represents how requests for tokens are authenticated to the server. Possible values: auto, params, header. See https://pkg.go.dev/golang.org/x/oauth2#AuthStyle (env: OPENVPN_AUTH_OAUTH2_OAUTH2_AUTH_STYLE) (default params)
  --oauth2.authorize-params string
        additional url query parameter to authorize endpoint. Each parameter can be set only once. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_AUTHORIZE_PARAMS)
  --oauth2.client.id string
        oauth2 client id (env: OPENVPN_AUTH_OAUTH2_OAUTH2_CLIENT_ID)
  --oauth2.client.private-key value
        oauth2 client private key. Secure alternative to oauth2.client.secret. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_CLIENT_PRIVATE_KEY)
  --oauth2.client.private-key-id string
        oauth2 client private key id. If specified, JWT assertions will be generated with the specific kid header. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_CLIENT_PRIVATE_KEY_ID)
  --oauth2.client.secret value
        oauth2 client secret. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_CLIENT_SECRET)
  --oauth2.endpoint.auth value
        The flag is used to specify a custom OAuth2 authorization endpoint. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_ENDPOINT_AUTH)
  --oauth2.endpoint.discovery value
        The flag is used to set a custom OAuth2 discovery URL. This URL retrieves the provider's configuration details. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_ENDPOINT_DISCOVERY)
  --oauth2.endpoint.token value
        The flag is used to specify a custom OAuth2 token endpoint. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_ENDPOINT_TOKEN)
  --oauth2.groups-claim string
        Defines the claim name in the ID Token which contains the user groups. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_GROUPS_CLAIM) (default "groups")
  --oauth2.issuer value
        oauth2 issuer (env: OPENVPN_AUTH_OAUTH2_OAUTH2_ISSUER)
  --oauth2.nonce
        If true, a nonce will be defined on the auth URL which is expected inside the token. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_NONCE) (default true)
  --oauth2.openvpn-username string
        CEL expression to resolve the username from the normalized identity. The expression must evaluate to a string value. Example: string(token.claims.sub). If empty, the common name is used. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_OPENVPN_USERNAME) (default "user.username")
  --oauth2.pkce
        If true, Proof Key for Code Exchange (PKCE) RFC 7636 is used for token exchange. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_PKCE) (default true)
  --oauth2.provider string
        oauth2 provider (env: OPENVPN_AUTH_OAUTH2_OAUTH2_PROVIDER) (default "generic")
  --oauth2.refresh-nonce value
        Deprecated, has no effect, and logs a warning when set. A refresh always expects the nonce of the initial login and accepts a refreshed ID token without a nonce. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_NONCE)
  --oauth2.refresh.enabled
        If true, openvpn-auth-oauth2 stores refresh tokens and will use it do an non-interaction reauth. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_ENABLED)
  --oauth2.refresh.expires duration
        TTL of stored oauth2 token. Must be at least 5m. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_EXPIRES) (default 8h0m0s)
  --oauth2.refresh.secret value
        Required, if oauth2.refresh.enabled=true. Random generated secret for token encryption. Must be 16, 24 or 32 characters. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_SECRET)
  --oauth2.refresh.use-session-id
        If true, openvpn-auth-oauth2 will use the session_id to refresh sessions on initial auth. Requires 'auth-token-gen [lifetime] external-auth' on OpenVPN server. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_USE_SESSION_ID)
  --oauth2.refresh.validate-user
        If true, openvpn-auth-oauth2 will validate the user against the OIDC provider on each refresh. Usefully, if API limits are exceeded or OIDC provider can't deliver an refresh token. (env: OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_VALIDATE_USER) (default true)
  --oauth2.scopes value
        oauth2 token scopes. Defaults depends on oauth2.provider. Comma separated list. Example: openid,profile,email (env: OPENVPN_AUTH_OAUTH2_OAUTH2_SCOPES)
  --oauth2.user-info
        If true, openvpn-auth-oauth2 uses the OIDC UserInfo endpoint to fetch additional information about the user (e.g. groups). (env: OPENVPN_AUTH_OAUTH2_OAUTH2_USER_INFO)
  --oauth2.validate.expression string
        CEL expression for custom identity validation. The expression must evaluate to a boolean value. Example: openvpn.commonName == user.username (env: OPENVPN_AUTH_OAUTH2_OAUTH2_VALIDATE_EXPRESSION)
  --oauth2.validate.groups value
        oauth2 required user groups. If multiple groups are configured, the user needs to be least in one group. Comma separated list. Example: group1,group2,group3 (env: OPENVPN_AUTH_OAUTH2_OAUTH2_VALIDATE_GROUPS)
  --openvpn.addr value
        openvpn management interface addr. Must start with unix:// or tcp:// (env: OPENVPN_AUTH_OAUTH2_OPENVPN_ADDR) (default unix:/run/openvpn/server.sock)
  --openvpn.auth-pending-timeout duration
        How long OpenVPN server wait until user is authenticated. OpenVPN limits this time to its hand-window or half of its reneg-sec, whichever is longer. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_AUTH_PENDING_TIMEOUT) (default 3m0s)
  --openvpn.auth-token-user
        Override the username of a session with the username from the token by using auth-token-user, if the client username is empty (env: OPENVPN_AUTH_OAUTH2_OPENVPN_AUTH_TOKEN_USER) (default true)
  --openvpn.bypass.common-names value
        Skip OAuth authentication for client certificate common names (CNs) matching any of the given regular expressions. The patterns are matched against the value of openvpn.common-name.environment-variable-name, except when that is 'username': the username is chosen by the client, so the certificate common name is used instead. Multiple expressions can be provided as a comma-separated list. Regular expressions are automatically anchored (^…$) by default, so "client" matches only "client". To allow partial matches, specify explicitly (e.g. "client.*"). (env: OPENVPN_AUTH_OAUTH2_OPENVPN_BYPASS_COMMON_NAMES)
  --openvpn.client-deny value
        When openvpn-auth-oauth2 sends client-deny after a failed sign-in in the browser. Possible values: always, unauthorized-only. always denies the client on every failure. unauthorized-only denies the client only if the user is not allowed by oauth2.validate.* or the provider checks; on other failures, OpenVPN denies a client that is still waiting after openvpn.auth-pending-timeout. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_DENY) (default always)
  --openvpn.client-config.enabled
        If true, openvpn-auth-oauth2 will read the CCD directory for additional configuration. This function mimic the client-config-dir directive in OpenVPN. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_CONFIG_ENABLED)
  --openvpn.client-config.expression string
        CEL expression that returns an ordered list of client configuration names. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_CONFIG_EXPRESSION)
  --openvpn.client-config.ignore-not-found
        Ignore missing client configuration files. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_CONFIG_IGNORE_NOT_FOUND) (default true)
  --openvpn.client-config.path value
        Path to the CCD directory. openvpn-auth-oauth2 will look for an file with an .conf suffix and returns the content back. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_CONFIG_PATH) (default /etc/openvpn-auth-oauth2/client-config/)
  --openvpn.client-config.strategy value
        Client config selection strategy. Values: [merge,user-selector]. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_CLIENT_CONFIG_STRATEGY) (default merge)
  --openvpn.command-timeout duration
        Maximum time to wait for a response to an OpenVPN management command. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_COMMAND_TIMEOUT) (default 10s)
  --openvpn.common-name.environment-variable-name string
        Name of the environment variable in the OpenVPN management interface which contains the common name. If username-as-common-name is enabled, this should be set to 'username' to use the username as common name. Other values like 'X509_0_emailAddress' are supported. See https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/#environmental-variables for more information. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_COMMON_NAME_ENVIRONMENT_VARIABLE_NAME) (default "common_name")
  --openvpn.enforce-unique-user
        Enforces one active OpenVPN session for the username resolved by oauth2.openvpn-username. Requires a direct OpenVPN management-interface connection; the OpenVPN plugin is not supported. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_ENFORCE_UNIQUE_USER)
  --openvpn.override-username
        Requires OpenVPN Server 2.7! If true, openvpn-auth-oauth2 use the override-username command to set the username in OpenVPN connection. This is useful to use real usernames in OpenVPN statistics. The username will be set after client configs are read. Read OpenVPN man page for limitations of the override-username. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_OVERRIDE_USERNAME)
  --openvpn.pass-through.address value
        The address of the pass-through socket. Must start with unix:// or tcp:// (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_ADDRESS) (default unix:/run/openvpn-auth-oauth2/server.sock)
  --openvpn.pass-through.enabled
        If true, openvpn-auth-oauth2 will setup a pass-through socket for the OpenVPN management interface. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_ENABLED)
  --openvpn.pass-through.password value
        The password for the pass-through socket. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_PASSWORD)
  --openvpn.pass-through.socket-group string
        The group for the pass-through socket. Used only, if openvpn.pass-through.address starts with unix:// If empty, the group of the process is used. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_SOCKET_GROUP)
  --openvpn.pass-through.socket-mode value
        The explicit four-digit octal unix file permission mode for the pass-through socket. Used only, if openvpn.pass-through.address starts with unix:// (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_SOCKET_MODE) (default 0660)
  --openvpn.password value
        openvpn management interface password. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_PASSWORD)
  --openvpn.reauthentication
        If set to false, openvpn-auth-oauth2 rejects all re-authentication requests. (env: OPENVPN_AUTH_OAUTH2_OPENVPN_REAUTHENTICATION) (default true)
  --provider.google.validate.groups-transitive
        If true, required group membership for the Google provider is matched transitively: nested sub-groups of a configured group in oauth2.validate.groups are accepted. Requires the cloud-identity.groups.readonly scope and a Google Workspace/Cloud Identity plan that supports the Cloud Identity checkTransitiveMembership API. (env: OPENVPN_AUTH_OAUTH2_PROVIDER_GOOGLE_VALIDATE_GROUPS_TRANSITIVE)
  --ssf.enabled
        If true, openvpn-auth-oauth2 receives OpenID Shared Signals Framework (SSF) events and terminates OpenVPN sessions that the identity provider revoked. Requires a direct OpenVPN management-interface connection; the OpenVPN plugin is not supported. (env: OPENVPN_AUTH_OAUTH2_SSF_ENABLED)
  --ssf.issuer value
        Issuer URL of the SSF transmitter. The transmitter configuration is read from <issuer>/.well-known/ssf-configuration. If empty, oauth2.issuer is used. Must start with https:// (env: OPENVPN_AUTH_OAUTH2_SSF_ISSUER)
  --ssf.max-age duration
        Rejects Security Event Tokens issued longer ago than this. Also bounds the replay protection window. (env: OPENVPN_AUTH_OAUTH2_SSF_MAX_AGE) (default 1h0m0s)
  --ssf.poll.interval duration
        Time to wait between polls when the SSF transmitter returns without events. Must be at least 1s. (env: OPENVPN_AUTH_OAUTH2_SSF_POLL_INTERVAL) (default 30s)
  --ssf.poll.max-events int
        Maximum number of Security Event Tokens requested per poll. (env: OPENVPN_AUTH_OAUTH2_SSF_POLL_MAX_EVENTS) (default 100)
  --ssf.poll.scopes value
        Scopes of the client credentials access token for the SSF transmitter, if ssf.poll.token is empty. Comma separated list. (env: OPENVPN_AUTH_OAUTH2_SSF_POLL_SCOPES) (default ssf.read)
  --ssf.poll.token value
        Static bearer token for the SSF poll and stream configuration endpoints. If empty, an access token is requested with the client credentials grant of oauth2.client and ssf.poll.scopes. If argument starts with file:// it reads the secret from a file. (env: OPENVPN_AUTH_OAUTH2_SSF_POLL_TOKEN)
  --ssf.subject.allow-email
        If true, events with an email subject identifier are accepted. Email addresses are not stable identifiers; prefer iss_sub subjects. (env: OPENVPN_AUTH_OAUTH2_SSF_SUBJECT_ALLOW_EMAIL)
  --ssf.user-level-revocation
        If true, events whose subject identifies a user without a session revoke all OpenVPN sessions of that user. If false, such events are logged and ignored. (env: OPENVPN_AUTH_OAUTH2_SSF_USER_LEVEL_REVOCATION) (default true)
  --storage.type string
        Where state that must outlive a request is stored, such as refresh tokens. Possible values: memory, valkey. memory keeps it in the process and loses it on restart. valkey stores it on a Valkey or Redis server, so it survives restarts and can be shared between instances. (env: OPENVPN_AUTH_OAUTH2_STORAGE_TYPE) (default "memory")
  --storage.valkey.key-prefix string
        Prefix of all keys on the Valkey server. Instances that share state need the same prefix. (env: OPENVPN_AUTH_OAUTH2_STORAGE_VALKEY_KEY_PREFIX) (default "openvpn-auth-oauth2:")
  --storage.valkey.url value
        Required, if storage.type=valkey. URL of the Valkey or Redis server, e.g. valkeys://user:password@valkey:6379/0. Add ?master_set=<name> to connect through Sentinel. If argument starts with file:// it reads the URL from a file. (env: OPENVPN_AUTH_OAUTH2_STORAGE_VALKEY_URL)
  --version
        show version
```
<!-- END USAGE -->

</details>


## Failed sign-ins

`openvpn.client-deny` decides when openvpn-auth-oauth2 sends `client-deny` to OpenVPN after a sign-in in the browser fails.

* `always` (default): every failed sign-in denies the client, and the VPN client shows the failure at once.
* `unauthorized-only`: only a user who signs in but is not allowed is denied at once,
  that is, a user rejected by `oauth2.validate.*` or the checks of the provider.
  On any other failure, such as a cancel at the identity provider, an expired code, an unreachable identity provider,
  or a failed `http.check.ipaddr` check, openvpn-auth-oauth2 only shows the error page and sends nothing to OpenVPN.
  A connected client stays connected. A client that is still waiting can retry the sign-in through the same link;
  if it does not succeed, OpenVPN denies the client after `openvpn.auth-pending-timeout`,
  and the VPN client shows a timeout instead of the reason.

A sign-in link decides its VPN client once, and only while that client is waiting for it.
After the client is accepted or denied, after it disconnects, or after OpenVPN restarts,
opening the link again shows an error page and sends nothing to OpenVPN.
Links are also invalid after openvpn-auth-oauth2 reconnects to the management interface, for example after a configuration reload;
users who were signing in at that moment reconnect the VPN.

## Read sensitive data from a file

The following parameter supports sensitive data from the file:

* http.secret
* openvpn.password
* oauth2.client.secret
* oauth2.refresh.secret
* storage.valkey.url
* ssf.poll.token

To read the sensitive data from the file, use the `file://` prefix, e.g. `file://path/to/secret.txt`.

### openvpn-auth-oauth2 config

openvpn-auth-oauth2 starts an HTTP listener that the OpenVPN client must access before establishing the VPN connection.
By default, the HTTP listener operates on `:9000`.

It is highly recommended to place openvpn-auth-oauth2 behind a reverse proxy terminates the TLS connections.
Configuring `OPENVPN_AUTH_OAUTH2_HTTP_BASEURL` remains crucial because openvpn-auth-oauth2 needs to know the redirect URL.

Example:

<table>
<thead><tr><td>env/sysconfig configuration</td></tr></thead>
<tbody><tr><td>

```ini
# openvpn-auth-oauth2 config file
OPENVPN_AUTH_OAUTH2_HTTP_LISTEN=:9000
OPENVPN_AUTH_OAUTH2_HTTP_BASEURL=https://login.example.com
```
</td></tr></tbody>
<thead><tr><td>yaml configuration</td></tr></thead>
<tbody><tr><td>

```yaml
http:
  listen: ":9000"
  baseurl: "https://login.example.com"
```
</td></tr></tbody>
</table>

### Filesystem Permissions

See [Filesystem Permissions](Filesystem%20Permissions) for more information.

## Choose the OpenVPN integration

`openvpn-auth-oauth2` supports two production integration methods:

| Integration | Main benefit | Limitation |
| --- | --- | --- |
| [OpenVPN plugin](OpenVPN%20Plugin) | Leaves OpenVPN's management interface available for other tools | Distributed for Linux AMD64, Linux ARM64, and FreeBSD AMD64; does not support `openvpn.enforce-unique-user` |
| Direct management interface | Provides the full management command set and supports `openvpn.enforce-unique-user` | Occupies OpenVPN's single management client connection |

> [!NOTE]
> The OpenVPN plugin is stable and supported since openvpn-auth-oauth2 version
> 2.0. Choose between the integrations based on their capabilities, not plugin
> maturity.

### OpenVPN plugin

Follow [OpenVPN Plugin](OpenVPN%20Plugin) to install the shared library and
configure its authentication-only TCP or Unix socket.

### Direct management interface

To connect `openvpn-auth-oauth2` directly to OpenVPN, add the following lines:

```ini
# openvpn server.conf
...
# /etc/openvpn/password.txt is a password file where the password must be on first line
management /run/openvpn/server.sock unix /etc/openvpn/password.txt
management-client-auth
# management-hold holds the OpenVPN server until openvpn-auth-oauth2 has been connected.
# In some situation, there is a deadlock where systemd waits for OpenVPN server, not starting
#management-hold

# If auth-user-pass-optional is not set, the OpenVPN server requires username/password from clients
# and terminate the connection with an TLS error, if the client does not provide it.
auth-user-pass-optional

# Enable auth-token-gen to allow non-interactive session refresh
# Mandatory for mobile devices, because auth-token works across disconnects
# The lifetime of the token must be the same as the refresh token in openvpn-auth-oauth2.
# The token can't be extended after it has been generated. The lifetime must be the maximum lifetime of a VPN session.
# 8 hours = 28800 seconds
auth-gen-token 28800 external-auth
```

#### Environment configuration

```ini
# openvpn-auth-oauth2 config file
OPENVPN_AUTH_OAUTH2_OPENVPN_ADDR=unix:///run/openvpn/server.sock
OPENVPN_AUTH_OAUTH2_OPENVPN_PASSWORD=<password>
# For OpenVPN 2.7+ servers
OPENVPN_AUTH_OAUTH2_OPENVPN_OVERRIDE_USERNAME=true
```

#### YAML configuration

```yaml
openvpn:
  addr: "unix:///run/openvpn/server.sock"
  password: "<password>"
  override-username: true # For OpenVPN 2.7+ servers
```

## Setup OIDC Provider

See [Providers](Providers) for more information.

## HTTPS Listener

See [HTTPS Listener](HTTPS%20Listener) for more information.

## Custom Login Templates

See [Layout Customization](Layout%20Customization) for more information

## Non-interactive session refresh

See [Non-interactive session refresh](Non-interactive%20session%20refresh) for more information.

## Client specific configuration

See [Client specific configuration](Client%20specific%20configuration) for more information.

## OpenVPN username handling

See [OpenVPN Username](OpenVPN%20Username) for more information.
