# Non-interactive session refresh

By default, `openvpn-auth-oauth2` doesn't store user tokens.
This means users must log in interactively each time they authenticate, including during TLS soft-resets
(triggered by `reneg-sec`).

However, you can change this behavior by enabling the `oauth2.refresh.enabled=true` setting.
This allows `openvpn-auth-oauth2` to store either the connection ID or SessionID (`oauth2.refresh.use-session-id=true`),
accepting connections without additional login checks. SessionIDs are available in OpenVPN, if
`auth-gen-token [lifetime] external-auth` is configured on server-side.

When `oauth2.refresh.validate-user=true` is set, `openvpn-auth-oauth2`
requests a [refresh token](https://auth0.com/blog/refresh-tokens-what-are-they-and-when-to-use-them/)
during the initial connection and stores it.

The refresh tokens are stored in an in-memory key-value store and
[encrypted](Security%20considerations#encryption-of-sensitive-data).
Each token is tied to either the OpenVPN client ID or OpenVPN session ID
(only the session ID with the [Valkey storage](#valkey-storage)).
OpenVPN reuses client IDs, so a token tied to a client ID is only used while that client stays connected, for example on `reneg-sec`.
A client that connects again has to log in interactively.

If a client disappears without a disconnect, OpenVPN keeps its session until `keepalive` ends it.
A new client from the same IP address and port, with the same certificate common name and username, continues that session.
With `auth-gen-token [lifetime] external-auth`, openvpn-auth-oauth2 notices this, because the new client has no valid auth-token,
and denies it. For the same reason, a client that ignores the auth-token, for example with `pull-filter`,
is denied on `reneg-sec`. A client without a username needs `openvpn.auth-token-user=true` (default) or
`openvpn.override-username=true` to use its auth-token.
Without `auth-gen-token`, OpenVPN doesn't report the difference. Use `auth-gen-token` and one certificate for each user.

To keep them across restarts or share them between OpenVPN servers, see
[Refresh token storage](#refresh-token-storage).

If a non-interactive login attempt with the refresh token fails against the OIDC provider,
the system reverts to an interactive login process.

`oauth2.refresh.expires` sets how long the stored token stays usable. It must be at least `5m`; openvpn-auth-oauth2
refuses to start with a shorter value.

References:

- https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token
- https://curity.io/resources/learn/oauth-refresh/
- https://developer.okta.com/docs/guides/refresh-tokens/main/

# Security Considerations

If `oauth2.refresh.validate-user` is set to `false`, a refresh token is not requested and validated against the OIDC
provider.
openvpn-auth-oauth2 assumes the user is still valid and allows the user to connect without further validation.

Example: If the user opens a VPN connection and the user is deleted from the OIDC provider, the connection remains valid
until the connection lifetime is reached. Restarting the OpenVPN server will invalidate the connection unless
[non-interactive session refresh across disconnects](#non-interactive-session-refresh-across-disconnects) is configured.

If the OIDC provider transmits [Shared Signals](Shared%20Signals) `session-revoked` events, enable `ssf.enabled` to end
revoked sessions immediately, independent of `oauth2.refresh.validate-user`.

# Non-interactive session refresh across disconnects

To facilitate non-interactive session refresh across disconnects,
you must enable `auth-gen-token [lifetime] external-auth` on the OpenVPN server.

- `[lifetime]` represents the duration of the token in seconds.
  Once generated, the token's lifetime cannot be extended.
  It must consider as maximum lifetime of an VPN session.
  For instance, setting the lifetime to 8 hours means
  the client will disconnect after 8 hours from the initial authentication and will need to re-authenticate.

- Setting the lifetime to 0 disables the lifetime check,
  which can be beneficial for mobile devices with unstable connections or during device sleep cycles.

The `external-auth` flag is also required for [Shared Signals session revocation](Shared%20Signals): without it,
OpenVPN accepts a revoked client that reconnects with a valid auth-token without asking `openvpn-auth-oauth2`.

If `auth-gen-token-secret [keyfile]` is configured, OpenVPN access server restarts can verify auth-tokens.
To generate a new secret, utilize `openvpn --genkey auth-token [keyfile]`.

> [!NOTE]
> OpenVPN 3-based clients, such as OpenVPN Connect, do not reuse auth-tokens after an OpenVPN server restart.
> As a result, `auth-gen-token-secret` cannot provide non-interactive reconnections for these clients.
> See [issue #1124](https://github.com/jkroepke/openvpn-auth-oauth2/issues/1124) for details.

> [!WARNING]
> Keep the key file secret. Anyone with access to it can generate authentication
> tokens that the OpenVPN server accepts as valid.

References:

- https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/#server-options

# Refresh token storage

`storage.type` selects where the encrypted refresh tokens are stored. The `storage` settings are at the root of the
configuration, because other features may use the same storage later. Refresh tokens use the keys below
`<storage.valkey.key-prefix>refresh:`.

| Type               | Survives a restart | Shared between instances | Extra service       |
|--------------------|--------------------|--------------------------|---------------------|
| `memory` (default) | no                 | no                       | none                |
| `valkey`           | yes                | yes                      | Valkey or Redis 6.2+ |

Use `memory` unless you need one of the properties of `valkey`. With `memory`,
the tokens never leave the process. A restart of openvpn-auth-oauth2 loses them,
so every client logs in interactively once afterwards.

## Valkey storage

With `valkey`, the refresh tokens are stored on a [Valkey](https://valkey.io/) or
Redis server. A client can then resume its session non-interactively after a
restart of openvpn-auth-oauth2 and its OpenVPN server, or on another OpenVPN
server that shares the storage, for example during a rolling update.

Requirements:

- `oauth2.refresh.use-session-id=true` and `auth-gen-token [lifetime] external-auth` on the OpenVPN server.
  OpenVPN client IDs start again at 0 after a restart, only session IDs identify a session across restarts and servers.
- The same `auth-gen-token-secret` on all OpenVPN servers, so each of them accepts the auth-tokens of the others.
- The same `oauth2.refresh.secret` and `storage.valkey.key-prefix` on all instances that share the
  tokens. Instances with a different secret or prefix don't see each other's entries.
- Valkey or Redis 6.2 or later.

Each openvpn-auth-oauth2 instance still talks to exactly one OpenVPN server through its management interface.
The browser of a user who logs in interactively must reach the instance of the OpenVPN server the client is
connected to, for example through one `http.baseurl` per server. The shared storage does not change that.

<table>
<thead><tr><td>env/sysconfig configuration</td></tr></thead>
<tbody><tr><td>

```ini
OPENVPN_AUTH_OAUTH2_STORAGE_TYPE=valkey
OPENVPN_AUTH_OAUTH2_STORAGE_VALKEY_URL=file:///etc/openvpn-auth-oauth2/valkey-url
OPENVPN_AUTH_OAUTH2_STORAGE_VALKEY_KEY_PREFIX=openvpn-auth-oauth2:
```
</td></tr></tbody>
<thead><tr><td>yaml configuration</td></tr></thead>
<tbody><tr><td>

```yaml
oauth2:
  refresh:
    enabled: true
    secret: "..."
    use-session-id: true
    validate-user: true
storage:
  type: valkey
  valkey:
    url: "valkeys://openvpn-auth-oauth2:password@valkey.example.com:6379/0"
    key-prefix: "openvpn-auth-oauth2:"
```
</td></tr></tbody>
</table>

`storage.valkey.url` has the form `valkey[s]://[[user]:password@]host[:port][/db]`.
`valkeys://` connects with TLS and verifies the server certificate against the system trust store.
Don't add `?skip_verify`, it turns the verification off.
To connect through Sentinel, use the Sentinel addresses and add `?master_set=<name>`, with `&addr=<host:port>` for
each further Sentinel. The credentials and TLS of the URL apply to the Sentinels and to the master. With TLS, each
certificate must match the address that is dialed: the Sentinel address from the URL, or the master address that
Sentinel returns. `redis://`, `rediss://` and `unix://` URLs work as well.
The URL may contain a password. Like other secrets, it can be read from a file with the `file://` prefix.

openvpn-auth-oauth2 connects to the server at startup and stops if the server is unreachable.
A configuration reload with an invalid URL or an unreachable server is rejected and the running configuration stays active.
Later, if a request to the server fails or takes longer than 2 seconds, the client falls back to an interactive login.
openvpn-auth-oauth2 never keeps a local copy of a stored token.

### Trust model

Treat the Valkey server as storage that can be read by others, not as a trusted component:

- **Reading the server** reveals no refresh token or session ID. The values are encrypted with AES-256-GCM under a key
  derived from `oauth2.refresh.secret`, which never leaves openvpn-auth-oauth2. The keys are an HMAC of the OpenVPN
  session ID under the same secret.
- **Moving a value** to the key of another session doesn't work. The key is part of the authenticated data of the
  encryption, so a value only decrypts under the key it was written for.
- **Changing the TTL** of a value doesn't extend its life. The expiry is stored inside the encrypted value and checked on
  every read.
- **Deleting values** forces an interactive login. It never grants access.
- **Restoring an older value**, for example from a snapshot after the session was revoked, can't be detected by
  openvpn-auth-oauth2. With `oauth2.refresh.validate-user=true` (the default), the restored refresh token is checked
  against the OIDC provider, which rejects it if the session was revoked. With `oauth2.refresh.validate-user=false`,
  write access to the server is enough to resume any session whose value hasn't expired yet.

Recommendations:

- Keep `oauth2.refresh.validate-user=true`.
- Use a dedicated Valkey database or server, connect with `valkeys://`, and give openvpn-auth-oauth2 an
  [ACL user](https://valkey.io/topics/acl/) that may only use its key prefix, for example
  `user openvpn-auth-oauth2 on >password ~openvpn-auth-oauth2:* +get +set +getdel +del +hello +ping`.
  Add `+select` if the URL names a database other than 0.
- With Sentinel, add `+role` to this ACL user on the master and on each replica, because a replica can become the master.
  Create a user with the same name and password on each Sentinel, for example
  `user openvpn-auth-oauth2 on >password &* +hello +ping +sentinel|sentinels +sentinel|get-master-addr-by-name +subscribe +unsubscribe`.
  Without `&*` and `+subscribe`, openvpn-auth-oauth2 starts without an error, but does not notice a failover.
- Restrict network access to the server to the openvpn-auth-oauth2 instances.

### Shared Signals

With [Shared Signals](Shared%20Signals), a `session-revoked` event deletes the stored refresh token of the session.
To find the session, openvpn-auth-oauth2 uses its in-memory session registry, which isn't shared between instances.
An event for a session that is currently disconnected and was last connected to another instance doesn't find the
stored token. With `oauth2.refresh.validate-user=true`, the OIDC provider rejects the refresh token of the revoked
session at the next reconnect, so the client has to log in interactively.

# Relationship between reneg-sec and auth-gen-token

Understanding the interaction between `reneg-sec` and `auth-gen-token` is crucial for optimal session management.

## How They Work Together

- **`reneg-sec`**: Controls the TLS renegotiation (soft reset) interval. Can be set on both client and server; the lower value determines when renegotiation occurs. Default is 3600 seconds (1 hour).
- **`auth-gen-token [lifetime] [renewal-time] external-auth`**: Generates authentication tokens that can be renewed during TLS renegotiations.
  - `lifetime`: Maximum duration the token remains valid (in seconds). Once expired, the user must re-authenticate.
  - `renewal-time`: (Optional) The token expires if it remains idle (not renewed) for more than `2 * renewal-time` seconds. Defaults to the value of `reneg-sec` if not specified.

## Token Expiration Rules

An auth token expires under either condition:
1. The `lifetime` has been reached (absolute expiration)
2. The token has not been renewed for more than `2 * renewal-time` seconds (idle timeout)

## Best Practices

For optimal configuration:

1. **Set `reneg-sec` to a reasonably low value** (e.g., 3600 seconds = 1 hour)
   - This ensures regular token renewal attempts
   - Prevents tokens from becoming idle for too long

2. **Set `lifetime` to a reasonably high value** (e.g., 86400 seconds = 24 hours)
   - Allows long-lived sessions without re-authentication
   - Users only need to log in once per day (or per lifetime period)

3. **Optional: Explicitly set `renewal-time`** if you need different renewal behavior
   - If not specified, it defaults to `reneg-sec`.
   - Setting it to a higher value than `reneg-sec` can extend the idle timeout.

## Example Configuration

```
# OpenVPN server configuration
reneg-sec 3600                                    # Renegotiate every hour
auth-gen-token 86400 external-auth                # 24-hour lifetime (renewal-time omitted, defaults to reneg-sec)
auth-gen-token-secret /path/to/token.key          # Persist tokens across server restarts
```

Alternatively, explicitly specify renewal-time:
```
# OpenVPN server configuration
reneg-sec 3600                                    # Renegotiate every hour
auth-gen-token 86400 3600 external-auth           # 24-hour lifetime, 1-hour renewal-time
auth-gen-token-secret /path/to/token.key          # Persist tokens across server restarts
```

With this configuration:
- TLS renegotiation occurs every hour (server's `reneg-sec 3600` setting)
- The auth token is renewed during each renegotiation (non-interactive if refresh is enabled)
- The token remains valid for up to 24 hours from initial authentication (`lifetime 86400`)
- The token expires if not renewed for more than 2 hours (`2 * renewal-time` = `2 * 3600` = 7200 seconds)
  - This provides a grace period allowing one missed renegotiation attempt before token expiration
  - In practice: if the client is disconnected/unreachable for more than 2 hours, the token expires

## Important Notes

- If `oauth2.refresh.enabled=true` is configured in `openvpn-auth-oauth2`, token renewals during `reneg-sec` renegotiations will be non-interactive (no browser popup).
- Without refresh enabled, users must log in interactively at each `reneg-sec` interval.
- Setting `reneg-sec 0` on the client-side disables TLS renegotiation, which may be useful for mobile devices but requires careful consideration of security implications.

# Troubleshooting

## OIDC Provider Issues with Refresh Tokens

Per the [OIDC spec](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse), an ID token from a refresh SHOULD NOT contain a nonce, but some providers repeat the nonce of the initial login. openvpn-auth-oauth2 accepts both: a refreshed ID token without a nonce is accepted, and a nonce that is present must match the one of the initial login. Each refresh token is sent only once, so providers that rotate refresh tokens work without extra configuration.

The `oauth2.refresh-nonce` option is deprecated and has no effect. If it is set, whatever its value, openvpn-auth-oauth2 logs a warning at startup. Remove it from your configuration.

## openvpn-auth-oauth2 config

<table>
<thead><tr><td>env/sysconfig configuration</td></tr></thead>
<tbody><tr><td>

```ini
OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_ENABLED=true
OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_EXPIRES=8h
# a static secret to encrypt token. Must be 16, 24 or 32
OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_SECRET=
OPENVPN_AUTH_OAUTH2_OAUTH2_REFRESH_USE_SESSION_ID=true
OPENVPN_AUTH_OAUTH2_OPENVPN_AUTH_TOKEN_USER=true
```
</td></tr></tbody>
<thead><tr><td>yaml configuration</td></tr></thead>
<tbody><tr><td>

```yaml
oauth2:
  refresh:
    enabled: true
    expires: 8h
    secret: "..." # 16 or 24 characters
    use-session-id: true
openvpn:
  auth-token-user: true
```
</td></tr></tbody>
</table>
