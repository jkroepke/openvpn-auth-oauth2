# Agent instructions

Humans and agents follow the same rules. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) before making any change and follow it, in
particular:

- [Required Checks](CONTRIBUTING.md#required-checks)
- [Submit a Pull Request](CONTRIBUTING.md#submit-a-pull-request)
- [AI Guidance](CONTRIBUTING.md#ai-guidance)

See [`DEVELOPER.md`](DEVELOPER.md) for the architecture and `docs/` for
user-facing configuration and behavior.

## Agent-specific notes

- Do not add yourself as a co-author or add any assisted-by, co-developed-by or
  similar trailer to commits.
- Leave the commit message and replies to review comments to the human author,
  and remind them to disclose AI use in the pull request description.

## Pull request labels

Before merging, apply at least one label from [`.github/release.yml`](.github/release.yml):

- `💥 breaking-change`: breaking changes
- `✨ enhancement`: user-visible functionality
- `🐞 bug`: fixes
- `🛠️ dependencies`: dependency updates
- `📖 docs`: documentation
- `chore`: internal performance work, tests, CI, or maintenance

Add `💥 breaking-change` alongside any other applicable label. Labeling is an
AI-agent-only operation; do not tell external contributors to apply labels.

## Program overview

This Go application bridges OpenVPN's webauth protocol with OIDC providers. It
communicates with the OpenVPN management interface and serves the browser-based
authentication flow over HTTP.

## HTTP assets

`http.assets-path` overlays the embedded assets in `internal/ui/assets`: a file
in the configured directory replaces the embedded file with the same path, and
missing files fall back to the embedded ones (`internal/httphandler/overlayfs.go`).
Custom templates rely on this to change single files. The fallback was lost once
in a refactoring (#378); keep it and its test in `TestCustomAssets`.

## Client-visible error classification

Preserve broad failure classes without exposing implementation details:

- `client rejected`: authentication or authorization failures
- `internal error`: infrastructure or internal processing failures

Log the technical error. Browser error pages must show an opaque, log-correlated
error ID. Deny clients only with a `deny.Reason` from `internal/deny`; it derives
the `client-deny` text, HTTP status and log level, so never pass an error
message to OpenVPN. `openvpn.Client.AcceptClient` only reports errors; its
caller denies the client with `deny.ReasonOf(err, deny.AcceptFailed)`.
In `internal/oauth2`, deny through `denyClient` or `denyOpenVPNClient`, never
`c.openvpn.DenyClient` directly: they honor `openvpn.client-deny`. Only a user
rejected by `validateInteractiveUser` (provider checks, `oauth2.validate.*`)
goes through `denyUnauthorizedClient`, which denies with every setting. A
sign-in link stays valid for `openvpn.auth-pending-timeout` after the client
was accepted, so a failed second sign-in through it would otherwise disconnect
a connected client
([issue #1328](https://github.com/jkroepke/openvpn-auth-oauth2/issues/1328)).
Never classify errors by matching message strings; if upstream provides
no structured distinction, keep the generic classification. See
[issue #1121](https://github.com/jkroepke/openvpn-auth-oauth2/issues/1121).

`rp.CodeExchangeHandler` passes a failed token exchange or userinfo request
to the `UnauthorizedHandler` only as text. To tell an unreachable provider
apart from a rejected login, the relying party's HTTP client records transport
errors in the callback request's context (`internal/oauth2/provider_errors.go`),
and the handler denies with `deny.ProviderUnavailable` if one was recorded.

## Plugin cgo pointer checks

Compile all tests with `GOEXPERIMENT=cgocheck2`; the `Makefile` and CI test job
already set it.
Do not try to enable it at runtime with `GODEBUG`, `//go:debug`, or `t.Setenv`.

## Encrypted-state format migrations

Client-held OAuth state and profile-selector ciphertext can cross an
executable upgrade, and they remain active for at most five minutes. With
`storage.type=memory` (the default), refresh-token ciphertext is
process-local, is lost on restart, and survives only in-process configuration
reloads. With `valkey`, it survives restarts and upgrades until
`oauth2.refresh.expires`, and instances of different versions may share it
during a rolling update. The refresh-token format version is part of the GCM
additional data (`additionalDataLabel` in `internal/tokenstorage/codec.go`):
bump it on every format change. A value of another version then fails to
decrypt, and the client logs in interactively once. Do not add refresh-token
migration or background re-encryption solely for a format change.

`state.Decrypt` returns the OIDC nonce of the login in `state.State.Nonce`; the
callback and the stored refresh token use it. The nonce is not stored in the
state: it is an HMAC of the ciphertext nonce under a key derived from
`http.secret`, so it is unique per login and unpredictable without the secret.
Never replace it with a value that the client or OpenVPN controls, such as the
CID or session ID. Keep it when changing the state or refresh-token format.

The state format version is not transmitted either. It is part of the GCM
additional data (`stateAdditionalData`), so a state of another version fails
authentication. Bump `binaryStateVersion` on every payload change. The same
cipher encrypts profile-selector tokens with different additional data; give
each new use of the timed cipher its own value.

The state size is bounded by OpenVPN, not by the 1023-byte management line:
`"WEB_AUTH::<url>"` is one management parameter, and OpenVPN rejects any
parameter over 256 characters (`OPTION_PARM_SIZE` in `options.h`, "Parameter at
TCP:0 is too long"). Every byte added to the state costs about 1.33 URL
characters of that budget. See
[issue #1304](https://github.com/jkroepke/openvpn-auth-oauth2/issues/1304).

Switch formats directly if affected users may retry authentication. Otherwise,
temporarily read legacy ciphertext while writing the new version. Legacy reads
are needed only until five minutes after the last old instance stops issuing
ciphertext. For rolling deployments, stage the switch because old instances
cannot read the new format.

## Refresh token storage

`internal/tokenstorage` has two backends behind `tokenstorage.Storage`:
`InMemory` (default) and `Valkey` (Valkey or Redis 6.2+, `valkey-go`, pure Go
because the daemon is built with `CGO_ENABLED=0`). Both encrypt through the
shared `codec`: the storage key is GCM additional data, so a value only
decrypts under its own key, and the expiry is inside the ciphertext, so a
changed server TTL can't extend it. The Valkey backend also hashes its keys
(`codec.hashKey`), so the server never sees session IDs. A storage error must
fail closed to an interactive login; never fall back to a local copy, it would
resurrect tokens that a revocation deleted. The Valkey backend requires
`oauth2.refresh.use-session-id`, because client IDs repeat across restarts and
servers. The `storage.*` settings are at the configuration root on purpose, so
other features (SSF, for example) can share the server; give each feature its
own key namespace below `storage.valkey.key-prefix` (refresh tokens use
`refresh:`). Unit tests use `miniredis` (test-only dependency).

A client ID only identifies a client until it disconnects, and the `DISCONNECT`
is lost while the daemon is not connected, for example during a reload. A
`CONNECT` must therefore never use state stored under a client ID.

## Session registry

`internal/sessionregistry` maps accepted OpenVPN clients to the OIDC identity
(iss, sub, sid, email) they logged in with, so SSF events can be resolved to
clients. Every path that accepts a client after OIDC authentication must call
`oauth2.Client.RegisterClient` once `AcceptClient` succeeds: the OAuth2
callback, profile submit and silent re-authentication do today. Bypassed
clients are not registered. With `oauth2.refresh.validate-user=false` there is
no token on refresh, so the identity travels in the stored refresh state; keep
it there when changing that format. The registry is created in `runLoop` and
survives configuration reloads, like the refresh-token data.

## SSF event verification

`internal/ssf` verifies Security Event Tokens and must not import OpenVPN
packages. `Verifier.Verify` does not record the `jti`; call
`Verifier.Processed` only after the revocation was enforced, otherwise a SET
whose enforcement failed is rejected as a replay when the transmitter
redelivers it. `ssf.Receiver` follows that rule: it acknowledges a
SET only after the handler succeeded, reports failed verification in
`setErrs`, and leaves a SET unacknowledged when the handler fails so the
transmitter redelivers it. The receiver is wired in `daemon.setupSSFReceiver`;
discovery errors stop the startup on purpose. Verification errors are `*ssf.Error` values carrying the RFC 8935
code for `setErrs`. Signature checks go through zitadel/oidc
(`oidc.CheckSignature` with `rp.NewRemoteKeySet` and `rp.CacheTTL`, created in
`daemon.newSSFKeySet`, so retired keys stop verifying); the `typ`, `iss`, `aud`,
`iat`, `jti`, `sub`/`exp` and subject checks are ours. Do not use
`oidc.Audience` to decode `aud`: it panics on a non-string array element.

Without `ssf.poll.token`, the receiver authenticates to the transmitter with an
access token from the client credentials grant of `oauth2.client`
(`oauth2.Client.ClientCredentialsToken`, wrapped in an `ssf.CachedTokenSource`
in `daemon.ssfTokenSource`). Keycloak and Okta issue only short-lived tokens
for their SSF endpoints, so a static token is the exception, not the default.
`ssf.TokenSource` takes the context of each request, so a token request never
outlives a shutdown, and a 401 or 403 from the transmitter invalidates the
cached token.

Keycloak sends the opaque session ID `ALL` when an administrator signs a user
out of all sessions; the subject parser turns it into a user-level subject.
`TestITSSFKeycloak` (`internal/ssf_keycloak_it_test.go`) runs the receiver
against Keycloak nightly (`make test-it-ssf`). CI runs it in its own
non-blocking step, because nightly builds can change the experimental SSF
feature at any time. Container registries may be unreachable in a
sandbox; run Keycloak from the nightly tarball with
`kc.sh start-dev --features=ssf --https-certificate-file=... --https-certificate-key-file=...`
and admin `admin`/`admin`, then set `OPENVPN_IT_TEST=1`, `KEYCLOAK_IT_URL` and
`KEYCLOAK_IT_CA_FILE`. With `offline_access`, Keycloak creates only an offline
session for the login, so the ID token `sid` names that offline session.

## OpenVPN management command size

For `client-pending-auth` URL validation:

- OpenVPN accepts at most 1023 command-body bytes before the terminating LF.
  This is a byte limit. OpenVPN discards this project's CR, so CR does not reduce
  the allowance.
- For `client-pending-auth <CID> <KID> "WEB_AUTH::<URL>" <TIMEOUT>`, the body is
  `35 + digits(CID) + digits(KID) + bytes(URL) + digits(TIMEOUT)` bytes.
- Therefore, the maximum URL size is
  `988 - digits(CID) - digits(KID) - digits(TIMEOUT)` bytes. Assuming a CID of
  at most five digits, a one-digit KID, and timeout `300`, the URL may contain at
  most 979 bytes. Quoting or escaping consumes more.
- Do not confuse a conservative project policy with OpenVPN's actual limit.
- OpenVPN's later TLS `EXTRA` limit is 1013 parsed bytes; the 1023-byte management
  command limit is tighter for this template.

The source evidence is pinned to OpenVPN commit
[`a6537f7549f70f16bb2efd5c0683e0e94a236f0c`](https://github.com/OpenVPN/openvpn/commit/a6537f7549f70f16bb2efd5c0683e0e94a236f0c).

## Package repositories

`.github/workflows/package-repos.yaml` publishes an APT and an RPM repository of
every stable release with
[jkroepke/release-pkg-index](https://github.com/jkroepke/release-pkg-index). It
writes only the indices to `packages/` on the `gh-pages` branch; the packages
stay in the releases. Never move `packages/apt/` or `packages/rpm/`: users'
`.sources` and `.repo` files point at them. `packaging/apt/openvpn-auth-oauth2.sources`
is a copy of the published `.sources` file for older install instructions that
download it from `main`. The repositories start at v1.6.0 (older amd64 `.deb`
files contain the arm64 binary) and leave out the amd64v2 packages of v1.28.x;
the action leaves out the unsigned RPMs before v1.16.0.
