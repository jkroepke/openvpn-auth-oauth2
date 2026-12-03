# FAQ

## Q: Why does the browser show `Access denied`?

A: `Access denied` is the generic page for an unsuccessful authentication flow.
It does not identify the cause and does not necessarily mean that the identity
provider rejected the user or that an authorization policy denied access.

The underlying failure can occur at different stages, including session and
cookie handling, the OIDC callback, authorization-code exchange, token
validation, user validation, or communication with the identity provider.
Some upstream handlers also report several failure types through the same
error path, so openvpn-auth-oauth2 cannot always classify them reliably.

The browser response remains generic so authentication and infrastructure
details are not exposed publicly.

> [!IMPORTANT]
> Ask the user for the unique **Error ID** displayed at the bottom of the page.
> Search the openvpn-auth-oauth2 logs for the matching `error_id` value to find
> the actual failure.

For example, text-formatted logs contain a field similar to:

```text
error_id=<error-id-from-the-browser>
```

The Error ID is a unique correlation value for that individual failure, not a
reusable error code or a description of the problem. Use the matching log entry
to determine the cause and the appropriate troubleshooting steps.

If openvpn-auth-oauth2 can't reach the identity provider during the
authorization-code exchange or the userinfo request, for example because of a
DNS failure or a timeout, the browser shows `Sign-in failed` instead, with the
message that the identity provider could not be reached. OpenVPN receives
`identity provider unreachable` as the deny reason, and the log entry has
level `ERROR`. See
[issue #1121](https://github.com/jkroepke/openvpn-auth-oauth2/issues/1121).

## Q: openvpn-auth-oauth2 authenticates the user on every connection

A: No, it isn’t possible to implement a Remember Me or a caching credential function directly within openvpn-auth-oauth2 or OpenVPN.
This limitation arises from the inability of openvpn-auth-oauth2 to store client cookies.
While some OIDC providers like Keycloak offer a [Remember Me](https://www.keycloak.org/docs/latest/server_admin/index.html#enabling-remember-me) feature,
enabling automatic login would need implementation within the OIDC provider's settings rather than within openvpn-auth-oauth2 itself.

## Q: openvpn-auth-oauth2 re-authenticates the user on existing connections

A: Read the following documentation to understand the re-authentication behavior:

- [Non interactive session refresh](Non-interactive%20session%20refresh)

For the Google Provider,
expand the page [Providers](Providers) and look for Google consent screen always asking for permission grant.



## Q: `Provider did not return a id_token. Validation of user data is not possible.` is logged, but my provider is returning an id_token.

A: This could happen, if `oauth2.endpoint.auth` and `oauth2.endpoint.token` are defined. In this case,
the underlying works in OAUTH2 mode, and the id_token is not recognized.
If user validation is needed, remove `oauth2.endpoint.auth` and `oauth2.endpoint.token` from the configuration.

## Q: Why openvpn-auth-oauth2 logout the user from OIDC server after the VPN session was terminated?

A: The openvpn-auth-oauth2 plugin doesn’t log out the user from the OIDC server
after the VPN session ends because the OpenID Connect (OIDC) protocol’s end session endpoint,
while available, isn’t suitable in this context.
The end session endpoint generates a URL
intended for the end user to manually initiate the logout process via their browser.
Since OpenVPN operates without direct interaction with the user's browser upon logout,
there's no mechanism to automatically open the URL for the user.

Instead of attempting a user logout, the recommended approach to configure short session lifetimes.
This ensures that OIDC sessions aren’t reused after a VPN session terminates, minimizing the risk of session misuse.

It's also worth noting that for an attacker to reuse a session with openvpn-auth-oauth2,
they’d need a valid OpenVPN session cookie from an active and authenticated connection.
This requirement provides an additional layer of security,
as getting a cookie is highly unlikely without a prior compromise.

## Q: If the refresh token expires, OpenVPN keeps opening browser sessions endlessly. How can I prevent that?

A: This behavior can occur if the OpenVPN client is configured to retry authentication using the auth-retry option.
By default, OpenVPN does not retry after an AUTH_FAILURE, but if auth-retry is set (e.g., to interact or nointeract), it may trigger repeated browser sessions.

In addition, some server-side settings can cause re-authentication loops.

A common issue is the inactive directive on the OpenVPN server.
If it’s set lower than the authentication timeout, OpenVPN may interrupt the session too early, restarting the auth process.

To avoid this, ensure the inactive timeout is higher than the auth timeout.
You can find the auth timeout value in the OpenVPN server logs by searching for:

```
AUTH_PENDING,timeout
```

If the log shows timeout=60, then set inactive to at least 65 — always add 5 seconds to the timeout value as a safety margin.
