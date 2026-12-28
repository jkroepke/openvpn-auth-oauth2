# Security Considerations

## Encryption of Sensitive Data

openvpn-auth-oauth2 uses **AES-256-GCM authenticated encryption** to protect:
- OAuth2 refresh tokens (when enabled)
- State parameters in authentication flows
- User session information

This approach provides:
- ✅ **Confidentiality**: Sensitive values are encrypted
- ✅ **Integrity and authentication**: Modified values are rejected
- ✅ **Unique nonces**: Every encryption uses a fresh 96-bit nonce
- ✅ **Bounded overhead**: The nonce and authentication tag add 28 bytes

Refresh tokens use a random 96-bit nonce. An encryption key must not protect
more than `2^32` of these messages.

With a [Valkey refresh token storage](Non-interactive%20session%20refresh#valkey-storage),
the encrypted refresh tokens leave the process. See its
[trust model](Non-interactive%20session%20refresh#trust-model).

State parameters must stay short, because OpenVPN limits the length of the
authentication URL. Their nonce is the 32-bit issue time followed by 64 random
bits, so the time needs no extra bytes. Such a nonce can only repeat within the
same second. At ten logins per second, the chance of a repeat within a whole
year stays below the usual `2^-32` bound.

## OIDC Nonce

With `oauth2.nonce` enabled (the default), every login gets its own nonce. It is
not sent to the VPN client. openvpn-auth-oauth2 derives it with HMAC-SHA256 from
the encrypted state of the login, using a key derived from `http.secret`. The
nonce is unique per login and cannot be predicted without the secret. It is
stored with the refresh token, so the ID token returned for a login or a refresh
must carry the nonce of that login.

## Revoked Identity Provider Sessions

A VPN connection stays up until OpenVPN asks for reauthentication, even if the
identity provider ends the user's session or disables the user earlier. To end
VPN connections as soon as the identity provider revokes a session, enable
[Shared Signals session revocation](Shared%20Signals) with a provider that
transmits CAEP `session-revoked` events. Otherwise, keep `reneg-sec` short and
`oauth2.refresh.validate-user` enabled, so revoked users are noticed at the next
renegotiation.

Don't set `reneg-sec` on the server to less than twice
`openvpn.auth-pending-timeout`, which is 6 minutes by default. OpenVPN limits the
time for a sign-in to `hand-window` (60 seconds by default) or half of
`reneg-sec`, whichever is longer. If a user takes more time, the browser shows a
successful sign-in, but OpenVPN has already rejected the client.

## Potential Risks Caused by State Reuse

There is a potential risk that an attacker could forge state parameters and hijack an OpenVPN session through phishing attacks. To do this, the attacker would need to know both the state encryption key, and the OpenVPN session ID. While the encryption key is a static value, the session ID is a randomly generated incrementing number that changes with each new session.

To mitigate this risk, we recommend the following:
* **Hardening OpenVPN itself**, for example, by introducing `tls-auth`. This requires the attacker to obtain an additional TLS key.
* **Enabling `--http.check.ipaddr`**, which verifies that the IP address of the VPN connection matches that of the HTTP connection.
* **Forcing re-authentication at the SSO provider**, if supported, by setting `--oauth2.authorize-params=prompt=login`. This ensures users must log in again before proceeding.

## Social Engineering Attacks via OIDC Login Links

An attacker could initiate a VPN connection on their own device and then send the generated OIDC login link to an unsuspecting employee via phishing (e.g., email, instant messaging, or SMS). If the employee clicks the link and completes the authentication, the attacker’s VPN session would be authenticated using the employee’s credentials, granting unauthorized access to the network.

### Attack Scenario

1. The attacker initiates an OpenVPN connection from their device
2. openvpn-auth-oauth2 generates an authentication URL for this connection attempt
3. The attacker sends this URL to a target employee (via phishing email, SMS, etc.)
4. The employee clicks the link and authenticates with their credentials
5. The attackers VPN session is now authenticated as the employee, gaining access to the network.

### Mitigations

To protect against this type of social engineering attack, consider implementing the following measures:

* **Enable IP address validation with `--http.check.ipaddr`**: This ensures that the IP address initiating the VPN connection matches the IP address completing the OIDC authentication flow. This is the most effective technical control, as it prevents the attack even if the employee clicks the link, since the authentication will be rejected due to the IP mismatch.
  If openvpn-auth-oauth2 runs behind a reverse proxy, enable `--http.enable-proxy-headers` only with `--http.trusted-proxies` set to the proxy CIDR ranges.
  > [!NOTE]
  > While `--http.check.ipaddr` provides strong technical protection against this attack vector, it may not be suitable for all environments (e.g., users behind NAT, mobile users with changing IPs, or organizations using forward proxies). In such cases, compensating controls like user education and enhanced monitoring become even more critical.


* **Implement additional authentication context verification**: Consider using OIDC features that provide additional context:
  * Use `--oauth2.authorize-params` to request additional claims that can be validated
  * Require multifactor authentication (MFA) at the OIDC provider level

* **Session binding improvements**:
  * Use short authentication timeouts (`--openvpn.auth-pending-timeout`) to reduce the window of opportunity for attacker’s
  * Consider implementing additional session binding mechanisms beyond IP addresses, if your environment supports it.
