# OpenVPN Management Interface Pass-through in openvpn-auth-oauth2

The OpenVPN management interface pass-through feature in openvpn-auth-oauth2 is designed to allow existing OpenVPN frontends to continue functioning while openvpn-auth-oauth2 is running. This feature is particularly useful because the OpenVPN daemon can support at most a single management client at any one time, and this feature has the same limitation.

## How it Works

openvpn-auth-oauth2 acts as a middleman, forwarding commands and responses between the frontend and the OpenVPN management interface. This allows the frontend to control and monitor the OpenVPN server as if it were directly connected to the management interface.

## Configuration

You can configure the pass-through feature  using the following options:

<table>
<thead><tr><td>CLI configuration</td></tr></thead>
<tbody><tr><td>

```bash
openvpn-auth-oauth2 \
  --openvpn.pass-through.enabled=true \
  --openvpn.pass-through.address=unix:///run/openvpn/pass-through.sock  \
  # --openvpn.pass-through.password=secret # optional
  # --openvpn.pass-through.socket-group=openvpn-auth-oauth2 # optional
  # --openvpn.pass-through.socket-mode=0660 # optional
```
</td></tr></tbody>
<thead><tr><td>env/sysconfig configuration</td></tr></thead>
<tbody><tr><td>

```ini
OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_ENABLED=true
OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_ADDRESS=unix:///run/openvpn/pass-through.sock
# OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_PASSWORD=secret # optional
# OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_SOCKET_GROUP=openvpn-auth-oauth2 # optional
# OPENVPN_AUTH_OAUTH2_OPENVPN_PASS_THROUGH_SOCKET_MODE=0660 # optional
```
</td></tr></tbody>
<thead><tr><td>yaml configuration</td></tr></thead>
<tbody><tr><td>

```yaml
openvpn:
  pass-through:
    enabled: true
    address: "unix:///run/openvpn/pass-through.sock"
    #password: "secret" # optional
    #socket-group: "openvpn-auth-oauth2" # optional
    #socket-mode: "0660" # optional
```
</td></tr></tbody>
</table>

## Command Forwarding

openvpn-auth-oauth2 forwards OpenVPN management commands through the pass-through socket. If `openvpn.pass-through.password` is configured, the client must authenticate with that password before commands are accepted. If it is not configured, commands are accepted immediately after connecting. Treat this socket as an administrator interface: a client with access can run powerful OpenVPN management commands such as disconnecting clients, changing daemon state, and entering dynamic credentials.

The local session commands `hold`, `exit`, and `quit` are handled by openvpn-auth-oauth2 itself and are not forwarded to OpenVPN.

Authentication decision commands are reserved for openvpn-auth-oauth2 because they are part of its own webauth flow:

- `client-auth`
- `client-auth-nt`
- `client-deny`
- `client-pending-auth`

The debug command `test` is also rejected. Its output has no terminating `END` line, so it would block the management connection.

`env-filter` is rejected as well. It changes the environment that OpenVPN reports on openvpn-auth-oauth2's own management connection: with a level above 0, OpenVPN reports values that the VPN client sends instead of the certificate's `common_name`.

`certificate`, `rsa-sig` and `pk-sig` are rejected too. They make OpenVPN read the following lines as their input without answering, so the next command of openvpn-auth-oauth2 would be lost.

A line is only forwarded if OpenVPN reads it exactly as sent:

- it has at most 768 bytes. OpenVPN reads management input into a 1024-byte buffer, 256 bytes at a time, and splits longer lines;
- it has no control characters, TAB included. OpenVPN removes them;
- the command name is plain: lower-case letters, digits and `-`, without quotes or backslashes. Arguments can still be quoted, for example `kill "John Doe"`;
- OpenVPN can parse it: no comment line starting with `#` or `;`, no unclosed quote, no parameter longer than 256 bytes.

`state`, `log` and `echo` with two parameters, for example `log on all`, return both of OpenVPN's responses.

If a client sends a reserved command, openvpn-auth-oauth2 will respond with "ERROR: command not allowed" and log a warning message. Use a Unix socket with restrictive filesystem permissions, or otherwise restrict the listener to trusted administrator clients only. This is especially important when no pass-through password is configured.
