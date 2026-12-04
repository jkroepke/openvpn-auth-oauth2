// Package state serializes, protects, and restores the OAuth2 state parameter
// used during OpenVPN web authentication.
//
// The state value is sent to the VPN client as part of the authentication URL
// and returns later through the browser callback. The client can see and modify
// that value, so it must be treated as attacker-controlled input. Decrypt
// accepts a state value only after the cryptographic layer has authenticated it,
// which protects the OpenVPN client identifiers, client address, and session
// state from undetected manipulation.
//
// The representation is intentionally compact. The state travels inside the
// "WEB_AUTH::<url>" argument of the client-pending-auth management command,
// and OpenVPN accepts at most 256 characters for a single management parameter
// (OPTION_PARM_SIZE in OpenVPN's options.h). The encrypted state shares that
// budget with the "WEB_AUTH::" prefix, the configured base URL, and the
// callback path. Encrypt therefore uses a binary payload: one header byte with
// flags, the form of the IP address and the session-state code, varint client
// identifiers, binary IP address fields, and compact binary forms for
// decimal, hexadecimal, base64 and lowercase strings such as certificate
// serials, digests, the session ID and email addresses. The payload is
// encoded as unpadded URL-safe base64 inside an AES-256-GCM envelope.
//
// Three values cost no bytes at all. The issued timestamp is the first part
// of the GCM nonce. The format version is authenticated as GCM additional
// data, so a state of another version fails authentication. The OIDC nonce is
// derived from the GCM nonce with a secret key instead of being stored. This
// keeps the parameter inside the OpenVPN management interface constraint
// while preserving integrity and expiry checks for untrusted input.
package state
