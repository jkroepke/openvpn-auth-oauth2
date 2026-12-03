// Package crypto provides compact authenticated encryption for values that are
// sent through OpenVPN clients and later accepted back by the server.
//
// The package uses AES-256-GCM authenticated encryption. The serialized
// ciphertext layout is:
//
//	12-byte random nonce || ciphertext || 16-byte GCM tag
//
// Go generates and prepends a fresh random nonce for each encryption.
// Authentication is verified before plaintext is returned, so modified
// client-controlled data is rejected before it is interpreted. The AEAD key is
// derived from the configured secret with HKDF-SHA256.
//
// EncryptBytesWithTime and EncryptStringWithTime store the issued timestamp
// in the nonce instead of the payload, so it costs no extra bytes:
//
//	4-byte Unix seconds (big endian) || 8 random bytes || ciphertext || 16-byte GCM tag
//
// A nonce repeats only if two encryptions in the same second draw the same 64
// random bits. These payloads use an AES key of their own, derived from the
// same secret. The result is encoded using unpadded URL-safe base64. Callers
// pass additional data that is authenticated but not transmitted; it binds a
// ciphertext to its purpose and format version. DecryptBytesWithTime and
// DecryptStringWithTime only accept that raw URL-base64 form, reject oversized
// input, verify integrity, and reject data older than the cipher's configured
// maximum age or issued more than five seconds in the future.
// DecryptStringWithTimeInto lets callers provide reusable destination storage
// and returns the nonce, which identifies the ciphertext.
//
// MAC derives values from a separate HMAC-SHA256 key, such as the OIDC nonce
// that belongs to an encrypted state.
package crypto
