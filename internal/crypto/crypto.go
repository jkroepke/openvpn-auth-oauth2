package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// maxTokenSize and maxLargeTokenSize limit the encoded size of a timed token.
	maxTokenSize      = 4096
	maxLargeTokenSize = 512 << 10

	aes256KeySize          = 32
	aesGCMNonceSize        = 12
	aesGCMTagSize          = 16
	keyDerivationInfo      = "aes-256-gcm"
	timedKeyDerivationInfo = "aes-256-gcm-timed"
	macDerivationInfo      = "hmac-sha256"
	defaultMaxAge          = 2 * time.Minute
	// issuedTimestampSize is the length of the issued timestamp at the start
	// of the nonce of a timestamped payload.
	issuedTimestampSize = 4

	// timedPlainTextScratchSize covers typical authentication payloads while encryption retains a heap fallback.
	timedPlainTextScratchSize = 128
	timedEncryptedScratchSize = timedPlainTextScratchSize + aesGCMNonceSize + aesGCMTagSize
	base64SourceChunkSize     = timedEncryptedScratchSize - timedEncryptedScratchSize%3
	base64EncodedChunkSize    = base64SourceChunkSize / 3 * 4
)

// ErrCipherTextBlockSize is returned when the ciphertext block size is too short.
var ErrCipherTextBlockSize = errors.New("ciphertext block size is too short")

// ErrAuthenticationFailed is returned when ciphertext authentication fails.
var ErrAuthenticationFailed = errors.New("ciphertext authentication failed")

// Nonce is the nonce of a timestamped payload: the issued timestamp followed
// by random bytes. It is unique per encryption and authenticated with it.
type Nonce [aesGCMNonceSize]byte

// Cipher provides authenticated encryption using AES-256-GCM.
type Cipher struct {
	scratchPool sync.Pool
	// macPool holds pooledMAC values keyed with macKey.
	macPool sync.Pool
	// aead generates a random nonce for each encryption.
	aead cipher.AEAD
	// timedAEAD takes the nonce of timestamped payloads from the caller.
	timedAEAD cipher.AEAD
	maxAge    time.Duration
	macKey    [sha256.Size]byte
}

// pooledScratch keeps timed-encryption and decryption scratch between calls.
type pooledScratch struct {
	encrypted [timedEncryptedScratchSize]byte
}

// New creates a new Cipher instance with the given encryption key.
// The AEAD key is derived from the input with HKDF-SHA256. The raw key string is
// not retained in the Cipher after construction.
func New(encryptionKey string) (*Cipher, error) {
	return NewWithMaxAge(encryptionKey, defaultMaxAge)
}

// NewWithMaxAge creates a new Cipher instance with the given encryption key and
// maximum age for timestamped payloads.
func NewWithMaxAge(encryptionKey string, maxAge time.Duration) (*Cipher, error) {
	key, err := DeriveKey(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("derive aes-256 key: %w", err)
	}
	defer clear(key[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("create aes-gcm: %w", err)
	}

	// Timestamped payloads build their nonce differently, so they get a key of their own.
	timedKey, err := hkdf.Key(sha256.New, []byte(encryptionKey), nil, timedKeyDerivationInfo, aes256KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive timed aes-256 key: %w", err)
	}
	defer clear(timedKey)

	timedBlock, err := aes.NewCipher(timedKey)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	timedAEAD, err := cipher.NewGCM(timedBlock)
	if err != nil {
		return nil, fmt.Errorf("create aes-gcm: %w", err)
	}

	macKey, err := hkdf.Key(sha256.New, []byte(encryptionKey), nil, macDerivationInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive mac key: %w", err)
	}
	defer clear(macKey)

	result := &Cipher{
		aead:      aead,
		timedAEAD: timedAEAD,
		maxAge:    maxAge,
	}
	copy(result.macKey[:], macKey)

	result.scratchPool.New = func() any {
		return new(pooledScratch)
	}

	return result, nil
}

// DeriveKey derives a 32-byte AES-256 key using HKDF-SHA256.
func DeriveKey(key string) (*[32]byte, error) {
	derivedKey, err := hkdf.Key(sha256.New, []byte(key), nil, keyDerivationInfo, aes256KeySize)
	if err != nil {
		return nil, fmt.Errorf("hkdf-sha256: %w", err)
	}
	defer clear(derivedKey)

	var result [32]byte
	copy(result[:], derivedKey)

	return &result, nil
}

// EncryptBytes encrypts and authenticates data using AES-256-GCM.
func (c *Cipher) EncryptBytes(plainText []byte) ([]byte, error) {
	return c.encryptBytesInto(nil, plainText, nil)
}

// DecryptBytes decrypts data encrypted with EncryptBytes.
func (c *Cipher) DecryptBytes(encryptedData []byte) ([]byte, error) {
	return c.DecryptBytesWithAdditionalData(encryptedData, nil)
}

// EncryptBytesWithAdditionalData encrypts and authenticates data using
// AES-256-GCM. The additional data is authenticated but not part of the
// result; decryption needs the same value.
func (c *Cipher) EncryptBytesWithAdditionalData(plainText, additionalData []byte) ([]byte, error) {
	return c.encryptBytesInto(nil, plainText, additionalData)
}

// DecryptBytesWithAdditionalData decrypts data encrypted with
// EncryptBytesWithAdditionalData and the same additional data.
func (c *Cipher) DecryptBytesWithAdditionalData(encryptedData, additionalData []byte) ([]byte, error) {
	if len(encryptedData) < c.aead.Overhead() {
		return nil, ErrCipherTextBlockSize
	}

	return c.decryptBytesInto(nil, encryptedData, additionalData)
}

// MAC returns the HMAC-SHA256 of data under a key derived from the encryption
// key. The label separates the uses of the key from each other.
func (c *Cipher) MAC(label string, data []byte) [sha256.Size]byte {
	state, ok := c.macPool.Get().(*pooledMAC)
	if !ok {
		state = &pooledMAC{mac: hmac.New(sha256.New, c.macKey[:])}
	}

	defer c.macPool.Put(state)

	// The input passes through the pooled buffer, so that neither the
	// caller's data nor the result move to the heap.
	state.mac.Reset()
	state.write(label)
	state.write("\x00")

	for len(data) > 0 {
		n := copy(state.buffer[:], data)
		_, _ = state.mac.Write(state.buffer[:n])
		data = data[n:]
	}

	sum := [sha256.Size]byte(state.mac.Sum(state.buffer[:0]))

	// Like putScratch, leave neither input nor result in pooled memory.
	clear(state.buffer[:])

	return sum
}

// pooledMAC is an HMAC state keyed with the MAC key of a Cipher.
type pooledMAC struct {
	mac    hash.Hash
	buffer [sha256.BlockSize]byte
}

// write adds text to the MAC.
func (m *pooledMAC) write(text string) {
	for len(text) > 0 {
		n := copy(m.buffer[:], text)
		_, _ = m.mac.Write(m.buffer[:n])
		text = text[n:]
	}
}

// EncryptBytesWithTime encrypts plaintext with the current Unix timestamp in
// the nonce and returns raw URL-base64 bytes. The additional data is
// authenticated but not part of the result; decryption needs the same value.
func (c *Cipher) EncryptBytesWithTime(plainText, additionalData []byte) ([]byte, error) {
	scratch := c.getScratch()
	defer c.putScratch(scratch)

	encrypted := c.encryptTimedBytes(scratch.encrypted[:0], plainText, additionalData)

	encryptedBase64 := make([]byte, base64.RawURLEncoding.EncodedLen(len(encrypted)))

	base64.RawURLEncoding.Encode(encryptedBase64, encrypted)

	return encryptedBase64, nil
}

// EncryptStringWithTime encrypts plaintext with the current Unix timestamp in
// the nonce and returns a raw URL-base64 string. See EncryptBytesWithTime for
// the additional data.
func (c *Cipher) EncryptStringWithTime(plainText, additionalData []byte) (string, error) {
	scratch := c.getScratch()
	defer c.putScratch(scratch)

	encrypted := c.encryptTimedBytes(scratch.encrypted[:0], plainText, additionalData)

	return encodeRawURLBase64String(encrypted), nil
}

// DecryptBytesWithTime decodes, authenticates, decrypts, and validates the timestamp on raw URL-base64 input.
func (c *Cipher) DecryptBytesWithTime(encryptedBase64, additionalData []byte) ([]byte, error) {
	if err := checkTokenSize(len(encryptedBase64)); err != nil {
		return nil, err
	}

	encrypted := make([]byte, base64.RawURLEncoding.DecodedLen(len(encryptedBase64)))

	decodedLen, err := base64.RawURLEncoding.Decode(encrypted, encryptedBase64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode %q: %w", encryptedBase64, err)
	}

	plainText, _, err := c.decryptTimedPayload(encrypted[:decodedLen], additionalData)

	return plainText, err
}

// DecryptStringWithTime decodes, authenticates, decrypts, and validates
// the timestamp on raw URL-base64 string input. Unlike the other functions, it
// accepts up to 512 KiB, because a profile selector token holds the names of all
// profiles the user can choose from.
func (c *Cipher) DecryptStringWithTime(encryptedBase64 string, additionalData []byte) ([]byte, error) {
	if len(encryptedBase64) > maxLargeTokenSize {
		return nil, fmt.Errorf("%w: token too large", ErrInvalid)
	}

	encrypted, err := base64.RawURLEncoding.DecodeString(encryptedBase64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode %q: %w", encryptedBase64, err)
	}

	plainText, _, err := c.decryptTimedPayload(encrypted, additionalData)

	return plainText, err
}

// DecryptStringWithTimeInto decodes, authenticates, decrypts, and validates
// raw URL-base64 input into dst. On success, it returns the plaintext length
// and the nonce of the payload.
// If dst is too short, it returns the required decoded capacity with io.ErrShortBuffer.
func (c *Cipher) DecryptStringWithTimeInto(dst []byte, encryptedBase64 string, additionalData []byte) (int, Nonce, error) {
	if err := checkTokenSize(len(encryptedBase64)); err != nil {
		return 0, Nonce{}, err
	}

	decodedLen := base64.RawURLEncoding.DecodedLen(len(encryptedBase64))
	if len(dst) < decodedLen {
		return decodedLen, Nonce{}, io.ErrShortBuffer
	}

	scratch := c.getScratch()
	defer c.putScratch(scratch)

	var encrypted []byte
	if decodedLen > cap(scratch.encrypted) {
		encrypted = make([]byte, decodedLen)
	} else {
		encrypted = scratch.encrypted[:decodedLen]
	}

	decodedLen, err := base64.RawURLEncoding.Decode(encrypted, []byte(encryptedBase64))
	if err != nil {
		return 0, Nonce{}, fmt.Errorf("base64 decode %q: %w", encryptedBase64, err)
	}

	plainText, nonce, err := c.decryptTimedPayload(encrypted[:decodedLen], additionalData)
	if err != nil {
		return 0, Nonce{}, err
	}

	return copy(dst, plainText), nonce, nil
}

// encryptTimedBytes encrypts plainText into dst as nonce || ciphertext || tag.
// The nonce is the issued timestamp followed by random bytes, so the timestamp
// costs no extra bytes. A nonce repeats only if two encryptions in the same
// second draw the same 64 random bits.
func (c *Cipher) encryptTimedBytes(dst, plainText, additionalData []byte) []byte {
	issued := time.Now().Round(time.Second).Unix()

	resultSize := aesGCMNonceSize + len(plainText) + c.timedAEAD.Overhead()

	if cap(dst) < resultSize {
		dst = make([]byte, 0, resultSize)
	}

	// The nonce is written straight into the result.
	nonce := dst[:aesGCMNonceSize]

	// Unix seconds fit into 32 bits until 2106.
	binary.BigEndian.PutUint32(nonce, uint32(issued)) //nolint:gosec // see above
	// crypto/rand.Read never returns an error.
	_, _ = rand.Read(nonce[issuedTimestampSize:])

	return c.timedAEAD.Seal(nonce, nonce, plainText, additionalData)
}

func encodeRawURLBase64String(src []byte) string {
	var encoded strings.Builder
	encoded.Grow(base64.RawURLEncoding.EncodedLen(len(src)))

	var scratch [base64EncodedChunkSize]byte

	for len(src) > base64SourceChunkSize {
		base64.RawURLEncoding.Encode(scratch[:], src[:base64SourceChunkSize])
		_, _ = encoded.Write(scratch[:])

		src = src[base64SourceChunkSize:]
	}

	encodedLen := base64.RawURLEncoding.EncodedLen(len(src))
	base64.RawURLEncoding.Encode(scratch[:encodedLen], src)
	_, _ = encoded.Write(scratch[:encodedLen])

	return encoded.String()
}

// encryptBytesInto encrypts plainText into dst, allocating only when its capacity is insufficient.
func (c *Cipher) encryptBytesInto(dst, plainText, additionalData []byte) ([]byte, error) {
	resultSize := len(plainText) + c.aead.Overhead()

	if cap(dst) < resultSize {
		dst = make([]byte, 0, resultSize)
	} else {
		dst = dst[:0]
	}

	// #nosec G407 -- NewGCMWithRandomNonce generates a random nonce internally.
	return c.aead.Seal(dst, nil, plainText, additionalData), nil
}

// decryptBytesInto authenticates encryptedData and decrypts it into dst.
// Callers must reject ciphertext shorter than the nonce and authentication tag.
func (c *Cipher) decryptBytesInto(dst, encryptedData, additionalData []byte) ([]byte, error) {
	plainText, err := c.aead.Open(dst, nil, encryptedData, additionalData)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}

	return plainText, nil
}

// decryptTimedPayload authenticates, decrypts, and validates
// an already base64-decoded timestamped payload. The plaintext overwrites
// the ciphertext in encrypted.
func (c *Cipher) decryptTimedPayload(encrypted, additionalData []byte) ([]byte, Nonce, error) {
	if len(encrypted) < aesGCMNonceSize+c.timedAEAD.Overhead() {
		return nil, Nonce{}, ErrCipherTextBlockSize
	}

	nonce := Nonce(encrypted[:aesGCMNonceSize])
	cipherText := encrypted[aesGCMNonceSize:]

	data, err := c.timedAEAD.Open(cipherText[:0], encrypted[:aesGCMNonceSize], cipherText, additionalData)
	if err != nil {
		return nil, Nonce{}, ErrAuthenticationFailed
	}

	// The nonce is authenticated, so the timestamp in it is trustworthy.
	issued := int64(binary.BigEndian.Uint32(nonce[:issuedTimestampSize]))

	if err := c.validateIssued(issued); err != nil {
		return nil, Nonce{}, err
	}

	return data, nonce, nil
}

// getScratch returns reusable scratch for timed encryption and decryption.
func (c *Cipher) getScratch() *pooledScratch {
	scratch, ok := c.scratchPool.Get().(*pooledScratch)
	if !ok {
		return new(pooledScratch)
	}

	return scratch
}

// putScratch clears plaintext before returning scratch to the pool.
func (c *Cipher) putScratch(scratch *pooledScratch) {
	clear(scratch.encrypted[:])
	c.scratchPool.Put(scratch)
}

// checkTokenSize rejects unreasonably large encoded payloads before allocating decode buffers.
func checkTokenSize(encodedLength int) error {
	if encodedLength > maxTokenSize {
		return fmt.Errorf("%w: token too large", ErrInvalid)
	}

	return nil
}

// validateIssued checks that the issued timestamp is within the accepted clock window.
func (c *Cipher) validateIssued(issued int64) error {
	issuedSince := time.Since(time.Unix(issued, 0))

	if issuedSince >= c.maxAge {
		return fmt.Errorf("%w: expired after %s, issued at: %s", ErrInvalid, c.maxAge, issuedSince.String())
	}

	if issuedSince <= time.Second*-5 {
		return fmt.Errorf("%w: issued in future, issued at: %s", ErrInvalid, issuedSince.String())
	}

	return nil
}
