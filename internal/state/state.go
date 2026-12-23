package state

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/crypto"
)

const (
	// binaryStateVersion is the version of the payload written by Encrypt.
	// It is not transmitted: it is part of stateAdditionalData, so a state of
	// another version fails authentication. Older versions are not decoded:
	// states expire within minutes, so in-flight logins only need a retry.
	binaryStateVersion = 4

	// stateEncodingScratchSize covers typical states while retaining a heap fallback for larger values.
	stateEncodingScratchSize = 128
	// stateDecryptionScratchSize covers the encoded ciphertext for typical states.
	stateDecryptionScratchSize = stateEncodingScratchSize + 64
	// stateStringScratchSize covers the decoded string fields for typical states.
	stateStringScratchSize = 128

	// ipAddrTextScratchSize holds any canonical IP address without a zone.
	ipAddrTextScratchSize = len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")

	// nonceSize is the number of bytes in the derived OIDC nonce.
	nonceSize = 16
	// nonceLabel separates the OIDC nonce from other values derived from the cipher.
	nonceLabel = "oidc-nonce"
)

// The payload starts with one header byte: two flags, the form of the IP
// address, the port flag and the session-state code in the upper three bits.
// The common name has no flag, because it is rarely empty: it is always
// written, and an empty one takes a single byte.
const (
	flagSessionID         = 1 << 0
	flagUsernameIsDefined = 1 << 1

	ipAddrNone = 0 << 2
	ipAddrV4   = 1 << 2
	ipAddrV6   = 2 << 2
	ipAddrText = 3 << 2
	ipAddrMask = 3 << 2

	flagIPPort = 1 << 4

	// sessionStateShift leaves three bits for the session-state code. All
	// eight codes are in use, so one more session state needs a new header
	// layout; TestSessionStateCodesFitHeader guards this.
	sessionStateShift = 5
)

// stateAdditionalData binds a ciphertext to the state and its payload version.
//
//nolint:gochecknoglobals
var stateAdditionalData = []byte{'s', 't', 'a', 't', 'e', binaryStateVersion}

// State represents the context and security information associated with an OAuth2 login flow.
//
// The `State` value is passed to the `state` GET parameter during the OAuth2 login flow.
// It ensures that the client initiating the login flow is the same client completing it,
// thus preventing CSRF (Cross-Site Request Forgery) attacks. The `State` value is returned
// by the OAuth2 Identity Provider (IDP) in the redirect URL.
//
// To prevent tampering, the State is protected using AES-256-GCM.
type State struct {
	IPAddr       string
	IPPort       string
	SessionState string
	// Nonce is the OIDC nonce sent with the authorization request. It is
	// random per login and the ID token returned for this state must carry it.
	//
	// The nonce is not stored in the state. Decrypt derives it from the nonce
	// of the ciphertext with a secret key, so it is unique per encrypted
	// state, the same on every Decrypt of that state, and unpredictable
	// without the secret. Encrypt ignores the field.
	Nonce  string
	Client ClientIdentifier
	// Binding identifies the encrypted state this State was decrypted from,
	// see [Binding]. Decrypt sets it; Encrypt ignores it.
	Binding Binding
}

type EncryptedState = string

// ClientIdentifier holds detailed information about the client initiating an OAuth2 login flow.
//
// This struct provides more context for the client and can be passed to [github.com/jkroepke/openvpn-auth-oauth2/internal/openvpn.Client.AcceptClient].
type ClientIdentifier struct {
	SessionID         string // OpenVPN session identifier
	CommonName        string // OpenVPN common name (user)
	CID               uint64 // OpenVPN connection ID
	KID               uint64 // OpenVPN key ID
	UsernameIsDefined int    // 1 if username is defined, 0 otherwise
}

// Encrypt serializes the state into a compact binary, authenticated, base64-URL-safe string.
// The result is safe for use in URL parameters and has a ~1-second resolution timestamp.
// The Nonce field is not part of the result, see its documentation.
func Encrypt(cipher *crypto.Cipher, state State) (EncryptedState, error) {
	if cipher == nil {
		return "", errors.New("cipher is required")
	}

	var scratch [stateEncodingScratchSize]byte

	data := encodeState(scratch[:0], state)

	encrypted, err := cipher.EncryptStringWithTime(data, stateAdditionalData)
	if err != nil {
		return "", fmt.Errorf("encrypt state: %w", err)
	}

	return encrypted, nil
}

// Decrypt authenticates, decrypts, and deserializes an encrypted OAuth2 state value.
func Decrypt(cipher *crypto.Cipher, encryptedState EncryptedState) (State, error) {
	if cipher == nil {
		return State{}, errors.New("cipher is required")
	}

	var scratch [stateDecryptionScratchSize]byte

	data := scratch[:]

	dataLen, nonce, err := cipher.DecryptStringWithTimeInto(data, encryptedState, stateAdditionalData)
	if errors.Is(err, io.ErrShortBuffer) {
		data = make([]byte, dataLen)
		dataLen, nonce, err = cipher.DecryptStringWithTimeInto(data, encryptedState, stateAdditionalData)
	}

	if err != nil {
		return State{}, fmt.Errorf("decrypt state: %w", err)
	}

	oidcNonce := cipher.MAC(nonceLabel, nonce[:])

	state, err := decodeState(data[:dataLen], oidcNonce[:nonceSize])
	if err != nil {
		return State{}, fmt.Errorf("decode state: %w", err)
	}

	state.Binding, err = BindingOf(encryptedState)
	if err != nil {
		return State{}, err
	}

	return state, nil
}

// encodeState appends State as the compact binary payload protected by Encrypt.
func encodeState(data []byte, state State) []byte {
	header, ipAddr := encodeStateHeader(state)

	data = append(data, header)

	data = appendUvarint(data, state.Client.CID)
	data = appendUvarint(data, state.Client.KID)

	if header&flagSessionID != 0 {
		data = appendCompactString(data, state.Client.SessionID)
	}

	data = appendCompactString(data, state.Client.CommonName)

	switch header & ipAddrMask {
	case ipAddrV4:
		ipBytes := ipAddr.As4()
		data = append(data, ipBytes[:]...)
	case ipAddrV6:
		ipBytes := ipAddr.As16()
		data = append(data, ipBytes[:]...)
	case ipAddrText:
		data = appendCompactString(data, state.IPAddr)
	}

	if header&flagIPPort != 0 {
		data = appendCompactString(data, state.IPPort)
	}

	return data
}

// encodeStateHeader derives the header byte and the parsed IP address for binary state encoding.
func encodeStateHeader(state State) (byte, netip.Addr) {
	header := (encodeSessionState(state.SessionState)[0] - SessionNoState[0]) << sessionStateShift

	if state.Client.SessionID != "" {
		header |= flagSessionID
	}

	if state.Client.UsernameIsDefined != 0 {
		header |= flagUsernameIsDefined
	}

	if state.IPPort != "" {
		header |= flagIPPort
	}

	ipForm, ipAddr := encodeIPAddrForm(state.IPAddr)

	return header | ipForm, ipAddr
}

// encodeIPAddrForm returns the header bits for how the IP address is stored
// and the parsed address for the binary forms.
func encodeIPAddrForm(text string) (byte, netip.Addr) {
	if text == "" {
		return ipAddrNone, netip.Addr{}
	}

	addr, err := netip.ParseAddr(text)
	if err != nil {
		return ipAddrText, netip.Addr{}
	}

	var scratch [ipAddrTextScratchSize]byte

	// Binary fields cannot hold an IPv6 zone, so zoned addresses stay text.
	if addr.Zone() != "" || string(addr.AppendTo(scratch[:0])) != text {
		return ipAddrText, netip.Addr{}
	}

	if addr.Is4() {
		return ipAddrV4, addr
	}

	return ipAddrV6, addr
}

// decodeState parses a compact binary state payload after cryptographic
// verification. The nonce is the derived OIDC nonce in binary form.
func decodeState(data, nonce []byte) (State, error) {
	if len(data) == 0 {
		return State{}, errors.New("state is empty")
	}

	header := data[0]
	data = data[1:]

	cid, data, err := readUvarint(data)
	if err != nil {
		return State{}, fmt.Errorf("read CID: %w", err)
	}

	kid, data, err := readUvarint(data)
	if err != nil {
		return State{}, fmt.Errorf("read KID: %w", err)
	}

	state := State{
		Client: ClientIdentifier{
			CID:               cid,
			KID:               kid,
			UsernameIsDefined: boolToInt(header&flagUsernameIsDefined != 0),
		},
		SessionState: decodeSessionState(string(SessionNoState[0] + header>>sessionStateShift)),
	}

	return decodeStateFields(state, header, data, nonce)
}

// decodeStateFields reads the optional fields controlled by the state header.
// All decoded string fields share one immutable backing string.
func decodeStateFields(state State, header byte, data, nonce []byte) (State, error) {
	var (
		scratch [stateStringScratchSize]byte
		err     error
	)

	text := scratch[:0]

	text, data, err = readFlaggedString(header, flagSessionID, data, text, "SessionID")
	if err != nil {
		return State{}, err
	}

	sessionIDEnd := len(text)

	text, data, err = readCompactString(data, text)
	if err != nil {
		return State{}, fmt.Errorf("read CommonName: %w", err)
	}

	commonNameEnd := len(text)

	text, data, err = readIPAddr(header, data, text)
	if err != nil {
		return State{}, fmt.Errorf("read IPAddr: %w", err)
	}

	ipAddrEnd := len(text)

	text, data, err = readFlaggedString(header, flagIPPort, data, text, "IPPort")
	if err != nil {
		return State{}, err
	}

	ipPortEnd := len(text)

	if len(data) != 0 {
		return State{}, fmt.Errorf("unexpected trailing state data: %d bytes", len(data))
	}

	text = hex.AppendEncode(text, nonce)

	packed := string(text)

	state.Client.SessionID = packed[:sessionIDEnd]
	state.Client.CommonName = packed[sessionIDEnd:commonNameEnd]
	state.IPAddr = packed[commonNameEnd:ipAddrEnd]
	state.IPPort = packed[ipAddrEnd:ipPortEnd]
	state.Nonce = packed[ipPortEnd:]

	return state, nil
}

// readFlaggedString appends the string field named name to dst when flag is
// set in the header, and returns dst unchanged otherwise.
func readFlaggedString(flags, flag byte, data, dst []byte, name string) ([]byte, []byte, error) {
	if flags&flag == 0 {
		return dst, data, nil
	}

	dst, data, err := readCompactString(data, dst)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", name, err)
	}

	return dst, data, nil
}

// readIPAddr appends the IP address field indicated by the state header to dst.
func readIPAddr(header byte, data, dst []byte) ([]byte, []byte, error) {
	switch header & ipAddrMask {
	case ipAddrV4:
		return readIPAddrV4(data, dst)
	case ipAddrV6:
		return readIPAddrV6(data, dst)
	case ipAddrText:
		return readCompactString(data, dst)
	default:
		return dst, data, nil
	}
}

// appendUvarint appends a uint64 using Go's compact unsigned varint encoding.
func appendUvarint(data []byte, value uint64) []byte {
	var scratch [binary.MaxVarintLen64]byte

	n := binary.PutUvarint(scratch[:], value)

	return append(data, scratch[:n]...)
}

// readUvarint reads an unsigned varint and returns the remaining payload.
func readUvarint(data []byte) (uint64, []byte, error) {
	value, readLen := binary.Uvarint(data)
	if readLen <= 0 {
		return 0, nil, errors.New("invalid uvarint")
	}

	return value, data[readLen:], nil
}

// readIPAddrV4 reads a raw four-byte IPv4 address from a binary state payload.
func readIPAddrV4(data, scratch []byte) ([]byte, []byte, error) {
	if len(data) < 4 {
		return nil, nil, fmt.Errorf("ipv4 length exceeds remaining data %d", len(data))
	}

	var ipBytes [4]byte
	copy(ipBytes[:], data[:4])

	return netip.AddrFrom4(ipBytes).AppendTo(scratch), data[4:], nil
}

// readIPAddrV6 reads a raw 16-byte IPv6 address from a binary state payload.
func readIPAddrV6(data, scratch []byte) ([]byte, []byte, error) {
	if len(data) < 16 {
		return nil, nil, fmt.Errorf("ipv6 length exceeds remaining data %d", len(data))
	}

	var ipBytes [16]byte
	copy(ipBytes[:], data[:16])

	return netip.AddrFrom16(ipBytes).AppendTo(scratch), data[16:], nil
}

// boolToInt converts a boolean flag to the integer representation used by ClientIdentifier.
func boolToInt(value bool) int {
	if value {
		return 1
	}

	return 0
}
