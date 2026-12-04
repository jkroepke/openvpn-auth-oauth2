//nolint:testpackage
package state

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEncodeStateUsesCompactBinaryPayload(t *testing.T) {
	t.Parallel()

	payload := encodeState(nil, State{
		Client: ClientIdentifier{
			CID:               1,
			KID:               2,
			CommonName:        "test",
			UsernameIsDefined: 1,
		},
		IPAddr:       "127.0.0.1",
		IPPort:       "12345",
		SessionState: sessionStateReverseMap[SessionStateAuthenticated],
		Nonce:        "abcd", // not stored
	})

	require.Equal(t, []byte{
		flagUsernameIsDefined | ipAddrV4 | flagIPPort | 3<<sessionStateShift,
		1,
		2,
		4<<compactKindBits | compactKindPacked, 0x77, 0x72, 19, // "tes" = (19*40+4)*40+18 = 0x7772, "t" = 19
		127, 0, 0, 1,
		2<<compactKindBits | compactKindDecimal, 0x30, 0x39,
	}, payload)
}

func TestSessionStateCodesFitHeader(t *testing.T) {
	t.Parallel()

	require.Len(t, sessionStateReverseMap, len(sessionStateMap))

	for name, code := range sessionStateMap {
		require.Len(t, code, 1)
		require.Less(t, code[0]-SessionNoState[0], byte(1<<(8-sessionStateShift)), name)

		decoded, err := decodeState(encodeState(nil, State{SessionState: name}), nil)
		require.NoError(t, err)
		require.Equal(t, name, decoded.SessionState)
	}
}

func TestEncodeStateSize(t *testing.T) {
	t.Parallel()

	// Header, CID, KID and the string header, then two bytes per three characters.
	require.Len(t, encodeState(nil, State{
		Client:       ClientIdentifier{CID: 1, KID: 2, CommonName: "firstname.lastname@example.com"},
		SessionState: "Initial",
	}), 4+20)

	// An empty common name still takes its header byte.
	require.Equal(t, []byte{0, 1, 2, 0}, encodeState(nil, State{Client: ClientIdentifier{CID: 1, KID: 2}}))
}

func TestCompactString(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		text       string
		kind       byte
		storedSize int
	}{
		{text: "", kind: compactKindText},
		{text: "0", kind: compactKindDecimal},
		{text: "12345", kind: compactKindDecimal, storedSize: 2},
		{text: "0123", kind: compactKindHex, storedSize: 2},
		{text: "007", kind: compactKindPacked, storedSize: 2},
		{text: "1234567890123456789012345678901234567890123456", kind: compactKindDecimal, storedSize: 19},
		{text: "0123456789abcdef0123456789abcdef", kind: compactKindHex, storedSize: 16},
		{text: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", kind: compactKindHex, storedSize: 32},
		{text: "ABCD", kind: compactKindBase64, storedSize: 3},
		{text: "ABC", kind: compactKindText, storedSize: 3},
		{text: "ABCDE", kind: compactKindText, storedSize: 5},
		{text: "ABCDEA", kind: compactKindBase64, storedSize: 4},
		{text: "ABCDEB", kind: compactKindText, storedSize: 6},
		{text: "ABCDEFE", kind: compactKindBase64, storedSize: 5},
		{text: "ABCDEFF", kind: compactKindText, storedSize: 7},
		{text: "K3waLcCGyUuzkdXh", kind: compactKindBase64, storedSize: 12},
		{text: "K3wa+cCG/UuzkdXh", kind: compactKindBase64, storedSize: 12},
		{text: "K3wa-cCG_UuzkdXh", kind: compactKindText, storedSize: 16},
		{text: "ABCD\nEFG", kind: compactKindText, storedSize: 8},
		{text: "a", kind: compactKindPacked, storedSize: 1},
		{text: "ag", kind: compactKindPacked, storedSize: 2},
		{text: "abc", kind: compactKindPacked, storedSize: 2},
		{text: "abcx", kind: compactKindPacked, storedSize: 3},
		{text: "@@@", kind: compactKindPacked, storedSize: 2},
		{text: "0a", kind: compactKindHex, storedSize: 1},
		{text: "0a:1b:ff", kind: compactKindColonHex, storedSize: 3},
		{text: "0a:1b:f", kind: compactKindText, storedSize: 7},
		{text: "0A:1B", kind: compactKindText, storedSize: 5},
		{text: "user@example.com", kind: compactKindPacked, storedSize: 11},
		{text: "firstname.lastname@example.com", kind: compactKindPacked, storedSize: 20},
		{text: "host-01.vpn_users.example.com.x", kind: compactKindPacked, storedSize: 21},
		{text: "User@example.com", kind: compactKindText, storedSize: 16},
		{text: "foo bar/baz@qux 你好", kind: compactKindText, storedSize: len("foo bar/baz@qux 你好")},
	} {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()

			encoded := appendCompactString(nil, tc.text)

			headerSize := 1
			if encoded[0]>>compactKindBits == compactLengthEscape {
				headerSize = 2
			}

			require.Equal(t, tc.kind, encoded[0]&compactKindMask)
			require.Len(t, encoded[headerSize:], tc.storedSize)

			decoded, rest, err := readCompactString(encoded, nil)
			require.NoError(t, err)
			require.Empty(t, rest)
			require.Equal(t, tc.text, string(decoded))
		})
	}
}

func TestCompactStringLength(t *testing.T) {
	t.Parallel()

	for _, length := range []int{0, 1, 30, 31, 32, 157, 158, 159, 1000, 20000} {
		text := strings.Repeat("A ", length)[:length]

		encoded := appendCompactString(nil, text)

		switch {
		case length < compactLengthEscape:
			require.Len(t, encoded, 1+length)
		case length < compactLengthEscape+0x80:
			require.Len(t, encoded, 2+length)
		case length < compactLengthEscape+0x4000:
			require.Len(t, encoded, 3+length)
		default:
			require.Len(t, encoded, 4+length)
		}

		decoded, rest, err := readCompactString(append(encoded, 'x'), nil)
		require.NoError(t, err)
		require.Equal(t, []byte{'x'}, rest)
		require.Equal(t, text, string(decoded))
	}
}

func TestReadCompactStringInvalid(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		data []byte
		err  string
	}{
		{name: "empty", data: nil, err: "missing string header"},
		{name: "truncated text", data: []byte{5 << compactKindBits, 'a'}, err: "string length 5 exceeds remaining data 1"},
		{name: "truncated packed", data: []byte{4<<compactKindBits | compactKindPacked, 0, 0}, err: "string length 3 exceeds remaining data 2"},
		{name: "missing long length", data: []byte{compactLengthEscape << compactKindBits}, err: "invalid uvarint"},
		{name: "long length exceeds data", data: []byte{compactLengthEscape << compactKindBits, 1, 'a'}, err: "string length 32 exceeds remaining data 1"},
		{
			name: "huge length",
			data: []byte{compactLengthEscape<<compactKindBits | compactKindPacked, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
			err:  "exceeds remaining data 0",
		},
		{name: "unknown kind", data: []byte{1<<compactKindBits | 7, 'a'}, err: "unknown string encoding 7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := readCompactString(tc.data, nil)
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestReadCompactStringPackedOutOfRange(t *testing.T) {
	t.Parallel()

	// appendPacked never writes these digits; reading them must not panic.
	decoded, rest, err := readCompactString([]byte{5<<compactKindBits | compactKindPacked, 0xff, 0xff, 0xff, 0xff}, nil)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Len(t, decoded, 5)
}

func TestDecodeStateInvalid(t *testing.T) {
	t.Parallel()

	_, err := decodeState(nil, nil)
	require.EqualError(t, err, "state is empty")

	_, err = decodeState([]byte{ipAddrV4, 1, 2, 0, 127, 0}, nil)
	require.ErrorContains(t, err, "read IPAddr: ipv4 length exceeds remaining data 2")

	_, err = decodeState([]byte{flagIPPort, 1, 2, 0}, nil)
	require.ErrorContains(t, err, "read IPPort: missing string header")
}

func FuzzCompactString(f *testing.F) {
	for _, seed := range []string{
		"", "0", "007", "12345", "0a", "ab:cd", "0a:1b:f", "ABCD", "ABCDEA", "ABCDEFE", "foo bar", "a", "ab", "user@example.com",
		"K3waLcCGyUuzkdXh", "0123456789abcdef0123456789abcdef0", "ABCD\nEFGH",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		var scratch [4]byte

		encoded := appendCompactString(scratch[:0], text)

		decoded, rest, err := readCompactString(encoded, scratch[:0])
		require.NoError(t, err)
		require.Empty(t, rest)
		require.Equal(t, text, string(decoded))
	})
}

func FuzzReadCompactString(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{5<<compactKindBits | compactKindPacked, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{compactLengthEscape << compactKindBits, 1, 'a'})

	f.Fuzz(func(_ *testing.T, data []byte) {
		// Must not panic on any input.
		_, _, _ = readCompactString(data, nil)
		_, _ = decodeState(data, nil)
	})
}
