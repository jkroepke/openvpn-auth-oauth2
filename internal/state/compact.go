package state

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// String fields start with one header byte that holds the encoding kind in the
// low compactKindBits bits and a length in the upper bits. A length of
// compactLengthEscape or more does not fit the header and continues in a
// uvarint. Values that OpenVPN commonly produces are stored in a binary form,
// because every byte of the state costs about 1.33 characters of the
// 256-character OpenVPN WEB_AUTH parameter:
//
//   - decimal numbers, such as tls_serial_0 or a port, as a big-endian integer
//   - lowercase hexadecimal, such as a digest, as raw bytes
//   - colon-separated lowercase hexadecimal, such as tls_digest_0, as raw bytes
//   - text of the 40 characters in packedAlphabet, such as a lowercase user
//     name, host name or email address, as three characters in two bytes
//   - unpadded standard base64, such as session_id, as raw bytes
//
// Anything else is stored as text. The length is the number of stored bytes,
// except for packed text, where it is the number of characters.
const (
	compactKindText = iota
	compactKindDecimal
	compactKindHex
	compactKindColonHex
	compactKindPacked
	compactKindBase64
)

const (
	compactKindBits = 3
	compactKindMask = 1<<compactKindBits - 1

	// compactLengthEscape marks a length that continues in a uvarint.
	compactLengthEscape = 1<<(8-compactKindBits) - 1

	// packedAlphabet holds the characters of packed text. Three characters
	// are one base-40 number below 64000, which fits two bytes.
	packedAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789.-_@"
	packedBase     = len(packedAlphabet)
	// packedInvalid marks a byte outside the alphabet in packedIndex and base64Index.
	packedInvalid = 0xff
)

// packedIndex maps a byte to its position in packedAlphabet.
//
//nolint:gochecknoglobals
var packedIndex = func() [256]byte {
	var index [256]byte

	for i := range index {
		index[i] = packedInvalid
	}

	for i := range len(packedAlphabet) {
		index[packedAlphabet[i]] = byte(i)
	}

	return index
}()

// base64Index maps a byte to its value in the standard base64 alphabet.
//
//nolint:gochecknoglobals
var base64Index = func() [256]byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

	var index [256]byte

	for i := range index {
		index[i] = packedInvalid
	}

	for i := range len(alphabet) {
		index[alphabet[i]] = byte(i)
	}

	return index
}()

// appendCompactString appends text in the smallest of the encodings above.
func appendCompactString(data []byte, text string) []byte {
	switch {
	case isCanonicalDecimal(text):
		var number big.Int

		number.SetString(text, 10)

		raw := number.Bytes()
		data = appendCompactHeader(data, compactKindDecimal, len(raw))

		return append(data, raw...)
	case isLowerHex(text):
		data = appendCompactHeader(data, compactKindHex, len(text)/2)

		// isLowerHex guarantees valid input, so decoding cannot fail.
		data, _ = hex.AppendDecode(data, []byte(text))

		return data
	case isColonHex(text):
		data = appendCompactHeader(data, compactKindColonHex, (len(text)+1)/3)

		for i := 0; i < len(text); i += 3 {
			data = append(data, hexNibble(text[i])<<4|hexNibble(text[i+1]))
		}

		return data
	case isPackable(text):
		return appendPacked(appendCompactHeader(data, compactKindPacked, len(text)), text)
	case isCanonicalBase64(text):
		data = appendCompactHeader(data, compactKindBase64, base64.RawStdEncoding.DecodedLen(len(text)))

		// isCanonicalBase64 guarantees valid input, so decoding cannot fail.
		data, _ = base64.RawStdEncoding.AppendDecode(data, []byte(text))

		return data
	default:
		return append(appendCompactHeader(data, compactKindText, len(text)), text...)
	}
}

// appendCompactHeader appends the header of a string field.
func appendCompactHeader(data []byte, kind byte, length int) []byte {
	if length < compactLengthEscape {
		return append(data, byte(length)<<compactKindBits|kind) //nolint:gosec // length is below 31
	}

	data = append(data, compactLengthEscape<<compactKindBits|kind)

	return appendUvarint(data, uint64(length-compactLengthEscape))
}

// readCompactString reads a field written by appendCompactString, appends its
// text to dst and returns dst and the remaining payload.
func readCompactString(data, dst []byte) ([]byte, []byte, error) {
	kind, length, data, err := readCompactHeader(data)
	if err != nil {
		return nil, nil, err
	}

	stored := length
	if kind == compactKindPacked {
		stored = length/3*2 + length%3
	}

	if uint64(len(data)) < stored {
		return nil, nil, fmt.Errorf("string length %d exceeds remaining data %d", stored, len(data))
	}

	dst, err = appendCompactText(dst, kind, data[:stored], length)
	if err != nil {
		return nil, nil, err
	}

	return dst, data[stored:], nil
}

// appendCompactText appends the text of a stored string field to dst.
// The length is the one from the header of the field.
func appendCompactText(dst []byte, kind byte, value []byte, length uint64) ([]byte, error) {
	switch kind {
	case compactKindDecimal:
		var number big.Int

		return number.SetBytes(value).Append(dst, 10), nil
	case compactKindHex:
		return hex.AppendEncode(dst, value), nil
	case compactKindColonHex:
		for i, b := range value {
			if i > 0 {
				dst = append(dst, ':')
			}

			dst = hex.AppendEncode(dst, []byte{b})
		}

		return dst, nil
	case compactKindPacked:
		return appendUnpacked(dst, value, length), nil
	case compactKindBase64:
		return base64.RawStdEncoding.AppendEncode(dst, value), nil
	case compactKindText:
		return append(dst, value...), nil
	default:
		return nil, fmt.Errorf("unknown string encoding %d", kind)
	}
}

// readCompactHeader reads the header written by appendCompactHeader and
// returns the kind, the length and the remaining payload.
func readCompactHeader(data []byte) (byte, uint64, []byte, error) {
	if len(data) == 0 {
		return 0, 0, nil, errors.New("missing string header")
	}

	kind := data[0] & compactKindMask
	length := uint64(data[0] >> compactKindBits)
	data = data[1:]

	if length != compactLengthEscape {
		return kind, length, data, nil
	}

	extra, data, err := readUvarint(data)
	if err != nil {
		return 0, 0, nil, err
	}

	// A length beyond the payload is rejected by the caller; the cap avoids an overflow.
	return kind, compactLengthEscape + min(extra, uint64(len(data))*2), data, nil
}

// appendPacked appends text of packedAlphabet characters as base-40 numbers:
// two bytes for every three characters, and one byte for each of the one or
// two characters that remain.
func appendPacked(data []byte, text string) []byte {
	for ; len(text) >= 3; text = text[3:] {
		group := (int(packedIndex[text[0]])*packedBase+int(packedIndex[text[1]]))*packedBase + int(packedIndex[text[2]])

		data = binary.BigEndian.AppendUint16(data, uint16(group)) //nolint:gosec // 40^3 fits 16 bits
	}

	for i := range len(text) {
		data = append(data, packedIndex[text[i]])
	}

	return data
}

// appendUnpacked appends the chars characters that appendPacked stored in value.
// Digits outside the alphabet, which appendPacked never writes, wrap around.
func appendUnpacked(dst, value []byte, chars uint64) []byte {
	for ; chars >= 3; chars, value = chars-3, value[2:] {
		group := int(binary.BigEndian.Uint16(value))

		dst = append(dst,
			packedAlphabet[group/(packedBase*packedBase)%packedBase],
			packedAlphabet[group/packedBase%packedBase],
			packedAlphabet[group%packedBase],
		)
	}

	for _, digit := range value {
		dst = append(dst, packedAlphabet[int(digit)%packedBase])
	}

	return dst
}

// isCanonicalDecimal reports whether text is a decimal number without leading zeros.
func isCanonicalDecimal(text string) bool {
	if text == "" || (text[0] == '0' && len(text) > 1) {
		return false
	}

	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}

	return true
}

// isLowerHex reports whether text is a non-empty, even-length, lowercase hexadecimal string.
func isLowerHex(text string) bool {
	if text == "" || len(text)%2 != 0 {
		return false
	}

	for i := range len(text) {
		if !isLowerHexDigit(text[i]) {
			return false
		}
	}

	return true
}

// isColonHex reports whether text has the form "xx:xx:...:xx" with lowercase hexadecimal digits.
func isColonHex(text string) bool {
	if len(text) < 2 || (len(text)+1)%3 != 0 {
		return false
	}

	for i := range len(text) {
		if i%3 == 2 {
			if text[i] != ':' {
				return false
			}
		} else if !isLowerHexDigit(text[i]) {
			return false
		}
	}

	return true
}

// isPackable reports whether text is non-empty and has only packedAlphabet characters.
func isPackable(text string) bool {
	for i := range len(text) {
		if packedIndex[text[i]] == packedInvalid {
			return false
		}
	}

	return text != ""
}

// isCanonicalBase64 reports whether text is unpadded standard base64 that
// encodes back to the same text. Text of fewer than four characters gains
// nothing and stays text.
func isCanonicalBase64(text string) bool {
	if len(text) < 4 || len(text)%4 == 1 {
		return false
	}

	var last byte

	for i := range len(text) {
		last = base64Index[text[i]]
		if last == packedInvalid {
			return false
		}
	}

	// Bits of the last character beyond the last full byte must be zero,
	// because encoding writes them as zero.
	switch len(text) % 4 {
	case 2:
		return last&0x0f == 0
	case 3:
		return last&0x03 == 0
	default:
		return true
	}
}

func isLowerHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// hexNibble converts a lowercase hexadecimal digit to its value.
func hexNibble(c byte) byte {
	if c <= '9' {
		return c - '0'
	}

	return c - 'a' + 10
}
