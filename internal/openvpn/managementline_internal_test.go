package openvpn

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The limit is OpenVPN's 1024-byte input buffer minus one 256-byte recv()
// chunk of man_read(). 1023 is not safe when more lines follow in one write.
func TestManagementLineLimitIsBufferMinusRecvChunk(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 768, managementLineLimit)
	require.NoError(t, checkManagementLine(strings.Repeat("a", managementLineLimit)))
	require.ErrorIs(t, checkManagementLine(strings.Repeat("a", managementLineLimit+1)), ErrManagementLineTooLong)
}

func TestCheckManagementLineControlBytes(t *testing.T) {
	t.Parallel()

	// END with a control byte after the E, which OpenVPN would read as END.
	for b := range 0x20 {
		line := "END"[:1] + string(rune(b)) + "END"[1:]
		require.ErrorIs(t, checkManagementLine(line), ErrManagementLineControlByte, "byte 0x%02x", b)
	}

	require.ErrorIs(t, checkManagementLine("E\x7fND"), ErrManagementLineControlByte)
	require.NoError(t, checkManagementLine(`push "route 10.0.0.0 255.0.0.0" ~!@#$%^&*()_+{}|:<>?`))
	require.NoError(t, checkManagementLine("\u00e4\u00f6\u00fc"))
}

func TestCheckManagementCommand(t *testing.T) {
	t.Parallel()

	require.NoError(t, checkManagementCommand("client-auth 1 2\r\npush \"a\"\r\nEND"))
	require.ErrorIs(t, checkManagementCommand("client-auth 1 2\r\nE\x01ND\r\nEND"), ErrManagementLineControlByte)
	require.ErrorIs(t, checkManagementCommand("client-auth 1 2\r\n"+strings.Repeat("a", 769)+"\r\nEND"), ErrManagementLineTooLong)
	// A bare LF inside a line would end the line early in OpenVPN.
	require.ErrorIs(t, checkManagementCommand("client-auth 1 2\nclient-auth-nt 3 4"), ErrManagementLineControlByte)
}

func TestOpenVPNParseLine(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		line   string
		params []string
		ok     bool
	}{
		{line: `kill "John Doe"`, params: []string{"kill", "John Doe"}, ok: true},
		{line: `log on all`, params: []string{"log", "on", "all"}, ok: true},
		{line: `status 2 # comment`, params: []string{"status", "2"}, ok: true},
		{line: `kill ` + strings.Repeat("A", 256), params: []string{"kill", strings.Repeat("A", 256)}, ok: true},
		{line: `kill ` + strings.Repeat("A", 257), ok: false},
		{line: `kill "John`, ok: false},
		{line: `kill 'John`, ok: false},
		{line: `kill Jo\hn`, ok: false},
		// "Residual parse state": OpenVPN rejects the whole line.
		{line: `kill John\`, ok: false},
		{line: `log on all x\`, ok: false},
		{line: `status\`, ok: false},
		{line: `status \`, params: []string{"status"}, ok: true},
		{line: `pid\`, ok: false},
		{line: strings.Repeat("a ", 20), params: strings.Fields(strings.Repeat("a ", 16)), ok: true},
	} {
		t.Run(tc.line, func(t *testing.T) {
			t.Parallel()

			params, ok := openVPNParseLine(tc.line)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.params, params)
		})
	}
}

func TestOpenVPNResponseCount(t *testing.T) {
	t.Parallel()

	for line, count := range map[string]int{
		"state":        1,
		"state on":     1,
		"state on all": 2,
		"log on all":   2,
		"log x y":      2,
		"echo all on":  2,
		"echo on":      1,
		"status 2 x":   1,
		"kill a b":     1,
	} {
		params, ok := openVPNParseLine(line)
		require.True(t, ok)
		assert.Equal(t, count, openVPNResponseCount(params), line)
	}
}

func TestIsPlainCommandName(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]bool{
		"status 2":           true,
		"client-kill 1":      true,
		"remote-entry-get 0": true,
		`"status"`:           false,
		"Status":             false,
		`st\atus`:            false,
		"status\"\" 2":       false,
	} {
		params, ok := openVPNParseLine(line)

		var name string
		if ok {
			name = params[0]
		}

		assert.Equal(t, want, isPlainCommandName(line, name), line)
	}
}
