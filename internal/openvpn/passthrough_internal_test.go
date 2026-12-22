package openvpn

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOpenVPNCommandName(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		line string
		name string
		ok   bool
	}{
		{line: "client-auth-nt 1 2", name: "client-auth-nt", ok: true},
		{line: "  status   2", name: "status", ok: true},
		{line: "pid", name: "pid", ok: true},
		{line: `"client-auth-nt" 1 2`, name: "client-auth-nt", ok: true},
		{line: `'client-deny' 1 2 x`, name: "client-deny", ok: true},
		{line: `client\-auth-nt 1 2`, name: "", ok: false},
		{line: `\client-auth-nt 1 2`, name: "", ok: false},
		{line: `"client\-auth-nt" 1 2`, name: "", ok: false},
		{line: `'client\-auth-nt' 1 2`, name: `client\-auth-nt`, ok: true},
		{line: `"client-auth"-nt 1 2`, name: "client-auth", ok: true},
		{line: `cl"ient-auth-nt" 1 2`, name: `cl"ient-auth-nt"`, ok: true},
		{line: `client\ auth 1 2`, name: "client auth", ok: true},
		{line: `\"client-auth-nt\" 1 2`, name: `"client-auth-nt"`, ok: true},
		{line: "client\x01-auth-nt 1 2", name: "client-auth-nt", ok: true},
		{line: "client-auth-nt\x7f 1 2", name: "client-auth-nt", ok: true},
		{line: "\tclient-auth-nt 1 2", name: "client-auth-nt", ok: true},
		{line: "env\rfilter 1", name: "envfilter", ok: true},
		{line: `"env-filter" 2`, name: "env-filter", ok: true},
		{line: `'test' 2`, name: "test", ok: true},
		{line: `"" 2`, name: "", ok: true},
		{line: `"client-auth-nt 1 2`, name: "", ok: false},
		{line: `'client-auth-nt 1 2`, name: "", ok: false},
		{line: "# client-auth-nt 1 2", name: "", ok: false},
		{line: "; pid", name: "", ok: false},
		{line: "", name: "", ok: false},
		{line: "\x01\x02", name: "", ok: false},
	} {
		t.Run(tc.line, func(t *testing.T) {
			t.Parallel()

			name, ok := openVPNCommandName(tc.line)
			assert.Equal(t, tc.name, name)
			assert.Equal(t, tc.ok, ok)
		})
	}
}
