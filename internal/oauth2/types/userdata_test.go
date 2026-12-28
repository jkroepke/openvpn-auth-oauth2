package types_test

import (
	"encoding/json"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/stretchr/testify/require"
)

func TestUserInfoGetSubject(t *testing.T) {
	t.Parallel()

	userInfo := types.UserInfo{Subject: "subject"}

	require.Equal(t, "subject", userInfo.GetSubject())
}

func TestUserInfoUnmarshalJSON(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		data     string
		expected types.UserInfo
		err      bool
	}{
		{
			name:     "lists",
			data:     `{"sub":"subject","email":"mail","preferred_username":"name","groups":["a","b"],"roles":["c"]}`,
			expected: types.UserInfo{Subject: "subject", Email: "mail", Username: "name", Groups: []string{"a", "b"}, Roles: []string{"c"}},
		},
		{
			name:     "single values",
			data:     `{"sub":"subject","groups":"a, b","roles":"c"}`,
			expected: types.UserInfo{Subject: "subject", Groups: []string{"a, b"}, Roles: []string{"c"}},
		},
		{
			name:     "missing and null",
			data:     `{"sub":"subject","roles":null}`,
			expected: types.UserInfo{Subject: "subject"},
		},
		{
			name:     "empty",
			data:     `{"groups":[],"roles":""}`,
			expected: types.UserInfo{Groups: make([]string, 0), Roles: make([]string, 0)},
		},
		{name: "number", data: `{"groups":1}`, err: true},
		{name: "object", data: `{"roles":{"a":true}}`, err: true},
		{name: "mixed list", data: `{"groups":["a",1]}`, err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var userInfo types.UserInfo

			err := json.Unmarshal([]byte(tc.data), &userInfo)
			if tc.err {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.expected, userInfo)
		})
	}
}
