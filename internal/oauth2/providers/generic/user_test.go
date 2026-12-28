package generic_test

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/idtoken"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/providers/generic"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/oauth2/types"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/test/testlogger"
	"github.com/stretchr/testify/require"
)

func TestGetUser(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		conf     config.Config
		token    *idtoken.IDToken
		userInfo *types.UserInfo
		expected types.UserInfo
		err      error
	}{
		{
			name: "ID token identity",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{},
				idtoken.Claims{
					Subject:           "subject",
					PreferredUsername: "username",
					EMail:             "user@example.com",
				},
			),
			expected: types.UserInfo{
				Subject:  "subject",
				Email:    "user@example.com",
				Username: "username",
			},
		},
		{
			name: "groups and roles",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{
					"groups": []any{"group1", "group2"},
					"roles":  []string{"role1", "role2"},
				},
				idtoken.Claims{},
			),
			expected: types.UserInfo{
				Groups: []string{"group1", "group2"},
				Roles:  []string{"role1", "role2"},
			},
		},
		{
			name: "custom groups claim",
			conf: func() config.Config {
				conf := config.Defaults
				conf.OAuth2.GroupsClaim = "groups_direct"

				return conf
			}(),
			token: tokenWithClaims(
				map[string]any{"groups_direct": []string{"group1", "group2"}},
				idtoken.Claims{},
			),
			expected: types.UserInfo{Groups: []string{"group1", "group2"}},
		},
		{
			name: "UserInfo takes precedence and token fills missing fields",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{
					"groups": []string{"token-group"},
					"roles":  []string{"token-role"},
				},
				idtoken.Claims{
					Subject:           "token-subject",
					PreferredUsername: "token-username",
					EMail:             "token@example.com",
				},
			),
			userInfo: &types.UserInfo{
				Subject:  "userinfo-subject",
				Username: "userinfo-username",
				Groups:   []string{"userinfo-group"},
			},
			expected: types.UserInfo{
				Subject:  "userinfo-subject",
				Email:    "token@example.com",
				Username: "userinfo-username",
				Groups:   []string{"userinfo-group"},
				Roles:    []string{"token-role"},
			},
		},
		{
			name: "custom groups claim takes precedence over UserInfo groups",
			conf: func() config.Config {
				conf := config.Defaults
				conf.OAuth2.GroupsClaim = "groups_direct"

				return conf
			}(),
			token:    tokenWithClaims(map[string]any{"groups_direct": []string{"token-group"}}, idtoken.Claims{}),
			userInfo: &types.UserInfo{Groups: []string{"userinfo-group"}},
			expected: types.UserInfo{Groups: []string{"token-group"}},
		},
		{
			name: "UserInfo groups do not replace a missing custom groups claim",
			conf: func() config.Config {
				conf := config.Defaults
				conf.OAuth2.GroupsClaim = "groups_direct"

				return conf
			}(),
			token:    tokenWithClaims(map[string]any{}, idtoken.Claims{}),
			userInfo: &types.UserInfo{Groups: []string{"userinfo-group"}},
			expected: types.UserInfo{},
		},
		{
			name:  "UserInfo without ID token",
			conf:  config.Defaults,
			token: &idtoken.IDToken{},
			userInfo: &types.UserInfo{
				Subject:  "subject",
				Username: "username",
			},
			expected: types.UserInfo{
				Subject:  "subject",
				Username: "username",
			},
		},
		{
			name: "single group and role as string",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{"groups": "group 1,a", "roles": "role1"},
				idtoken.Claims{},
			),
			expected: types.UserInfo{Groups: []string{"group 1,a"}, Roles: []string{"role1"}},
		},
		{
			name: "empty groups string",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{"groups": ""},
				idtoken.Claims{},
			),
			expected: types.UserInfo{Groups: make([]string, 0)},
		},
		{
			name: "invalid groups element",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{"groups": []any{"group1", 1}},
				idtoken.Claims{},
			),
			err: types.ErrInvalidClaimType,
		},
		{
			name: "invalid roles type",
			conf: config.Defaults,
			token: tokenWithClaims(
				map[string]any{"roles": map[string]any{"role1": true}},
				idtoken.Claims{},
			),
			err: types.ErrInvalidClaimType,
		},
		{
			name:     "missing token",
			conf:     config.Defaults,
			token:    nil,
			expected: types.UserInfo{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			provider, err := generic.NewProvider(t.Context(), &tc.conf, http.DefaultClient)
			require.NoError(t, err)

			userData, err := provider.GetUser(t.Context(), slog.New(slog.DiscardHandler), tc.token, tc.userInfo)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.expected, userData)
		})
	}
}

func TestGetUserDoesNotLogRawIDToken(t *testing.T) {
	t.Parallel()

	conf := config.Defaults
	provider, err := generic.NewProvider(t.Context(), &conf, http.DefaultClient)
	require.NoError(t, err)

	logger := testlogger.New()

	const rawIDToken = "secret-raw-id-token"

	_, err = provider.GetUser(t.Context(), logger.Logger(), &idtoken.IDToken{IDToken: rawIDToken}, nil)
	require.NoError(t, err)
	require.Contains(t, logger.String(), "provider returned an ID token, but it was not parsed correctly")
	require.NotContains(t, logger.String(), rawIDToken)
}

func tokenWithClaims(rawClaims map[string]any, claims idtoken.Claims) *idtoken.IDToken {
	claims.Claims = rawClaims

	return &idtoken.IDToken{IDTokenClaims: &claims}
}
