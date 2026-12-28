package types

import (
	"encoding/json"
	"fmt"

	"golang.org/x/oauth2"
)

type UserInfo struct {
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Username string   `json:"preferred_username"` //nolint:tagliatelle // preferred_username is the standard claim for the username.
	Groups   []string `json:"groups"`
	Roles    []string `json:"roles"`
}

// UnmarshalJSON decodes a UserInfo response. Groups and roles can also be a
// single string, see [SingleValueList].
func (u *UserInfo) UnmarshalJSON(data []byte) error {
	type plain UserInfo

	aux := struct {
		*plain

		Groups stringList `json:"groups"`
		Roles  stringList `json:"roles"`
	}{plain: (*plain)(u)}

	if err := json.Unmarshal(data, &aux); err != nil {
		return fmt.Errorf("decode user info: %w", err)
	}

	u.Groups = aux.Groups
	u.Roles = aux.Roles

	return nil
}

// stringList is a JSON list of strings, or a single string.
type stringList []string

// UnmarshalJSON decodes a list of strings or a single string.
func (l *stringList) UnmarshalJSON(data []byte) error {
	var value string

	if len(data) != 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &value); err != nil {
			return fmt.Errorf("decode string: %w", err)
		}

		*l = SingleValueList(value)

		return nil
	}

	if err := json.Unmarshal(data, (*[]string)(l)); err != nil {
		return fmt.Errorf("decode string list: %w", err)
	}

	return nil
}

// SingleValueList returns the list for a groups or roles value that a provider
// sent as a string. Some providers do that if there is exactly one value. The
// string is never split, because a group name may contain any separator.
func SingleValueList(value string) []string {
	if value == "" {
		return make([]string, 0)
	}

	return []string{value}
}

// GetSubject returns the subject identifier from the UserInfo response.
func (u UserInfo) GetSubject() string {
	return u.Subject
}

type ProviderConfig struct {
	oauth2.Endpoint

	AuthCodeOptions []oauth2.AuthCodeOption
	Scopes          []string
}

type CtxNonce struct{}
