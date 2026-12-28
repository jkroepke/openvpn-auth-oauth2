package types_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func TestSliceUnmarshalText(t *testing.T) {
	t.Parallel()

	slice := types.StringSlice{}

	require.NoError(t, slice.UnmarshalText([]byte("a,b,c,d")))

	assert.Equal(t, types.StringSlice{"a", "b", "c", "d"}, slice)
}

func TestSliceUnmarshalTextEmptyAndSpaces(t *testing.T) {
	t.Parallel()

	slice := types.StringSlice{"previous"}

	require.NoError(t, slice.UnmarshalText([]byte("a, b ,c")))
	assert.Equal(t, types.StringSlice{"a", "b", "c"}, slice)

	require.NoError(t, slice.UnmarshalText(nil))
	assert.Empty(t, slice)

	regexpSlice := types.RegexpSlice{regexp.MustCompile("previous")}

	require.NoError(t, regexpSlice.UnmarshalText([]byte("")))
	assert.Empty(t, regexpSlice)
}

func TestSliceMarshalText(t *testing.T) {
	t.Parallel()

	slice, err := types.StringSlice{"a", "b", "c", "d"}.MarshalText()

	require.NoError(t, err)

	assert.Equal(t, []byte("a,b,c,d"), slice)
}

func TestSliceUnmarshalJSON(t *testing.T) {
	t.Parallel()

	slice := types.StringSlice{}

	require.NoError(t, json.NewDecoder(strings.NewReader(`["a","b","c","d"]`)).Decode(&slice))

	assert.Equal(t, types.StringSlice{"a", "b", "c", "d"}, slice)
}

func TestSliceUnmarshalYAML(t *testing.T) {
	t.Parallel()

	slice := types.StringSlice{}

	require.NoError(t, yaml.NewDecoder(strings.NewReader("- a\n- b\n- c\n- d\n")).Decode(&slice))

	assert.Equal(t, types.StringSlice{"a", "b", "c", "d"}, slice)
}

func TestRegexpSliceUnmarshalText(t *testing.T) {
	t.Parallel()

	slice := types.RegexpSlice{}

	require.NoError(t, slice.UnmarshalText([]byte("a,b,c,d")))

	//goland:noinspection RegExpUnnecessaryNonCapturingGroup
	assert.Equal(t, types.RegexpSlice{regexp.MustCompile("^(?:a)$"), regexp.MustCompile("^(?:b)$"), regexp.MustCompile("^(?:c)$"), regexp.MustCompile("^(?:d)$")}, slice)
}

func TestRegexpSliceUnmarshalTextError(t *testing.T) {
	t.Parallel()

	slice := types.RegexpSlice{}

	require.EqualError(t, slice.UnmarshalText([]byte("^(a,b,c,d")), "error parsing regexp: missing closing ): `^(?:^(a)$`")
}

func TestRegexpSliceMarshalText(t *testing.T) {
	t.Parallel()

	slice, err := types.RegexpSlice{regexp.MustCompile("a"), regexp.MustCompile("b"), regexp.MustCompile("c"), regexp.MustCompile("d")}.MarshalText()

	require.NoError(t, err)

	assert.Equal(t, []byte("a,b,c,d"), slice)
}

func TestRegexpSliceUnmarshalJSON(t *testing.T) {
	t.Parallel()

	slice := types.RegexpSlice{}

	require.EqualError(t, json.NewDecoder(strings.NewReader(`["^(a","b","c","d"]`)).Decode(&slice), "error parsing regexp: missing closing ): `^(?:^(a)$`")
}

func TestRegexpSliceUnmarshalYAML(t *testing.T) {
	t.Parallel()

	slice := types.RegexpSlice{}

	// yaml/v4 wraps errors returned by custom unmarshalers with position information.
	require.ErrorContains(t, yaml.NewDecoder(strings.NewReader("- \"^(a\"\n- b\n- c\n- d\n")).Decode(&slice), "line 1: error parsing regexp: missing closing ): `^(?:^(a)$`")
}
