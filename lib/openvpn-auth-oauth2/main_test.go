//go:build (darwin || linux || openbsd || freebsd) && cgo

package main

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMaxProcs checks that the plugin limits the threads of the Go runtime
// inside the OpenVPN process.
func TestMaxProcs(t *testing.T) {
	t.Parallel()

	require.LessOrEqual(t, runtime.GOMAXPROCS(0), maxProcs)
}
