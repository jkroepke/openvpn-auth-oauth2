package openvpn

import (
	"testing"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestPendingAuthTable(now *time.Time) *pendingAuthTable {
	table := newPendingAuthTable(4 * time.Minute)
	table.now = func() time.Time { return *now }

	return table
}

func TestPendingAuthTableBindAndConsume(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	table := newTestPendingAuthTable(&now)
	binding := state.Binding{1}

	slot := table.open(0, 1)
	require.True(t, table.bind(0, slot, binding))

	assert.False(t, table.matches(0, 2, binding), "other key ID")
	assert.False(t, table.matches(1, 1, binding), "other client ID")
	assert.False(t, table.matches(0, 1, state.Binding{2}), "other link")
	assert.False(t, table.matches(0, 1, state.Binding{}), "zero binding")
	assert.True(t, table.matches(0, 1, binding))

	require.True(t, table.consume(0, 1, binding))
	assert.False(t, table.consume(0, 1, binding), "a link decides a client once")
	assert.False(t, table.matches(0, 1, binding))
}

// After an OpenVPN restart, the new holder of a client ID must not be decided
// by a link issued for the previous one.
func TestPendingAuthTableNewAuthenticationDropsOldLink(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)

	for name, restart := range map[string]func(*pendingAuthTable){
		"disconnect and connect": func(table *pendingAuthTable) {
			table.remove(0)
			table.open(0, 1)
		},
		"connect without disconnect": func(table *pendingAuthTable) {
			table.open(0, 1)
		},
		// A REAUTH answered by silent refresh opens a slot but records no link.
		"reauth": func(table *pendingAuthTable) {
			table.open(0, 2)
		},
		"disconnect only": func(table *pendingAuthTable) {
			table.remove(0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			table := newTestPendingAuthTable(&now)
			binding := state.Binding{1}

			require.True(t, table.bind(0, table.open(0, 1), binding))

			restart(table)

			assert.False(t, table.matches(0, 1, binding))
			assert.False(t, table.matches(0, 2, binding))
			assert.False(t, table.consume(0, 1, binding))
		})
	}
}

// A worker that runs after its client started another authentication or
// disconnected must not record its link.
func TestPendingAuthTableStaleWorkerRecordsNothing(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	table := newTestPendingAuthTable(&now)

	oldSlot := table.open(0, 1)
	table.remove(0)
	assert.False(t, table.bind(0, oldSlot, state.Binding{1}), "after disconnect")

	table.open(0, 1)
	assert.False(t, table.bind(0, oldSlot, state.Binding{1}), "after a new connect")
	assert.False(t, table.matches(0, 1, state.Binding{1}))
}

func TestPendingAuthTableExpires(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	table := newTestPendingAuthTable(&now)
	binding := state.Binding{1}

	require.True(t, table.bind(0, table.open(0, 1), binding))

	now = now.Add(4*time.Minute + time.Second)

	assert.False(t, table.matches(0, 1, binding))

	table.open(1, 1)

	table.mu.Lock()
	_, ok := table.entries[0]
	table.mu.Unlock()

	assert.False(t, ok, "expired entries are pruned on insert")
}

func TestPendingAuthTableLimit(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	table := newTestPendingAuthTable(&now)

	for cid := range uint64(pendingAuthLimit) {
		table.open(cid, 1)
	}

	now = now.Add(time.Millisecond)

	table.open(pendingAuthLimit, 1)

	table.mu.Lock()
	defer table.mu.Unlock()

	assert.Len(t, table.entries, pendingAuthLimit)
	assert.Contains(t, table.entries, uint64(pendingAuthLimit))
}
