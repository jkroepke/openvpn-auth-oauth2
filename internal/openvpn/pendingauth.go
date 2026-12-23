package openvpn

import (
	"crypto/subtle"
	"sync"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/state"
)

// Reasons of >CLIENT: events that start an authentication.
const (
	clientReasonConnect = "CONNECT"
	clientReasonReauth  = "REAUTH"
)

// pendingAuthLimit caps the number of clients in the table. Above it, the
// oldest entry is dropped, which only ends that client's sign-in.
const pendingAuthLimit = 1 << 16

// pendingAuthTable records, for each OpenVPN client ID, the sign-in link that
// openvpn-auth-oauth2 issued for the client's current authentication.
//
// OpenVPN numbers clients from 0 after every restart, also after SIGUSR1, and
// it applies client-auth to any key state with the given key ID, even one whose
// CONNECT was not sent yet. So the client ID and key ID in a state do not say
// which client a sign-in link was issued for. The table does: a state decides
// a client only while its binding is recorded for that client ID and key ID.
//
// The management reader opens a new slot on CONNECT and REAUTH and removes the
// client ID on DISCONNECT, in the order of the management stream. A worker
// records the binding only for the slot of its own event, so a worker that runs
// after the client is gone records nothing. Accepting or denying for a state
// consumes the binding, so a sign-in link decides a client once.
//
// The table is per management connection and empty after a reconnect: a link
// issued before cannot be checked against the new connection's events.
type pendingAuthTable struct {
	now       func() time.Time
	entries   map[uint64]pendingAuthEntry
	lastPrune time.Time
	maxAge    time.Duration
	nextSlot  uint64
	mu        sync.Mutex
}

type pendingAuthEntry struct {
	created time.Time
	slot    uint64
	kid     uint64
	binding state.Binding
}

func newPendingAuthTable(maxAge time.Duration) *pendingAuthTable {
	return &pendingAuthTable{
		entries: make(map[uint64]pendingAuthEntry),
		maxAge:  maxAge,
		now:     time.Now,
	}
}

// open starts a new authentication of client cid with key kid and returns its
// slot. A sign-in link recorded for an earlier authentication of cid is dropped.
// The new slot has no binding until a sign-in link is issued for it, so when
// the daemon accepts this authentication itself (auth-token bypass, token
// refresh), no sign-in link can decide it.
func (t *pendingAuthTable) open(cid, kid uint64) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	t.pruneLocked(now)

	if _, ok := t.entries[cid]; !ok && len(t.entries) >= pendingAuthLimit {
		t.dropOldestLocked()
	}

	t.nextSlot++
	t.entries[cid] = pendingAuthEntry{created: now, slot: t.nextSlot, kid: kid}

	return t.nextSlot
}

// remove forgets client cid, after OpenVPN reported its disconnect.
func (t *pendingAuthTable) remove(cid uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.entries, cid)
}

// bind records the sign-in link for the authentication in slot. It reports
// false if cid has started another authentication or disconnected since.
func (t *pendingAuthTable) bind(cid, slot uint64, binding state.Binding) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(t.now())

	entry, ok := t.entries[cid]
	if !ok || entry.slot != slot || binding.IsZero() {
		return false
	}

	entry.binding = binding
	t.entries[cid] = entry

	return true
}

// matches reports whether the sign-in link with binding is the one recorded
// for client cid and key kid. It does not consume the link.
func (t *pendingAuthTable) matches(cid, kid uint64, binding state.Binding) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	_, ok := t.lookupLocked(cid, kid, binding)

	return ok
}

// consume removes the sign-in link with binding from client cid and key kid
// and reports whether it was recorded there.
func (t *pendingAuthTable) consume(cid, kid uint64, binding state.Binding) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	entry, ok := t.lookupLocked(cid, kid, binding)
	if !ok {
		return false
	}

	entry.binding = state.Binding{}
	t.entries[cid] = entry

	return true
}

func (t *pendingAuthTable) lookupLocked(cid, kid uint64, binding state.Binding) (pendingAuthEntry, bool) {
	if binding.IsZero() {
		return pendingAuthEntry{}, false
	}

	now := t.now()
	t.pruneLocked(now)

	entry, ok := t.entries[cid]
	if !ok || entry.kid != kid || entry.binding.IsZero() || now.Sub(entry.created) > t.maxAge {
		return pendingAuthEntry{}, false
	}

	if subtle.ConstantTimeCompare(entry.binding[:], binding[:]) != 1 {
		return pendingAuthEntry{}, false
	}

	return entry, true
}

// pruneLocked drops entries older than maxAge. A sign-in link is not valid
// for longer, and in plugin mode a client that never finishes its sign-in
// sends no DISCONNECT.
// It runs at most once per second; lookups check the age of their entry.
func (t *pendingAuthTable) pruneLocked(now time.Time) {
	if now.Sub(t.lastPrune) < time.Second {
		return
	}

	t.lastPrune = now

	for cid, entry := range t.entries {
		if now.Sub(entry.created) > t.maxAge {
			delete(t.entries, cid)
		}
	}
}

func (t *pendingAuthTable) dropOldestLocked() {
	var (
		oldestCID uint64
		oldest    time.Time
		found     bool
	)

	for cid, entry := range t.entries {
		if !found || entry.created.Before(oldest) {
			oldestCID, oldest, found = cid, entry.created, true
		}
	}

	if found {
		delete(t.entries, oldestCID)
	}
}
