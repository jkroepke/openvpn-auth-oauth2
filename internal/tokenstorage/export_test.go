package tokenstorage

import "time"

// SetTimeout replaces the command timeout, so tests of an unreachable
// server do not wait for the default.
func (s *Valkey) SetTimeout(timeout time.Duration) {
	s.timeout = timeout
}
