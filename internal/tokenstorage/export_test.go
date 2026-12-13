package tokenstorage

import "time"

// SetTimeout replaces the command timeout, so tests of an unreachable
// server do not wait for the default.
func (s *Valkey) SetTimeout(timeout time.Duration) {
	s.timeout = timeout
}

// ServerKey returns the server key of client.
func (s *Valkey) ServerKey(client string) string {
	return s.key(client)
}
