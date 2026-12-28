package openvpn

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	// passThroughBacklogLimit is the number of bytes that may wait for the
	// pass-through client. It has to absorb bursts of real-time notifications.
	passThroughBacklogLimit = 4 << 20
	// passThroughWriteSize is the number of bytes that the client has to take
	// within writeTimeout.
	passThroughWriteSize = 16 << 10
)

var errPassThroughClientTooSlow = errors.New("pass-through: client does not read its messages, closing connection")

// passThroughSession is the connection of an authenticated pass-through client.
// Only its own goroutine writes to the connection, so a client that stops
// reading blocks nobody else.
type passThroughSession struct {
	conn    net.Conn
	err     error
	wake    chan struct{}
	done    chan struct{}
	written chan struct{}
	backlog []byte
	mu      sync.Mutex
}

func newPassThroughSession(conn net.Conn) *passThroughSession {
	session := &passThroughSession{
		conn:    conn,
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
		written: make(chan struct{}),
	}

	go session.writeQueue()

	return session
}

// enqueue queues message without blocking. If the backlog is too large, it
// closes the connection.
func (s *passThroughSession) enqueue(message string) {
	s.mu.Lock()
	full := len(s.backlog)+len(message) > passThroughBacklogLimit

	if !full && s.err == nil {
		s.backlog = append(append(s.backlog, message...), "\r\n"...)
	}
	s.mu.Unlock()

	if full {
		s.fail(errPassThroughClientTooSlow)

		return
	}

	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// finish writes the messages that are still queued and returns the error that
// ended the session early, if any.
func (s *passThroughSession) finish() error {
	close(s.done)
	<-s.written

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

// fail records the first error and closes the connection, which also ends the
// read loop of the client.
func (s *passThroughSession) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.err != nil {
		return
	}

	s.err = err
	_ = s.conn.Close()
}

func (s *passThroughSession) writeQueue() {
	defer close(s.written)

	for {
		select {
		case <-s.wake:
			if !s.writeBacklog() {
				return
			}
		case <-s.done:
			s.writeBacklog()

			return
		}
	}
}

// writeBacklog writes all queued messages. Messages that arrive in the
// meantime go out together, so a burst needs few writes.
func (s *passThroughSession) writeBacklog() bool {
	for {
		s.mu.Lock()
		backlog := s.backlog
		s.backlog = nil
		s.mu.Unlock()

		if len(backlog) == 0 {
			return true
		}

		for chunk := range slices.Chunk(backlog, passThroughWriteSize) {
			_ = s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))

			if _, err := s.conn.Write(chunk); err != nil {
				s.fail(fmt.Errorf("pass-through: unable to write message to client: %w", err))

				return false
			}
		}
	}
}
