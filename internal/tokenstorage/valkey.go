package tokenstorage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"
)

// valkeyTimeout bounds each command. Each OpenVPN client event waits for it
// before the interactive login is offered, so a stalled server must fail
// fast instead of blocking the management workers until OpenVPN gives up.
const valkeyTimeout = 2 * time.Second

// ErrInvalidValkeyURL is returned for a URL that can't be parsed. The parse
// error itself is dropped, because it may contain the password.
var ErrInvalidValkeyURL = errors.New("invalid valkey url")

// Valkey stores encrypted tokens on a Valkey or Redis server, so several
// openvpn-auth-oauth2 instances can share them and they survive a restart.
//
// Tokens are encrypted before they leave the process. The server only sees
// ciphertext and expires each entry itself.
type Valkey struct {
	client    valkey.Client
	codec     codec
	keyPrefix string
	expires   time.Duration
	timeout   time.Duration
}

// NewValkey connects to the Valkey or Redis server at serverURL and returns a
// token storage that keeps its entries under keyPrefix.
//
// serverURL has the form valkey[s]://[[user]:password@]host[:port][/db] or
// unix://[[user]:password@]/path/to/socket[?db=n]. The schemes redis:// and
// rediss:// are accepted as well. Add ?master_set=<name> to connect through
// Sentinel and &addr=<host:port> for each further address.
func NewValkey(encryptionKey string, expires time.Duration, serverURL, keyPrefix string) (*Valkey, error) {
	tokenCodec, err := newCodec(encryptionKey, expires)
	if err != nil {
		return nil, err
	}

	option, err := ParseValkeyURL(serverURL)
	if err != nil {
		return nil, err
	}

	client, err := valkey.NewClient(option)
	if err != nil {
		return nil, fmt.Errorf("connect to valkey: %w", err)
	}

	return &Valkey{
		client:    client,
		codec:     tokenCodec,
		keyPrefix: keyPrefix,
		expires:   expires,
		timeout:   valkeyTimeout,
	}, nil
}

// ParseValkeyURL returns the client options for serverURL, see [NewValkey].
func ParseValkeyURL(serverURL string) (valkey.ClientOption, error) {
	option, err := valkey.ParseURL(serverURL)
	if err != nil {
		return valkey.ClientOption{}, ErrInvalidValkeyURL
	}

	// Every token is read once per reconnect; a client-side cache would only
	// keep ciphertext in memory that may already be deleted on the server.
	option.DisableCache = true

	// A read-only command is retried on network errors until its context
	// ends. Fail at once instead, so an unreachable server costs no more
	// than a connection attempt.
	option.DisableRetry = true

	if option.Sentinel.MasterSet != "" {
		// The URL names the Sentinels, but valkey-go takes TLS and
		// credentials for them from the Sentinel options only.
		option.Sentinel.Username = option.Username
		option.Sentinel.Password = option.Password

		if option.TLSConfig != nil {
			// The URL host is a Sentinel, not the master that Sentinel
			// returns. Without a fixed name, each connection verifies the
			// certificate against the address it dials.
			option.TLSConfig.ServerName = ""
			option.Sentinel.TLSConfig = option.TLSConfig.Clone()
		}
	}

	return option, nil
}

// Set stores the encrypted token for client. The server deletes it after the
// configured expiration.
func (s *Valkey) Set(ctx context.Context, client, token string) error {
	encryptedBytes, err := s.codec.seal(client, token)
	if err != nil {
		return err
	}

	cmd := s.client.B().Set().
		Key(s.key(client)).
		Value(valkey.BinaryString(encryptedBytes)).
		PxMilliseconds(s.expires.Milliseconds()).
		Build()

	if err = s.do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey set: %w", err)
	}

	return nil
}

// Get returns the decrypted token for client.
// It returns ErrNotExists if the token does not exist or has expired.
func (s *Valkey) Get(ctx context.Context, client string) (string, error) {
	data, err := s.do(ctx, s.client.B().Get().Key(s.key(client)).Build()).AsBytes()
	if err != nil {
		return "", s.readError("get", err)
	}

	return s.codec.open(client, data)
}

// Consume returns the decrypted token for client and deletes it in the same
// command, so a token is consumed at most once across all instances.
// It returns ErrNotExists if the token does not exist or has expired.
func (s *Valkey) Consume(ctx context.Context, client string) (string, error) {
	data, err := s.do(ctx, s.client.B().Getdel().Key(s.key(client)).Build()).AsBytes()
	if err != nil {
		return "", s.readError("getdel", err)
	}

	return s.codec.open(client, data)
}

// Delete removes the token for client.
func (s *Valkey) Delete(ctx context.Context, client string) error {
	if err := s.do(ctx, s.client.B().Del().Key(s.key(client)).Build()).Error(); err != nil {
		return fmt.Errorf("valkey del: %w", err)
	}

	return nil
}

// Close closes the connections to the server.
func (s *Valkey) Close() error {
	s.client.Close()

	return nil
}

// do runs cmd with the command timeout.
func (s *Valkey) do(ctx context.Context, cmd valkey.Completed) valkey.ValkeyResult {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	return s.client.Do(ctx, cmd)
}

// key returns the server key of client. The client identifier is hashed,
// because it is an OpenVPN session ID or client ID.
func (s *Valkey) key(client string) string {
	return s.keyPrefix + s.codec.hashKey(client)
}

// readError maps a missing key to ErrNotExists.
func (s *Valkey) readError(command string, err error) error {
	if valkey.IsValkeyNil(err) {
		return ErrNotExists
	}

	return fmt.Errorf("valkey %s: %w", command, err)
}
