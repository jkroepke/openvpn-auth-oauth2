//go:build (darwin || linux || openbsd || freebsd) && cgo

package client

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/management"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/lib/openvpn-auth-oauth2/internal/util"
)

const (
	AuthControlFileEnvKey      = "auth_control_file"
	AuthPendingFileEnvKey      = "auth_pending_file"
	AuthFailedReasonFileEnvKey = "auth_failed_reason_file"
)

var (
	ErrNotRegularFile        = errors.New("not a regular file with a single link")
	ErrAuthControlFileNotSet = errors.New("auth_control_file not set")
	ErrAuthPendingFileNotSet = errors.New("auth_pending_file not set")
	ErrUnsafeEnvVar          = errors.New("environment variable contains CR or LF")
)

type Client struct {
	env util.List

	AuthFailedReasonFile string
	AuthPendingFile      string
	AuthControlFile      string
	ClientConfig         string

	ClientID      uint64 // A unique identifier for the client
	KeyID         uint64 // The number of the client's authentication, starting at 0
	estimatedSize int    // Pre-calculated size for buildMessage() method
}

func NewClient(clientID uint64, envArray util.List) (*Client, error) {
	client := &Client{
		env:      envArray,
		ClientID: clientID,
		// Initialize base size: "\r\n>CLIENT:ENV,END"
		estimatedSize: 19 + len(strconv.FormatUint(clientID, 10)),
	}

	for key, value := range envArray {
		switch key {
		case AuthFailedReasonFileEnvKey:
			client.AuthFailedReasonFile = value
		case AuthPendingFileEnvKey:
			client.AuthPendingFile = value
		case AuthControlFileEnvKey:
			client.AuthControlFile = value
		default:
			if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
				return nil, fmt.Errorf("%w: %q", ErrUnsafeEnvVar, key)
			}

			client.estimatedSize += len(key) + len(value) + 15
		}
	}

	return client, nil
}

func (c *Client) GetConnectMessage() string {
	return c.buildMessage(">CLIENT:CONNECT,", true)
}

// GetReauthMessage returns the message for a renegotiation of a client that was
// accepted before.
func (c *Client) GetReauthMessage() string {
	return c.buildMessage(">CLIENT:REAUTH,", true)
}

func (c *Client) GetDisconnectMessage() string {
	return c.buildMessage(">CLIENT:DISCONNECT,", false)
}

func (c *Client) WriteToAuthFile(auth string) error {
	if c.AuthControlFile == "" {
		return ErrAuthControlFileNotSet
	}

	if err := writeExistingFile(c.AuthControlFile, []byte(auth)); err != nil {
		return fmt.Errorf("write to file %s: %w", c.AuthControlFile, err)
	}

	return nil
}

func (c *Client) WriteAuthFailedReason(reason string) error {
	if c.AuthFailedReasonFile == "" {
		return nil
	}

	if err := writeExistingFile(c.AuthFailedReasonFile, []byte(reason)); err != nil {
		return fmt.Errorf("write to failed reason file %s: %w", c.AuthFailedReasonFile, err)
	}

	return nil
}

// WriteAuthPending writes the auth_pending_file can be written, which causes the openvpn
// server to send a pending auth request to the client. See doc/management.txt
// for more details on this authentication mechanism. The format of the
// auth_pending_file is
// line 1: timeout in seconds
// line 2: Pending auth method the client needs to support (e.g. webauth)
// line 3: EXTRA (e.g. WEB_AUTH::http://www.example.com)
func (c *Client) WriteAuthPending(resp *management.Response) error {
	if c.AuthPendingFile == "" {
		return ErrAuthPendingFileNotSet
	}

	pendingData := fmt.Sprintf("%s\nwebauth\n%s\n", resp.Timeout, resp.Message)
	if err := writeExistingFile(c.AuthPendingFile, []byte(pendingData)); err != nil {
		return fmt.Errorf("write to pending file %s: %w", c.AuthPendingFile, err)
	}

	return nil
}

// buildMessage constructs a management-protocol message with the given header
// and appends all non-internal environment variables as CLIENT:ENV lines.
func (c *Client) buildMessage(header string, includeKeyID bool) string {
	sb := strings.Builder{}

	estimatedSize := len(header) + c.estimatedSize
	if includeKeyID {
		estimatedSize += 21 // comma plus the longest base-10 uint64
	}

	sb.Grow(estimatedSize)

	sb.WriteString(header)

	var numberBuffer [20]byte

	_, _ = sb.Write(strconv.AppendUint(numberBuffer[:0], c.ClientID, 10))

	if includeKeyID {
		sb.WriteByte(',')
		_, _ = sb.Write(strconv.AppendUint(numberBuffer[:0], c.KeyID, 10))
	}

	for key, value := range c.env {
		if key == AuthControlFileEnvKey || key == AuthPendingFileEnvKey || key == AuthFailedReasonFileEnvKey {
			continue
		}

		sb.WriteString("\r\n>CLIENT:ENV,")
		sb.WriteString(key)
		sb.WriteString("=")
		sb.WriteString(value)
	}

	sb.WriteString("\r\n>CLIENT:ENV,END")

	return sb.String()
}

// writeExistingFile replaces the content of the file at path, which OpenVPN
// created for this authentication (key_state_gen_auth_control_files() opens it
// with O_CREAT|O_EXCL). The answer may come minutes later, after OpenVPN
// deleted the file, and the file is usually in a world-writable directory such
// as /tmp, so:
//
//   - the file is never created: a missing file means OpenVPN no longer waits;
//   - a symlink is not followed (O_NOFOLLOW);
//   - the open does not block on a FIFO (O_NONBLOCK);
//   - nothing is truncated before the opened file is checked to be a regular
//     file with a single link, so a hard link to another file is not changed.
func writeExistingFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || uint64(stat.Nlink) != 1 { //nolint:unconvert // Nlink is uint16 on darwin, uint32 on freebsd
		return ErrNotRegularFile
	}

	if err = file.Truncate(0); err != nil {
		return fmt.Errorf("truncate: %w", err)
	}

	if _, err = file.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	if err = file.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}

	return nil
}
