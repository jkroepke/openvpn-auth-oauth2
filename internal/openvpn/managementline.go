package openvpn

import (
	"fmt"
	"strings"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
)

// managementLineLimit is the longest line, in bytes without the CR LF, that
// openvpn-auth-oauth2 writes to the OpenVPN management interface.
//
// OpenVPN collects input in a 1024-byte buffer (command_line_new(1024) in
// manage.c). man_read() adds one recv() of up to 256 bytes at a time and only
// then splits off complete lines, so the buffer holds the unfinished line plus
// the whole new chunk. When the buffer overflows, command_line_add() clears it
// and goes on reading: OpenVPN loses the start of the line and runs the rest as
// a command. A line of up to 1024 - 256 bytes can never overflow the buffer,
// even when more lines follow in the same write, as in a client-auth block.
// Do not raise this to 1023: that is only safe for a line that is alone on the
// wire.
const managementLineLimit = config.OpenVPNManagementLineLimit

// checkManagementLine reports whether OpenVPN reads line as written.
//
// OpenVPN drops control bytes from management input (command_line_add() in
// manage.c), so a line with a control byte would reach OpenVPN as a different
// line, for example E\x01ND as END. A line longer than managementLineLimit can
// be split, see there.
func checkManagementLine(line string) error {
	if len(line) > managementLineLimit {
		return fmt.Errorf("%w: %d bytes, at most %d are allowed", ErrManagementLineTooLong, len(line), managementLineLimit)
	}

	for i := range len(line) {
		if line[i] < 0x20 || line[i] == 0x7f {
			return fmt.Errorf("%w: byte 0x%02x at position %d", ErrManagementLineControlByte, line[i], i)
		}
	}

	return nil
}

// checkManagementCommand checks every line of cmd, which may hold several lines
// separated by CR LF, such as a client-auth block.
func checkManagementCommand(cmd string) error {
	for line := range strings.SplitSeq(cmd, "\r\n") {
		if err := checkManagementLine(line); err != nil {
			return err
		}
	}

	return nil
}

// openVPNOptionsError starts OpenVPN's answer to a line that parse_line
// rejects (msg(M_CLIENT, ...) in options.c): "Options error: ..." or
// "Options warning: Bad backslash ...".
const openVPNOptionsError = "ERROR: Options "
