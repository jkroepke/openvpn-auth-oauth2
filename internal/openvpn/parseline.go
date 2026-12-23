package openvpn

const (
	// openVPNMaxParameters is MAX_PARMS in OpenVPN's options.h. The management
	// interface passes it to parse_line(), which ignores further parameters.
	openVPNMaxParameters = 16
	// openVPNParameterSize is OPTION_PARM_SIZE in OpenVPN's options.h.
	// parse_line() rejects a line with a parameter longer than this.
	openVPNParameterSize = 256
)

type parseLineState int

const (
	parseStateInitial parseLineState = iota
	parseStateUnquoted
	parseStateQuoted
	parseStateSingleQuoted
	parseStateDone
)

// openVPNParseLine returns the parameters that the OpenVPN management
// interface dispatches for line. ok is false if OpenVPN dispatches no command:
// for an empty line, a comment, or a line that parse_line() rejects (bad
// backslash, unclosed quote, parameter longer than 256 bytes).
//
// It mirrors OpenVPN: command_line_add() in manage.c drops every byte that is
// neither printable (>= 32, except DEL) nor a newline, then parse_line() in
// options_parse.c splits the line into parameters, resolving double quotes,
// single quotes and backslash escapes. So '"client-auth-nt"' and
// "client\x01-auth-nt" both name the command client-auth-nt.
//
//nolint:cyclop // keeps the order of checks in OpenVPN's parse_line.
func openVPNParseLine(line string) ([]string, bool) {
	var (
		params    []string
		parameter = make([]byte, 0, openVPNParameterSize)
		backslash bool
		state     = parseStateInitial
	)

	// parse_line also processes the terminating NUL, which counts as space.
	for i := 0; i <= len(line) && len(params) < openVPNMaxParameters; i++ {
		var char byte

		if i < len(line) {
			char = line[i]
			if char < 32 || char == 127 {
				continue // dropped by command_line_add
			}
		}

		if !backslash && char == '\\' && state != parseStateSingleQuoted {
			backslash = true

			continue
		}

		out, next, comment := parseLineStep(state, char, backslash)
		if comment {
			break
		}

		if next == parseStateDone {
			params = append(params, string(parameter))
			parameter = parameter[:0]
			next = parseStateInitial
		}

		// parse_line rejects the whole line on a backslash before any other
		// character than a backslash, a double quote or a space.
		if backslash && out != 0 && out != '\\' && out != '"' && !isOpenVPNSpace(out) {
			return nil, false
		}

		backslash = false
		state = next

		if out != 0 {
			if len(parameter) >= openVPNParameterSize {
				return nil, false
			}

			parameter = append(parameter, out)
		}
	}

	// parse_line rejects the line unless it ends between parameters: an open
	// quote, or an unquoted parameter ending in a backslash ("x\"), is a
	// "Residual parse state" error. The loop above only stops early after
	// openVPNMaxParameters parameters or on a comment, both in the initial state.
	if state != parseStateInitial {
		return nil, false
	}

	return params, len(params) > 0
}

// parseLineStep is one step of the state machine of OpenVPN's parse_line(). It
// returns the byte to append to the current parameter, if any, the next state,
// and whether a comment starts, which ends the line.
//
//nolint:cyclop // a direct port of the parse_line state machine.
func parseLineStep(state parseLineState, char byte, backslash bool) (byte, parseLineState, bool) {
	switch state {
	case parseStateInitial:
		switch {
		case isOpenVPNSpace(char):
			return 0, parseStateInitial, false
		case char == ';' || char == '#':
			return 0, parseStateInitial, true
		case !backslash && char == '"':
			return 0, parseStateQuoted, false
		case !backslash && char == '\'':
			return 0, parseStateSingleQuoted, false
		default:
			return char, parseStateUnquoted, false
		}
	case parseStateUnquoted:
		if !backslash && isOpenVPNSpace(char) {
			return 0, parseStateDone, false
		}
	case parseStateQuoted:
		if !backslash && char == '"' {
			return 0, parseStateDone, false
		}
	case parseStateSingleQuoted:
		if char == '\'' {
			return 0, parseStateDone, false
		}
	case parseStateDone:
	}

	return char, state, false
}

// openVPNCommandName returns the command name that the OpenVPN management
// interface dispatches for line, see openVPNParseLine.
func openVPNCommandName(line string) (string, bool) {
	params, ok := openVPNParseLine(line)
	if !ok {
		return "", false
	}

	return params[0], true
}

// isOpenVPNSpace mirrors space() in OpenVPN's options_parse.c for the bytes
// that remain after command_line_add.
func isOpenVPNSpace(c byte) bool {
	return c == 0 || c == ' '
}
