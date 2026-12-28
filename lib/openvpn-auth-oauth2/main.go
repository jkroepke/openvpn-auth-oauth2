//go:build (darwin || linux || openbsd || freebsd) && cgo

package main

/*
#cgo CFLAGS: -I./include
#include <openvpn-plugin.h>
#include <unistd.h>

// load_pid is the process that loaded the plugin and started the Go runtime.
static pid_t load_pid;

__attribute__((constructor)) static void remember_load_pid(void) {
    load_pid = getpid();
}

int openvpn_plugin_open_v3_go(
    int version,
    const struct openvpn_plugin_args_open_in *arguments,
    struct openvpn_plugin_args_open_return *retptr
);

int openvpn_plugin_func_v3_go(
    int version,
    const struct openvpn_plugin_args_func_in *arguments,
    struct openvpn_plugin_args_func_return *retptr
);

extern int openvpn_plugin_open_v3(
    const int version,
    const struct openvpn_plugin_args_open_in *arguments,
    struct openvpn_plugin_args_open_return *retptr
) {
    // OpenVPN loads plugins before the daemon option forks. The threads of the
    // Go runtime don't survive a fork, so no Go code may run in the new process.
    if (getpid() != load_pid) {
        if (arguments != NULL && arguments->callbacks != NULL && arguments->callbacks->plugin_log != NULL) {
            arguments->callbacks->plugin_log(
                PLOG_ERR, "openvpn-auth-oauth2",
                "the plugin does not work if OpenVPN forks into the background. "
                "Remove the daemon option and run OpenVPN in the foreground."
            );
        }

        return OPENVPN_PLUGIN_FUNC_ERROR;
    }

    return openvpn_plugin_open_v3_go(version, arguments, retptr);
}

extern int openvpn_plugin_func_v3(
    const int version,
    const struct openvpn_plugin_args_func_in *arguments,
    struct openvpn_plugin_args_func_return *retptr
) {
    return openvpn_plugin_func_v3_go(version, arguments, retptr);
}
*/
import "C"

import (
	"runtime"
	"runtime/debug"
)

// memoryLimit is the soft memory limit for the Go runtime (256 MiB).
// Because this plugin runs inside the OpenVPN server process, a bounded
// heap prevents the Go GC from consuming too much of the host's memory.
const memoryLimit int64 = 256 * 1024 * 1024

// maxProcs is the maximum number of threads that run Go code at the same time.
// The OpenVPN server units of the distributions set LimitNPROC=10, which counts
// threads once OpenVPN has switched to an unprivileged user. If the Go runtime
// can't start a thread, it aborts the whole OpenVPN process. By default, the
// runtime starts more threads the more CPU cores the host has.
const maxProcs = 2

// main function as required by Go for building a shared library.
func main() {
	// This function is here to satisfy Go's requirement of having a main function.
	// The main functionality is implemented in the openvpn_plugin_open_v3 function,
	// which will be called from C.
}

//nolint:gochecknoinits
func init() {
	debug.SetMemoryLimit(memoryLimit)

	if runtime.GOMAXPROCS(0) > maxProcs {
		runtime.GOMAXPROCS(maxProcs)
	}
}
