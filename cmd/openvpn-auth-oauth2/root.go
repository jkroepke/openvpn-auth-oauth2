// Explicitly disable httpmuxgo121, because Debian build system disables it.
// ref: https://github.com/jkroepke/openvpn-auth-oauth2/issues/680#issuecomment-3686988447
//go:debug httpmuxgo121=0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/config"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/daemon"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/sessionregistry"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/tokenstorage"
	"github.com/jkroepke/openvpn-auth-oauth2/v2/internal/version"
)

type ReturnCode = int

const (
	// ReturnCodeNoError indicates that the program should continue running.
	ReturnCodeNoError ReturnCode = -2
	// ReturnCodeReload indicates that the configuration should be reloaded.
	ReturnCodeReload ReturnCode = -1
	// ReturnCodeOK indicates a successful execution of the program.
	ReturnCodeOK ReturnCode = 0
	// ReturnCodeError indicates an error during execution.
	ReturnCodeError ReturnCode = 1
)

var ErrReload = errors.New("reload")

func main() {
	// Signals that arrive while a reload is being prepared wait here. A full channel drops them.
	termCh := make(chan os.Signal, 8)
	signal.Notify(termCh, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM, SIGUSR1)

	os.Exit(runLoop(os.Args, os.Stdout, termCh)) //nolint:forbidigo // entry point
}

// loadedConfig is a parsed and validated configuration with its logger.
type loadedConfig struct {
	conf   *config.Config
	logger *slog.Logger
}

// preparedDaemon is a daemon that is ready to start. Its token storage doesn't
// use the shared data yet, because the running daemon still does.
type preparedDaemon struct {
	loadedConfig

	tokenStorage tokenstorage.Storage
	runtime      *daemon.Runtime
}

// close releases the token storage of the daemon.
func (d *preparedDaemon) close(ctx context.Context) {
	if err := d.tokenStorage.Close(); err != nil {
		d.logger.LogAttrs(ctx, slog.LevelError, "error closing token storage", slog.Any("err", err))
	}
}

// daemonLoader loads the configuration again and prepares the next daemon for a reload.
type daemonLoader func() (*preparedDaemon, error)

// runLoop is the main entry point for the openvpn-auth-oauth2 daemon.
func runLoop(args []string, stdout io.Writer, termCh <-chan os.Signal) int {
	// Refresh tokens and the session registry describe OpenVPN clients,
	// not the configuration, so they outlive configuration reloads.
	tokenDataStorage := tokenstorage.DataMap{}
	sessions := sessionregistry.New()
	ctx := context.Background()

	conf, logger, rc := initializeConfigAndLogger(args, stdout)
	if rc != ReturnCodeNoError {
		return rc
	}

	current, err := prepareDaemon(ctx, loadedConfig{conf: conf, logger: logger}, sessions, false)
	if err != nil {
		logger.LogAttrs(ctx, slog.LevelError, "daemon initialization failed", slog.Any("err", err))

		return ReturnCodeError
	}

	loadNext := func() (*preparedDaemon, error) {
		conf, logger, err := loadConfigAndLogger(args, stdout)
		if err != nil {
			return nil, err
		}

		return prepareDaemon(ctx, loadedConfig{conf: conf, logger: logger}, sessions, true)
	}

	for {
		returnCode, next := run(ctx, current, tokenDataStorage, termCh, loadNext)
		if returnCode != ReturnCodeReload {
			if next != nil {
				next.close(ctx)
			}

			return returnCode
		}

		current = next
		// Use the reloaded logger for dependencies that log through package-level slog functions.
		slog.SetDefault(current.logger)

		time.Sleep(300 * time.Millisecond) // Wait before reloading configuration
	}
}

// prepareDaemon creates the daemon for a loaded configuration without starting
// it. This contacts the identity provider, and the Valkey server if configured.
// reload is true for every configuration after the first one.
func prepareDaemon(
	ctx context.Context, loaded loadedConfig, sessions *sessionregistry.Registry, reload bool,
) (*preparedDaemon, error) {
	loaded.logger.LogAttrs(
		ctx, slog.LevelDebug, "config",
		slog.String("config", loaded.conf.String()),
	)

	tokenStorage, err := newTokenStorage(loaded.conf)
	if err != nil {
		return nil, fmt.Errorf("error creating token storage: %w", err)
	}

	appRuntime, err := daemon.New(ctx, loaded.logger, loaded.conf, tokenStorage, sessions, reload)
	if err != nil {
		return nil, errors.Join(err, tokenStorage.Close())
	}

	return &preparedDaemon{loadedConfig: loaded, tokenStorage: tokenStorage, runtime: appRuntime}, nil
}

// run runs the main program logic of openvpn-auth-oauth2 for one prepared daemon.
// On a configuration reload, it returns ReturnCodeReload and the next daemon.
func run(
	ctx context.Context, current *preparedDaemon, tokenDataStorage tokenstorage.DataMap,
	termCh <-chan os.Signal, loadNext daemonLoader,
) (ReturnCode, *preparedDaemon) {
	defer current.close(ctx)

	// The in-memory storage keeps its entries in tokenDataStorage, so they
	// survive a configuration reload. Only one storage may use it at a time.
	if inMemory, ok := current.tokenStorage.(*tokenstorage.InMemory); ok {
		if err := inMemory.SetStorage(tokenDataStorage); err != nil {
			current.logger.LogAttrs(ctx, slog.LevelError, "error setting token storage", slog.Any("err", err))

			return ReturnCodeError, nil
		}
	}

	current.runtime.Start(ctx)
	defer current.runtime.Wait()

	current.logger.LogAttrs(
		ctx, slog.LevelInfo,
		"openvpn-auth-oauth2 started with base url "+current.conf.HTTP.BaseURL.String(),
	)

	return handleSignalsAndShutdown(ctx, termCh, current.logger, current.runtime, loadNext)
}

// refreshKeyNamespace separates refresh tokens from other state on a shared
// storage server.
const refreshKeyNamespace = "refresh:"

// newTokenStorage creates the refresh token storage of conf.
func newTokenStorage(conf *config.Config) (tokenstorage.Storage, error) {
	refresh := conf.OAuth2.Refresh

	if refresh.Enabled && conf.Storage.Type == config.StorageTypeValkey {
		storage, err := tokenstorage.NewValkey(
			refresh.Secret.String(), refresh.Expires,
			// Other features may share the server, so refresh tokens get a
			// namespace of their own below the configured prefix.
			conf.Storage.Valkey.URL.String(), conf.Storage.Valkey.KeyPrefix+refreshKeyNamespace,
		)
		if err != nil {
			return nil, fmt.Errorf("create valkey token storage: %w", err)
		}

		return storage, nil
	}

	storage, err := tokenstorage.NewInMemory(refresh.Secret.String(), refresh.Expires)
	if err != nil {
		return nil, fmt.Errorf("create in-memory token storage: %w", err)
	}

	return storage, nil
}

func printVersion(writer io.Writer) {
	//goland:noinspection GoBoolExpressions
	if version.Version == "dev" {
		if buildInfo, ok := debug.ReadBuildInfo(); ok {
			_, _ = fmt.Fprintf(writer, "version: %s\ngo: %s\n", buildInfo.Main.Version, buildInfo.GoVersion)

			return
		}
	}

	_, _ = fmt.Fprintf(writer, "version: %s\ncommit: %s\ndate: %s\ngo: %s\n", version.Version, version.Commit, version.Date, runtime.Version())
}

// setupConfiguration parses the command line arguments and loads the configuration.
func setupConfiguration(args []string, logWriter io.Writer) (*config.Config, error) {
	conf, err := config.New(args, logWriter)
	if err != nil {
		return nil, fmt.Errorf("configuration error: %w", err)
	}

	if err = config.Validate(config.ManagementClient, conf); err != nil {
		return nil, fmt.Errorf("configuration validation error: %w", err)
	}

	return conf, nil
}

// setupLogger initializes the logger based on the configuration.
func setupLogger(conf *config.Config, writer io.Writer) (*slog.Logger, error) {
	opts := &slog.HandlerOptions{
		AddSource: false,
		Level:     conf.Log.Level,
	}

	switch conf.Log.Format {
	case "json":
		return slog.New(slog.NewJSONHandler(writer, opts)), nil
	case "console":
		return slog.New(slog.NewTextHandler(writer, opts)), nil
	case "syslog":
		return newSyslogLogger(conf.Log.Level)
	default:
		return nil, fmt.Errorf("unknown log format: %s", conf.Log.Format)
	}
}

// initializeConfigAndLogger handles configuration parsing and logger setup.
func initializeConfigAndLogger(args []string, stdout io.Writer) (*config.Config, *slog.Logger, ReturnCode) {
	conf, logger, err := loadConfigAndLogger(args, stdout)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, nil, ReturnCodeOK
		}

		if errors.Is(err, config.ErrVersion) {
			printVersion(stdout)

			return nil, nil, ReturnCodeOK
		}

		_, _ = fmt.Fprintln(stdout, err.Error())

		return nil, nil, ReturnCodeError
	}

	// Use the configured logger for dependencies that log through package-level slog functions.
	slog.SetDefault(logger)

	return conf, logger, ReturnCodeNoError
}

// loadConfigAndLogger parses and validates the configuration and creates its logger
// without changing any process-wide state.
func loadConfigAndLogger(args []string, stdout io.Writer) (*config.Config, *slog.Logger, error) {
	conf, err := setupConfiguration(args, stdout)
	if err != nil {
		return nil, nil, err
	}

	logger, err := setupLogger(conf, stdout)
	if err != nil {
		return nil, nil, fmt.Errorf("error setupConfiguration logging: %w", err)
	}

	return conf, logger, nil
}

// handleSignalsAndShutdown manages the main event loop for signals and shutdown.
func handleSignalsAndShutdown(
	ctx context.Context,
	termCh <-chan os.Signal,
	logger *slog.Logger,
	appRuntime *daemon.Runtime,
	loadNext daemonLoader,
) (ReturnCode, *preparedDaemon) {
	for {
		select {
		case <-appRuntime.Done():
			return handleContextDone(ctx, logger, appRuntime.Err()), nil
		case sig := <-termCh:
			next := handleSignal(ctx, sig, logger, appRuntime, loadNext)
			if next == nil {
				continue
			}

			// This runtime is stopping, so a signal that arrived in the
			// meantime is for the next daemon. Reading it here would lose it.
			<-appRuntime.Done()

			return handleContextDone(ctx, logger, appRuntime.Err()), next
		}
	}
}

// handleContextDone processes context cancellation and returns appropriate return code.
func handleContextDone(ctx context.Context, logger *slog.Logger, err error) ReturnCode {
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return ReturnCodeOK
		}

		if errors.Is(err, ErrReload) {
			return ReturnCodeReload
		}

		logger.ErrorContext(ctx, err.Error())

		return ReturnCodeError
	}

	return ReturnCodeOK
}

// handleSignal processes incoming OS signals.
// For SIGUSR1, it returns the next daemon if the runtime was stopped for a reload.
func handleSignal(
	ctx context.Context,
	sig os.Signal,
	logger *slog.Logger,
	appRuntime *daemon.Runtime,
	loadNext daemonLoader,
) *preparedDaemon {
	logger.LogAttrs(ctx, slog.LevelInfo, "receiving signal: "+sig.String())

	switch sig {
	case syscall.SIGHUP:
		if err := appRuntime.Reload(ctx); err != nil {
			// A renewal hook may signal before both files are written.
			logger.LogAttrs(
				ctx, slog.LevelError, "TLS certificate reload failed, keeping current certificate",
				slog.Any("err", err),
			)
		}
	case SIGUSR1:
		logger.LogAttrs(ctx, slog.LevelInfo, "reloading configuration")

		next, err := loadNext()
		if err != nil {
			logger.LogAttrs(
				ctx, slog.LevelError, "configuration reload failed, keeping current configuration",
				slog.Any("err", err),
			)

			return nil
		}

		appRuntime.Stop(ErrReload)

		return next
	default:
		appRuntime.Stop(nil)
	}

	return nil
}
