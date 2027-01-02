package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/illmouse/wgoctopus/internal/api"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/keeper"
	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/pull"
	"github.com/illmouse/wgoctopus/internal/store"
)

var version = "dev"

type secret string

func (secret) String() string       { return "[redacted]" }
func (secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

type config struct {
	Listen                                                    string
	Token                                                     secret
	StateDir, DaemonBin, SockDir, IPTablesBin, LogLevel       string
	MetricsPublic, AllowPublicListen, ShowVersion, HopEnabled bool
	ReviewedExecution, OwnedTUN, CheckState                   bool
	ApplyTimeout                                              time.Duration
	KeeperInterval                                            time.Duration
	KeeperDisable                                             bool
	PullServer, PullUser, PullKeyFile, PullHostKey            string
}

func parseConfig(args []string, getenv func(string) string) (config, error) {
	var c config
	fs := flag.NewFlagSet("wgoctopus-agent", flag.ContinueOnError)
	managedTrial := fs.Bool("managed-trial", false, "start a supervisor-managed trial (not yet available)")
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", getenvDefault(getenv, "WGOCTOPUS_LISTEN", ""), "management listen address (required)")
	token := fs.String("token", getenv("WGOCTOPUS_TOKEN"), "bearer token")
	tokenFile := fs.String("token-file", "", "read bearer token from file")
	fs.StringVar(&c.StateDir, "state-dir", getenvDefault(getenv, "WGOCTOPUS_STATE_DIR", "/var/lib/wgoctopus"), "state directory")
	fs.StringVar(&c.DaemonBin, "daemon-bin", "amneziawg-go", "AWG daemon executable")
	fs.BoolVar(&c.OwnedTUN, "owned-tun", strings.EqualFold(getenv("WGOCTOPUS_OWNED_TUN"), "true"), "create and own daemon TUN interfaces (requires compatible daemon)")
	fs.StringVar(&c.SockDir, "sock-dir", "/var/run/amneziawg", "AWG UAPI socket directory")
	fs.StringVar(&c.IPTablesBin, "iptables-bin", "iptables", "iptables executable")
	fs.BoolVar(&c.ReviewedExecution, "reviewed-execution", strings.EqualFold(getenv("WGOCTOPUS_REVIEWED_EXECUTION"), "true"), "enable frozen reviewed node transactions (requires separate acceptance)")
	fs.BoolVar(&c.HopEnabled, "hop-enabled", strings.EqualFold(getenv("WGOCTOPUS_HOP_ENABLED"), "true"), "enable hop forwarding mode")
	fs.StringVar(&c.PullServer, "pull-server", getenv("WGOCTOPUS_PULL_SERVER"), "SSH reverse tunnel server")
	fs.StringVar(&c.PullUser, "pull-user", getenv("WGOCTOPUS_PULL_USER"), "SSH user")
	fs.StringVar(&c.PullKeyFile, "pull-key-file", getenv("WGOCTOPUS_PULL_KEY_FILE"), "SSH private key file")
	fs.StringVar(&c.PullHostKey, "pull-host-key", getenv("WGOCTOPUS_PULL_HOST_KEY"), "pinned SSH host fingerprint")
	fs.BoolVar(&c.MetricsPublic, "metrics-public", false, "allow unauthenticated metrics")
	fs.BoolVar(&c.AllowPublicListen, "allow-public-listen", false, "allow listening on all interfaces")
	fs.StringVar(&c.LogLevel, "log-level", "info", "debug, info, warn, or error")
	fs.DurationVar(&c.ApplyTimeout, "apply-timeout", 60*time.Second, "maximum time to wait for a state apply")
	fs.DurationVar(&c.KeeperInterval, "keeper-interval", 10*time.Second, "client keeper polling interval")
	fs.BoolVar(&c.KeeperDisable, "keeper-disable", false, "disable client keeper")
	fs.BoolVar(&c.CheckState, "check-state", false, "check stored state without starting services")
	fs.BoolVar(&c.ShowVersion, "version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if *managedTrial {
		return c, errors.New("managed trial is unavailable: complete supervisor IPC and fencing are required")
	}
	c.Listen = *listen
	if c.CheckState {
		return c, nil
	}
	if c.PullServer != "" && (c.PullUser == "" || c.PullKeyFile == "" || c.PullHostKey == "") {
		return config{}, fmt.Errorf("pull mode requires pull-user, pull-key-file, and pull-host-key")
	}
	if c.PullHostKey != "" {
		fingerprint := strings.TrimPrefix(c.PullHostKey, "SHA256:")
		decoded, err := base64.RawStdEncoding.DecodeString(fingerprint)
		if !strings.HasPrefix(c.PullHostKey, "SHA256:") || len(fingerprint) != 43 || err != nil || len(decoded) != 32 {
			return config{}, errors.New("pull-host-key must be a SHA256 fingerprint")
		}
	}
	if c.ShowVersion {
		return c, nil
	}
	if c.Listen == "" {
		return c, errors.New("--listen is required")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return c, fmt.Errorf("invalid --listen: %w", err)
	}
	if (host == "" || host == "0.0.0.0" || host == "::") && !c.AllowPublicListen {
		return c, errors.New("public listen address requires --allow-public-listen")
	}
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return c, fmt.Errorf("read token file: %w", err)
		}
		*token = strings.TrimSpace(string(b))
	}
	if strings.TrimSpace(*token) == "" {
		return c, errors.New("token is required")
	}
	c.Token = secret(strings.TrimSpace(*token))
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.LogLevel)); err != nil {
		return c, fmt.Errorf("invalid log level: %w", err)
	}
	return c, nil
}

func getenvDefault(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.CheckState {
		if !checkState(cfg.StateDir, os.Stdout) {
			os.Exit(1)
		}
		return
	}
	if cfg.ShowVersion {
		fmt.Println(version)
		return
	}
	lockDirValue, lockDirPresent := os.LookupEnv(lockDirEnv)
	_, fdPresent := os.LookupEnv(lockFDEnv)
	lockFD, err := inheritedLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(78)
	}
	managed, err := validateManagedLayout(cfg.StateDir, lockDirValue, lockDirPresent, fdPresent, lockFD)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(78)
	}
	if managed {
		if err := validateInheritedLock(lockFD, lockDirValue); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(78)
		}
	} else if fdPresent {
		if err := validateInheritedLock(lockFD, cfg.StateDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(78)
		}
	} else if _, err := acquireRuntimeLock(cfg.StateDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(78)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		slog.Error("agent stopped", "error", err)
		os.Exit(1)
	}
}

func (c config) supervisor() *daemon.Supervisor {
	return &daemon.Supervisor{Config: daemon.Config{BinPath: c.DaemonBin, SockDir: c.SockDir, OwnedTUN: c.OwnedTUN}}
}

func run(ctx context.Context, cfg config) error {
	var level slog.LevelVar
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: &level})))
	sup := cfg.supervisor()
	link := netsetup.Netlink{}
	fw := netsetup.NewNetlinkIPTables(cfg.IPTablesBin)
	mgr := &manager.Manager{Daemons: sup, Links: link, Firewall: fw, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}, DefaultEgress: link.DefaultRouteInterface}, Store: manager.FileStore{Store: store.Store{Dir: cfg.StateDir}}, SocketDir: cfg.SockDir}
	if cfg.HopEnabled {
		mgr.Hop = hop.New(hop.Deps{Path: cfg.IPTablesBin, Conntrack: hop.NetlinkConntrack{}, StateDir: cfg.StateDir})
	}
	mgr.RegisterRestartHandler()
	collector := mgr.Collector()
	var keeperKicks atomic.Uint64
	collector.KeeperKicks = keeperKicks.Load
	if !cfg.KeeperDisable {
		k := &keeper.Keeper{Source: mgr, Device: func(name string) keeper.Device {
			return mgr.ManagedDevice(name)
		}, Interval: cfg.KeeperInterval, OnKick: func(string) { keeperKicks.Add(1) }}
		go k.Run(ctx)
	}
	collector.Version = version
	var pullRunner *pull.Runner
	if cfg.PullServer != "" {
		pullRunner = &pull.Runner{Config: pull.Config{Server: cfg.PullServer, User: cfg.PullUser, KeyFile: cfg.PullKeyFile, HostKeyFingerprint: cfg.PullHostKey, Target: cfg.Listen, Logger: slog.Default()}}
		go pullRunner.Run(ctx)
		collector.PullStats = func() pull.Stats { return pullRunner.Stats() }
	}
	if cfg.HopEnabled {
		collector.HopStats = mgr.HopStats
	}
	srv := &api.Server{Token: string(cfg.Token), AllowMetrics: cfg.MetricsPublic, Applier: mgr, Collector: collector, HopEnabled: cfg.HopEnabled, DangerousEnabled: cfg.ReviewedExecution, ApplyTimeout: cfg.ApplyTimeout}
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	bootCtx, cancelBoot := context.WithCancel(ctx)
	defer cancelBoot()
	bootErr := make(chan error, 1)
	go func() {
		if err := mgr.Boot(bootCtx, 30*time.Second); errors.Is(err, manager.ErrBootSuperseded) {
			slog.Error("boot stopped after concurrent failed apply", "error", err)
			mgr.ReconcilePeriodically(bootCtx, 30*time.Second)
		} else if err != nil && !errors.Is(err, context.Canceled) {
			bootErr <- err
			return
		} else if err == nil {
			mgr.ReconcilePeriodically(bootCtx, 30*time.Second)
		}
	}()
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	select {
	case err := <-bootErr:
		cancelBoot()
		_ = httpSrv.Close()
		_ = mgr.Shutdown()
		return fmt.Errorf("boot manager: %w", err)
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			cancelBoot()
			_ = mgr.Shutdown()
			return fmt.Errorf("http server: %w", err)
		}
	case <-ctx.Done():
	}
	cancelBoot()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := httpSrv.Shutdown(shutdownCtx)
	managerErr := mgr.Shutdown()
	return errors.Join(shutdownErr, managerErr)
}
