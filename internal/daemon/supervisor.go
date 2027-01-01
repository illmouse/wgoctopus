package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Process is a started child process. Wait must return nil or *exec.ExitError
// after reaping the child; other errors leave the exit unconfirmed.
type Process interface {
	Wait() error
	Signal(os.Signal) error
	Kill() error
}

// Runner starts the daemon with the supplied arguments and environment.
type Runner interface {
	Start(name string, args, env []string) (Process, error)
}

// Clock supplies time for process lifetime accounting.
type Clock interface{ Now() time.Time }

// Sleeper supports cancellable delays, including restart backoff.
type Sleeper interface {
	Sleep(context.Context, time.Duration) error
}

// Config configures the supervisor. Empty values use production defaults.
type Config struct {
	BinPath, SockDir, LogLevel string
	StartTimeout, StopGrace    time.Duration
	OwnedTUN                   bool
	Runner                     Runner
	Clock                      Clock
	Sleeper                    Sleeper
	OnRestart                  func(string)
}

// Supervisor manages one amneziawg-go subprocess per interface.
type Supervisor struct {
	Config
	mu                sync.Mutex
	items             map[string]*entry
	stopped           bool
	onExit            func(string)
	onExitToken       func(string, uint64)
	onRestartToken    func(string, uint64)
	restartAdmission  func(string, uint64, func(func() error))
	exitToken         uint64
	processGeneration uint64
	lastExit          map[string]uint64
	stoppedNames      map[string]bool
}

// LifecycleSnapshot is a copy of the state for one name. Ready indicates only
// socket connectivity, not configuration reconciliation. Generations are
// supervisor-wide monotonic counters; zero means no corresponding event.
type LifecycleSnapshot struct {
	Present           bool
	Stopped           bool
	Running           bool
	Ready             bool
	ProcessGeneration uint64
	ExitGeneration    uint64
}

// Snapshot returns lifecycle state independently of callback delivery. An
// absent name retains its last exit generation; compare generations around readback.
func (s *Supervisor) LifecycleSnapshot(name string) LifecycleSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.items[name]; e != nil {
		return LifecycleSnapshot{Present: true, Stopped: s.stoppedNames[name], Running: e.process != nil, Ready: e.ready, ProcessGeneration: e.processGeneration, ExitGeneration: s.lastExit[name]}
	}
	return LifecycleSnapshot{Stopped: s.stoppedNames[name], ExitGeneration: s.lastExit[name]}
}

// SetLifecycleCallbacks registers token callbacks separately from legacy hooks.
// Tokens increase per unexpected exit; a ready replacement gets its exit token.
// Callbacks run outside the lock and can overlap or arrive late.
func (s *Supervisor) SetLifecycleCallbacks(onExit, onRestart func(string, uint64)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onExitToken = onExit
	s.onRestartToken = onRestart
}

// SetRestartAdmission guards autonomous launch through recovery synchronously.
func (s *Supervisor) SetRestartAdmission(admit func(string, uint64, func(func() error))) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restartAdmission = admit
}

// SetOnExit registers a callback for unexpected daemon exits.
func (s *Supervisor) SetOnExit(callback func(string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onExit = callback
}

// SetOnRestart sets the callback invoked after socket readiness and any admitted reapply.
func (s *Supervisor) SetOnRestart(callback func(string)) {
	s.mu.Lock()
	s.OnRestart = callback
	s.mu.Unlock()
}

type entry struct {
	startPending      chan struct{}
	launchDone        chan struct{}
	stopDone          chan struct{}
	stopErr           error
	waitErr           error
	launchWaitErr     error
	bindIP            string
	process           Process
	done              chan struct{}
	cancel            context.CancelFunc
	started           time.Time
	restarts          uint64
	processGeneration uint64
	ready             bool
	socket            os.FileInfo
}

// processLaunch is captured before the monitor can replace the child.
type processLaunch struct {
	process    Process
	generation uint64
	done       chan struct{}
}

// ownsLaunchLocked requires s.mu.
func (s *Supervisor) ownsLaunchLocked(name string, e *entry, generation uint64) bool {
	return s.items[name] == e && e.process != nil && e.waitErr == nil && e.processGeneration == generation
}

type execRunner struct{ ownedTUN bool }
type execProcess struct {
	cmd           *exec.Cmd
	startTicks    uint64
	procDir       *os.File
	ownedTUN      *os.File
	ownedIndex    int
	observationMu sync.Mutex
	reaped        bool
}

func (r execRunner) Start(name string, args, env []string) (Process, error) {
	c := exec.Command(name, args...)
	c.Env = env
	var tun *os.File
	var index int
	if r.ownedTUN {
		if len(args) == 0 {
			return nil, errors.New("owned TUN launch requires interface argument")
		}
		var err error
		tun, index, err = prepareOwnedTUN(c, args[len(args)-1])
		if err != nil {
			return nil, err
		}
	}
	if err := c.Start(); err != nil {
		if tun != nil {
			tun.Close()
		}
		return nil, err
	}
	// The child cannot be reaped before the monitor calls Wait.
	procDir, _ := os.Open(fmt.Sprintf("/proc/%d", c.Process.Pid))
	var ticks uint64
	if procDir != nil {
		ticks, _, _ = processStat(procDir)
	}
	return &execProcess{cmd: c, startTicks: ticks, procDir: procDir, ownedTUN: tun, ownedIndex: index}, nil
}
func (p *execProcess) Wait() error {
	err := p.cmd.Wait()
	p.observationMu.Lock()
	p.reaped = true
	if p.ownedTUN != nil {
		p.ownedTUN.Close()
		p.ownedTUN = nil
	}
	if p.procDir != nil {
		_ = p.procDir.Close()
		p.procDir = nil
	}
	p.observationMu.Unlock()
	return err
}
func (p *execProcess) Signal(s os.Signal) error { return p.cmd.Process.Signal(s) }
func (p *execProcess) PID() int                 { return p.cmd.Process.Pid }
func (p *execProcess) Kill() error              { return p.cmd.Process.Kill() }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

type realSleeper struct{}

func (realSleeper) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *Supervisor) defaults() {
	if s.BinPath == "" {
		s.BinPath = "amneziawg-go"
	}
	if s.SockDir == "" {
		s.SockDir = "/var/run/amneziawg"
	}
	if s.StartTimeout <= 0 {
		s.StartTimeout = 10 * time.Second
	}
	if s.StopGrace <= 0 {
		s.StopGrace = 3 * time.Second
	}
	if s.Runner == nil {
		s.Runner = execRunner{ownedTUN: s.OwnedTUN}
	}
	if s.Clock == nil {
		s.Clock = realClock{}
	}
	if s.Sleeper == nil {
		s.Sleeper = realSleeper{}
	}
	if s.items == nil {
		s.items = make(map[string]*entry)
	}
}

// Start launches name and waits for its UAPI socket to accept a connection.
func (s *Supervisor) Start(ctx context.Context, name string) error {
	return s.StartBound(ctx, name, "")
}

// StartBound launches a daemon bound to a local IP address.
func (s *Supervisor) StartBound(ctx context.Context, name, bindIP string) error {
	s.mu.Lock()
	s.defaults()
	if s.stopped {
		s.mu.Unlock()
		return errors.New("supervisor stopped")
	}
	if e := s.items[name]; e != nil {
		if e.stopDone != nil {
			s.mu.Unlock()
			return fmt.Errorf("daemon %s is stopping", name)
		}
		if e.bindIP != bindIP {
			s.mu.Unlock()
			return fmt.Errorf("daemon %s already has bind IP %q, requested %q", name, e.bindIP, bindIP)
		}
		if !e.ready {
			s.mu.Unlock()
			return fmt.Errorf("daemon %s is not ready", name)
		}
		done := e.done
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return fmt.Errorf("daemon %s exited", name)
		default:
			return nil
		}
	}
	if err := validateBindIP(bindIP); err != nil {
		s.mu.Unlock()
		return err
	}
	delete(s.stoppedNames, name)
	e := &entry{bindIP: bindIP, startPending: make(chan struct{})}
	s.items[name] = e
	s.mu.Unlock()
	pending := true
	defer func() {
		if pending {
			s.finishStart(name, e)
		}
	}()
	if !validName(name) {
		return fmt.Errorf("invalid interface name %q", name)
	}
	launch, err := s.launch(name, e)
	if err != nil {
		return err
	}
	s.finishStart(name, e)
	pending = false
	deadline := time.NewTimer(s.StartTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for {
		if socket, err := s.probeSocket(name, launch.process); err == nil {
			s.mu.Lock()
			if !s.ownsLaunchLocked(name, e, launch.generation) || e.stopDone != nil {
				s.mu.Unlock()
				return fmt.Errorf("daemon %s exited before socket became ready", name)
			}
			e.socket = socket
			e.ready = true
			s.mu.Unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), s.stopEntry(name, e, launch.generation))
		case <-launch.done:
			return fmt.Errorf("daemon %s exited before socket became ready", name)
		case <-deadline.C:
			return errors.Join(fmt.Errorf("timed out waiting for daemon %s socket", name), s.stopEntry(name, e, launch.generation))
		case <-poll.C:
		}
	}
}

func (s *Supervisor) finishStart(name string, e *entry) {
	s.mu.Lock()
	if s.items[name] == e && e.process == nil && e.processGeneration == 0 && e.stopDone == nil && e.launchWaitErr == nil {
		delete(s.items, name)
	}
	close(e.startPending)
	e.startPending = nil
	s.mu.Unlock()
}

func (s *Supervisor) environment(bindIP string) []string {
	path := os.Getenv("PATH")
	env := []string{}
	if path != "" {
		env = append(env, "PATH="+path)
	}
	env = append(env, "WG_PROCESS_FOREGROUND=1", "WGOCTOPUS_BIND_IP="+bindIP)
	if s.LogLevel != "" {
		env = append(env, "LOG_LEVEL="+s.LogLevel)
	}
	return env
}

func (s *Supervisor) launch(name string, e *entry) (processLaunch, error) {
	s.mu.Lock()
	if s.stopped || s.items[name] != e || e.stopDone != nil || e.process != nil || e.launchDone != nil || e.launchWaitErr != nil {
		s.mu.Unlock()
		return processLaunch{}, fmt.Errorf("daemon %s launch superseded", name)
	}
	generation := e.processGeneration
	launchDone := make(chan struct{})
	e.launchDone = launchDone
	s.mu.Unlock()
	var cleanupErr error
	defer func() {
		s.mu.Lock()
		e.launchWaitErr = cleanupErr
		e.launchDone = nil
		close(launchDone)
		s.mu.Unlock()
	}()
	p, err := s.Runner.Start(s.BinPath, []string{"-f", name}, s.environment(e.bindIP))
	if err != nil {
		return processLaunch{}, err
	}
	// Until publication, launch owns the child. Keep launchDone open until it is reaped.
	handedOff := false
	defer func() {
		if !handedOff {
			_ = p.Kill()
			cleanupErr = waitForExit(p)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items[name] != e || e.stopDone != nil || e.process != nil || e.processGeneration != generation {
		return processLaunch{}, fmt.Errorf("daemon %s launch superseded", name)
	}
	started := s.Clock.Now()
	ctx, cancel := context.WithCancel(context.Background())
	e.process = p
	e.socket = nil
	s.processGeneration++
	e.processGeneration = s.processGeneration
	e.ready = false
	e.done = make(chan struct{})
	e.cancel = cancel
	e.started = started
	launch := processLaunch{process: p, generation: e.processGeneration, done: e.done}
	go s.monitor(name, e, launch, ctx)
	handedOff = true
	return launch, nil
}

// Wait returns an exit status or an observation error; only the former proves exit.
func waitForExit(p Process) error {
	err := p.Wait()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return nil
	}
	return err
}

func (s *Supervisor) monitor(name string, e *entry, launch processLaunch, ctx context.Context) {
	if err := waitForExit(launch.process); err != nil {
		s.mu.Lock()
		e.waitErr = err
		e.ready = false
		close(launch.done)
		s.mu.Unlock()
		slog.Error("daemon exit unconfirmed", "interface", name, "error", err)
		return
	}
	token, n, onExit, onExitToken := s.accountExit(name, e, launch, ctx)
	if n == 0 {
		return
	}
	if onExit != nil {
		onExit(name)
	}
	if onExitToken != nil {
		onExitToken(name, token)
	}
	go s.restart(name, e, ctx, n, token)
}

func (s *Supervisor) accountExit(name string, e *entry, launch processLaunch, ctx context.Context) (uint64, uint64, func(string), func(string, uint64)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(launch.done)
	if !s.ownsLaunchLocked(name, e, launch.generation) {
		return 0, 0, nil, nil
	}
	e.process = nil
	e.ready = false
	if ctx.Err() != nil {
		return 0, 0, nil, nil
	}
	s.exitToken++
	token := s.exitToken
	if s.lastExit == nil {
		s.lastExit = make(map[string]uint64)
	}
	s.lastExit[name] = token
	onExit, onExitToken := s.onExit, s.onExitToken
	if s.Clock.Now().Sub(e.started) >= 60*time.Second {
		e.restarts = 0
	}
	e.restarts++
	return token, e.restarts, onExit, onExitToken
}

func (s *Supervisor) restart(name string, e *entry, ctx context.Context, n, token uint64) {
	delay := time.Second
	for i := uint64(1); i < n && delay < 30*time.Second; i++ {
		delay *= 2
	}
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	for {
		if s.Sleeper.Sleep(ctx, delay) != nil {
			return
		}
		s.mu.Lock()
		valid := !s.stopped && s.items[name] == e && e.process == nil && ctx.Err() == nil && s.lastExit[name] == token
		admit := s.restartAdmission
		s.mu.Unlock()
		if !valid {
			return
		}
		launched, stale := false, false
		var legacy func(string)
		var callback func(string, uint64)
		run := func(reapply func() error) {
			s.mu.Lock()
			valid := !s.stopped && s.items[name] == e && e.process == nil && ctx.Err() == nil && s.lastExit[name] == token
			s.mu.Unlock()
			if !valid {
				stale = true
				return
			}
			launch, err := s.launch(name, e)
			if err != nil {
				return
			}
			launched = true
			socket, err := s.waitSocket(ctx, name, launch)
			if err != nil {
				s.retireReplacement(name, e, launch, token, err)
				return
			}
			current := func() bool {
				return s.ownsLaunchLocked(name, e, launch.generation) && e.stopDone == nil && ctx.Err() == nil && s.lastExit[name] == token
			}
			s.mu.Lock()
			valid = current()
			if valid {
				e.socket = socket
				e.ready = true // StartBound during reapply requires socket readiness.
			}
			s.mu.Unlock()
			if !valid {
				return
			}
			if reapply != nil {
				if err := reapply(); err != nil {
					s.retireReplacement(name, e, launch, token, err)
					return
				}
			}
			s.mu.Lock()
			if current() && e.ready {
				legacy, callback = s.OnRestart, s.onRestartToken
			}
			s.mu.Unlock()
		}
		if admit != nil {
			admit(name, token, run)
		} else {
			run(nil)
		}
		if legacy != nil {
			legacy(name)
		}
		if callback != nil {
			callback(name, token)
		}
		if stale || launched {
			return
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
}

// The monitor schedules the next restart only after confirming exit.
func (s *Supervisor) retireReplacement(name string, e *entry, launch processLaunch, token uint64, cause error) {
	slog.Error("daemon restart failed", "interface", name, "error", cause)
	s.mu.Lock()
	owned := s.ownsLaunchLocked(name, e, launch.generation) && e.stopDone == nil && s.lastExit[name] == token
	if owned {
		e.ready = false
	}
	s.mu.Unlock()
	if owned {
		if err := launch.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			slog.Error("daemon restart cleanup failed", "interface", name, "error", err)
		}
	}
}

// ValidateUAPIConn verifies the peer before the caller sends UAPI bytes.
func (s *Supervisor) ValidateUAPIConn(name string, conn *net.UnixConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.items[name]
	if e == nil || !e.ready || e.stopDone != nil || e.waitErr != nil {
		return errors.New("daemon is not ready")
	}
	p, ok := e.process.(interface{ PID() int })
	if !ok {
		return errors.New("daemon process identity unavailable")
	}
	path := filepath.Join(s.SockDir, name+".sock")
	inode, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return validateLaunchSocketConn(path, p.PID(), inode, conn)
}

func (s *Supervisor) probeSocket(name string, process Process) (os.FileInfo, error) {
	p, ok := process.(interface{ PID() int })
	if !ok {
		return nil, errors.New("daemon process identity unavailable")
	}
	return observeLaunchSocket(filepath.Join(s.SockDir, name+".sock"), p.PID())
}

func (s *Supervisor) waitSocket(ctx context.Context, name string, launch processLaunch) (os.FileInfo, error) {
	deadline := time.NewTimer(s.StartTimeout)
	defer deadline.Stop()
	t := time.NewTicker(25 * time.Millisecond)
	defer t.Stop()
	for {
		if socket, err := s.probeSocket(name, launch.process); err == nil {
			return socket, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-launch.done:
			return nil, fmt.Errorf("daemon %s exited before socket became ready", name)
		case <-deadline.C:
			return nil, errors.New("socket timeout")
		case <-t.C:
		}
	}
}

// removeOwnedSocket only unlinks the inode previously verified against the child PID.
func removeOwnedSocket(path string, owned os.FileInfo) error {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if owned == nil || !os.SameFile(owned, current) {
		return errors.New("UAPI socket ownership unconfirmed; socket left untouched")
	}
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Stop terminates a daemon, cancels pending restarts, and removes its stale socket.
func (s *Supervisor) Stop(name string) error {
	return s.stopEntry(name, nil, 0)
}

func (s *Supervisor) stopEntry(name string, expected *entry, generation uint64) error {
	s.mu.Lock()
	s.defaults()
	e := s.items[name]
	if expected != nil && (e != expected || e.processGeneration != generation || (e.process == nil && e.stopDone == nil)) {
		s.mu.Unlock()
		return nil
	}
	if e == nil {
		defer s.mu.Unlock()
		return removeOwnedSocket(filepath.Join(s.SockDir, name+".sock"), nil)
	}
	if e.stopDone == nil {
		e.stopDone = make(chan struct{})
		s.beginStopLocked(name, e)
	}
	done, grace := e.stopDone, s.StopGrace
	s.mu.Unlock()
	// One grace period for TERM and one for confirming exit after KILL.
	timer := time.NewTimer(2 * grace)
	defer timer.Stop()
	select {
	case <-done:
		return e.stopErr
	case <-timer.C:
		return fmt.Errorf("daemon %s stop unconfirmed: %w", name, context.DeadlineExceeded)
	}
}

func (s *Supervisor) beginStopLocked(name string, e *entry) {
	if s.stoppedNames == nil {
		s.stoppedNames = make(map[string]bool)
	}
	s.stoppedNames[name] = true
	if e.cancel != nil {
		e.cancel()
	}
	e.ready = false
	go s.finishStop(name, e, e.process, e.done, e.launchDone, e.startPending, s.StopGrace)
}

// Keep ownership until the launcher and monitor confirm completion.
func (s *Supervisor) finishStop(name string, e *entry, p Process, done, launchDone, startPending <-chan struct{}, grace time.Duration) {
	if launchDone != nil {
		<-launchDone
	}
	if p != nil {
		if p.Signal(syscall.SIGTERM) == nil {
			timer := time.NewTimer(grace)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			}
		}
		exitConfirmed := false
		select {
		case <-done:
			// The monitor closes done on both confirmed exit and Wait error.
			s.mu.Lock()
			exitConfirmed = e.waitErr == nil
			s.mu.Unlock()
		default:
		}
		if !exitConfirmed {
			if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				slog.Error("daemon stop kill failed", "interface", name, "error", err)
			}
			<-done
		}
	}
	if startPending != nil {
		<-startPending
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(e.stopDone)
	if s.items[name] != e {
		e.stopErr = fmt.Errorf("daemon %s entry changed while stopping", name)
		return
	}
	if err := errors.Join(e.waitErr, e.launchWaitErr); err != nil {
		e.stopErr = fmt.Errorf("daemon %s exit unconfirmed: %w", name, err)
		return
	}
	e.stopErr = removeOwnedSocket(filepath.Join(s.SockDir, name+".sock"), e.socket)
	delete(s.items, name)
}

// Running reports whether name has a live process.
func (s *Supervisor) Running(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[name] != nil && s.items[name].process != nil
}

// Names returns the managed interface names in sorted order.
func (s *Supervisor) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.items))
	for n := range s.items {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Restarts returns the number of restarts scheduled for name.
func (s *Supervisor) Restarts(name string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.items[name]; e != nil {
		return e.restarts
	}
	return 0
}

// StopAll terminates all daemons managed by the supervisor.
func (s *Supervisor) StopAll() error {
	s.mu.Lock()
	s.defaults()
	s.stopped = true
	names := make([]string, 0, len(s.items))
	for n := range s.items {
		names = append(names, n)
	}
	s.mu.Unlock()
	var errs []error
	for _, n := range names {
		if err := s.Stop(n); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Validate interface names before constructing socket paths or process arguments.
func validName(name string) bool {
	return name != "" && filepath.Base(name) == name && name != "." && name != ".."
}

func validateBindIP(bindIP string) error {
	if bindIP == "" {
		return nil
	}
	ip := net.ParseIP(bindIP)
	if ip == nil {
		return fmt.Errorf("invalid bind IP %q", bindIP)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return fmt.Errorf("list local addresses: %w", err)
	}
	for _, addr := range addrs {
		localIP, _, err := net.ParseCIDR(addr.String())
		if err == nil && localIP.Equal(ip) {
			return nil
		}
	}
	return fmt.Errorf("bind IP %q is not a local address", bindIP)
}
