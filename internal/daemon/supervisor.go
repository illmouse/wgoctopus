package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Process is a started child process.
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

// SetOnExit registers a callback for unexpected daemon exits.
func (s *Supervisor) SetOnExit(callback func(string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onExit = callback
}

// SetOnRestart sets the callback invoked after a restarted daemon becomes ready.
func (s *Supervisor) SetOnRestart(callback func(string)) {
	s.mu.Lock()
	s.OnRestart = callback
	s.mu.Unlock()
}

type entry struct {
	bindIP            string
	process           Process
	done              chan struct{}
	cancel            context.CancelFunc
	started           time.Time
	restarts          uint64
	processGeneration uint64
	ready             bool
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
		if e.bindIP != bindIP {
			s.mu.Unlock()
			return fmt.Errorf("daemon %s already has bind IP %q, requested %q", name, e.bindIP, bindIP)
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
	e := &entry{bindIP: bindIP}
	s.items[name] = e
	s.mu.Unlock()
	if !validName(name) {
		s.mu.Lock()
		if s.items[name] == e {
			delete(s.items, name)
		}
		s.mu.Unlock()
		return fmt.Errorf("invalid interface name %q", name)
	}
	p, err := s.launch(name, e)
	if err != nil {
		s.mu.Lock()
		if s.items[name] == e {
			delete(s.items, name)
		}
		s.mu.Unlock()
		return err
	}
	deadline := time.NewTimer(s.StartTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for {
		if c, err := net.DialTimeout("unix", filepath.Join(s.SockDir, name+".sock"), 50*time.Millisecond); err == nil {
			_ = c.Close()
			s.mu.Lock()
			if s.items[name] != e || e.process != p {
				s.mu.Unlock()
				return fmt.Errorf("daemon %s exited before socket became ready", name)
			}
			e.ready = true
			s.mu.Unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			s.Stop(name)
			return ctx.Err()
		case <-e.done:
			return fmt.Errorf("daemon %s exited before socket became ready", name)
		case <-deadline.C:
			s.Stop(name)
			return fmt.Errorf("timed out waiting for daemon %s socket", name)
		case <-poll.C:
		}
	}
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

func (s *Supervisor) launch(name string, e *entry) (Process, error) {
	s.mu.Lock()
	generation := e.processGeneration
	s.mu.Unlock()
	p, err := s.Runner.Start(s.BinPath, []string{"-f", name}, s.environment(e.bindIP))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	if s.items[name] != e || e.process != nil || e.processGeneration != generation {
		s.mu.Unlock()
		cancel()
		_ = p.Kill()
		_ = p.Wait()
		return nil, fmt.Errorf("daemon %s launch superseded", name)
	}
	e.process = p
	s.processGeneration++
	e.processGeneration = s.processGeneration
	e.ready = false
	e.done = make(chan struct{})
	e.cancel = cancel
	e.started = s.Clock.Now()
	done := e.done
	s.mu.Unlock()
	go s.monitor(name, e, p, done, ctx)
	return p, nil
}

func (s *Supervisor) monitor(name string, e *entry, p Process, done chan struct{}, ctx context.Context) {
	_ = p.Wait()
	s.mu.Lock()
	close(done)
	if s.items[name] != e || e.process != p {
		s.mu.Unlock()
		return
	}
	e.process = nil
	e.ready = false
	if ctx.Err() != nil {
		s.mu.Unlock()
		return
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
	n := e.restarts
	s.mu.Unlock()
	if onExit != nil {
		onExit(name)
	}
	if onExitToken != nil {
		onExitToken(name, token)
	}
	go s.restart(name, e, ctx, n, token)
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
		valid := s.items[name] == e && ctx.Err() == nil
		s.mu.Unlock()
		if !valid {
			return
		}
		if p, err := s.launch(name, e); err == nil {
			if s.waitSocket(ctx, name) == nil {
				s.mu.Lock()
				valid := s.items[name] == e && e.process == p && ctx.Err() == nil
				if valid {
					e.ready = true
				}
				onRestart, onRestartToken := s.OnRestart, s.onRestartToken
				s.mu.Unlock()
				if valid && onRestart != nil {
					onRestart(name)
				}
				if valid && onRestartToken != nil {
					onRestartToken(name, token)
				}
			}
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

func (s *Supervisor) waitSocket(ctx context.Context, name string) error {
	deadline := time.NewTimer(s.StartTimeout)
	defer deadline.Stop()
	t := time.NewTicker(25 * time.Millisecond)
	defer t.Stop()
	for {
		if c, e := net.DialTimeout("unix", filepath.Join(s.SockDir, name+".sock"), 50*time.Millisecond); e == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("socket timeout")
		case <-t.C:
		}
	}
}

// Stop terminates a daemon, cancels pending restarts, and removes its stale socket.
func (s *Supervisor) Stop(name string) error {
	s.mu.Lock()
	s.defaults()
	e := s.items[name]
	if e != nil {
		if s.stoppedNames == nil {
			s.stoppedNames = make(map[string]bool)
		}
		s.stoppedNames[name] = true
	}
	if e == nil {
		s.mu.Unlock()
		err := os.Remove(filepath.Join(s.SockDir, name+".sock"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if e.cancel != nil {
		e.cancel()
	}
	p, done := e.process, e.done
	if p == nil {
		delete(s.items, name)
		s.mu.Unlock()
		err := os.Remove(filepath.Join(s.SockDir, name+".sock"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	e.process = nil
	e.ready = false
	s.mu.Unlock()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		_ = p.Kill()
	}
	select {
	case <-done:
	case <-time.After(s.StopGrace):
		_ = p.Kill()
		<-done
	}
	s.mu.Lock()
	if s.items[name] == e {
		delete(s.items, name)
	}
	s.mu.Unlock()
	err := os.Remove(filepath.Join(s.SockDir, name+".sock"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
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
