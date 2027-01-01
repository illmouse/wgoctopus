//go:build linux

package hop

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run as root with WGOCT_HOP_PACKET_TEST=1. The test creates a fresh network
// namespace and kills an apply subprocess while retaining that namespace.
func TestHopRecoveryPackets(t *testing.T) {
	if os.Getenv("WGOCT_HOP_PACKET_TEST") != "1" {
		t.Skip("opt-in network namespace packet test")
	}
	const parentKey = "WGOCT_HOP_PACKET_PARENT"
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	parent := os.Getenv(parentKey)
	child := func() *exec.Cmd { return exec.Command(os.Args[0], "-test.run=^TestHopRecoveryPackets$", "-test.v") }
	if parent == "" {
		c := child()
		c.Env = append(os.Environ(), parentKey+"="+ns)
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("isolated hop test: %v: %s", err, out)
		} else {
			t.Log(string(out))
		}
		return
	}
	if parent == ns {
		t.Fatal("refusing to alter parent namespace")
	}
	h := &state.Hop{WANInterface: "hopwan", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 16000, BackendIP: "192.0.2.2", BackendPort: 17000}}}
	crashDir := os.Getenv("WGOCT_HOP_PACKET_CRASH_DIR")
	if crashDir != "" {
		f := New(Deps{StateDir: crashDir, Runner: crashBeforeDelete{netsetup.NewCommandExecutor("")}})
		_, err := f.Apply(context.Background(), nil)
		t.Fatalf("expected SIGKILL before chain deletion, got %v", err)
	}
	run := func(program string, args ...string) {
		t.Helper()
		if out, err := exec.Command(program, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", program, args, err, out)
		}
	}
	// A userspace endpoint in a second namespace answers from the backend
	// address. The same socket and source port are reused for every probe.
	peer := exec.Command("unshare", "-n", "python3", "-u", "-c", hopPacketPeer)
	in, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	peer.Stderr = os.Stderr
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); peer.Process.Kill(); peer.Wait() })
	ready := make([]byte, 1)
	if _, err := out.Read(ready); err != nil || ready[0] != 'R' {
		t.Fatalf("endpoint readiness: %q %v", ready, err)
	}
	run("ip", "link", "add", "hopwan", "type", "veth", "peer", "name", "hoppeer", "netns", peerPID(peer))
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "hopwan")
	run("ip", "link", "set", "hopwan", "up")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	run("sysctl", "-qw", "net.netfilter.nf_conntrack_timestamp=1")
	probe := func(op, want byte) {
		t.Helper()
		if _, err := in.Write([]byte{op}); err != nil {
			t.Fatal(err)
		}
		if _, err := out.Read(ready); err != nil || ready[0] != want {
			t.Fatalf("probe %c: got %q (%v), want %c", op, ready, err, want)
		}
	}
	probe('S', 'R')
	dir := t.TempDir()
	apply := func(want *state.Hop) Result {
		t.Helper()
		result, err := New(Deps{StateDir: dir, Conntrack: NetlinkConntrack{}}).Apply(context.Background(), want)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Establish a foreign translation on the future hop's exact frontend
	// and backend using a distinct socket. Remove only its firewall rules.
	foreignDNAT := []string{"PREROUTING", "-d", h.HopIP, "-p", "udp", "--dport", "16000", "-j", "DNAT", "--to-destination", "192.0.2.2:17000"}
	foreignSNAT := []string{"POSTROUTING", "-o", h.WANInterface, "-p", "udp", "--dport", "17000", "-j", "MASQUERADE"}
	for _, spec := range [][]string{foreignDNAT, foreignSNAT} {
		run("iptables", append([]string{"-t", "nat", "-A"}, spec...)...)
	}
	probe('F', 'B')
	foreignFlow := func() FlowIdentity {
		t.Helper()
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, unix.AF_INET)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range flows {
			if f.Forward.Protocol == 17 && f.Forward.DstIP.String() == h.HopIP && f.Forward.DstPort == 16000 && f.Reverse.SrcIP.String() == "192.0.2.2" && f.Reverse.SrcPort == 17000 {
				return flowIdentity(f)
			}
		}
		t.Fatal("foreign flow missing")
		return FlowIdentity{}
	}
	before := foreignFlow()
	// Read-only evidence: even an exact backend match cannot prove ownership.
	// Do not execute the reviewed deletion against this foreign entry.
	selected, err := FreezeConntrack([]ConntrackIntent{{Protocol: "udp", OriginalDestination: h.HopIP, OriginalDestinationPort: 16000}})
	if err != nil || len(selected) != 1 || selected[0] != before {
		t.Fatalf("review selector did not capture the foreign flow: count=%d, error=%v", len(selected), err)
	}
	for _, spec := range [][]string{foreignDNAT, foreignSNAT} {
		run("iptables", append([]string{"-t", "nat", "-D"}, spec...)...)
	}
	apply(h)
	if after := foreignFlow(); after != before {
		t.Fatalf("foreign flow changed: %+v -> %+v", before, after)
	}
	probe('H', 'B')
	probe('U', 'B')
	if got := apply(h); got.Changed || got.Flushed != 0 {
		t.Fatalf("unchanged apply churned rules or flows: %+v", got)
	}
	c := child()
	c.Env = append(os.Environ(), "WGOCT_HOP_PACKET_CRASH_DIR="+dir)
	output, err := c.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("expected crash: %v: %s", err, output)
	}
	if got := apply(nil); !got.Changed || got.Flushed != 0 {
		t.Fatalf("recovery should remove only rules, not flows: %+v", got)
	}
	probe('U', 'B')
	apply(h)
	probe('H', 'B')

	// Characterize the current limit: preserving conntrack is not the same
	// as retaining the old backend's forwarding permission after retarget.
	run("iptables", "-P", "FORWARD", "DROP")
	probe('H', 'B')
	retarget := *h
	retarget.Routes = append([]state.HopRoute(nil), h.Routes...)
	retarget.Routes[0].BackendPort = 17001
	if got := apply(&retarget); !got.Changed || got.Flushed != 0 {
		t.Fatalf("retarget did not change only rules: %+v", got)
	}
	probe('H', 'T')
	probe('N', 'C')
	// Reinstating the old permissions revives the very same old socket.
	apply(h)
	probe('H', 'B')
}

type crashBeforeDelete struct{ netsetup.Executor }

func (c crashBeforeDelete) Run(args []string) (string, int, error) {
	if len(args) > 3 && args[3] == "-X" {
		return "", -1, syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	return c.Executor.Run(args)
}
func peerPID(c *exec.Cmd) string { return strconv.Itoa(c.Process.Pid) }

const hopPacketPeer = `
import socket, subprocess, sys, threading
out = sys.stdout.buffer
read = sys.stdin.buffer.read
def send(value):
    out.write(value)
    out.flush()
send(b'R')
assert read(1) == b'S'
for args in (['addr', 'add', '192.0.2.2/24', 'dev', 'hoppeer'], ['link', 'set', 'hoppeer', 'up'], ['link', 'set', 'lo', 'up']):
    subprocess.run(['ip', *args], check=True)
def serve(server, label):
    while True:
        _, peer = server.recvfrom(1024)
        server.sendto(label, peer)
for port, label in [(17000, b'B'), (17001, b'C')]:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(('192.0.2.2', port))
    threading.Thread(target=serve, args=(server, label), daemon=True).start()
clients = {}
for op, dest in [(b'H', ('192.0.2.1', 16000)), (b'F', ('192.0.2.1', 16000)), (b'N', ('192.0.2.1', 16000)), (b'U', ('192.0.2.2', 17000))]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('192.0.2.2', 0))
    sock.settimeout(0.5)
    clients[op] = sock, dest
send(b'R')
while op := read(1):
    sock, dest = clients[op]
    try:
        sock.sendto(b'packet', dest)
        send(sock.recv(1024))
    except (TimeoutError, ConnectionRefusedError):
        send(b'T')
`
