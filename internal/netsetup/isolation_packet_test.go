//go:build linux

package netsetup

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Run with WGOCT_ISOLATION_PACKET_TEST=1 go test -v ./internal/netsetup
// -run '^TestIsolationPackets$'. The launcher creates a disposable user and
// router network namespace; every endpoint gets another private network namespace.
func TestIsolationPackets(t *testing.T) {
	if os.Getenv("WGOCT_ISOLATION_PACKET_TEST") != "1" {
		t.Skip("opt-in disposable namespace packet test")
	}
	stage := os.Getenv("WGOCT_PACKET_STAGE")
	if stage == "" {
		cmd := exec.Command("/usr/bin/unshare", "-Urn", os.Args[0], "-test.run=^TestIsolationPackets$", "-test.v", "-test.timeout=90s")
		cmd.Env = append(os.Environ(), "WGOCT_PACKET_STAGE=router", "WGOCT_PACKET_PARENT_NET="+packetNS(t, "net"), "WGOCT_PACKET_PARENT_USER="+packetNS(t, "user"))
		out, err := cmd.CombinedOutput()
		t.Logf("disposable namespace run:\n%s", out)
		if err != nil {
			t.Fatalf("namespace run: %v", err)
		}
		return
	}
	// Check both namespace inodes before any link, sysctl, socket or firewall operation.
	for _, kind := range []string{"net", "user"} {
		parent := os.Getenv("WGOCT_PACKET_PARENT_" + strings.ToUpper(kind))
		if parent == "" || parent == packetNS(t, kind) {
			t.Fatalf("refusing packet test in parent %s namespace", kind)
		}
	}
	if stage == "endpoint" {
		packetEndpoint(t)
		return
	}
	if stage != "router" {
		t.Fatal("unknown packet stage")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("refusing nonempty router namespace")
	}
	packetRun(t, "/usr/bin/ip", "link", "set", "lo", "up")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	type endpoint struct {
		name, subnet, gateway, address string
		peer                           *packetPeer
	}
	endpoints := []endpoint{
		{name: "clientA", subnet: "10.201.1.0/24", gateway: "10.201.1.1", address: "10.201.1.2"},
		{name: "clientB", subnet: "10.201.2.0/24", gateway: "10.201.2.1", address: "10.201.2.2"},
		{name: "uplink", subnet: "192.0.2.0/24", gateway: "192.0.2.1", address: "192.0.2.2"},
		{name: "unrelated", subnet: "198.51.100.0/24", gateway: "198.51.100.1", address: "198.51.100.2"},
	}
	for i := range endpoints {
		e := &endpoints[i]
		e.peer = startPacketPeer(t)
		packetRun(t, "/usr/bin/ip", "link", "add", e.name, "type", "veth", "peer", "name", "peer"+strconv.Itoa(i))
		packetRun(t, "/usr/bin/ip", "link", "set", "peer"+strconv.Itoa(i), "netns", strconv.Itoa(e.peer.cmd.Process.Pid))
		packetRun(t, "/usr/bin/ip", "addr", "add", e.gateway+"/24", "dev", e.name)
		packetRun(t, "/usr/bin/ip", "link", "set", e.name, "up")
		for _, args := range [][]string{{"link", "set", "lo", "up"}, {"addr", "add", e.address + "/24", "dev", "peer" + strconv.Itoa(i)}, {"link", "set", "peer" + strconv.Itoa(i), "up"}, {"route", "add", "default", "via", e.gateway}} {
			argv := append([]string{"-t", strconv.Itoa(e.peer.cmd.Process.Pid), "-n", "/usr/bin/ip"}, args...)
			packetRun(t, "/usr/bin/nsenter", argv...)
		}
		e.peer.request(t, packetRequest{Op: "serve"})
	}
	for _, e := range endpoints {
		server := packetServe(t, e.gateway)
		defer server.Close()
	}
	a, b, u, x := endpoints[0].peer, endpoints[1].peer, endpoints[2].peer, endpoints[3].peer
	// An existing generic ESTABLISHED accept must not bypass isolation.
	packetRun(t, "/usr/sbin/iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
	check := func(label string, p *packetPeer, target, flow, want string) {
		t.Helper()
		got := p.request(t, packetRequest{Op: "probe", Target: target, Flow: flow})
		if got.Source != want {
			t.Fatalf("%s: receiver source=%q want=%q (error=%s)", label, got.Source, want, got.Error)
		}
		if want == "" && got.Error != "timeout" {
			t.Fatalf("%s: expected actual packet timeout, got %+v", label, got)
		}
		t.Logf("%s: receiver source=%q error=%q", label, got.Source, got.Error)
	}
	for _, flow := range []struct {
		p                     *packetPeer
		target, source, label string
	}{{a, "10.201.2.2", "10.201.1.2", "A-B"}, {b, "10.201.1.2", "10.201.2.2", "B-A"}} {
		check("baseline "+flow.label, flow.p, flow.target, "established", flow.source)
	}
	check("baseline A other gateway", a, "10.201.2.1", "input", "10.201.1.2")
	check("baseline B other gateway", b, "10.201.1.1", "input", "10.201.2.2")
	check("baseline A own gateway", a, "10.201.1.1", "own", "10.201.1.2")
	check("baseline B own gateway", b, "10.201.2.1", "own", "10.201.2.2")
	check("baseline A egress", a, "192.0.2.2", "baseline", "10.201.1.2")
	check("baseline B egress", b, "192.0.2.2", "baseline", "10.201.2.2")
	check("baseline unrelated", x, "192.0.2.2", "baseline", "198.51.100.2")
	f := IPTables{Path: "/usr/sbin/iptables", IPv6Path: "/usr/sbin/ip6tables"}
	specs := []FirewallSpec{{Name: "clientA", ClientSubnet: endpoints[0].subnet, EgressIface: "uplink", SNATIP: "192.0.2.1"}, {Name: "clientB", ClientSubnet: endpoints[1].subnet, EgressIface: "uplink"}}
	for cycle := 0; cycle < 2; cycle++ {
		for repeat := 0; repeat < 2; repeat++ {
			if err := f.Prepare(specs); err != nil {
				t.Fatal(err)
			}
			for _, s := range specs {
				if err := f.Ensure(s); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Finish(specs); err != nil {
				t.Fatal(err)
			}
		}
		for _, flow := range []string{"established", fmt.Sprintf("new-%d", cycle)} {
			check("isolated A-B "+flow, a, "10.201.2.2", flow, "")
			check("isolated B-A "+flow, b, "10.201.1.2", flow, "")
		}
		check("isolated A other gateway", a, "10.201.2.1", "input", "")
		check("isolated B other gateway", b, "10.201.1.1", "input", "")
		check("A own gateway", a, "10.201.1.1", "own", "10.201.1.2")
		check("B own gateway", b, "10.201.2.1", "own", "10.201.2.2")
		check("A explicit SNAT at uplink receiver", a, "192.0.2.2", fmt.Sprintf("egress-%d", cycle), "192.0.2.1")
		check("B masquerade at uplink receiver", b, "192.0.2.2", fmt.Sprintf("egress-%d", cycle), "192.0.2.1")
		check("unrelated forwarding", x, "192.0.2.2", "unrelated", "198.51.100.2")
		check("uplink local traffic", u, "192.0.2.1", "local", "192.0.2.2")
		for _, s := range specs {
			if err := f.Remove(s.Name); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Finish(nil); err != nil {
			t.Fatal(err)
		}
		check("removed A-B established", a, "10.201.2.2", "established", "10.201.1.2")
		check("removed B-A established", b, "10.201.1.2", "established", "10.201.2.2")
		check("removed A other gateway", a, "10.201.2.1", "input", "10.201.1.2")
		check("removed B other gateway", b, "10.201.1.1", "input", "10.201.2.2")
		check("removed NAT fresh flow", a, "192.0.2.2", fmt.Sprintf("removed-%d", cycle), "10.201.1.2")
	}
}

func packetNS(t *testing.T, kind string) string {
	t.Helper()
	s, err := os.Readlink("/proc/self/ns/" + kind)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func packetRun(t *testing.T, path string, args ...string) {
	t.Helper()
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", path, args, err, out)
	}
}

type packetRequest struct{ Op, Target, Flow string }
type packetReply struct{ Source, Error string }
type packetPeer struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	decoder *json.Decoder
}

func startPacketPeer(t *testing.T) *packetPeer {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestIsolationPackets$", "-test.timeout=85s")
	cmd.Env = append(os.Environ(), "WGOCT_PACKET_STAGE=endpoint")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	return &packetPeer{cmd: cmd, in: in, decoder: json.NewDecoder(out)}
}
func (p *packetPeer) request(t *testing.T, r packetRequest) packetReply {
	t.Helper()
	if err := json.NewEncoder(p.in).Encode(r); err != nil {
		t.Fatal(err)
	}
	var reply packetReply
	if err := p.decoder.Decode(&reply); err != nil {
		t.Fatal(err)
	}
	if r.Op == "serve" && reply.Error != "" {
		t.Fatal(reply.Error)
	}
	return reply
}
func packetServe(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(address), Port: 19090})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP([]byte(string(buf[:n])+"|"+addr.IP.String()), addr)
		}
	}()
	return conn
}
func packetEndpoint(t *testing.T) {
	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	flows := map[string]*net.UDPConn{}
	defer func() {
		for _, c := range flows {
			c.Close()
		}
	}()
	for scanner.Scan() {
		var r packetRequest
		if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		reply := packetReply{}
		switch r.Op {
		case "serve":
			conn := packetServe(t, "0.0.0.0")
			defer conn.Close()
		case "probe":
			key := r.Target + "/" + r.Flow
			c := flows[key]
			if c == nil {
				addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(r.Target, "19090"))
				if err != nil {
					t.Fatal(err)
				}
				c, err = net.DialUDP("udp4", nil, addr)
				if err != nil {
					t.Fatal(err)
				}
				flows[key] = c
			}
			// Unique payloads prevent delayed replies from satisfying a later probe.
			token := strconv.FormatInt(time.Now().UnixNano(), 10)
			c.SetDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := c.Write([]byte(token)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1024)
			n, err := c.Read(buf)
			if err != nil {
				if e, ok := err.(net.Error); ok && e.Timeout() {
					reply.Error = "timeout"
				} else {
					reply.Error = err.Error()
				}
			} else {
				parts := strings.SplitN(string(buf[:n]), "|", 2)
				if len(parts) != 2 || parts[0] != token {
					t.Fatalf("unexpected UDP reply %q", buf[:n])
				}
				reply.Source = parts[1]
			}
		default:
			t.Fatal("unknown endpoint operation")
		}
		if err := encoder.Encode(reply); err != nil {
			t.Fatal(err)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
}
