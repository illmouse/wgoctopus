//go:build linux

package daemon_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/uapi"
	"golang.org/x/sys/unix"
)

func TestOwnedTUNIsolated(t *testing.T) {
	for i, arg := range os.Args {
		if arg == "--fake-owned-daemon" && i+1 < len(os.Args) {
			fakeOwnedDaemon(os.Args[i+1])
			return
		}
	}
	if os.Getenv("WGOCTOPUS_TEST_OWNED_TUN") != "1" {
		t.Skip("requires disposable user and network namespaces")
	}
	for _, kind := range []string{"user", "net"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || current == host {
			t.Fatalf("%s namespace not proven distinct: host=%q current=%q error=%v", kind, host, current, err)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("unexpected user namespace mapping: %q, %v", mapping, err)
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "fake-daemon")
	socket := filepath.Join(dir, "wgotest0.sock")
	content := "#!/bin/sh\nexec " + strconv.Quote(executable) + " -test.run=^TestOwnedTUNIsolated$ -- --fake-owned-daemon " + strconv.Quote(socket) + "\n"
	if err := os.WriteFile(script, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: script, SockDir: dir, OwnedTUN: true, StartTimeout: 3 * time.Second}}
	defer supervisor.StopAll()
	receipt, err := supervisor.LaunchFrozen(context.Background(), "wgotest0")
	if err != nil {
		t.Fatalf("owned launch: %v", err)
	}
	t.Logf("owned launch pid=%d index=%d", receipt.Process.PID, receipt.LinkIndex)
	links := netsetup.Netlink{}
	snapshot, exists, err := links.Observe("wgotest0")
	if err != nil || !exists {
		t.Fatalf("observe: exists=%v err=%v", exists, err)
	}
	if err := netsetup.ValidateOwnedTUNBaseline(snapshot, receipt.LinkIndex); err != nil {
		t.Fatalf("baseline: %+v: %v", snapshot, err)
	}
	effects, err := netsetup.PlanOwnedTUNEnsure("192.0.2.1/32", 1400)
	if err != nil {
		t.Fatal(err)
	}
	for _, effect := range effects {
		if err := supervisor.ValidateLaunchReceipt(receipt); err != nil {
			t.Fatal(err)
		}
		if err := links.ApplyFrozenLink("wgotest0", receipt.LinkIndex, effect); err != nil {
			t.Fatalf("link %s: %v", effect.Kind, err)
		}
	}
	snapshot, exists, err = links.Observe("wgotest0")
	if err != nil || !exists || snapshot.MTU != 1400 || !snapshot.Up || len(snapshot.IPv4Addresses) != 1 || snapshot.IPv4Addresses[0] != "192.0.2.1/32" {
		t.Fatalf("link result: %+v exists=%v err=%v", snapshot, exists, err)
	}
	t.Logf("receipt-bound link effects: address=%v mtu=%d up=%v", snapshot.IPv4Addresses, snapshot.MTU, snapshot.Up)
	client := uapi.Client{Socket: socket, ValidateConn: func(conn *net.UnixConn) error { return supervisor.ValidateLaunchConn(receipt, conn) }}
	if err := client.Set(uapi.Ops{Fields: map[string]string{"listen_port": "12345"}}); err != nil {
		t.Fatalf("receipt-bound UAPI set: %v", err)
	}
	live, err := client.Get()
	if err != nil || live.ListenPort != "12345" {
		t.Fatalf("receipt-bound UAPI get: %+v err=%v", live, err)
	}
	t.Log("receipt-bound UAPI set and get succeeded")
	if _, err := (netsetup.IPTables{}).FirewallSnapshot(); err != nil {
		t.Logf("production firewall snapshot unavailable: %v", err)
	} else {
		t.Log("production firewall snapshot available")
	}
	if err := supervisor.Stop("wgotest0"); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.ValidateLaunchReceipt(receipt); err == nil {
		t.Fatal("stopped launch receipt remained valid")
	}
	if _, exists, err := links.Observe("wgotest0"); err != nil || exists {
		t.Fatalf("TUN cleanup: exists=%v err=%v", exists, err)
	}
}

func fakeOwnedDaemon(path string) {
	req, err := unix.NewIfreq("")
	if err != nil || unix.IoctlIfreq(3, unix.TUNGETIFF, req) != nil || req.Name() != "wgotest0" {
		os.Exit(2)
	}
	// AWG initializes the inherited TUN before publishing UAPI.
	if err := exec.Command("ip", "link", "set", "dev", req.Name(), "mtu", "1420").Run(); err != nil {
		os.Exit(4)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		os.Exit(3)
	}
	defer listener.Close()
	port := "0"
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		scanner := bufio.NewScanner(conn)
		get := false
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				break
			}
			if line == "get=1" {
				get = true
			}
			if strings.HasPrefix(line, "listen_port=") {
				port = strings.TrimPrefix(line, "listen_port=")
			}
		}
		if get {
			fmt.Fprintf(conn, "listen_port=%s\n", port)
		}
		fmt.Fprint(conn, "errno=0\n\n")
		conn.Close()
	}
}
