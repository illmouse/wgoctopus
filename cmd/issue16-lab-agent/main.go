//go:build linux

// issue16-lab-agent exposes the production agent API to an isolated test lab.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/illmouse/wgoctopus/internal/api"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
)

func run() error {
	for _, kind := range []string{"user", "net", "mnt"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || host == current {
			return fmt.Errorf("%s namespace must differ from the supplied host namespace", kind)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		return fmt.Errorf("unsafe uid mapping: %q", mapping)
	}
	binary := os.Getenv("WGOCTOPUS_TEST_REAL_DAEMON")
	dir := os.Getenv("WGOCTOPUS_LAB_DIR")
	token := os.Getenv("WGOCTOPUS_LAB_TOKEN")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(dir) || len(token) < 32 {
		return fmt.Errorf("absolute daemon and lab paths and a temporary token of at least 32 characters are required")
	}
	supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: binary, SockDir: "/run/amneziawg", OwnedTUN: true, StartTimeout: 10 * time.Second}}
	defer supervisor.StopAll()
	saved := store.Store{Dir: filepath.Join(dir, "state")}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		return fmt.Errorf("lab state directory must not already exist")
	}
	if err := saved.Save(state.State{Revision: 1}); err != nil {
		return err
	}
	m := &manager.Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: manager.FileStore{Store: saved}, SocketDir: "/run/amneziawg"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Boot(ctx, time.Second); err != nil {
		return fmt.Errorf("boot manager: %w", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println(listener.Addr().String())
	return http.Serve(listener, (&api.Server{Token: token, Applier: m, DangerousEnabled: true}).Handler())
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
