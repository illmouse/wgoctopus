package manager

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestReviewedOperationsProjectsRetainedSequence(t *testing.T) {
	secret := "private-secret-value"
	clear := ""
	ops := uapi.Ops{Fields: map[string]string{"private_key": secret, "i1": "", "listen_port": "51820", "header_protection_key": "0000"}, Peers: []uapi.PeerOp{{PublicKey: "public", UpdateOnly: true, PresharedKey: &clear, ReplaceAllowedIPs: true, AllowedIPs: []string{"10.0.0.0/8"}}}}
	process := daemonEffect{observed: daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 17, StartTicks: 99}}
	store := storeEffect{path: "/state/state.json", existed: true, contentChanged: true, directoryMode: 0700, fileMode: 0600, content: []byte(secret)}
	e := planEnvelope{sequence: []frozenOperation{{kind: frozenDaemon, target: "wg0", stage: "ensure", daemon: &process}, {kind: frozenUAPI, target: "wg0", stage: "apply", uapi: &ops}, {kind: frozenStore, stage: "save", store: &store}}}
	got := reviewedOperations(e)
	if len(got) != 3 || got[0].Daemon.Action != "ensure_running_noop" || got[0].Daemon.Observed.PID != 17 || got[1].UAPI.Fields["listen_port"] != "51820" || got[1].UAPI.Fields["i1"] != "[clear]" || got[1].UAPI.Fields["header_protection_key"] != "[clear]" || got[1].UAPI.Peers[0].PresharedKeyAction != "clear" || !got[1].UAPI.Peers[0].ReplaceAllowedIPs || got[2].Store.Path != store.path || got[2].Store.FileMode != 0600 || !got[2].Store.ContentChanged {
		t.Fatalf("incomplete projection: %+v", got)
	}
	encoded, err := json.Marshal(got)
	if err != nil || strings.Contains(string(encoded), secret) {
		t.Fatalf("secret leaked or marshal failed: %v", err)
	}
}
