package manager

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestReviewedUAPIKeyActionsMatchWire(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	for _, tc := range []struct{ name, value, action, wire string }{
		{"zero", zero, "clear", strings.Repeat("0", 64)},
		{"set", key, "set", strings.Repeat("61", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := uapi.Ops{Fields: map[string]string{"private_key": tc.value, "header_protection_key": tc.value}, Peers: []uapi.PeerOp{{PublicKey: key, PresharedKey: &tc.value}}}
			wire, err := uapi.Serialize(ops)
			if err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"private_key", "header_protection_key", "preshared_key"} {
				if !strings.Contains(wire, field+"="+tc.wire+"\n") {
					t.Fatalf("unexpected wire payload %q", wire)
				}
			}
			data, err := json.Marshal(reviewedOperations(planEnvelope{sequence: []frozenOperation{{kind: frozenUAPI, target: "wg0", stage: "apply", uapi: &ops}}}))
			if err != nil {
				t.Fatal(err)
			}
			expected := `[ {"kind":"uapi","target":"wg0","stage":"apply","uapi":{"fields":{"header_protection_key":"[` + tc.action + `]","private_key":"[` + tc.action + `]"},"peers":[{"public_key":"` + key + `","remove":false,"update_only":false,"preshared_key_action":"` + tc.action + `","replace_allowed_ips":false,"allowed_ips":null}]}} ]`
			expected = strings.ReplaceAll(expected, "[set]", "[set redacted]")
			var got, want any
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(expected), &want); err != nil {
				t.Fatal(err)
			}
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			if string(g) != string(w) {
				t.Fatalf("got %s; want %s", g, w)
			}
		})
	}
}

func TestReviewedDaemonRemoval(t *testing.T) {
	effect := daemonEffect{observed: daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 17, StartTicks: 99}}
	data, err := json.Marshal(reviewedOperations(planEnvelope{sequence: []frozenOperation{{kind: frozenDaemon, target: "wg0", stage: "remove", daemon: &effect}}}))
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"kind":"daemon","target":"wg0","stage":"remove","daemon":{"action":"stop_managed_process_and_remove_unchanged_socket","observed":{"Name":"wg0","Running":true,"PID":17,"StartTicks":99,"Ready":false,"ReadyKnown":false}}}]`
	if string(data) != want {
		t.Fatalf("got %s; want %s", data, want)
	}
}
