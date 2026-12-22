package manager

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestReviewedUAPIWirePresenceAndSuppression(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	empty := ""
	endpoint := "192.0.2.1:51820"
	keepalive := uint16(25)
	fields := map[string]string{"unknown": "sensitive-unknown"}
	for _, field := range uapi.SerializedFields() {
		fields[field] = "value"
	}
	fields["private_key"], fields["header_protection_key"] = key, key
	ops := uapi.Ops{Fields: fields, Peers: []uapi.PeerOp{
		{PublicKey: key, PresharedKey: &empty},
		{PublicKey: key, Remove: true, UpdateOnly: true, PresharedKey: &key, Endpoint: &endpoint, PersistentKeepalive: &keepalive, ReplaceAllowedIPs: true, AllowedIPs: []string{"192.0.2.0/24"}},
	}}
	wire, err := uapi.Serialize(ops)
	if err != nil {
		t.Fatal(err)
	}
	reviewed := reviewedUAPI(ops)
	for _, field := range uapi.SerializedFields() {
		if !strings.Contains(wire, field+"=") {
			t.Fatalf("missing wire field %s", field)
		}
		if _, ok := reviewed.Fields[field]; !ok {
			t.Fatalf("missing preview field %s", field)
		}
	}
	if _, ok := reviewed.Fields["unknown"]; ok || strings.Contains(wire, "unknown=") {
		t.Fatal("unsupported field present")
	}
	if !strings.Contains(wire, "preshared_key="+strings.Repeat("0", 64)+"\n") || reviewed.Peers[0].PresharedKeyAction != "clear" {
		t.Fatal("empty PSK must clear")
	}
	removed := strings.Split(wire, "public_key=")[2]
	if strings.Contains(removed, "endpoint=") || strings.Contains(removed, "preshared_key=") || strings.Contains(removed, "update_only=") || strings.Contains(removed, "keepalive") || strings.Contains(removed, "allowed_ip") {
		t.Fatalf("remove leaked fields: %s", removed)
	}
	peer := reviewed.Peers[1]
	if peer.UpdateOnly || peer.PresharedKeyAction != "" || peer.Endpoint != nil || peer.PersistentKeepalive != nil || peer.ReplaceAllowedIPs || len(peer.AllowedIPs) != 0 {
		t.Fatalf("preview retained suppressed fields: %+v", peer)
	}
	data, err := json.Marshal(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), key) {
		// Public keys are intentionally visible; secret-bearing interface fields are not.
		if reviewed.Fields["private_key"] != "[set redacted]" || reviewed.Fields["header_protection_key"] != "[set redacted]" {
			t.Fatal("secret not redacted")
		}
	}
	if strings.Contains(string(data), "sensitive-unknown") || reviewed.Fields["i1"] != "[set redacted]" {
		t.Fatal("sensitive field exposed")
	}
	onlyUnknown := uapi.Ops{Fields: map[string]string{"unknown": "secret"}}
	if !reviewedOperations(planEnvelope{sequence: []frozenOperation{{kind: frozenUAPI, uapi: &onlyUnknown}}})[0].Noop {
		t.Fatal("unsupported-only operation is not a wire noop")
	}
}

func TestUnsupportedDaemonStartRejected(t *testing.T) {
	e := planEnvelope{daemonEffects: []daemonEffect{{name: "wg0", ensure: true, startNeeded: true}}}
	op := daemonOp(e, "wg0", "ensure")
	if op.reason != "daemon_effect_not_executable" || op.launch != nil {
		t.Fatalf("unsupported start retained as executable: %+v", op)
	}
	if reviewedOperations(planEnvelope{sequence: []frozenOperation{op}})[0].Daemon.Action != "unsupported_start" {
		t.Fatal("start was not identified as unsupported")
	}
	e.sequence = buildFrozenSequence(e)
	if validateFrozenSequence(e) == nil {
		t.Fatal("unsupported start accepted")
	}
}
