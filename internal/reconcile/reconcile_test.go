package reconcile

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

const testKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

type fakeDevice struct {
	live   uapi.Live
	writes int
}

func (f *fakeDevice) Get() (uapi.Live, error) { return f.live, nil }
func (f *fakeDevice) Set(o uapi.Ops) error {
	f.writes++
	for k, v := range o.Fields {
		if k == "private_key" {
			v = normalizePrivateKey(v)
		}
		f.live.Fields[k] = v
		if k == "private_key" {
			f.live.PrivateKey = v
		}
	}
	for _, p := range o.Peers {
		if p.Remove {
			delete(f.live.Peers, p.PublicKey)
			continue
		}
		old := f.live.Peers[p.PublicKey]
		old.PublicKey = p.PublicKey
		if p.PresharedKey != nil {
			old.PresharedKey = *p.PresharedKey
		}
		if p.ReplaceAllowedIPs {
			old.AllowedIPs = p.AllowedIPs
		}
		if p.Endpoint != nil {
			old.Endpoint = *p.Endpoint
		}
		if p.PersistentKeepalive != nil {
			old.PersistentKeepalive = strconv.Itoa(int(*p.PersistentKeepalive))
		}
		f.live.Peers[p.PublicKey] = old
	}
	return nil
}

func TestEndpointAndKeepalivePlanning(t *testing.T) {
	cases := []struct {
		name          string
		mode          string
		peer          state.Peer
		live          uapi.Peer
		wantEndpoint  bool
		wantKeepalive bool
	}{
		{name: "new peer values", peer: state.Peer{PublicKey: testKey, Endpoint: "192.0.2.1:51820", PersistentKeepalive: 25}, wantEndpoint: true, wantKeepalive: true},
		{name: "endpoint change", peer: state.Peer{PublicKey: testKey, Endpoint: "192.0.2.2:51820"}, live: uapi.Peer{Endpoint: "192.0.2.1:51820"}, wantEndpoint: true},
		{name: "identical", peer: state.Peer{PublicKey: testKey, Endpoint: "192.0.2.1:51820", PersistentKeepalive: 25}, live: uapi.Peer{Endpoint: "192.0.2.1:51820", PersistentKeepalive: "25"}},
		{name: "empty endpoint preserves roaming", peer: state.Peer{PublicKey: testKey}, live: uapi.Peer{Endpoint: "192.0.2.1:51820"}},
		{name: "IPv6 endpoint normalized", peer: state.Peer{PublicKey: testKey, Endpoint: "[2001:db8::1]:51820"}, live: uapi.Peer{Endpoint: "[2001:0db8:0:0::1]:51820"}},
		{name: "keepalive difference", peer: state.Peer{PublicKey: testKey, PersistentKeepalive: 25}, live: uapi.Peer{PersistentKeepalive: "10"}, wantKeepalive: true},
		{name: "client disables keepalive", mode: "client", peer: state.Peer{PublicKey: testKey}, live: uapi.Peer{PersistentKeepalive: "25"}, wantKeepalive: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := desired(tc.peer)
			w.Mode = tc.mode
			live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}
			if tc.live.Endpoint != "" || tc.live.PersistentKeepalive != "" {
				tc.live.PublicKey = testKey
				live.Peers[testKey] = tc.live
			}
			p := Plan(w, live)
			if (len(p.Ops.Peers) > 0) != (tc.wantEndpoint || tc.wantKeepalive || tc.name == "new peer values") {
				t.Fatalf("unexpected operations: %#v", p.Ops.Peers)
			}
			if len(p.Ops.Peers) != 0 && (tc.wantEndpoint != (p.Ops.Peers[0].Endpoint != nil) || tc.wantKeepalive != (p.Ops.Peers[0].PersistentKeepalive != nil)) {
				t.Fatalf("unexpected peer mutation: %#v", p.Ops.Peers[0])
			}
		})
	}
}

func TestNewPeerGetsPresharedKey(t *testing.T) {
	psk := "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	w := desired(state.Peer{PublicKey: testKey, PresharedKey: psk, AllowedIPs: []string{"10.0.0.2/32"}})
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}
	p := Plan(w, live)
	if len(p.Ops.Peers) != 1 {
		t.Fatalf("expected 1 peer op, got %#v", p.Ops.Peers)
	}
	op := p.Ops.Peers[0]
	if op.UpdateOnly || op.PresharedKey == nil || *op.PresharedKey != psk {
		t.Fatalf("new peer must carry its preshared key and not be update-only: %#v", op)
	}
}

func TestClientRandomListenPortAndServerPortDanger(t *testing.T) {
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "49152", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}
	w := desired()
	w.ListenPort, w.Mode = 0, "client"
	p := Plan(w, live)
	if _, ok := p.Ops.Fields["listen_port"]; ok || len(p.Dangerous) != 0 {
		t.Fatalf("client random port should be untouched: %#v", p)
	}
	w.Mode, w.ListenPort = "", 51821
	p = Plan(w, live)
	if p.Ops.Fields["listen_port"] != "51821" || len(p.Dangerous) != 1 || p.Dangerous[0] != "listen_port" {
		t.Fatalf("server port change should be dangerous: %#v", p)
	}
}

func TestApplyEndpointKeepaliveIsIdempotent(t *testing.T) {
	w := desired(state.Peer{PublicKey: testKey, Endpoint: "192.0.2.1:51820", PersistentKeepalive: 25})
	f := &fakeDevice{live: uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}}
	if err := Apply(f, w, false); err != nil {
		t.Fatal(err)
	}
	if p := Plan(w, f.live); len(p.Ops.Peers) != 0 {
		t.Fatalf("plan after apply is not empty: %#v", p)
	}
}

func desired(peers ...state.Peer) state.Interface {
	return state.Interface{PrivateKey: testKey, ListenPort: 51820, Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}, Peers: peers}
}

func TestAWG3PlanNoopAndDangerousClassification(t *testing.T) {
	w := desired()
	w.Obfuscation.S1, w.Obfuscation.S2, w.Obfuscation.S3, w.Obfuscation.S4 = 12, 12, 12, 12
	w.Obfuscation.RekeyTimeout = "5-10"
	w.Obfuscation.RandomTrailers = true
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "s1": "12", "s2": "12", "s3": "12", "s4": "12", "h1": "1", "h2": "2", "h3": "3", "h4": "4", "rekey_timeout": "5-10", "random_trailers": "1", "disable_cookies": "0"}, Peers: map[string]uapi.Peer{}}
	if p := Plan(w, live); len(p.Ops.Fields) != 0 || len(p.Dangerous) != 0 {
		t.Fatalf("no-op plan %#v", p)
	}
	zeroKey := w
	zeroKey.Obfuscation.HeaderProtectionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if p := Plan(zeroKey, live); p.Ops.Fields["header_protection_key"] != "" {
		t.Fatalf("zero header key should match daemon clear: %#v", p.Ops.Fields)
	}
	for _, tc := range []struct {
		name      string
		dangerous bool
		change    func(*state.Obfuscation)
	}{
		{"header_protection_key", true, func(o *state.Obfuscation) { o.HeaderProtectionKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" }},
		{"random_trailers", true, func(o *state.Obfuscation) { o.RandomTrailers = false }},
		{"disable_cookies", true, func(o *state.Obfuscation) { o.DisableCookies = true }},
		{"content_padding_addition", true, func(o *state.Obfuscation) { o.ContentPaddingAddition = "1-2" }},
		{"rekey_after_time", false, func(o *state.Obfuscation) { o.RekeyAfterTime = "30" }},
		{"rekey_timeout", false, func(o *state.Obfuscation) { o.RekeyTimeout = "6-10" }},
		{"reject_after_time", false, func(o *state.Obfuscation) { o.RejectAfterTime = "40" }},
		{"keepalive_timeout", false, func(o *state.Obfuscation) { o.KeepaliveTimeout = "10" }},
		{"max_handshake_attempts", false, func(o *state.Obfuscation) { o.MaxHandshakeAttempts = "5" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := w
			tc.change(&x.Obfuscation)
			p := Plan(x, live)
			if (len(p.Dangerous) > 0) != tc.dangerous {
				t.Fatalf("plan %#v", p)
			}
			if _, ok := p.Ops.Fields[tc.name]; !ok {
				t.Fatalf("missing op %s: %#v", tc.name, p.Ops.Fields)
			}
		})
	}
	clearing := w
	clearing.Obfuscation.ContentPaddingAddition = ""
	live.Fields["content_padding_addition"] = "2"
	if p := Plan(clearing, live); p.Ops.Fields["content_padding_addition"] != "0" {
		t.Fatalf("clear range %#v", p.Ops.Fields)
	}
}
func liveKey() string { return normalizePrivateKey(testKey) }
func TestApplyNoopAndIdempotent(t *testing.T) {
	w := desired(state.Peer{PublicKey: testKey, AllowedIPs: []string{"10.0.0.2/24"}})
	f := &fakeDevice{live: uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{testKey: {PublicKey: testKey, AllowedIPs: []string{"10.0.0.0/24"}}}}}
	if err := Apply(f, w, false); err != nil {
		t.Fatal(err)
	}
	if f.writes != 0 {
		t.Fatalf("noop wrote %d times", f.writes)
	}
	w.Peers = nil
	if err := Apply(f, w, false); err != nil {
		t.Fatal(err)
	}
	if f.writes != 1 || len(f.live.Peers) != 0 {
		t.Fatal("peer removal did not apply")
	}
	if err := Apply(f, w, false); err != nil {
		t.Fatal(err)
	}
	if f.writes != 1 {
		t.Fatal("second apply was not idempotent")
	}
}
func TestDangerousRefusalDoesNotWrite(t *testing.T) {
	f := &fakeDevice{live: uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}}
	w := desired()
	w.ListenPort = 51821
	err := Apply(f, w, false)
	if !errors.Is(err, ErrDangerous) || f.writes != 0 {
		t.Fatalf("err=%v writes=%d", err, f.writes)
	}
	if err := Apply(f, w, true); err != nil || f.writes != 1 {
		t.Fatalf("err=%v writes=%d", err, f.writes)
	}
}
func TestFirstInterfaceIsNotDangerousAndNewPeerIsNotUpdate(t *testing.T) {
	w := desired(state.Peer{PublicKey: testKey, AllowedIPs: []string{"10.0.0.0/24"}})
	p := Plan(w, uapi.Live{Fields: map[string]string{}, Peers: map[string]uapi.Peer{}})
	if len(p.Dangerous) != 0 {
		t.Fatal(p.Dangerous)
	}
	if len(p.Ops.Peers) != 1 || p.Ops.Peers[0].UpdateOnly {
		t.Fatal("new peer must not use update_only")
	}
}

func TestDaemonClampedPrivateKeyIsNoop(t *testing.T) {
	w := desired()
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{}}
	p := Plan(w, live)
	if len(p.Ops.Fields) != 0 || len(p.Dangerous) != 0 {
		t.Fatalf("daemon-normalized key caused changes: %#v", p)
	}
}

func TestPeerUpdateAndDangerousFields(t *testing.T) {
	otherKey := "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	w := desired(state.Peer{PublicKey: testKey, PresharedKey: otherKey, AllowedIPs: []string{"10.0.0.0/24"}})
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4", "jc": "4"}, Peers: map[string]uapi.Peer{testKey: {PublicKey: testKey, PresharedKey: testKey, AllowedIPs: []string{"10.0.0.0/24"}}}}
	p := Plan(w, live)
	if len(p.Ops.Peers) != 1 || !p.Ops.Peers[0].UpdateOnly || p.Ops.Peers[0].PresharedKey == nil {
		t.Fatal(p.Ops.Peers)
	}
	if len(p.Dangerous) != 1 || p.Dangerous[0] != "jc" {
		t.Fatal(p.Dangerous)
	}
	// Clearing an optional field sends the default rather than preserving a live value.
	w.Peers[0].PresharedKey = ""
	w.Obfuscation.I1 = ""
	live.Fields["i1"] = "live-value"
	p = Plan(w, live)
	if p.Ops.Fields["i1"] != "" || p.Ops.Peers[0].PresharedKey == nil || *p.Ops.Peers[0].PresharedKey != "" {
		t.Fatal(p)
	}
}

func TestAllowedIPChangesAndPeerOrderAreDeterministic(t *testing.T) {
	keyA, keyB := testKey, "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	w := desired(state.Peer{PublicKey: keyB, AllowedIPs: []string{"192.0.3.5/24"}}, state.Peer{PublicKey: keyA, AllowedIPs: []string{"10.0.0.0/24"}})
	live := uapi.Live{PrivateKey: liveKey(), Fields: map[string]string{"private_key": liveKey(), "listen_port": "51820", "h1": "1", "h2": "2", "h3": "3", "h4": "4"}, Peers: map[string]uapi.Peer{keyA: {PublicKey: keyA, AllowedIPs: []string{"10.0.0.0/24"}}, keyB: {PublicKey: keyB, AllowedIPs: []string{"192.0.2.0/24"}}}}
	first := Plan(w, live)
	w.Peers[0], w.Peers[1] = w.Peers[1], w.Peers[0]
	second := Plan(w, live)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("peer order changed plan: %#v != %#v", first, second)
	}
	if len(first.Ops.Peers) != 1 || first.Ops.Peers[0].AllowedIPs[0] != "192.0.3.0/24" {
		t.Fatalf("masked allowed IP was not applied: %#v", first.Ops.Peers)
	}
	serialized, err := uapi.Serialize(first.Ops)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(serialized, "replace_peers") {
		t.Fatal(serialized)
	}
}
