package state

import (
	"encoding/base64"
	"strings"
	"testing"
)

func isolationInterface(name, address string) Interface {
	return Interface{Name: name, Address: address, ListenPort: 51820, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}
}

func TestNodeSubnetValidation(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		invalid       bool
	}{{"equal", "10.10.0.2/24", true}, {"contained", "10.10.0.129/25", true}, {"enclosing", "10.10.0.1/16", true}, {"adjacent", "10.10.1.1/24", false}, {"ipv6", "fd00::1/64", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := State{Interfaces: []Interface{isolationInterface("public", "10.10.0.1/24"), isolationInterface("test", tc.address)}}
			err := s.Validate()
			if (err != nil) != tc.invalid {
				t.Fatalf("Validate error=%v invalid=%v", err, tc.invalid)
			}
			if tc.invalid && tc.name != "ipv6" && !strings.Contains(err.Error(), "overlap") {
				t.Fatal(err)
			}
		})
	}
}

func TestClientTunnelMayOverlapServer(t *testing.T) {
	a, b := isolationInterface("public", "10.10.0.1/24"), isolationInterface("backend", "10.10.0.2/24")
	b.Mode = "client"
	if err := (State{Interfaces: []Interface{a, b}}).Validate(); err != nil {
		t.Fatal(err)
	}
}
