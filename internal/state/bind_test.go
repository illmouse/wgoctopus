package state

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestBindIP(t *testing.T) {
	data, err := os.ReadFile("../../schema/examples/state.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	legacy, err := s.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(legacy), `"bind_ip"`) {
		t.Fatal("unset bind_ip serialized")
	}
	for _, tc := range []struct {
		ip    string
		valid bool
	}{
		{"192.0.2.10", true}, {"10.0.0.1", true}, {"0.0.0.0", false},
		{"127.1.2.3", false}, {"224.0.0.1", false}, {"239.255.0.1", false},
		{"255.255.255.255", false}, {"::1", false}, {"::ffff:192.0.2.1", false},
		{"192.168.001.1", false}, {"not-an-ip", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			s.Interfaces[0].BindIP = tc.ip
			err := s.Validate()
			if (err == nil) != tc.valid {
				t.Fatalf("Validate: %v", err)
			}
			if tc.valid {
				encoded, err := s.Canonical()
				if err != nil {
					t.Fatal(err)
				}
				var roundtrip State
				if err := json.Unmarshal(encoded, &roundtrip); err != nil {
					t.Fatal(err)
				}
				if roundtrip.Interfaces[0].BindIP != tc.ip {
					t.Fatal("bind_ip lost in round trip")
				}
			}
		})
	}
}
