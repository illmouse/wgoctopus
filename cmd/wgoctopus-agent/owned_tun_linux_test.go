//go:build linux

package main

import "testing"

func TestOwnedTUNProductionConfig(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		env      map[string]string
		owned    bool
		reviewed bool
	}{
		{name: "default disabled"},
		{name: "review alone does not grant ownership", args: []string{"--reviewed-execution"}, reviewed: true},
		{name: "flag enables ownership only", args: []string{"--owned-tun"}, owned: true},
		{name: "environment enables both", env: map[string]string{"WGOCTOPUS_OWNED_TUN": "true", "WGOCTOPUS_REVIEWED_EXECUTION": "true"}, owned: true, reviewed: true},
		{name: "flag overrides environment", args: []string{"--owned-tun=false"}, env: map[string]string{"WGOCTOPUS_OWNED_TUN": "true"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"--listen=127.0.0.1:8080", "--token=test"}, tt.args...)
			cfg, err := parseConfig(args, func(key string) string { return tt.env[key] })
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ReviewedExecution != tt.reviewed {
				t.Fatalf("reviewed execution = %v", cfg.ReviewedExecution)
			}
			sup := cfg.supervisor()
			if got := sup.CanLaunchFrozen(cfg.SockDir); got != tt.owned {
				t.Fatalf("CanLaunchFrozen = %v, want %v", got, tt.owned)
			}
			if sup.CanLaunchFrozen(cfg.SockDir + "-other") {
				t.Fatal("accepted different socket directory")
			}
		})
	}
}
