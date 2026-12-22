//go:build linux

package daemon

import (
	"context"
	"testing"
)

func TestLaunchFrozenBoundRejectsInvalidBind(t *testing.T) {
	supervisor := &Supervisor{}
	if _, err := supervisor.LaunchFrozenBound(context.Background(), "wg0", "not-an-ip"); err == nil {
		t.Fatal("invalid bind IP accepted")
	}
}
