package hop

import (
	"context"
	"testing"
)

type failedCleanupRead struct{}

func (failedCleanupRead) Run([]string) (string, int, error) {
	return "permission denied", 4, nil
}

func TestCleanupRejectsFailedRuleRead(t *testing.T) {
	f := New(Deps{Runner: failedCleanupRead{}})
	if _, err := f.Apply(context.Background(), nil); err == nil {
		t.Fatal("failed table read was reported as successful cleanup")
	}
}
