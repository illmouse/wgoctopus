package netsetup

import (
	"errors"
	"strings"
	"testing"
)

type removeReadExecutor struct{ mode string }

func (e removeReadExecutor) Run(args []string) (string, int, error) {
	s := strings.Join(args, " ")
	if strings.Contains(s, "-S WGOCT_FWD") {
		if e.mode == "exec" {
			return "", -1, errors.New("execution failed")
		}
		return "read failed", 3, nil
	}
	if s == "-w -S" {
		switch e.mode {
		case "missing":
			return "-P FORWARD ACCEPT\n", 0, nil
		case "present":
			return "-N WGOCT_FWD\n", 0, nil
		case "malformed":
			return "-N \"bad\n", 0, nil
		case "table-exec":
			return "", -1, errors.New("table execution failed")
		default:
			return "permission denied", 4, nil
		}
	}
	return "-N WGOCT_NAT\n", 0, nil
}
func TestRemoveTaggedReadFailures(t *testing.T) {
	for _, mode := range []string{"missing", "present", "malformed", "exec", "table-exec", "table-fail"} {
		t.Run(mode, func(t *testing.T) {
			err := (IPTables{Exec: removeReadExecutor{mode}}).Remove("wg0")
			if (err == nil) != (mode == "missing") {
				t.Fatalf("mode %s: %v", mode, err)
			}
		})
	}
}
