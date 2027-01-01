package netsetup

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type issue38ReadExecutor struct{ chain, mode string }

func (e issue38ReadExecutor) Run(args []string) (string, int, error) {
	s := strings.Join(args, " ")
	if strings.HasSuffix(s, "-S "+e.chain) {
		if e.mode == "exec" {
			return "", -1, errors.New("injected")
		}
		return "read denied", 3, nil
	}
	if strings.HasSuffix(s, "-S") {
		switch e.mode {
		case "present":
			return "-N " + e.chain + "\n", 0, nil
		case "present-rule":
			return "-A " + e.chain + " -j ACCEPT\n", 0, nil
		case "table-exec":
			return "", -1, errors.New("table failure")
		case "table-fail":
			return "table failure", 4, nil
		case "malformed":
			return "-N \"bad", 0, nil
		}
	}
	return "", 0, nil
}

func TestOwnedSpecsReadFailuresIssue38(t *testing.T) {
	for _, chain := range []string{"WGOCT_NAT", "WGOCT_ISO_IN"} {
		for _, mode := range []string{"missing", "present", "present-rule", "exec", "table-exec", "table-fail", "malformed"} {
			t.Run(chain+"/"+mode, func(t *testing.T) {
				_, err := (IPTables{Exec: issue38ReadExecutor{chain, mode}}).ownedSpecs()
				if (err == nil) != (mode == "missing") {
					t.Fatalf("got error %v", err)
				}
			})
		}
	}
}

func TestListTaggedReadFailuresIssue38(t *testing.T) {
	for _, chain := range []string{"WGOCT_FWD", "WGOCT_NAT"} {
		for _, mode := range []string{"exit", "exec"} {
			t.Run(fmt.Sprintf("%s/%s", chain, mode), func(t *testing.T) {
				filter, nat, err := (IPTables{Exec: issue38ReadExecutor{chain, mode}}).listTagged("wgoct:wg0")
				if err == nil || filter != nil || nat != nil {
					t.Fatalf("got %v, %v, %v", filter, nat, err)
				}
			})
		}
	}
}
