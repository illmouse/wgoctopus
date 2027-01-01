package netsetup

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

type filterInventoryExecutor struct {
	output string
	code   int
	err    error
}

func (e filterInventoryExecutor) Run(args []string) (string, int, error) {
	if strings.Join(args, " ") == "-w -t filter -S" {
		return e.output, e.code, e.err
	}
	return "", 0, nil
}

func TestOwnedInterfacesFilterInventory(t *testing.T) {
	tests := []struct {
		name, output string
		code         int
		err          error
		want         []string
		fail         bool
	}{
		{name: "filter only", output: "-N WGOCT_FWD\n-A WGOCT_FWD -i wg0 -m comment --comment \"wgoct:wg0\" -j ACCEPT\n-A OTHER -m comment --comment wgoct:ignored -j ACCEPT\n", want: []string{"wg0"}},
		{name: "missing chain"},
		{name: "exit failure", code: 4, fail: true},
		{name: "execution failure", err: errors.New("injected"), fail: true},
		{name: "malformed output", output: "-A WGOCT_FWD --comment \"unterminated", fail: true},
		{name: "invalid interface", output: "-A WGOCT_FWD --comment wgoct:bad/name -j ACCEPT", fail: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (IPTables{Exec: filterInventoryExecutor{tt.output, tt.code, tt.err}}).OwnedInterfaces()
			if (err != nil) != tt.fail || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v, fail=%v", got, err, tt.want, tt.fail)
			}
		})
	}
}
