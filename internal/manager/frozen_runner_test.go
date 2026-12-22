package manager

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type recordingFrozenRunner struct {
	events         []string
	operations     []frozenOperation
	receipt        daemon.LaunchReceipt
	validateCount  int
	failValidation int
	failOperation  frozenKind
	launches       int
}

func (r *recordingFrozenRunner) launcher() frozenLauncher { return r }
func (r *recordingFrozenRunner) LaunchFrozen(_ context.Context, target string) (daemon.LaunchReceipt, error) {
	r.events = append(r.events, "launch:"+target)
	r.launches++
	return r.receipt, nil
}
func (r *recordingFrozenRunner) ValidateLaunchReceipt(_ daemon.LaunchReceipt) error {
	r.events = append(r.events, "validate")
	r.validateCount++
	if r.validateCount == r.failValidation {
		return errors.New("receipt failure")
	}
	return nil
}
func (r *recordingFrozenRunner) run(op frozenOperation, receipts map[string]daemon.LaunchReceipt) error {
	r.events = append(r.events, string(op.kind)+":"+op.target)
	r.operations = append(r.operations, op)
	if op.kind == frozenLink && receipts[op.target] != r.receipt {
		return errors.New("missing receipt")
	}
	if op.kind == r.failOperation {
		return errors.New("operation failure")
	}
	return nil
}

func TestFrozenRunnerTraversal(t *testing.T) {
	payload := &uapi.Ops{Fields: map[string]string{"listen_port": "51820"}}
	store := &storeEffect{content: []byte("retained")}
	launch := frozenOperation{kind: frozenDaemon, stage: "ensure", target: "wg0", launch: &frozenLaunch{target: "wg0"}}
	sequence := []frozenOperation{{kind: frozenFirewall}, launch, {kind: frozenLink, target: "wg0"}, {kind: frozenUAPI, target: "wg0", uapi: payload}, {kind: frozenRouting, target: "wg0"}, {kind: frozenStore, store: store}}
	receipt := daemon.LaunchReceipt{Process: daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 1, StartTicks: 1}, LinkIndex: 2}
	for _, tc := range []struct {
		name       string
		validation int
		failure    frozenKind
		sequence   []frozenOperation
		events     []string
		wantError  bool
	}{
		{name: "ordered payloads", sequence: sequence, events: []string{"firewall:", "launch:wg0", "validate", "validate", "link:wg0", "validate", "uapi:wg0", "validate", "routing:wg0", "store:"}},
		{name: "receipt failure", sequence: sequence, validation: 2, events: []string{"firewall:", "launch:wg0", "validate", "validate"}, wantError: true},
		{name: "operation failure", sequence: sequence, failure: frozenUAPI, events: []string{"firewall:", "launch:wg0", "validate", "validate", "link:wg0", "validate", "uapi:wg0"}, wantError: true},
		{name: "duplicate launch", sequence: []frozenOperation{launch, launch, {kind: frozenStore}}, events: []string{"launch:wg0", "validate"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingFrozenRunner{receipt: receipt, failValidation: tc.validation, failOperation: tc.failure}
			err := runFrozenSequence(tc.sequence, runner)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v", err)
			}
			if !reflect.DeepEqual(runner.events, tc.events) {
				t.Fatalf("events = %v, want %v", runner.events, tc.events)
			}
			if runner.launches != 1 {
				t.Fatalf("launches = %d", runner.launches)
			}
			if tc.name == "ordered payloads" && (runner.operations[2].uapi != payload || runner.operations[4].store != store || !reflect.DeepEqual(runner.operations[2].uapi.Fields, payload.Fields) || string(runner.operations[4].store.content) != "retained") {
				t.Fatal("retained payloads changed")
			}
		})
	}
}
