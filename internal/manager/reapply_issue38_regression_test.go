package manager

import (
	"errors"
	"testing"

	"github.com/illmouse/wgoctopus/internal/uapi"
)

type reapplyFailDevice struct {
	*bindDevice
	err error
}

func (d reapplyFailDevice) Set(ops uapi.Ops) error {
	if d.err != nil {
		return d.err
	}
	return d.bindDevice.Set(ops)
}

func TestRestartAdmissionPropagatesReapplyError(t *testing.T) {
	m, _, dev, _ := bindManager()
	desired := bindState("")
	if err := m.Apply(desired, false); err != nil {
		t.Fatal(err)
	}
	dev.live.PrivateKey = ""
	delete(dev.live.Fields, "private_key")
	m.onDaemonExitToken("wg0", 1)
	failure := errors.New("set failed")
	m.Device = func(string) uapi.Device { return reapplyFailDevice{dev, failure} }
	run := func() error {
		result := errors.New("restart not admitted")
		m.admitRestart("wg0", 1, func(reapply func() error) { result = reapply() })
		return result
	}
	if err := run(); !errors.Is(err, failure) {
		t.Fatalf("reapply = %v", err)
	}
	if _, _, ok := m.StateSnapshot(); ok || m.restartEligible["wg0"] != 1 {
		t.Fatal("failed reapply was confirmed")
	}
	m.Device = func(string) uapi.Device { return dev }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := m.StateSnapshot(); !ok || len(m.restartEligible) != 0 || dev.live.PrivateKey == "" {
		t.Fatal("successful reapply was not confirmed")
	}
}
