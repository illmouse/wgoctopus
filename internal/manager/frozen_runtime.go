package manager

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

// verifyRuntime associates each UAPI read with one unchanged, ready process.
func (r *checkedFrozenRunner) verifyRuntime(receipts map[string]daemon.LaunchReceipt) error {
	r.evidence = nil
	provider, ok := r.manager.Daemons.(snapshotProvider)
	if !ok && len(r.envelope.desired.Interfaces) != 0 {
		return errors.New("runtime process evidence unavailable")
	}
	evidence := make(map[string]daemon.LifecycleSnapshot)
	for _, in := range r.envelope.desired.Interfaces {
		device := r.devices[in.Name]
		if device == nil {
			return fmt.Errorf("%s: runtime device unavailable", in.Name)
		}
		before := provider.LifecycleSnapshot(in.Name)
		if receipt, launched := receipts[in.Name]; launched {
			supervisor, ok := r.manager.Daemons.(*daemon.Supervisor)
			if !ok || supervisor.ValidateLaunchReceipt(receipt) != nil {
				return fmt.Errorf("%s: launch evidence unavailable", in.Name)
			}
			device = uapi.Client{Socket: filepath.Join(r.manager.socketDir(), in.Name+".sock"), ValidateConn: func(conn *net.UnixConn) error { return supervisor.ValidateLaunchConn(receipt, conn) }}
		}
		live, err := device.Get()
		after := provider.LifecycleSnapshot(in.Name)
		if err != nil {
			return fmt.Errorf("%s: runtime readback: %w", in.Name, err)
		}
		if !liveSnapshot(before) || !liveSnapshot(after) || before.ProcessGeneration != after.ProcessGeneration || before.ExitGeneration != after.ExitGeneration {
			return fmt.Errorf("%s: runtime process changed during readback", in.Name)
		}
		if receipt, launched := receipts[in.Name]; launched {
			if err := r.manager.Daemons.(*daemon.Supervisor).ValidateLaunchReceipt(receipt); err != nil {
				return fmt.Errorf("%s: launch evidence changed: %w", in.Name, err)
			}
		}
		requireBind := in.BindIP != ""
		for _, observation := range r.envelope.observations {
			if observation.name == in.Name && normalizeBind(observation.live.Fields["bind_ip"]) != "" {
				requireBind = true
			}
		}
		for _, previous := range r.manager.desired.Interfaces {
			if previous.Name == in.Name && previous.BindIP != "" {
				requireBind = true
			}
		}
		bind := live.Fields["bind_ip"]
		if (requireBind && bind == "") || normalizeBind(bind) != normalizeBind(in.BindIP) {
			return fmt.Errorf("%s: bind_ip readback does not match", in.Name)
		}
		if err := verifyListenPort(live, in.ListenPort); err != nil {
			return fmt.Errorf("%s: %w", in.Name, err)
		}
		evidence[in.Name] = after
	}
	r.evidence = evidence
	return nil
}
