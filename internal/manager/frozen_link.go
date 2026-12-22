package manager

import (
	"errors"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// preflightLink refuses ambiguous stages and rechecks the full observed snapshot.
func (m *Manager) preflightLink(e planEnvelope, op frozenOperation) error {
	backend, ok := m.Links.(netsetup.Netlink)
	if !ok || op.link == nil || op.target == "" {
		return errors.New("unsupported link backend or payload")
	}
	var stage *linkStage
	for i := range e.links.stages {
		s := &e.links.stages[i]
		if s.name == op.target && s.removal == (op.stage == "remove") {
			if stage != nil {
				return errors.New("ambiguous link target")
			}
			stage = s
		}
	}
	if stage == nil || (op.stage != "ensure" && op.stage != "remove") || stage.reason != "" {
		return errors.New("invalid link stage")
	}
	if !reflect.DeepEqual(*op.link, stage.effects) {
		return errors.New("invalid link effects")
	}
	for _, effect := range *op.link {
		switch effect.Kind {
		case "add_address", "delete_address":
			if effect.Address.IPNet == nil || effect.Address.IP.To4() == nil || effect.MTU != 0 {
				return errors.New("invalid address effect")
			}
		case "set_mtu":
			if effect.MTU <= 0 || !reflect.DeepEqual(effect.Address, netsetup.LinkEffect{}.Address) {
				return errors.New("invalid MTU effect")
			}
		case "set_up", "delete_link":
			if effect.MTU != 0 || !reflect.DeepEqual(effect.Address, netsetup.LinkEffect{}.Address) {
				return errors.New("invalid link effect")
			}
		default:
			return errors.New("unsupported link effect")
		}
	}
	if stage.exists && stage.observed.Index <= 0 {
		return errors.New("invalid link identity")
	}
	if stage.launchIndex {
		if op.stage != "ensure" {
			return errors.New("invalid launch link reference")
		}
		launches := 0
		for _, candidate := range e.sequence {
			if candidate.kind == frozenDaemon && candidate.target == op.target && candidate.launch != nil {
				launches++
			}
		}
		if launches != 1 {
			return errors.New("ambiguous launch link reference")
		}
	}
	if !stage.exists && !stage.launchIndex && (op.stage != "remove" || len(*op.link) != 0) {
		return errors.New("missing link target")
	}
	live, exists, err := backend.Observe(op.target)
	if err != nil || exists != stage.exists || (exists && !reflect.DeepEqual(live, stage.observed)) {
		return errors.New("stale link")
	}
	if stage.exists && (len(*op.link) != 0 || stage.launchIndex) {
		supervisor, ok := m.Daemons.(*daemon.Supervisor)
		if !ok || !supervisor.OwnsLink(op.target, stage.observed.Index) {
			return errors.New("link ownership unverified")
		}
	}
	return nil
}

func (m *Manager) dispatchLink(e planEnvelope, op frozenOperation, receipts map[string]daemon.LaunchReceipt) error {
	backend := m.Links.(netsetup.Netlink)
	for _, stage := range e.links.stages {
		if stage.name == op.target && stage.removal == (op.stage == "remove") {
			index := stage.observed.Index
			if stage.launchIndex {
				receipt, ok := receipts[op.target]
				if !ok || receipt.Process.Name != op.target || receipt.LinkIndex <= 0 {
					return errors.New("launch link identity unavailable")
				}
				index = receipt.LinkIndex
				live, exists, err := backend.Observe(op.target)
				if err != nil || !exists || netsetup.ValidateOwnedTUNBaseline(live, index) != nil {
					return errors.New("launch link baseline mismatch")
				}
			}
			if len(*op.link) != 0 {
				supervisor, ok := m.Daemons.(*daemon.Supervisor)
				if !ok || !supervisor.OwnsLink(op.target, index) {
					return errors.New("link ownership unverified")
				}
			}
			for _, effect := range *op.link {
				if err := backend.ApplyFrozenLink(op.target, index, effect); err != nil {
					m.recordFrozenFailure("link")
					return err
				}
			}
			return nil
		}
	}
	return errors.New("link stage unavailable")
}
