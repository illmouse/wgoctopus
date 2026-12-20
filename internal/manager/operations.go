package manager

import (
	"fmt"
	"sort"

	"github.com/illmouse/wgoctopus/internal/state"
)

// desiredOperationKind describes an intent, not an observed change.
type desiredOperationKind string

const (
	operationIsolationPrepare  desiredOperationKind = "isolation_prepare"
	operationDaemonEnsure      desiredOperationKind = "daemon_ensure"
	operationLinkEnsure        desiredOperationKind = "link_ensure"
	operationUAPISet           desiredOperationKind = "uapi_set"
	operationFirewallEnsure    desiredOperationKind = "firewall_ensure"
	operationFirewallRemove    desiredOperationKind = "firewall_remove"
	operationRoutingEnsure     desiredOperationKind = "routing_ensure"
	operationRoutingRemove     desiredOperationKind = "routing_remove"
	operationRemovedInterfaces desiredOperationKind = "removed_interfaces"
	operationLinkRemove        desiredOperationKind = "link_remove"
	operationDaemonStop        desiredOperationKind = "daemon_stop"
	operationHopApply          desiredOperationKind = "hop_apply"
	operationIsolationFinish   desiredOperationKind = "isolation_finish"
	operationStoreSave         desiredOperationKind = "store_save"
)

// desiredOperation owns its inputs. Interface, hop, and state contain secrets;
// this internal representation must not be logged or returned to API clients.
type desiredOperation struct {
	kind  desiredOperationKind
	iface state.Interface
	state state.State
}

func (desiredOperation) String() string    { return "[redacted]" }
func (desiredOperation) GoString() string  { return "[redacted]" }
func (desiredOperations) String() string   { return "[redacted]" }
func (desiredOperations) GoString() string { return "[redacted]" }

func (op desiredOperation) validateKind() error {
	switch op.kind {
	case operationIsolationPrepare, operationDaemonEnsure, operationLinkEnsure,
		operationUAPISet, operationFirewallEnsure, operationFirewallRemove,
		operationRoutingEnsure, operationRoutingRemove, operationRemovedInterfaces,
		operationLinkRemove, operationDaemonStop, operationHopApply,
		operationIsolationFinish, operationStoreSave:
		return nil
	default:
		return fmt.Errorf("unknown desired operation kind %q", op.kind)
	}
}

// desiredOperations is deliberately incomplete: removals require runtime
// discovery and several operations depend on configured managers and prior
// outcomes. It is not a live diff, an approval artifact, or executable.
type desiredOperations struct {
	complete          bool
	requiresLiveState bool
	operations        []desiredOperation
}

// compileDesiredOperations freezes the possible desired-state mutation branches.
// The removed-interface marker and following removal kinds are templates whose
// targets must be discovered during apply. Hop apply may also be skipped based
// on prior state. Isolation and store operations depend on configured managers.
func compileDesiredOperations(v state.State) (desiredOperations, error) {
	if err := v.Validate(); err != nil {
		return desiredOperations{}, err
	}
	frozen := cloneOperationState(v)
	interfaces := append([]state.Interface(nil), frozen.Interfaces...)
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	result := desiredOperations{requiresLiveState: true}
	add := func(op desiredOperation) error {
		if err := op.validateKind(); err != nil {
			return err
		}
		result.operations = append(result.operations, op)
		return nil
	}
	if err := add(desiredOperation{kind: operationIsolationPrepare, state: cloneOperationState(frozen)}); err != nil {
		return desiredOperations{}, err
	}
	for _, in := range interfaces {
		firewall, routing := operationFirewallEnsure, operationRoutingEnsure
		if in.Mode == "client" {
			firewall, routing = operationFirewallRemove, operationRoutingRemove
		}
		for _, kind := range []desiredOperationKind{operationDaemonEnsure, operationLinkEnsure, operationUAPISet, firewall, routing} {
			if err := add(desiredOperation{kind: kind, iface: cloneOperationInterface(in)}); err != nil {
				return desiredOperations{}, err
			}
		}
	}
	for _, kind := range []desiredOperationKind{operationRemovedInterfaces, operationRoutingRemove, operationLinkRemove, operationFirewallRemove, operationDaemonStop, operationHopApply, operationIsolationFinish, operationStoreSave} {
		if err := add(desiredOperation{kind: kind, state: cloneOperationState(frozen)}); err != nil {
			return desiredOperations{}, err
		}
	}
	return result, nil
}

func cloneOperationInterface(in state.Interface) state.Interface {
	if in.Peers != nil {
		peers := make([]state.Peer, len(in.Peers))
		copy(peers, in.Peers)
		for i := range peers {
			if peers[i].AllowedIPs != nil {
				peers[i].AllowedIPs = append([]string{}, peers[i].AllowedIPs...)
			}
		}
		in.Peers = peers
	}
	return in
}

func cloneOperationState(v state.State) state.State {
	if v.Interfaces != nil {
		interfaces := make([]state.Interface, len(v.Interfaces))
		for i, in := range v.Interfaces {
			interfaces[i] = cloneOperationInterface(in)
		}
		v.Interfaces = interfaces
	}
	if v.Hop != nil {
		hop := *v.Hop
		if hop.Routes != nil {
			hop.Routes = append([]state.HopRoute{}, hop.Routes...)
		}
		v.Hop = &hop
	}
	return v
}
