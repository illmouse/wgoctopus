//go:build linux

package hop

import (
	"errors"
	"fmt"
	"sort"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// FlowIdentity excludes counters/timeouts but includes the kernel start time to
// distinguish reuse of a tuple. Missing kernel timestamps fail closed.
type FlowIdentity struct {
	ForwardSource, ForwardDestination, ReverseSource, ReverseDestination                 string
	ForwardSourcePort, ForwardDestinationPort, ReverseSourcePort, ReverseDestinationPort uint16
	Zone                                                                                 uint16
	Start                                                                                uint64
}

func flowIdentity(f *netlink.ConntrackFlow) FlowIdentity {
	return FlowIdentity{f.Forward.SrcIP.String(), f.Forward.DstIP.String(), f.Reverse.SrcIP.String(), f.Reverse.DstIP.String(), f.Forward.SrcPort, f.Forward.DstPort, f.Reverse.SrcPort, f.Reverse.DstPort, f.Zone, f.TimeStart}
}

func FreezeConntrack(intents []ConntrackIntent) ([]FlowIdentity, error) {
	if len(intents) == 0 {
		return nil, nil
	}
	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, unix.AF_INET)
	if err != nil {
		return nil, err
	}
	var result []FlowIdentity
	for _, f := range flows {
		for _, intent := range intents {
			if intent.Protocol != "udp" {
				return nil, errors.New("unsupported conntrack protocol")
			}
			if f.Forward.Protocol == 17 && f.Forward.DstIP.String() == intent.OriginalDestination && int(f.Forward.DstPort) == intent.OriginalDestinationPort {
				if f.TimeStart == 0 {
					return nil, errors.New("conntrack identity timestamp unavailable")
				}
				result = append(result, flowIdentity(f))
				break
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return fmt.Sprint(result[i]) < fmt.Sprint(result[j]) })
	return result, nil
}

type frozenFlowFilter struct{ flows map[FlowIdentity]bool }

func (f frozenFlowFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return flow.Forward.Protocol == 17 && flow.TimeStart != 0 && f.flows[flowIdentity(flow)]
}

func deleteFrozenFlows(flows []FlowIdentity) error {
	if len(flows) == 0 {
		return nil
	}
	filter := frozenFlowFilter{flows: make(map[FlowIdentity]bool, len(flows))}
	for _, flow := range flows {
		filter.flows[flow] = true
	}
	count, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, unix.AF_INET, filter)
	if err != nil {
		return err
	}
	if int(count) != len(flows) {
		return errors.New("conntrack membership changed during deletion")
	}
	return nil
}
