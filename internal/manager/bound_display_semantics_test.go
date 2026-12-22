package manager

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestReviewedNoopsAndFlowDeletionSerialize(t *testing.T) {
	links := []netsetup.LinkEffect{}
	firewall := []netsetup.FirewallChange{}
	ops := uapi.Ops{}
	plan := hop.Plan{Complete: true}
	flow := hop.FlowIdentity{ForwardDestination: "192.0.2.1", ForwardDestinationPort: 1234, Start: 55}
	e := planEnvelope{hop: hopObservation{flows: []hop.FlowIdentity{flow}}, sequence: []frozenOperation{
		{kind: frozenLink, link: &links}, {kind: frozenFirewall, firewall: &firewall},
		{kind: frozenUAPI, uapi: &ops}, {kind: frozenHop}, {kind: frozenHop, hop: &plan},
	}}
	data, err := json.Marshal(reviewedOperations(e))
	if err != nil {
		t.Fatal(err)
	}
	var got []ReviewedOperation
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if !got[i].Noop {
			t.Fatalf("operation %d is not marked noop: %s", i, data)
		}
	}
	if got[4].FlowAction != "delete_listed_udp_flows" || len(got[4].Flows) != 1 || got[4].Flows[0] != flow {
		t.Fatalf("flow deletion not projected: %s", data)
	}
	if strings.Contains(string(data), "private-secret-value") {
		t.Fatal("secret leaked")
	}
}
