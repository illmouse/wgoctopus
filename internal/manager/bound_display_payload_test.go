package manager

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func TestReviewedRetainedPayloadJSON(t *testing.T) {
	links := []netsetup.LinkEffect{{Kind: "set_mtu", MTU: 1420}}
	firewall := []netsetup.FirewallChange{{IPv6: true, Args: []string{"-A", "FORWARD", "-j", "DROP"}}}
	plan := hop.Plan{Complete: true, IPTables: [][]string{{"-t", "nat", "-A", "PREROUTING"}}, Conntrack: []hop.ConntrackIntent{{Protocol: "udp", OriginalDestination: "192.0.2.1", OriginalDestinationPort: 51820}}}
	flows := []hop.FlowIdentity{{ForwardDestination: "192.0.2.1", ForwardDestinationPort: 51820, Start: 42}}
	store := storeEffect{path: "/state/state.json", existed: true, contentChanged: true, directoryMode: 0700, fileMode: 0600, content: []byte("secret")}
	e := planEnvelope{hop: hopObservation{flows: flows}, links: linkObservation{stages: []linkStage{{name: "wg0", launchIndex: true}}}, sequence: []frozenOperation{
		{kind: frozenLink, target: "wg0", stage: "ensure", link: &links},
		{kind: frozenFirewall, stage: "apply", firewall: &firewall},
		{kind: frozenHop, stage: "apply", hop: &plan},
		{kind: frozenStore, stage: "save", store: &store},
	}}
	data, err := json.Marshal(reviewedOperations(e))
	if err != nil {
		t.Fatal(err)
	}
	var got []struct {
		Link       []netsetup.LinkEffect     `json:"link"`
		Index      string                    `json:"link_index_source"`
		Firewall   []netsetup.FirewallChange `json:"firewall"`
		Hop        *hop.Plan                 `json:"hop"`
		Flows      []hop.FlowIdentity        `json:"flows"`
		FlowAction string                    `json:"flow_action"`
		Store      *ReviewedStore            `json:"store"`
		Noop       bool                      `json:"noop"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got[0].Link, links) || got[0].Index != "launch_receipt" || got[0].Noop {
		t.Fatalf("link: %s", data)
	}
	if !reflect.DeepEqual(got[1].Firewall, firewall) || got[1].Noop {
		t.Fatalf("firewall: %s", data)
	}
	if !reflect.DeepEqual(got[2].Hop, &plan) || !reflect.DeepEqual(got[2].Flows, flows) || got[2].FlowAction != "delete_listed_udp_flows" || got[2].Noop {
		t.Fatalf("hop: %s", data)
	}
	want := &ReviewedStore{Path: store.path, Existed: true, ContentChanged: true, DirectoryMode: 0700, FileMode: 0600, Action: "write_temporary_file_sync_and_replace_state"}
	if !reflect.DeepEqual(got[3].Store, want) {
		t.Fatalf("store: %s", data)
	}
}

func TestReviewedEmptyRoutingNoop(t *testing.T) {
	route := netsetup.FrozenRouting{}
	data, err := json.Marshal(reviewedOperations(planEnvelope{sequence: []frozenOperation{{kind: frozenRouting, routing: &route}}}))
	if err != nil {
		t.Fatal(err)
	}
	var got []ReviewedOperation
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !got[0].Noop {
		t.Fatalf("routing: %s", data)
	}
}
