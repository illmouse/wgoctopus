package manager

import (
	"encoding/base64"
	"reflect"
	"strings"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type ReviewedDaemon struct {
	Action   string                 `json:"action"`
	Observed daemon.ProcessSnapshot `json:"observed"`
	BindIP   *string                `json:"bind_ip,omitempty"`
}

type ReviewedStore struct {
	Path           string `json:"path"`
	Existed        bool   `json:"existed"`
	ContentChanged bool   `json:"content_changed"`
	DirectoryMode  uint32 `json:"directory_mode"`
	FileMode       uint32 `json:"file_mode"`
	Action         string `json:"action"`
}

type ReviewedPeer struct {
	PublicKey           string   `json:"public_key"`
	Remove              bool     `json:"remove"`
	UpdateOnly          bool     `json:"update_only"`
	PresharedKeyAction  string   `json:"preshared_key_action,omitempty"`
	Endpoint            *string  `json:"endpoint,omitempty"`
	PersistentKeepalive *uint16  `json:"persistent_keepalive,omitempty"`
	ReplaceAllowedIPs   bool     `json:"replace_allowed_ips"`
	AllowedIPs          []string `json:"allowed_ips"`
}

type ReviewedUAPI struct {
	Fields map[string]string `json:"fields"`
	Peers  []ReviewedPeer    `json:"peers"`
}

type ReviewedOperation struct {
	Kind            string                    `json:"kind"`
	Target          string                    `json:"target"`
	Stage           string                    `json:"stage"`
	Daemon          *ReviewedDaemon           `json:"daemon,omitempty"`
	UAPI            *ReviewedUAPI             `json:"uapi,omitempty"`
	Store           *ReviewedStore            `json:"store,omitempty"`
	Link            []netsetup.LinkEffect     `json:"link,omitempty"`
	LinkIndexSource string                    `json:"link_index_source,omitempty"`
	Firewall        []netsetup.FirewallChange `json:"firewall,omitempty"`
	Routing         any                       `json:"routing,omitempty"`
	Hop             *hop.Plan                 `json:"hop,omitempty"`
	FlowAction      string                    `json:"flow_action,omitempty"`
	Noop            bool                      `json:"noop,omitempty"`
	Flows           []hop.FlowIdentity        `json:"flows,omitempty"`
}

func reviewedOperations(e planEnvelope) []ReviewedOperation {
	result := make([]ReviewedOperation, 0, len(e.sequence))
	for _, op := range e.sequence {
		display := ReviewedOperation{Kind: string(op.kind), Target: op.target, Stage: op.stage}
		if op.daemon != nil {
			action := "ensure_running_noop"
			if op.launch != nil {
				action = "launch_create"
			} else if op.stage == "remove" {
				action = "stop_managed_process_and_remove_unchanged_socket"
			} else if op.daemon.startNeeded {
				action = "unsupported_start"
			}
			display.Daemon = &ReviewedDaemon{Action: action, Observed: op.daemon.observed}
			if op.launch != nil {
				bindIP := op.launch.bindIP
				display.Daemon.BindIP = &bindIP
			}
		}
		if op.uapi != nil {
			display.UAPI = reviewedUAPI(*op.uapi)
			display.Noop = len(display.UAPI.Fields) == 0 && len(display.UAPI.Peers) == 0
		}
		if op.store != nil {
			display.Store = &ReviewedStore{Path: op.store.path, Existed: op.store.existed, ContentChanged: op.store.contentChanged, DirectoryMode: uint32(op.store.directoryMode), FileMode: uint32(op.store.fileMode), Action: "write_temporary_file_sync_and_replace_state"}
		}
		if op.link != nil {
			display.Link = cloneLinkEffects(*op.link)
			display.Noop = len(*op.link) == 0
			for _, stage := range e.links.stages {
				if stage.name == op.target && stage.removal == (op.stage == "remove") && stage.launchIndex {
					display.LinkIndexSource = "launch_receipt"
				}
			}
		}
		if op.firewall != nil {
			display.Firewall = *op.firewall
			display.Noop = len(*op.firewall) == 0
		}
		if op.routing != nil {
			display.Routing = op.routing.Operations()
			display.Noop = reflect.ValueOf(display.Routing).Len() == 0
		}
		if op.hop != nil {
			display.Hop = op.hop
			display.Flows = e.hop.flows
			display.FlowAction = "delete_listed_udp_flows"
		} else if op.kind == frozenHop {
			display.Noop = true
		}
		result = append(result, display)
	}
	return result
}

// Project exactly the supported wire fields, never secret values.
func reviewedUAPI(ops uapi.Ops) *ReviewedUAPI {
	out := &ReviewedUAPI{Fields: make(map[string]string, len(ops.Fields)), Peers: make([]ReviewedPeer, 0, len(ops.Peers))}
	for _, key := range uapi.SerializedFields() {
		value, ok := ops.Fields[key]
		if !ok {
			continue
		}
		switch key {
		case "listen_port", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts", "random_trailers", "disable_cookies":
			out.Fields[key] = value
		case "private_key", "header_protection_key":
			if zeroReviewedKey(value) || (key == "header_protection_key" && (value == "" || strings.Trim(value, "0") == "")) {
				out.Fields[key] = "[clear]"
			} else {
				out.Fields[key] = "[set redacted]"
			}
		case "i1", "i2", "i3", "i4", "i5":
			if value == "" {
				out.Fields[key] = "[clear]"
			} else {
				out.Fields[key] = "[set redacted]"
			}
		default:
			out.Fields[key] = "[set redacted]"
		}
	}
	for _, peer := range ops.Peers {
		p := ReviewedPeer{PublicKey: peer.PublicKey, Remove: peer.Remove}
		if peer.Remove {
			out.Peers = append(out.Peers, p)
			continue
		}
		p.UpdateOnly = peer.UpdateOnly
		if peer.Endpoint != nil && *peer.Endpoint != "" {
			p.Endpoint = peer.Endpoint
		}
		p.PersistentKeepalive = peer.PersistentKeepalive
		p.ReplaceAllowedIPs = peer.ReplaceAllowedIPs
		if peer.ReplaceAllowedIPs {
			p.AllowedIPs = append([]string(nil), peer.AllowedIPs...)
		}
		if peer.PresharedKey != nil {
			p.PresharedKeyAction = "set"
			if *peer.PresharedKey == "" || zeroReviewedKey(*peer.PresharedKey) {
				p.PresharedKeyAction = "clear"
			}
		}
		out.Peers = append(out.Peers, p)
	}
	return out
}

func zeroReviewedKey(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return false
	}
	for _, b := range decoded {
		if b != 0 {
			return false
		}
	}
	return true
}
