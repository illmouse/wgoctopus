# Node desired-state contract

The normative JSON shape is [`schema/state.schema.json`](../schema/state.schema.json); a non-production example is [`schema/examples/state.example.json`](../schema/examples/state.example.json).

The orchestrator keeps encrypted rendered-state snapshots for published revisions using the same Fernet master key as other secrets. Revision diffs mask private, preshared, and header-protection keys; snapshots are not returned by the history API. Restoring a snapshot creates a new revision and pins the node until an administrator unpins it.

## Fields

- `revision` — non-negative integer assigned by the orchestrator. A node applies a newer revision atomically as far as practical; a repeated revision with identical content is an idempotent no-op. A stale revision must not roll back newer applied state. The agent reports the applied revision and a checksum of canonical applied state.
- `interfaces` — complete desired interface set for the node. Interfaces omitted from a later state are candidates for removal.
- `interfaces[].name` — device/interface name; must be unique within the array.
- `mode` — optional interface mode. Omit for server mode; `client` selects client mode.
- `listen_port` — UDP listen port, 1–65535. Port `0` is allowed only in client mode and lets the daemon choose a random port.
- `bind_ip` — optional canonical unicast IPv4 address from the placement; omitted when unset. This is a partial contract stage: socket binding and fail-closed manager behavior are not implemented. It is independent of SNAT and routing.
- `private_key` — base64 encoding of exactly 32 key bytes; secret.
- `address` — interface address in CIDR notation.
- `mtu` — optional link MTU (576–9000); omitted or zero uses the default.
- `egress_interface` — optional outbound Linux interface name (1–15 characters from `[A-Za-z0-9_=+.-]`); default-route interface is detected when omitted.
- `snat_ip` — optional IPv4 or IPv6 source address; when omitted, MASQUERADE is used. When it is a secondary address of the egress interface the agent also installs source-based routing (see [Multi-IP nodes](web-ui.md#multi-ip-nodes)).
- `egress_gateway` — optional IPv4 or IPv6 next hop used for that source routing; when omitted the agent uses the main-table default route of the egress interface. Ignored unless `snat_ip` is a secondary address.
- `obfuscation` — required AWG parameters: `jc`, `jmin`, `jmax`, `s1`–`s4`, and `h1`–`h4`; optional `i1`–`i5` strings. H fields are decimal strings or inclusive `min-max` ranges (for example `100-200`), as required by AWG 3.1 UAPI; S fields are 16-bit unsigned values.
- AWG 3.x optionally supports `header_protection_key` (secret, base64 32-byte key), `content_padding_addition`, `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, and `max_handshake_attempts` (decimal uint32 values or ranges), plus `random_trailers` and `disable_cookies` booleans. Header protection requires every S value to be at least 12. Header protection, random trailers, disable cookies, and content padding addition are dangerous changes requiring acknowledgement; timers are not.
- Optional I1–I5 values are CPS signature packet sequences, limited to 4096 characters. Packets use the AWG forms `<b 0x...>`, `<t>`, `<c>`, `<r N>`, `<rc N>`, `<rd N>`, `<d>`, `<ds>`, or `<dz>`; numeric arguments must be 1–65535 and byte hex must have an even number of digits.
- Empty I1–I5 values are valid (unset); malformed non-empty values are rejected by agent validation before reaching the daemon.
- `peers` — complete desired peer set for this interface. `public_key` must be unique within the array; schema-level uniqueness of an object property is not expressible in JSON Schema.
- `peers[].public_key` — base64 encoding of exactly 32 key bytes.
- `peers[].endpoint` — optional IP-literal endpoint in host:port form (IPv4 or bracketed IPv6); hostnames are not allowed.
- `peers[].persistent_keepalive` — optional keepalive interval in seconds, 0–65535; zero disables keepalive.
- `peers[].preshared_key` — optional base64 encoding of exactly 32 key bytes; secret.
- `peers[].allowed_ips` — non-empty list of CIDR ranges routed through the peer.
- Obfuscation values are authoritative: omitted optional `i1`–`i5` values and zero-valued numeric fields reset the device field to its default/zero; they do not mean “leave unchanged.” Missing obfuscation values in a device snapshot are treated as defaults.
- Allowed-IP prefixes are normalized by masking host bits before comparison and serialization (`10.0.0.2/24` equals `10.0.0.0/24`).

JSON Schema provides shape-level checks; the agent must also reject duplicate interface names or peer public keys, semantically invalid obfuscation values, and unsafe network changes. UAPI updates should change only what differs, remove extra peers, and avoid replacing all peers so unchanged peers retain sessions.

## Idempotency and dangerous changes

Sending the same revision and state repeatedly must not cause further mutations. Equal revision with different content is a conflict; lower revisions are rejected. The checksum is over a documented canonical representation (implementation detail to define before agent stage).

Changes to `mtu`, `egress_interface`, `snat_ip`, or `egress_gateway` are not dangerous. Changes to `private_key`, `listen_port`, `jc`, `jmin`, `jmax`, `s1`–`s4`, `h1`–`h4`, or `i1`–`i5` are dangerous and require explicit acknowledgement. Initial interface creation (when the device has no private key) is not dangerous. Address is not currently managed by device UAPI. Peer changes are not dangerous. Key material is base64 in state and UAPI hex on the wire.
# Hop

The optional `hop` object configures this agent as a UDP DNAT forwarder, independently of AWG interfaces (or alongside them). `wan_interface` is the outgoing interface and `hop_ip` is the IPv4 destination clients connect to on this host. `routes` may be empty (remove all hop rules) and is limited to 256 entries. Each route maps a unique `listen_port` to an IPv4 `backend_ip` and `backend_port`; optional `name` follows interface-name rules.

Backend IP changes are normal failover operations and are **not dangerous**. The agent sorts routes by listen port for checksums. A hop port may not overlap an AWG interface listen port.
