# Instance network isolation

Managed server tunnels support IPv4 client subnets. Node state validation rejects
overlapping server subnets on the same node. Client-mode backend tunnels are
excluded from that restriction. Orchestrator placement and publication validate
active and standby placements on each node; distinct nodes may reuse subnets.

The agent installs drop-only WGOCT_ISO_FWD and WGOCT_ISO_IN chains before link
creation or updates. Their jumps are reconciled to the first position in FORWARD
and INPUT, ahead of established-connection accepts. Traffic entering a server
tunnel cannot be forwarded to another managed server tunnel or sent to its
client subnet, including that instance's local server IP via INPUT. Own-instance
traffic, external probes and normal Internet forwarding/NAT remain governed by
the existing policies. Rules match managed interfaces rather than unrelated
host interfaces. This is tunnel/subnet isolation, not a host-service access policy.

Server IPv6 payloads, including link-local traffic, are unsupported and dropped
on ingress and forwarding egress of managed server tunnels. The agent requires
working iptables and ip6tables executables/filter tables; missing IPv6 firewall
support fails the apply before changing links. Outer WireGuard UDP traffic and
client-mode backend tunnels are unaffected by this IPv6 payload restriction.

Isolation rules and ownership markers survive agent restarts. Preparation unions
new ownership with legacy NAT tags and isolation markers; failed applies retain
old guards. Markers are non-terminating iptables counter rules. Obsolete guards
are removed only after successful full reconciliation and link removal. Managed
links own one IPv4 address; updates add the desired address before removing old
IPv4 addresses. Moving an existing server interface to client mode requires a
separate removal followed by recreation.

The manager serializes node applies; individual commands use the xtables lock.
External firewall writers can still reorder hooks after reconciliation, and
multiple agent processes on one host are not supported. The first upgrade from
legacy permissive rules adds guards incrementally; enforcement becomes complete
when preparation succeeds. No existing conntrack entry bypasses the drop guards.
