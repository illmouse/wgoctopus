## Direct update (issue 39)

The supported `update` command uses the immutable-node model, not the experimental
protocol described later in this file. The orchestrator supplies the complete
`state.json` revision and can reapply provisioning. Install the matching agent,
`launch-agent.py`, `update_lock.py`, `update-agent.py`, and `direct_update.py`
together. Python 3.11 or newer is required.

```sh
python3 update-agent.py update /trusted/candidate --configuration /trusted/state.json --destination /usr/local/bin/wgoctopus-agent --state-directory /var/lib/wgoctopus --sha256 TRUSTED_SHA256
```

Run as root, with candidate artifacts supplied through a trusted channel. The
command stops the service, overwrites `/usr/local/bin/wgoctopus-agent.previous`
and `/var/lib/wgoctopus/state.json.previous` with the current binary and state
(if state is absent, its backup is removed), installs both candidate files, starts
the service, and waits up to 60 seconds for authenticated `/readyz`. Success removes
the backups. On installation, startup, or readiness failure it stops the service,
restores both previous files (including absence of state), and starts the old
version. A failed rollback is reported and leaves backups for inspection.

An interruption is not automatically recovered: a retry overwrites backups with
whatever is current, possibly a mixed or failed version. This risk is explicitly
accepted; reapply the full revision and provisioning as necessary. The updater
serializes cooperating update commands only; exclude concurrent manual service
operations and other writers. The older `stage`, `finish`, and `rollback` commands
and experimental helpers below are not part of this update path; their historical
notes do not describe the direct command or its startup behavior.

## Historical experimental protocol

# Experimental systemd node agent

**Not production-ready.** Public staging is disabled. Crash recovery and state
compatibility are not established. No automatic rollback or pre-start recovery is
implemented.
Do not deploy this unit or updater to production.

## Build and dependencies

On a trusted build machine, using Go 1.24 or newer and repository dependencies:

```sh
CGO_ENABLED=0 go build -trimpath -o /tmp/wgoctopus-agent ./cmd/wgoctopus-agent
/tmp/wgoctopus-agent --version
```

The node needs Python 3, systemd, iptables and a compatible `amneziawg-go` in
PATH; install the patched daemon built according to `agent/Dockerfile` from
the pinned v3.1.20261116 source and `agent/patches/0001-wgoctopus-bind-ip.patch`.
Do not substitute an unverified distribution package. Check platform and
artifact provenance out of band. Set up IP forwarding and networking as
described in `agent/README.md`.

## SSH bootstrap without TOFU

Obtain the target host public key and verify its SHA256 fingerprint out of band
against an independently approved fingerprint. Create a private known_hosts
file containing that approved public key for the exact hostname and port,
including `[host]:port` for a non-default port. Use OpenSSH with
`-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/path/to/approved_known_hosts -o GlobalKnownHostsFile=/dev/null`
for both ssh and scp. Never approve a key based solely on ssh-keyscan, and
never use `accept-new`. Bootstrap credentials and sudo access must already be
authorized; see `docs/provisioning-access.md` for the existing management
identity handoff. Transfer artifacts into a root-controlled staging directory,
verify their digests from a separately trusted channel, then install locally.

## Install and update on the disposable node

This unit runs as root because the agent manages TUN and firewall state. Its
API is plaintext HTTP: bind only to a management address protected by firewall
or tunnel. The example uses loopback. Provision a strong unique bearer token
out of band, not on the command line or in the environment. The state directory
contains sensitive configuration; protect and back it up separately. Never
remove SQLite WAL/SHM or other state as part of this procedure.

Run these commands as root on a **clean disposable node only**, from the verified
repository checkout. Do not overwrite an existing installation or state. Provision
`/trusted/agent.token` through a secure out-of-band channel as a root-owned 0600
file containing the unique bearer token. The verified build artifact from above
must be transferred to `/trusted/wgoctopus-agent`; verify its digest first.

```sh
install -d -o root -g root -m 0755 /usr/local/libexec/wgoctopus
install -d -o root -g root -m 0700 /etc/wgoctopus /var/lib/wgoctopus
install -o root -g root -m 0755 /trusted/wgoctopus-agent /usr/local/bin/wgoctopus-agent
install -o root -g root -m 0644 deploy/systemd/local_supervisor.py /usr/local/libexec/wgoctopus/local_supervisor.py
install -o root -g root -m 0644 deploy/systemd/_inherited_lock_child.py /usr/local/libexec/wgoctopus/_inherited_lock_child.py
install -o root -g root -m 0644 deploy/systemd/stable-supervisor.py /usr/local/libexec/wgoctopus/stable-supervisor.py
install -o root -g root -m 0755 deploy/systemd/launch-agent.py /usr/local/libexec/wgoctopus/launch-agent.py
install -o root -g root -m 0644 deploy/systemd/update_lock.py /usr/local/libexec/wgoctopus/update_lock.py
install -o root -g root -m 0644 deploy/systemd/recover_update.py /usr/local/libexec/wgoctopus/recover_update.py
install -o root -g root -m 0644 deploy/systemd/rollback_state.py /usr/local/libexec/wgoctopus/rollback_state.py
install -o root -g root -m 0644 deploy/systemd/durable_state.py /usr/local/libexec/wgoctopus/durable_state.py
install -o root -g root -m 0644 deploy/systemd/offline_state.py /usr/local/libexec/wgoctopus/offline_state.py
install -o root -g root -m 0644 deploy/systemd/stopped_guard.py /usr/local/libexec/wgoctopus/stopped_guard.py
install -o root -g root -m 0600 /trusted/agent.token /etc/wgoctopus/agent.token
printf 'WGOCTOPUS_LISTEN=127.0.0.1:8080
' > /etc/wgoctopus/agent.env
chown root:root /etc/wgoctopus/agent.env
chmod 0600 /etc/wgoctopus/agent.env
install -o root -g root -m 0644 deploy/systemd/wgoctopus-agent.service /etc/systemd/system/wgoctopus-agent.service
systemctl daemon-reload
systemctl start wgoctopus-agent.service
systemctl status --no-pager wgoctopus-agent.service
journalctl -u wgoctopus-agent.service --no-pager -n 50
ss -ltn | grep '127.0.0.1:8080'
```

Check the authenticated API separately using the project's agent documentation;
listening alone is not readiness. The authenticated `/readyz` checks reconciled
persisted state and required local runtime evidence, including desired links.
It does not prove global network cleanliness or update safety; independent state
comparison and recovery are still required.
The unit is not enabled at boot by these
commands. The legacy `check-update-gate.py` is not used by this unit.

The guard checks a snapshot of loaded unit properties, including slice and
`NeedDaemonReload`, before inspecting cgroup v2. This does not serialize
subsequent root edits, overrides, reloads or other systemd operations: the lock
is advisory and only coordinates cooperating launcher/updater processes. Do not
change unit configuration or run reload/start/restart concurrently with an
update. Even with that operational restriction, concurrency remains unproven.

Offline staging and completion require operator coordination. The operator
must stop the service and exclude concurrent systemd configuration, reload, start,
restart and other writers for the entire operation. The shared lock only
coordinates cooperating processes; concurrency has not been verified. Paths are
fixed to the service destination and state directory. Obtain the
candidate SHA-256 through an independently trusted channel:

```sh
python3 update-agent.py stage /trusted/candidate --destination /usr/local/bin/wgoctopus-agent --state-directory /var/lib/wgoctopus --sha256 TRUSTED_SHA256
```

Staging preserves the old binary as `.previous` and publishes a durable pending
marker before replacement. It uses systemctl to check the stopped service but does
not stop or start it. It does not validate
state compatibility or readiness. A successful stage is an unfinished transaction;
the gate refuses startup until `finish` succeeds. Automatic recovery and rollback are not
implemented. Do not remove the marker or restore `.previous` without independently
establishing a safe recovery procedure. Failure may leave `.previous`, a marker
or temporary files; investigate before retrying. Never modify SQLite WAL/SHM or
other state during investigation.

The supervisor is MainPID and holds the shared lock during stable operation.
Updates, rollback and recovery are not implemented. systemd cleans the cgroup
on service exit; process-group cleanup alone is not a fencing authority.

## Experimental restart gate

The launcher checks the pending marker under the shared advisory lock, then
passes the locked descriptor to the matching agent across exec. The agent checks
its identity and exclusive flock through Linux /proc/self/fdinfo, marks it
close-on-exec and holds it until process exit. Install the matching launcher and
agent together; older agents do not implement this handoff. This mechanism
requires accessible procfs and does not defend against uncooperative root.
It refuses startup on an unfinished update or unsafe state directory. This is not
a recovery protocol; do not clear a marker without an independent investigation.

The experimental offline state snapshot helper is not connected to the updater
(or a public recovery command). It refuses unknown directory entries, including
`.frozen-uncertain` and `.hop-conntrack.json`, and fingerprints the state; it
does not validate state semantics. A digest only identifies bytes; the release
must test its state contract and any migration, including preservation of
committed data. Do not treat matching digests or a successful `--check-state`
as proof of compatibility.

The isolated `offline_marker.py` contains experimental marker v1 validation,
independent digest comparison, snapshot comparison, and no-clobber durable file
publication primitives. It is not wired to the updater or a recovery command.
These primitives do not verify binary contents, serialize systemd, or perform
manual resolution. The caller must enforce trusted directories and exclusive
access for the entire operation; standalone checks have TOCTOU windows. A failed
publication can leave the destination in place even when fsync reports an error.
The public stage uses a legacy marker, not the experimental marker v1 format.

The internal `_restore_previous` is disabled before any filesystem access or
modification. Marker and binary digests identify bytes, not semantic compatibility
of exact state with the old release. Re-enabling restore requires real trusted
validation bound to that release and exact state, under continuous writer and
start exclusion; an injectable test authority or a hash is not such validation.
No automatic recovery is implemented.

### Experimental durable generations

`durable_state.py` is fail-closed: snapshot and restore_copy cannot succeed
without integration of the trusted old release's `--check-state`. The placeholder
never executes a binary. A future integration must bind executable provenance to
an independently trusted old-release digest and verified path/inode, execute the
verified executable without a path substitution race, and verify its result against
the exact state bytes (including absence). It must not infer migration compatibility
or restrict B migrations. Public staging does not use this validation.

Any `tmp_*` entry in the generations directory blocks snapshot and restore; it
is never automatically deleted after a crash. Treat it as secret, retain it and
all finalized generations, and investigate under the same continuous lock and
writer/start exclusion before an authorized operator decides on cleanup. Names
alone do not establish ownership or distinguish committed data. Files created by
the helper are mode 0600, generation directories 0700; trusted ancestors and
cooperative root are assumed. A failed post-rename fsync requires inspection,
not blind retry. These guards do not themselves keep writers stopped or hold a
lock across separate calls. `restore_copy` creates another generation; it does
not switch live state or implement full rollback.

### Unwired command supervisor preflight

`python3 command_supervisor.py preflight` always fails before acquiring a lock
or accessing state: no production writer or trusted validation authority is
implemented. It does not update, recover, launch an agent, or contact systemd.
The former experimental supervise composition now fails before state or authority
access: its separate lock did not establish the shared update session or check
for a pending update. The lower-level transaction supervisor remains an unwired
abstraction, not a production authority. No trial is enabled. Never use
test authorities for deployment.

### Test-only lifecycle owner model

`test_lifecycle_owner_model.py` models one serialized owner using the existing
`.wgoctopus-agent.update.lock` flock, not `supervisor.lock`. Its backend is a
test double, not evidence of fencing or trusted validation; its lock ownership
checks are patched for unprivileged tests. Errors leave the model uncertain and
retain the lock until test teardown. It is not imported by the launcher or any
production supervisor and does not implement a public stage.

A real owner still requires one continuous lock session shared with every
launcher/updater (and a compatible agent lock handoff), an authority that excludes
external starts and proves all writers and descendants stopped across crashes,
continuous authority-loss detection and fail-closed fencing, and independent
release provenance plus exact-state validation bound to the generation actually
started. These guarantees must survive backend/manager restart, ambiguous side
effects, and concurrent start/stop; polling a fake authority or flock alone is
not proof. Current `SystemdWriters` uses the separate `StableLock`, and
`trusted_state_check` deliberately cannot validate a contract. They therefore
cannot safely be wired into this model as production implementations.

Lock creation can be interrupted before its initial chmod. With a restrictive
umask this can leave a lock with an unsafe mode, and subsequent attempts fail
closed: they neither repair nor delete the existing object. Automatic recovery
is not safe because its identity or a concurrent holder cannot be assumed.
Retain the lock and investigate manually under a separate, trusted procedure
that excludes all launchers and updaters; no automated recovery is provided.

### Staged update completion

`python3 update-agent.py finish --destination /usr/local/bin/wgoctopus-agent --state-directory /var/lib/wgoctopus`
checks the pending marker and candidate digest with the update lock held and the
service stopped. It runs the candidate with the service environment and state,
waits up to 60 seconds for authenticated `/readyz`, stops the trial and removes
the pending marker after a clean shutdown. The service remains stopped; start it
separately. On failure the marker is retained and recovery is manual.

The trial runs normal agent effects against the actual state and network; it is
not an isolated or mutation-fenced transaction. The operator must exclude other
service starts and writers throughout the operation. Readiness is not a proof of
global network correctness, and automatic rollback is not implemented.
