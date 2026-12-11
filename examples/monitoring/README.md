# Prometheus rules and Grafana dashboard for wgoctopus

Status: **preparation only**. These files are checked in as portable examples,
not deployed. `promtool check rules` and `promtool test rules` pass with
Prometheus 3.16.0; live scrapes, dashboard import and alert delivery have
**not** been executed.

The repository ships no deployment manifests (see [`deploy/README.md`](../../deploy/README.md)),
so there is intentionally no `ServiceMonitor`, Prometheus Operator resource,
Grafana provisioning file or GitOps change here. Point your own Prometheus at
the orchestrator and load these files.

## Files

| File | Purpose |
| --- | --- |
| `wgoctopus.rules.yaml` | Node unreachable, agent scrape failure, stale peer handshake, probe down, executed/failed failover. |
| `wgoctopus-backup.rules.yaml` | Opt-in store freshness using a verified backup-success textfile metric. |
| `wgoctopus.rules.test.yaml` | Promtool unit tests for the edge cases (run with promtool 3.16.0). |
| `wgoctopus-dashboard.json` | Importable Grafana dashboard (overview plus drill-down). |

## Scraping `/metrics`

The orchestrator exposes Prometheus 0.0.4 text at `/metrics` on the API port
(default 8080). By default `metrics_public` is **false**: the endpoint requires
`Authorization: Bearer <API token>` (the same named tokens used by the API/UI;
manage them at `/ui/api-tokens`, or create one with `wgoctopus-orch reset-token`).
Set `WGOCTOPUS_METRICS_PUBLIC=true` (or the UI setting *metrics public*) only on
a trusted network; it takes effect per request, but an env value wins over a
stored setting.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: wgoctopus
    # Keep the exporter's labels: wgoctopus exports `instance` as the app
    # instance name (for example "wg0"). With the default honor_labels: false
    # Prometheus would rename it to `exported_instance` because the scrape
    # target already has an `instance` label.
    honor_labels: true
    metrics_path: /metrics
    scheme: http
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/wgoctopus.token   # safer than inline
    static_configs:
      - targets: ["wgoctopus.example:8080"]
        labels:
          orchestrator: prod    # non-conflicting target identity
```

Use `ssl_config`/`scheme: https` when the API is behind TLS. If
`metrics_public` is enabled, remove the `authorization` block. The rules do not
select on `job`, so they work with any job name.

`honor_labels: true` means the target's own `instance` label is **not** visible
on scraped series (the exporter's app-instance label wins); keep target identity
in a non-conflicting label such as `orchestrator` (or one job per orchestrator).
The generated `up` metric still carries the target's own `instance`, so
target-level checks there are unaffected. With the default `honor_labels: false`
the exporter's app-instance value is renamed to `exported_instance` and
`instance` becomes the scrape target address, so peer panels and annotations
would group and label by `host:port` instead of the wgoctopus instance name.

The node joins use `on(orchestrator, node, kind)`. When the label is absent,
both sides match on the empty value, so a single-target setup is unaffected;
when it is present, two orchestrators with same-named nodes cannot cross-match.
The dashboard itself is written for **one orchestrator per Prometheus**; if you
scrape several, use one dashboard per target or add an `orchestrator` template
variable to its selectors. The dashboard uses a Prometheus datasource input, so
its datasource UID does not matter.

Labels used by the rules come from wgoctopus itself: `node` (`Node.name`),
`instance` (instance name), `peer` (peer name), `probe`, `hop`, `runner`,
`kind` (`awg`/`hop`) and `state`.

## Rule intent and thresholds

| Alert | Expression | Default | Why / tuning |
| --- | --- | --- | --- |
| `WgoctopusNodeUnreachable` | `wgoctopus_node_state{state="UNREACHABLE"} == 1` and enabled | `for: 5m` | The reconciler sets `UNREACHABLE` after a failed push over either transport. Disabled nodes are skipped before the push, so they never enter this state; the `wgoctopus_node_enabled == 1` guard also covers a node disabled after a failure. Defaults: reconcile every 30s, push timeout 120s, retry backoff up to 300s. Do not lower below ~2m. |
| `WgoctopusNodeMetricsScrapeFailing` | `wgoctopus_node_scrape_success == 0` and enabled | `for: 15m` | Agent `/metrics` scrapes only run after an `IN_SYNC` reconcile; an unreachable node stops updating the series rather than reporting 0 forever. This alert is for a reachable node whose scrape keeps failing. |
| `WgoctopusPeerHandshakeStale` | `wgoctopus_peer_handshake_age_seconds > 86400` | `for: 15m` | See the policy below. Lower to 3600 for always-on peers, raise for infrequent clients. |
| `WgoctopusProbeDown` | `wgoctopus_probe_state{state="DOWN"} == 1` | `for: 5m` | Probe DOWN already requires no handshake for `probe_stale_seconds` (180s) or no first handshake after `probe_grace_seconds` (60s). `UNKNOWN` (startup/unobserved) is deliberately not alerted. |
| `WgoctopusFailoverExecuted` | `time() - wgoctopus_failover_last_event_timestamp_seconds{kind="failover.executed"} < 600` | no `for` | Narrow last-event gauge from the database. It exists as soon as the first event is recorded, so the first execution alerts too; events older than the window do not. Fires for up to 10 minutes after the event. |
| `WgoctopusFailoverFailed` | `time() - wgoctopus_failover_last_event_timestamp_seconds{kind=~"failover[.](failed\|no_candidate)"} < 600` | no `for` | Same gauge for `failover.failed` and `failover.no_candidate`; one alert per kind (`{{ $labels.kind }}`). A repeating `no_candidate` event keeps it firing while the condition persists. Raise the window if events can legitimately be delayed. |
| `WgoctopusBackupSnapshotStale` | `time() - wgoctopus_backup_last_success_timestamp_seconds{target="orchestrator-db"} > 86400` | `for: 1h` | Opt-in, see below. Set to the backup RPO plus slack. |
| `WgoctopusBackupSnapshotMissing` | `absent_over_time(...{target="orchestrator-db"}[6h])` | no `for` | Also covers a stopped exporter or deleted textfile. |

Recency rules compare the exporter's timestamps with Prometheus's `time()`, so
keep NTP skew well below the recency window (10m for failover, 24h for backups).

### Stale-handshake policy

`wgoctopus_peer_handshake_age_seconds` is emitted **only when the peer's last
handshake is non-zero**. A never-used peer therefore has no age series and
cannot trigger the alert. Disabled peers are excluded from the rendered
interface (`renderer.py` selects `Peer.enabled`), so after the next reconcile
they disappear from the node's live peers and the scraped series stops;
the 15m `for` lets that transition settle. No per-peer enabled/idle label is
exported, so the remaining policy is a long default (24h) plus silencing or a
higher threshold for peers that are expected to be idle (for example a laptop
used occasionally). `wgoctopus_peer_last_handshake_timestamp_seconds == 0`
identifies never-used peers in the dashboard.

### What is not alerted

* `UNKNOWN` node/probe states right after a restart, before the first reconcile.
* Any node whose `wgoctopus_node_enabled` is 0.
* A node that has never been scraped (no `wgoctopus_node_scrape_success` series);
  there is nothing to evaluate yet.
* Never-used peers (no age series).
* A failover outcome kind that has never been recorded (no last-event series).
  There is nothing to alert; the first row creates the series immediately.
* Target-level `up == 0` for the orchestrator itself. That standard metric needs
  the job name you choose, so it is not in the portable rules; add
  `up{job="wgoctopus"} == 0` locally if you want process/scrape-target paging
  (the backup rules cover durable store freshness, not process liveness).

### Annotation labels

Alert annotations use only `$labels` values that the exporter actually emits
(`node`, `kind`, `instance`, `peer`, `probe`, `hop`, `runner`, `target`) plus
`$value`. Prometheus does not define `$for`; the scrape-failure text therefore
says "15 minutes" literally. With `honor_labels: false`, `$labels.instance` on
peer alerts would be the scrape target address instead of the wgoctopus instance
name (the app value is renamed to `exported_instance`), which is why the scrape
configuration above sets `honor_labels: true`.

## Backup freshness (opt-in)

The orchestrator does not expose a backup metric itself, and file mtime is not
proof of a successful snapshot. Publish a **success timestamp only after**
`wgoctopus-orch backup` has verified the snapshot (the CLI runs
`PRAGMA integrity_check`) **and** the snapshot reached its durable off-host
store. Use node_exporter's textfile collector, which exports custom metrics
unchanged:

```sh
#!/bin/sh
set -eu
: "${WGOCTOPUS_DATABASE_URL:?}"
: "${TEXTFILE_DIR:=/var/lib/node_exporter/textfile_collector}"
out="/secure/backups/wgoctopus-$(date -u +%Y%m%dT%H%M%SZ).db"

# 1. Consistent snapshot; exits non-zero if integrity_check fails.
wgoctopus-orch backup --db "$WGOCTOPUS_DATABASE_URL" --out "$out"

# 2. Replace with the real durable, verified copy (for example restic/borg or
#    an object store with checksum verification). Do not continue on failure.
ship_and_verify "$out"

# 3. Publish success only after both steps above succeeded.
tmp="$(mktemp "$TEXTFILE_DIR/.wgoctopus-backup.XXXXXX")"
printf 'wgoctopus_backup_last_success_timestamp_seconds{target="orchestrator-db"} %s\n' "$(date +%s)" >"$tmp"
chmod 0644 "$tmp"
mv "$tmp" "$TEXTFILE_DIR/wgoctopus_backup.prom"
```

Run node_exporter with `--collector.textfile.directory=$TEXTFILE_DIR`. If the
orchestrator host is not the node_exporter host, run the writer where the
snapshot is verified and make sure that exporter's series are scraped.
`ship_and_verify` is a placeholder: an unconfigured copy fails before the
timestamp is written, so the rules stay red rather than reporting a false
success. Keep the master key export separate from database snapshots
([`docs/backup-restore.md`](../../docs/backup-restore.md)).

Load `wgoctopus-backup.rules.yaml` **only** where this integration is used;
otherwise `WgoctopusBackupSnapshotMissing` fires for every deployment that never
opted in. The `target="orchestrator-db"` selector scopes both rules; rename it
in the rules and the writer together if you publish several targets.

## Install and validate

```sh
# 1. Static syntax checks (safe, no running system needed).
promtool check rules examples/monitoring/wgoctopus.rules.yaml \
  examples/monitoring/wgoctopus-backup.rules.yaml
python3 -m json.tool examples/monitoring/wgoctopus-dashboard.json >/dev/null

# 2. Rule unit tests (prepared but not yet executed in this repository).
cd examples/monitoring
promtool test rules wgoctopus.rules.test.yaml
```

Copy the rule files into the Prometheus `rule_files` directory (or reference
them directly), reload with `curl -X POST http://127.0.0.1:9090/-/reload` when
Prometheus runs with `--web.enable-lifecycle`, or send `SIGHUP`. Confirm the
scrape itself first:

```sh
curl -fsS -H "Authorization: Bearer $WGOCTOPUS_TOKEN" \
  http://127.0.0.1:8080/metrics | grep -E '^wgoctopus_(node_state|probe_state|peer_handshake_age)'
```

Grafana: **Dashboards → New → Import**, upload
`wgoctopus-dashboard.json`, and select the Prometheus datasource when prompted.
The `node` and `instance` variables filter the node/peer panels. The backup-age
stat shows "No data" until the opted-in textfile metric exists.

## Verification still pending

Not performed here: `promtool check rules`, `promtool test rules`, live `/metrics`
scrape with a token, Grafana import, alert evaluation/firing, notification
routing, and the backup textfile integration. The restore drill in
`docs/backup-restore.md` is also still pending.
