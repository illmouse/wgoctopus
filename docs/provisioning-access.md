# Provisioning access limitations

The installer refuses existing accounts and homes unless a root-owned pending
journal proves an earlier attempt created the same account with the same key.
A retry is allowed only before handoff, while the recorded home remains empty
and root-owned. Other partial states require manual investigation. Provisioning
jobs can reuse the persisted candidate key for a matching retry.

First creation requires Python 3, OpenSSL, and shadow-utils on the target. The
default home parent comes from `useradd -D`; it must already exist and every
ancestor must be a root-owned directory without group or world write access.
Symlinks and existing home paths are refused. The new home is exclusively
created as root-owned, and the account is initially created with a locked
password and non-login shell. The installer writes and syncs its key before
transferring ownership and enabling the shell. To support SSH configurations
that reject locked accounts, it installs a randomly generated, discarded
password hash when enabling the account. The threat boundary assumes root
and the account database are trusted and that no other process can already act
as the newly allocated UID. Account provisioning also assumes there are no stale
UID-based filesystem grants, ACLs, scheduled jobs, or other resources belonging
to a prior account with that UID. A numeric account lookup does not establish
that the UID has never been used. On recycled hosts, operators must establish an
appropriate account identity policy outside this installer. Once ownership is transferred, the new account
controls its home; this procedure provides no protection against that account
after handoff.

The sudoers policy is staged and checked with `visudo` before it is linked at
`/etc/sudoers.d/wgoctopus-<username>`. An existing destination is left untouched
and requires manual investigation. `/etc/sudoers.d/<username>` is not changed.

The installer journal permits the limited pending retry described above;
failures before the journal is recorded or after handoff require investigation.
The cleanup transaction uses `provision_journal.py` for durable target-side
state. The cleanup planner refuses authorized_keys entries with options,
including quoted options, rather than approximating their grammar.

The default `bootstrap_auth_policy: mixed`
retains existing SSH authentication behavior, so the successful identity is
unknown and its checkpoint contains no cleanup-eligible key. An administrator
may explicitly set provisioning option `bootstrap_auth_policy: keyonly`: the
initial SSH connection then uses only the single resolved private key, disables
agent, password, keyboard-interactive, host-based and certificate fallback, and
uses the existing host-key verification. No additional probe or fallback is made.
A rejected key fails the job in a single connection attempt and may contribute to
SSH lockout limits; ensure the key is authorized before opting in. A successful
key-only connection records its public key and policy in the pending candidate,
and the verified management handoff can preserve that provenance. This option
has not been used on a live node. Older checkpoints default to unknown even if they
contain a configured key. Same-user or confirmed shared-key handoffs are
protected. Existing checkpoint status and provenance are preserved on retry.

With explicit `harden: true` and confirmed key-only root bootstrap, the runner
verifies management SSH and sudo, records an encrypted durable intent and exact
preimage and postimage, and removes only the confirmed bootstrap key using the
retained connection. It verifies management access again before marking cleanup
complete. This is bootstrap key retirement, not global SSH, firewall, PAM or
fail2ban hardening. `harden: false` retains bootstrap access.

Cleanup supports only root's existing root-controlled authorized_keys file. It
checks the effective sshd policy for the connection, requires UseDNS=no and no
AuthorizedKeysCommand, and accepts only the supported default file paths; a
secondary authorized_keys2 must be absent. Symlinks, unsafe ownership or modes,
unsupported ACLs and extended attributes, options on key lines, shared keys,
and inconsistent context are refused. Root and cooperating filesystem writers
are trusted; uncooperative writers and mount substitution are outside the
atomicity guarantee. No live target has been tested.

A failed cleanup after handoff retains the committed management identity and
pending intent. Retry with `harden: true`: the recorded target state is checked
against the preimage or postimage, and a completed edit is not repeated. Drift,
missing recovery material or unsupported state requires manual investigation;
do not erase the intent to force a retry. The claim is durable, so a process
crash can leave a job running and requires operator investigation before retry.

Migration 0032 stores candidate keys and cleanup recovery state. Back up the
database and encryption key before upgrade or downgrade. Downgrading 0032 drops
all three provisioning tables, including pending candidates and recovery images;
resolve pending handoffs first and retain a consistent restorable backup. The
DEK rotation includes both encrypted provisioning fields. PostgreSQL execution
has not been tested; the multiprocess claim test uses file-backed SQLite. The
AsyncSSH loopback test exercises the bundled engine and SQLite intent with a
disposable file; it substitutes binding and root ownership in the test process.
Binding and ownership guards have separate tests. Root-only permission tests
are skipped outside the explicitly configured disposable root VM.

## Disposable permission tests

Only in a disposable VM, as root, from the repository root:

```sh
mkdir -m 755 /run/wgoctopus-permission-tests
WGOCTOPUS_DISPOSABLE_PERMISSION_TESTS=1 \
WGOCTOPUS_PERMISSION_TEST_ROOT=/run/wgoctopus-permission-tests \
orchestrator/.venv/bin/python -m pytest orchestrator/tests/test_provision_permissions_integration.py
```

The configured directory and all ancestors must be root-owned directories,
without group or world write access, traversable by other users, and contain no
symlinks. The tests create and remove their own directory inside that base.

## Provisioning test coverage mapping

The previous user-install tests covered existing-account rejection, staged
sudoers, account creation, and four lookup errors; the current tests retain
these scenarios. The old append/idempotent retry test no longer applies because
unproven existing homes are refused; first creation and bounded pending retry are tested instead.
The old home, .ssh, and authorized_keys symlink cases are covered by refusing
the existing home before examining its contents. A file home collision is also
covered. The old failure-before-replace test is superseded by a key-sync failure
that verifies the new account is never activated. The four old malformed passwd
records (empty, root UID, unsafe home, wrong name) are tested against the
production creation helper; mismatched home has an additional explicit test.

## Cleanup intent interface

The runner reads the guarded remote preimage and records a validated encrypted
recovery plan after fresh management verification. The standalone
`verify_and_record_cleanup_intent` instead accepts caller-supplied bytes; these
are not an authenticated remote snapshot. `FreshManagementProof` is a trusted
caller assertion, not a security token.
