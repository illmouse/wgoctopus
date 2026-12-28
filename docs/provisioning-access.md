# Provisioning access limitations

The current management installer creates an absent account using `useradd`,
adds the key to its guarded home, and stages a `visudo`-validated policy at
`/etc/sudoers.d/wgoctopus-<username>`. It refuses an existing account unless
the exact root-owned policy already exists. In particular an interruption after
`useradd` and before policy publication requires manual investigation: there is
no durable ownership evidence for safely distinguishing that account from an
unrelated existing account. A trusted existing policy is retained on retry;
conflicting files are not replaced. `/etc/sudoers.d/<username>` is not changed.
The management account controls its home; root and the account database are
trusted, and stale UID-based grants on recycled hosts are outside this check.
Each new provisioning job generates a fresh candidate, including after a failed
job. A matching pending candidate is validated before replacement; previously
installed authorized keys are retained. The stored management identity changes
only after the new key passes SSH and passwordless sudo verification. Failed
attempts can leave unused keys on the host and require later operator review.

Migration 0038 records the management username independently at new handoffs.
Historical handoffs lack independent username evidence. Retry uses the current
node username with the approved host identity and verifies its management key
and sudo access; it cannot detect username drift predating the retry. It never
falls back to bootstrap credentials. Newly recorded usernames reject drift.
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

With explicit `harden: true`, the runner verifies management SSH and sudo,
then disables root SSH login and enables the fail2ban sshd jail. It does not
change non-root SSH authentication settings. Unsupported distributions or
fail2ban setup failures fail the job. `harden: false` leaves these settings
unchanged. The separate bootstrap key cleanup machinery is not invoked by this
hardening step.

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

## Legacy handoff identity

Handoffs created before the management username was persisted have a NULL
`management_user`. A retry does not reject them solely for that reason: it
validates the stored management key pair and other available identity data,
then verifies management SSH and sudo before continuing. Missing or invalid
keys, unavailable access, and other identity mismatches fail the job without
bootstrap fallback. A fresh management key is installed and verified before
the new credentials are committed. Previously installed keys are retained.

The current node username is not independent evidence of the account originally
verified. A successful retry cannot establish whether that username drifted
before the retry; operators must investigate using trusted records if that
assurance is required. Existing NULL usernames are not backfilled by retry.
Recorded non-NULL usernames reject drift.

## Cleanup intent interface

The runner reads the guarded remote preimage and records a validated encrypted
recovery plan after fresh management verification. The standalone
`verify_and_record_cleanup_intent` instead accepts caller-supplied bytes; these
are not an authenticated remote snapshot. `FreshManagementProof` is a trusted
caller assertion, not a security token.

SSH hardening refuses an existing `/etc/ssh/wgoctopus-hardening.conf` unless
it exactly matches the managed policy and is root-owned, regular, not writable
by group or others, and has no POSIX ACL; unavailable ACL metadata fails closed.
Symlinks are refused. Rollback restores the original main configuration and
removes the policy only if it is still the file created by that invocation.

For a new management account, the installer generates a random 256-bit password
and uses the system `openssl passwd` utility to store its SHA-512 hash. The
plaintext is sent through stdin and is not stored or logged. This is an unknown
password, not a disabled password: a correct password can authenticate if the
SSH and PAM policy permits it. An existing account password is not changed, but its management SSH key may be added. The node
must have OpenSSL and a compatible system password verifier; management SSH
and sudo are verified before handoff. Compatibility with every distribution
and PAM policy is not guaranteed.
