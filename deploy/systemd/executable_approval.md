# Isolated executable approval experiment

`executable_approval.py` is not wired to the updater, state checker, snapshot,
restore, or production. An independently trusted mapping from lowercase SHA-256
digest to the exact checker contract identity is an assumption imposed on a
trusted integration, not a property established by this module. The test builds
its allowlist from synthetic fixture bytes; it does not demonstrate an independent
source or provenance. A mapping
derived from the candidate, its snapshot, or its own metadata is not trusted.
The synthetic contract used in tests is not a production release approval. No
real release digest or contract is approved here.

`verify` hashes an already-open regular file using positional reads and checks
its metadata before and after. Path replacement cannot redirect that descriptor,
but metadata comparisons are not a lock, and neither an open descriptor nor a
successful hash prevents later inode modification. Even detecting a change later
does not close the race between detection and use. `apply` therefore always fails
before execution or side effects, including after a successful verification. This
is an observation, not an execution capability, state validation, compatibility
proof, or authorization to publish or restore.

A future integration must independently authenticate and protect the allowlist,
bind a reviewed concrete checker protocol to each release, and protect the exact
executable bytes continuously from hashing through execution and application. It
must also provide trusted process/descendant fencing and exact state binding.
These properties are not established by this module; hostile privileged actors,
filesystem behavior, concurrent writers, and allowlist replacement are outside
its guarantees.
