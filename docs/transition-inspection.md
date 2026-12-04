# Inspect an already applied owner move or restore

`StoreIdentity.transition_inspect(plan_file, expected_plan_id=..., expected_plan_sha256=...)`
is an owner-local read-only reconciliation port. It verifies the exact retained
private transition plan and backup, activated journal, original metadata in
`owner_identity_history`, current guarded metadata and physical file admission.
It returns the closed `owner.identity-transition-inspection.v1` contract with
exact before/after metadata and plan/journal/lineage/activation digests. Private
paths, device/inode details, grants and keys are not returned.
The backup's exact file identity, bytes/hash and empty-or-absent WAL/rollback
sidecars are rechecked after reading it and immediately before returning the
proof, so a late backup change cannot be reported as an activated transition.

The equivalent separate CLI operation is:

```sh
service-management-db-identity --database /private/owner.sqlite transition-inspect \
  --plan /private/reviewed-transition.json \
  --expected-plan-id REVIEWED-PLAN-UUID \
  --expected-plan-sha256 REVIEWED-PLAN-SHA256
```

The caller must retain and supply the reviewed ID/hash, never derive acceptance
from an arbitrary current file, caller label or selected path. Inspection never
calls apply, recovery, initialization, migration or namespace registration. No
operation is appended to the frozen owner or Service v1 network query contracts.

Only a fully activated transition matching the current owner can pass. Prepared,
committed-but-not-activated, missing, tampered, foreign and later-superseded
transitions fail closed. Ordinary business changes after activation do not
invalidate its prior backup/lineage. A copied snapshot cannot claim the current
physical admission, even when logical IDs are identical.

Inspection shares an existing owner transition lock without creating one and
uses immutable SQLite reads. A nonempty WAL/rollback journal or competing owner
transition returns `identity_inspection_unavailable`; the caller must arrange an
explicit owner checkpoint/recovery and retry. Inspection does not checkpoint or
create/update SQLite WAL/SHM files. A successful result is an observation, not a
lease: Hub must recheck current identity and exact reviewed evidence at its own
later admission boundary. It grants no write authority or automatic intake resume.

The checkpoint must leave WAL/rollback sidecars empty or absent; a FULL checkpoint
that retains nonempty WAL bytes is conservatively insufficient. Closing the
quiesced owner connections or an explicitly authorized truncating checkpoint is
an owner operation outside this port. Semantic schema-5 restores remain supported;
inspection does not republish or rewrite prior semantic snapshot references.
