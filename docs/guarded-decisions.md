# Guarded Service decisions

The owner explicitly enables schema 5 semantic storage and policy lanes. Normal
startup, `/ready`, navigation and reads never migrate saved data. The previous
schema-4 binary rejects schema 5 on every identified transaction; a newer binary
without the configured semantic repository cannot read or mutate canonical rows.
No rollback path silently re-enables v1 mutations on guarded Cases.

## Owner setup

The native Service CLI accepts `--read-scope-policy` with the configured native
receiver and `--identity-mode required`. The policy is an owner-private
`service.scoped-read-policy.v1` document with a `grants` array. Each row supplies
`subject`, exact `store` (`store_id`, `dataset_epoch`, `activation_id`),
`namespaces`, `operations`, `recover_operations`, and the half-open Unix
millisecond interval `not_before_ms` to `not_after_ms`. Native verification
checks the signed operation and resource. The Service owner checks visibility
again before returning a result. An empty grant array withdraws the read scope.
`command.result.get` requires permission for the original operation and binds
the original subject and command.

Use `service-management-guarded-setup` with a private, reviewed policy file:

1. `--database DATABASE --objects OBJECTS setup-plan --plan PLAN --policy POLICY`
   writes a private source-bound plan and consistent SQLite backup. Existing
   Request/Case IRIs must already have exact owner identity mappings. The plan
   pins the consuming profile and full policy content.
2. Review the plan and its named backup, quiesce incompatible writers, then run
   the same prefix with `setup-apply --plan PLAN`. `setup-recover` recovers that
   exact plan. Files are durable before SQL references; an interrupted attempt
   can leave unreferenced immutable files but no committed dangling references.
   Exact committed setup retry returns the original result.
3. Start the compatible Service using `--semantic-root OBJECTS`. This validates
   existing storage and creates no semantic schema or object directory.
4. Prepare `policy-plan --plan ACTIVATION --policy-ref REF --case CASE_ID` for
   explicitly selected existing Cases. New Cases default to `guarded_v2`; an
   owner may initially choose `legacy_v1`. Review, then `policy-apply --plan
   ACTIVATION`. A guarded deployment/Case cannot be downgraded. The activation
   binds current source versions and recomputes exact original outbox inventory.
   It retains old command/result bytes and audits the admission separately.

Policy membership maps verified native subjects to `zn:Entity`, `zn:Person` or
`zn:Agent`. These mappings do not grant native authority. Review requirements
retain exact SOP/directory evidence and admitted resolved Entity membership;
Matrix, human and machine adapters can carry the same logical review.

## Public owner protocol

`POST /v2/commands` accepts closed `service.command.v2`; the canonical contract is
`contracts/service.command.v2.schema.json`, with installed factories in
`service_management.guarded_schema` and `GuardedClient`. New native names are
`service.<operation>.v2`, all scoped to `cases/<case_id>` and default denied.
There is no public policy-selection or owner-migration command.

The owner verifies current authority **before** exact command-result lookup.
The v1 command/result schemas and successful retry bytes remain unchanged.
`service.query.v2` result recovery additionally accepts an exact retained v2
command, requiring the original subject and current operation recovery scope.
A Case result contains its native Case, a minimal source Request reference and
exact immutable semantic revisions; it does not grant full source-detail reads.
Those require the separate `request.inspect` authority.

`case.source.publish`, `case.plan.manifest.prepare`,
`case.plan.proposal.publish` and `case.review.record` are inert. Public source
publication cannot masquerade as a policy, review, decision or owner outcome.
Proposal content must point to this Case/Request and case-scoped source artifacts.
The owner builds reviewer identity and command digests from the native verifier.

`case.plan.generated-proposal.publish` also retains an inert proposal. Its
payload contains `request_version`, the existing handling `content`, and a
`procedure_origin` witness with the exact Runtime store/epoch/activation,
Procedure namespace and ID, source and publication references, compiled pin,
Frank manifest reference, declarative input name, and manifest schema pin. A
separate `runtime_support` array supplies 1–512 unique exact `{node_id,step_id}`
pairs. The authored handling graph supplies the node IDs, including nodes
without Runtime support. The independently verified compilation supplies all
and only the step IDs bound to the exact Frank manifest input.
`case.plan.proposal.publish` retains its original payload and meaning.

For each fresh generated proposal, Service checks the verified subject and
current Case and Request, then uses an explicitly configured owner
`ProcedureOriginReader` to query the exact immutable Procedure publication.
The port receives the verified subject and exact Case reference and enforces
their Procedure read scope. Service checks the publication digest and byte
length, exact source reference, compiled pin, source draft, and manifest
association against the scoped Runtime manifest observation and submitted
handling content. The read occurs before the write transaction. The writer
rechecks the current subject, Case, Request, policy, Runtime binding and scoped
manifest before committing.

Service appends its own immutable Case-scoped origin artifact to the proposal's
`source_refs`. The artifact identifies the exact proposal, submitted handling
digest, original command digest, verified subject and Procedure publication. It retains the exact support rows
and their canonical digest.
Service recognizes origin only from its own manifest evidence. A caller's
source body stays ordinary evidence, and a caller cannot reuse a retained
origin artifact in a new proposal. Exact authorized retries return the stored
result. Generated proposal publication creates no release, plan revision or
handoff. The owner port and this operation's native authority need explicit
deployment configuration.

`case.plan.approve-and-release` validates the complete immutable plan proposal,
current Case/Request/policy, reviews, compiled Runtime manifest and a configured
Runtime store/epoch/activation. It atomically publishes the decision/CasePlan,
selects it and retains one exact owner-bound handoff outbox. It requires no second
Start action. Clearing a pointer cannot erase its original release/history slot.
The v1 handoff shape/source is preserved; the guarded event ID includes the
persistent Service store and dataset epoch to prevent equal local-ID collisions.

## Case-scoped recipient-directory publication

`case.recipient-directory.publish` is a distinct Case-scoped native owner
operation. It requires current verified Case policy membership and exact Case,
Request and policy revisions. The payload provides the full existing
`recipient-directory.v1` content, the Request version, exact policy ref and
either a null `previous_ref` for first publication or the exact current ref
for a successor. Every content source ref must already be scoped to this Case.

The owner stores the authored content unchanged. The artifact identity is
qualified by the Case and the authored directory ID. Updating it publishes a
new immutable revision of that same logical directory. Other directories,
existing handling plans and sender bindings keep their exact refs.

An exact `case.object.read` returns the directory and its hash-bound
owner admission provenance. The provenance records the exact Case, Request,
policy, predecessor, content digest, command digest, and verified native owner
subject and Entity. An independently authorized `command.result.get` can
recover the exact original result after a successor exists. A generic source
body cannot publish a directory or confer owner authority. Publication creates
no dispatch, response evidence, review, or release.

## Case-scoped Matrix sender binding

`case.matrix.sender-binding.record` is a separate Case-scoped guarded
operation requiring verified native authority and current Case policy
membership. The writer checks current Case and Request versions and the exact
policy reference. Either issue an exact recipient route binding or revoke its
current revision. An issue selects the immutable directory revision, route,
recipient Entity, source homeserver IRI, room, Matrix user ID, response schema and
effective interval in milliseconds. A role-only route requires one explicit
member Entity. A route with an explicit recipient requires that same Entity.

The owner artifact retains each revision and the exact previous ref. Updates
compare with the current ref in the same transaction, so a superseded or
revoked binding remains readable without authorizing new evidence. The
recorded Matrix sender and native owner subject have separate fields. The
owner exposes exact artifact reads via `case.object.read` and exact original
results via `command.result.get` when the scope includes this operation.
Generic source publication cannot create an owner binding.

The binding creates no Matrix send, delivery, response evidence, review or
release. The dedicated evidence operations check the currently authorized
binding. Native issuer and receiver descriptors require their own qualified
deployment.

## Case Matrix delivery and reply evidence

`case.matrix.delivery.record` takes the exact Case policy and Request version,
selected release ID, Frank delivery ID and intent digest. Service reads the
acknowledged journal entry through its configured `FrankAckReader` and checks
the canonical intent, release, plan, node, route, message and correlation.
The full Service store identity includes the activation ID. The exact
sender binding and directory revision must still be current. A delivery
acknowledgement creates only an immutable, Case-scoped delivery artifact.

`case.matrix.response.record` takes the exact Case policy and Request version,
retained delivery artifact and Matrix source event ID, room and homeserver
IRI. Service independently re-reads the same committed Frank acknowledgement
and verifies the original Matrix message through its configured
`MatrixEventReader`. That port authenticates the exact event and preserves its
server sender, room, ID, timestamp and reply metadata through decryption.
Service checks the exact reply-to delivery event, bound sender, source scope,
route validity, original correlation and offline result schema pin. It
rechecks current native authority and Case policy in the writer after the
provider reads. The response artifact links the original delivery.

The event key covers the exact homeserver, room and event ID across Cases and
across both evidence roles. An exact retry returns its original artifact.
A fresh request cannot claim an already retained event. The caller only
provides selectors. Review acceptance, closure, outbound delivery and
requester replies retain their separate authority paths. Deployments must
configure the trusted read ports and native descriptors explicitly.

## Replacement and recovery

`case.plan.replacement.prepare` retains one conditional business decision and
exact cancellation/retirement envelopes **before** provider effects. Supported
dispositions are `after_terminal`, `cancel_then_replace`, and
`retire_unadmitted`. `replacement.advance` rechecks current native authority,
source versions, policy, original selection and remaining decision lifetime.

A known-run replacement requires terminal canonical run state plus complete
all-Attempt/all-effect settlement for the exact Runtime dataset. Unknown or
still-dispatched provider effects block replacement and closure. Carry-forward
is explicit: exact run/step/Attempt/fence/output/receipt, digest, source pin,
output type, target type and declared target value must match retained evidence.
Every historical Case release is included in the barrier, not merely the current
selection. Retirement is a durable Runtime tombstone serialized with admission;
a late delivery/error cannot reactivate its source event.

Cancellation version conflict never silently rebases. Explicit
`replacement.reauthorize` records a new business decision and canonical run
readback while retaining original command/decision history. `abandon` ends the
local conditional intent and never claims to reverse provider effects. Expiry,
blocked effects, uncertainty, original run outcome and new release outcome remain
independent states.

A crash retains the exact pending advance identity and provider envelope. Retry
uses them under current authority; it cannot allocate another cancellation or
release. An optional trusted `ReplacementContinuation` and bounded composition
worker can advance an already-approved decision. It requires explicit current
Service authority and configured Runtime authority; it is disabled by default.
It is not a scheduler or business approver and cannot invent an SOP.

`case.release.reconcile` uses authenticated Runtime `handoff.inspect` for an exact
retained event/digest. A positive admission observation is separate from the
original transport receipt. A `not_admitted` observation is **not** retirement or
proof that an uncertain mutation never committed. A legacy pending handoff with
no stored original Runtime identity stays blocked until exact owner evidence is
available; labels and endpoint strings cannot establish that association.

Manual closure of an open unplanned Case is valid with actual resolution and
required acceptance evidence. No CasePlan, process pin or execution is invented.
All prior executions still require complete settlement or retained retirement.

Mutation receiving admission is atomically bound to the logical Runtime
`store_id` and `dataset_epoch`. Activation is a separately pinned physical and
transport observation, not an atomic signed receiving condition. A valid move
during dispatch can commit on the same dataset before its changed activation
causes an uncertain result. The adapter blocks further use until explicit
reconciliation/rebinding; it never silently adopts the new activation or rewrites
the old receipt. A stronger zero-mutation-after-activation-change guarantee would
require a distinct signed receiving precondition.

Cancellation and retirement adapters advertise `supports_guarded_dispatch` and
invoke the provided source `before_dispatch` gate after potentially blocking
native evidence acquisition. That final gate rechecks current Service authority,
source/policy/selection and the remaining conditional decision window before the
provider mutation is sent. Missing adapter support remains unsupported.

## Qualification boundary

All qualification uses disposable files and test authorities. Installation,
production native descriptor/admission qualification, live Matrix dispatch and
live execution are separate gates. This implementation applies no grants,
migrations or production effects and does not touch Devgraph.

## Explicit guarded reads

The existing `case.inspect` payload and permission are unchanged. The following
separate `service.query.v2` operations require explicit current native read
permission and registered Case visibility:

| Operation | Payload | Result purpose |
| --- | --- | --- |
| `case.handling.inspect` | `{}` | One current native Case/source header, exact semantic refs, applicable policy summary, selected plan/release, active/latest conditional intent. |
| `case.object.read` | `{ref}` | Exact scoped JSON-LD bytes, consuming profile/type/pins and hash; source Request history and the deployment policy's native-subject map are excluded. |
| `case.plan.inspect` | `{plan_id}` | Exact native revision plus full CasePlan Ref, or an honest legacy-only marker. |
| `case.release.inspect` | `{release_id}` | Immutable release, separate delivery state and verified retirement status. |
| `case.replacement.inspect` | `{intent_id}` | Conditional intent plus separate cancellation/retirement/settlement statuses, explicitly labeled retained provider observations. |

Each response binds `case_id` and the current full `owner_observation`. Typed
client checks reject changed targets, object bytes, schema/profile pins and
reference roles. The owner validates the full semantic/native relationship in its
transaction; a hash or matching identifier alone is not semantic validation.
Plan snapshots and native/carry evidence receive explicit Case association.
Shared policy snapshots can support multiple Cases without admitting unrelated
artifacts. Full source Request reads retain their independent R2 permission.

A trusted composition that has already checked a private binding should pass its
exact `StoreMetadata` to `SQLiteUnitOfWork(..., identity_mode='required',
expected_metadata=...)`. This rejects a move between the binding check and
constructor startup instead of silently pinning the new activation. Metadata is
then pinned again inside every transaction.

## Cross-producer namespace identity

Before enabling new Hub intake writes, trusted owner setup calls
`register_namespace(storage, namespace_id, request_prefix,
request_iri_base=..., case_iri_base=...)` with the established Hub publication
bases. Both bases are captured immutably. Native insert triggers allocate each
new Request and its converted Case using that persisted policy; the semantic
publisher uses those same authoritative assignments. Native-only stores retain
their existing default namespace. Repeated registration without new bases
preserves the captured policy rather than resetting it.

A late custom policy cannot rename already assigned aggregates. Existing unknown
historical rows receive no guessed identity or namespace visibility. Register the
policy in the explicit setup/migration before the first receiver message, retain
the original saved legacy alias, and never recompute it from a moved filesystem
path. Move and restore retain the persisted bases and all existing IRIs.
