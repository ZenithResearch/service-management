# Service semantic storage profile v1

This is an optional owner storage profile, activated through the explicit schema-5
owner migration. It is not a permission, a Runtime adapter, an SOP authoring tool
or a new normalized ontology release. Ordinary GETs do not install schemas,
register records, adopt legacy data or create storage directories.

## Ownership and identity

Request and Case fields in the native SQLite aggregates are validated projections
of a particular immutable stored-object revision. `validate_projection` compares
the complete native record to the authoritative JSON-LD record and independently
reconstructs its semantic projection and links. Matching IDs, type metadata and
file hashes are insufficient. Source fields go through the admitted owner writer;
raw mutations are rejected on subsequent validated reads.

The profile reuses the pinned normalized definitions: Request and CasePlan are
Artifacts; Case is the optional handling context; Person and Agent inherit Entity.
There is no CasePlanRevision ontology class. Native `case_plan_revisions` remains
an operational contract name and its small v1 row is never sufficient to describe
a complete CasePlan. Every new complete plan has its own immutable version IRI.

The closed `service.object-ref.v1` binds logical store, commit dataset epoch,
object IRI/revision, SHA-256/byte length, actual ontology type, native ID/version,
and exact schema, context, definition-set and consuming-profile pins. Native
version and stored-object revision are separate spaces. A reviewed first adoption
of native version 7 can be stored-object revision 1; it does not manufacture six
historical JSON-LD files. Native Request/Case revisions after adoption advance
one owner version at a time. Complete plans and evidence Artifacts are immutable.

Known historical Case/Request IRIs come from the retained R1 assignment map and
remain unchanged. Unknown mappings are not inferred from a path, username or
another store's equal local ID. A legacy adoption requires an explicit mapping.
No owl:sameAs assertion is produced. An Entity mapping is an admitted identity
binding, not a credential grant or a newly fabricated Entity object.

## Files and the application transaction

The owner explicitly calls `initialize_root` and `install_semantic_schema` during
migration. The latter is idempotent, transaction-required and never commits.
`SemanticRepository` accepts only the owning metadata and a private canonical
object directory. Clients cannot select a local path through an object Ref.

For every publication the repository validates complete content, resolves exact
reference targets, writes immutable canonical JSON-LD bytes, fsyncs the file,
publishes without overwriting an existing hash name and fsyncs the directory.
Only then does it insert an exact application reference in the current owner
SQLite transaction. Definition schema/context/vocabulary bytes are likewise
retained as immutable `.definition.json` files; `semantic_definitions` and
`semantic_definition_sets` retain their exact IDs, hashes, lengths and pointers.
All validation resolves the packaged, pinned closure offline, with no network or
unknown-schema fallback.

The owning UnitOfWork must register `validate_pending` before COMMIT. Only changed
Request/Case IDs enter a connection-local temporary queue. This allows the normal
Request-before-Case conversion order, then checks real typed targets and the
Service's reciprocal source link after both writes exist. It does not rescan the
repository. Native source reads validate projections before mutation; affected
records publish before the result and audit commit. The same transaction owns
Case selection, native revision rows, decisions, releases and their exact refs.

A failed transaction can leave unreferenced immutable files; it cannot leave a
committed pointer to a file that was never durably published. Orphans are not
admitted by hash alone. Lost acknowledgement recovers the original owner command
result and exact Ref; retrying identical retained content does not change its
identity or bytes. A changed immutable ID is rejected. A process interrupted in
filesystem publication may leave an unadmitted pending file; an explicit owner
recovery/cleanup can inspect it without changing retained objects. No ordinary
read automatically deletes evidence or repairs a missing file.

## Complete plans, evidence and RDF

`case-handling-plan.v1` requires source Case/Request refs, the actual obligation,
complete instructions, inputs, constraints, source evidence, explicit review
requirements, optional execution binding and an optional declared handling graph.
Prose never becomes guessed nodes or a sequential fallback. Only depends_on edges
must be acyclic; references may cycle. Node kinds are task, review, milestone and
external-event. Local subagent execution is a transport adapter, not a node kind.

Responsibility resolves an Entity or role through an exact retained recipient
Directory Artifact. That directory retains exact SOP/knowledge-base support,
Entity membership, route ID, Matrix room/adapter destination and response schema
pin. A route or role label cannot borrow another directory's identity. These
records execute no code, send no Matrix message and grant no native authority.

A complete normalized CasePlan envelope remains closed. Its full content is
embedded under the registered content schema; extra approval/store fields are
not appended to that envelope. The Service JSON-LD profile wraps the envelope
with operational binding metadata and explicit semantic links:

- CasePlan.case reaches the stable actual Case through dcterms:subject.
- Separate caseSnapshot/requestSnapshot/policySnapshot/manifestSnapshot role
  links reach typed Artifact evidence with exact target versions and pins.
- Supporting records use dcterms:references. They do not acquire derivation merely
  because they are evidence. dcterms:source is not inferred from chronology.
- A known chronological predecessor is an explicit Service binding. PROV revision
  or derivation appears only when its corresponding assertion is supplied.
- A directly approved replacement can produce a separate supersession Artifact
  after the same-transaction Case selection. It asserts the existing normalized
  zn:supersededBy relationship without rewriting either immutable plan file.

The native compatible plan row is retained in a separate typed Source Evidence
Artifact. `validate_plan_projection` compares the entire native row and checks its
Case, immutable plan ID, revision sequence, process pin, base inputs, decision
identity and carried-input correlation. Verified carried-output supplements are
separate exact `carry-forward-output` snapshots, not edits to the reviewed
proposal. Each retains the full selection, output, receipt and Runtime owner
identity observed by the admitted Runtime port. Mechanical success never creates
review acceptance or Case closure.

## Review and decision binding

The server derives native subject and Entity metadata from the current verifier
and activated owner policy. Public callers cannot select an actor or another
valid policy. Requirements allow Entity-compatible reviewers and exact evidence
schema pins, with bounded age. Review recording is inert and does not increment
the Case version; multiple reviews can bind the same exact Case snapshot.

`review_binding` captures exact source refs, purpose, policy, optional proposal or
closure resolution and current owner observation. `publish_review` rechecks this
binding and stores it beside the fixed Review payload. Accepted evidence is checked
against the requirement and Entity mapping; rejected, stale, expired, wrong-source,
wrong-policy or wrong-resolution evidence cannot release or close the Case.
Preparation returns immutable canonical bytes and copy-on-read DTOs.

`publish_plan` does not choose the current approved plan or start execution. The
native guarded state machine owns those operations. Manual closure of an unplanned
Case is valid when the owner admits its exact resolution and required evidence;
no CasePlan or execution pin is created to make that closure possible.

## Legacy data, restore and rollback

Legacy scope text or a Runtime pin is not automatically promoted into a complete
CasePlan. A Case with only a retained native v1 plan row records a native-only
marker and the full original row in its binding. Its native ID stays intact, and
no RDF currentApprovedPlan link is invented. Later publication cannot reinterpret
that older Case revision. Guarded replacement remains blocked until the owner has
sufficient complete plan evidence. A first complete version may retain its native
history ordinal without fabricating an unknown predecessor or derivation.

Preserve all original files, IRIs, old projections, authority/pin/source fields
and definition pins. First adoption records its actual observation time and basis;
it does not claim to have observed an earlier revision. There is no automatic
migration, key replacement or destructive cleanup in this module.

After a reviewed restore, a Ref's commit epoch can differ from the current owner
observation epoch. Same-store history explicitly retained by R1 admits the original
Ref, bytes and immutable provenance; another store or unadmitted epoch does not.
New writes use the current epoch. Review/decision validation contexts retain the
owner observation tuple, including activation. A fresh binding recomputes the
current tuple, preventing a restore from reactivating an old operational approval.
Historical reads continue to use their original context. Hub query/cache scope
must use the current owner observation, not replace it with an object's old commit
epoch. Actual schema-5 restore/physical-activation qualification belongs to the
owner identity migration and UnitOfWork integration.

Rollback disables new profile writers and guarded release while retaining new
files, definitions and database refs for forward recovery. Unsupported readers
fail visibly rather than reclassifying complete content as trusted legacy text.
All public reads still require the normal owner authorization/redaction boundary;
`read_ref` is an internal storage primitive, not an unrestricted document endpoint.
