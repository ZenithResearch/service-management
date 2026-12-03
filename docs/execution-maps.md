# Retained Case execution maps

An execution map is an inert, immutable `zn:Artifact` whose registered content
schema is `urn:service-management:case-execution-map:v1` (`case-execution-map.v1`).
It associates declared handling node IDs with exact compiled Runtime step IDs.
It creates no Run, Matrix message, reviewer acceptance or completion decision.

## Profile and explicit setup

The execution-map extension needs the matching portable `process_runtime_client`
owner SDK, including `version.graph` and retained observation validation. Setup
checks the packaged owner schema SHA256
`57f1afd8d3fa4a1f8b37ec916ce31e6e606d921cb95e13600aeab462c6cfa376`
and the required client/validator entry points before creating a v2 plan or
applying it. Missing or incompatible SDKs return `execution_map_sdk_required`;
they cannot silently enable unreadable map collections. This offline check
requires no running Runtime service, connection or grant. Base Cases and the
semantic v1 profile remain independent of this optional SDK. The package manager
or deployment owner must separately pin and verify the actual SDK wheel/build
and installation receipt; a package version or schema hash alone is not build
provenance. No mandatory Runtime dependency is added to Service.

The frozen semantic profile v1 and all existing definition bytes/references stay
unchanged. Map Artifacts use an additive execution-map profile, which pins the
complete v1 closure plus its own document/content schemas. Readers admit exactly
one of those two packaged closures, retain the original CAS directory admission,
and verify actual durable definition files. Base native publications remain v1.

`service-management-guarded-setup ... setup-plan --execution-maps` creates a
private `service.semantic-setup-plan.v2`, pinning both profile lock hashes and the
reviewed database snapshot/backup. Applying that exact plan explicitly installs
indexed Case+plan map collections. Existing v1 setup plans and exact retries
keep their old behavior. Neither GET nor publication installs missing schema;
an unprepared store reports `unsupported_capability`. A fresh reviewed v2 setup
can add this feature to an existing semantic store without rewriting old objects.

## Publish and inspect

`case.execution-map.publish` is a separately admitted `service.command.v2`
operation on `Case/<id>`, payload `{request_version, content}`. The portable
command schema embeds the content schema excluding `runtime_graph_ref`, which
is supplied by the owner. Content binds exact Case, immutable CasePlan and
proposal content Refs, exact source/manifest Refs, a Runtime store/epoch/activation
observation and compiled pin. It declares each mapping as
`{node_id, step_ids, aggregation}`, where aggregation is `all-success`,
`any-success` or `observe-only`. `completion_semantics` is always
`runtime-support-only`; mechanical success does not accept a review.

The owner reads `version.graph` using its separately authorized, pinned Runtime
port, retains that observation as Source Evidence, and rechecks current Service
authority, Case/Request versions and Runtime binding before publication. Every
mapped node must exist in the exact retained handling graph and every step in
both the exact retained compiled manifest and authorized owner graph. Labels,
current active process versions and uncorrelated acknowledgements are never
used for association. The same step may support multiple nodes only when each
mapping is explicit. A node without a mapping remains unknown.

`case.execution-map.inspect {map_ref}` is a separate scoped QueryV2 permission;
it returns `{case_id, owner_observation, map_ref, document, unmapped_node_ids}`.
`case.object.read` also supports the exact map profile for authorized Case objects.
The receiving scope observes the current dataset; historical immutable Refs
retain their original commit epoch and require admitted same-store restore lineage.

## Discovery and continuity

`case.execution-map.list {plan_ref, limit, cursor}` is an independent Case-scoped
read. It enumerates exact admitted maps for that retained plan in persistent
ordinal order. Results include `map_refs`, `next_cursor`, opaque
`visibility_revision`, `coverage:'case_plan'` and `complete`. Cursors bind current
subject, authority epoch, namespace/operation scope, store+epoch, Case, full plan
Ref, limit and order, and expire after fifteen minutes. A collection change
invalidates its cursor. Unrelated writes, including writes in the same Case,
change neither its revision nor visible count. Reads use indexed Case+plan keys,
not global object fingerprints. No unrelated counts are exposed.

The graph composer must select an explicit admitted map. A later process publish
or another map does not rewrite old maps or substitute another pin. The producer
fixture in `contracts/examples/execution-map.v1.json` includes Person and Agent
responsibilities, an unmapped node and empty/paged discovery. Its Runtime graph
port is explicitly synthetic; the separate disposable CLI qualification tests
the real owner transport/adapter. Native production descriptor qualification,
live grants, Matrix delivery and authenticated correlated node responses remain
outside this source qualification.

Portable v2 wire schemas flatten embedded resource IDs only in self-contained
copies. Their outer resource ID remains unique; the immutable semantic schema
files, definition hashes and profile pins are unchanged. New references or
anchors require explicit resource bundling rather than implicit ID removal.
`node tests/check_portable_schemas.cjs /path/to/consumer/node_modules` exercises
the actual strict Ajv2020 consumer with its format plugins, all five v2 exports,
retained release/map fixtures and malformed map inputs. Python portability
tests separately enforce unique resource IDs and exact inline constraints.

A retained manifest/map activation is historical observation metadata, not dataset
ownership. Following an explicitly configured same-dataset Runtime move, a new
map may retain that old manifest triplet while its separately retained graph
observation carries the newly pinned activation. Both must match logical
store+epoch and exact compiled pin; the final publication rechecks the current
configured activation. Neither adapter discovery nor map publication auto-adopts
a changed activation or dataset.
