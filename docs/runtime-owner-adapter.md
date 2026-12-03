# Bound Runtime owner adapter

`SDKRuntimeAdapter.connect(..., expected_store={store_id,dataset_epoch,activation_id})`
uses the public wire-only Runtime SDK. It does not import Runtime application,
storage or domain implementations. The full configured identity is copied and
never replaced by a response. `describe_store(request_id=...)` can discover an
authenticated receiver without a configured pin, but discovery grants nothing and
does not auto-adopt it. Guarded operations require all three configured UUIDs.

The new owner methods accept complete retained envelopes, not operation hints:

| Method | Owner operation / payload |
| --- | --- |
| consume_handoff | handoff.consume / exact original service.runtime-handoff.v1 event |
| cancel_run | run.cancel / {run_id,expected_run_version,reason} |
| retire_handoff | handoff.retire / {source,event_id,payload_digest} |
| effect_settlement | run.effect-settlement / {run_id,expected_run_version} |
| handoff_inspect | handoff.inspect / {source,event_id,payload_digest} |

Mutations use closed `owner.runtime-command.v1` with exactly `schema`, `request_id`,
`operation`, `expected_store={store_id,dataset_epoch}` and `payload`. Settlement
uses the corresponding `owner.runtime-query.v1`. Runtime validates the expected
dataset inside the same receiving writer transaction as admission/cancellation;
a preceding identity read alone cannot authorize a mutation against an endpoint
that has been substituted. Owner result identities additionally match the pinned
activation. A mismatched mutation response remains uncertain, never successful.

Each method authenticates the current owner identity/capability read and obtains
proof for the exact retained operation through the configured authority adapter.
No opcodes, native packets, signer identities, grants or production descriptors
are invented here. Missing SDK/capability, native permission or authority leaves
the operation unsupported/denied. An available TCP endpoint or schema-valid
fixture is not production qualification.

`resume_consume_handoff`, `resume_cancel_run` and `resume_retire_handoff` preserve
the exact envelope and request ID and call only the authority provider's explicit
`resume` method. Without it the result stays unknown; the adapter never falls
back to issuing new operation authority. Cancellation is checked before and after
potentially blocked proof acquisition. Proof providers receive mutable copies,
so they cannot alter retained or dispatched intent.

Settlement must be complete, match the requested run/version and configured
owner, reconcile counts and cursor/high-watermark, and cannot claim settled while
nonterminal Attempts, unresolved effects or blockers remain. These checks consume
the Runtime owner's immutable-inventory-backed proof; Service does not inspect
Runtime files or construct a presence/settlement claim itself.

Legacy `command`, `resume_command`, `query` and `new_command` retain their exact
v1 wire behavior. They are compatibility paths and do not acquire atomic owner
binding by a preflight read. Guarded Service releases/cancellation must explicitly
select the new owner methods; old retained v1 outboxes must remain their original
commands. Installing this adapter performs no binding migration or live grant.

`tests/test_sdk_owner_adapter.py` covers wire framing, fixed owner/activation,
unsupported permissions/capabilities, exact recovery, cancellation and malicious
proof-provider mutation. The optional `SERVICE_BOUND_RUNTIME_COMMAND` consumer
qualification launches an installed Runtime CLI with disposable databases and
explicit test-only local authority. It exercises admission, cancellation, complete
settlement, exact retries and an equal-process-ID dataset substitution after the
identity read. It preserves all live services and claims no native qualification.

`handoff_inspect` supplies a fresh authenticated observation for an exact retained
legacy or owner handoff. An admitted result names the canonical run/pin/version;
it does not rewrite the original receipt. A not-admitted result is only an
observation, including when the event was retired. It contains no tombstone and
never replaces the explicit retirement receipt required for replacement. The
read requires a separately qualified Runtime operation/permission and performs
no admission, cancellation, retirement or grant.

Guarded cancellation and retirement additionally accept an owner-only
`before_dispatch` callback. The adapter invokes it after native evidence
acquisition and immediately before the HTTP send, then rechecks global stop.
Compatible adapters advertise `supports_guarded_dispatch=True`; missing support
blocks guarded release provisioning. The callback authorizes no Runtime action
itself: the receiving Runtime still verifies current native operation permission
and the signed logical store/epoch condition atomically. Activation is an
observation/transport fence, so a legitimate same-dataset move during dispatch may
produce an uncertain outcome requiring explicit canonical reconciliation.
