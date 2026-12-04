"""Disposable scoped evidence admission over a real retained Service release."""
from copy import deepcopy
from hashlib import sha256
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from service_management import case_matrix_evidence as matrix_evidence
from service_management.case_matrix_evidence import (
    DELIVERY, DELIVERY_SCHEMA, DISPATCH_TYPE, LOOKUP, RESPONSE, RESPONSE_SCHEMA, RESPONSE_TYPE,
)
from service_management.contracts import canonical
from service_management.guarded_client import StrictValidator, validate_result
from service_management.guarded_contracts import GuardedCommand
from service_management.guarded_schema import command_v2_schema
from service_management.guarded_storage import read_record
from service_management.native_authority import operation_name
from service_management.queries_v2 import ReadScope, ScopedReadVerifier, register_namespace
from service_management.read_client import ReadClient
from service_management.runtime_port import content_digest
from service_management.semantic_profile import SOURCE_SCHEMA
from service_management.matrix_dispatch_admission import CaseMatrixAdmission, REQUEST as DISPATCH_CHECK
import test_matrix_sender_binding as matrix
from test_service import command as legacy_command
import test_recipient_directory_admission as directories


class FrankReader:
    def __init__(self, record):
        self.record = record
        self.calls = []

    def read_ack(self, **selector):
        self.calls.append(selector)
        return deepcopy(self.record)


class MatrixReader:
    def __init__(self, record):
        self.record = record
        self.calls = []
        self.hook = None

    def read_event(self, **selector):
        self.calls.append(selector)
        if self.hook:
            self.hook()
        return deepcopy(self.record)


class CaseMatrixEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory_owner = directories.RecipientDirectoryAdmissionTests()
        self.directory_owner.setUp()
        self.addCleanup(self.directory_owner.doCleanups)
        self.owner = self.directory_owner.owner
        self.directory = self.directory_owner.send(self.directory_owner.command())["artifact_ref"]
        self.binding = self.directory_owner.bind(self.directory)

        original = self.owner.proposal()
        content = self.directory_owner.document(original)["record"]
        self.node = {
            "id": "matrix-review", "label": "Matrix handoff", "kind": "task",
            "instructions": "Return the requested information", "content_refs": [],
            "responsibility": {"entity": None, "role_id": "review", "source_ref": self.directory,
                               "route": {"source_ref": self.directory, "transport": "matrix", "route_id": "review-room"}},
            "evidence_requirements": [], "review_requirement_ids": [],
        }
        content["handling_graph"] = {"nodes": [self.node], "edges": []}
        self.proposal = self.owner.execute("case.plan.proposal.publish", {
            "request_version": 4, "content": content,
        })["artifact_ref"]
        result = self.owner.execute("case.plan.approve-and-release", {
            **self.owner.common(), "release_id": "release-matrix", "plan_id": "plan-matrix",
            "proposal_ref": self.proposal, "runtime_store": self.owner.runtime.expected_store,
            "expected_previous_plan": None,
        })
        self.case_ref = result["case_ref"]
        self.plan_ref = result["plan_ref"]
        scoped_sender = self.directory_owner.current_binding(self.binding)
        release = self.owner.store.transact(lambda tx: read_record(tx._connection, "owner_guarded_releases", "release-matrix"))
        self.release = release
        body = "Provide the reviewed information."
        scope = {
            "service_store": result["store"], "case_ref": self.case_ref, "proposal_ref": self.proposal,
            "plan_ref": self.plan_ref, "release_id": "release-matrix", "release_sha256": content_digest(release),
            "node_id": "matrix-review", "node_sha256": content_digest(self.node),
            "admission_id": "owner-admission", "message_sha256": sha256(body.encode()).hexdigest(),
            "recipient": matrix.PERSON,
            "route": {**{key: scoped_sender[key] for key in (
                "route_id", "directory_ref", "matrix_user_id", "room_id", "homeserver_id",
                "response_schema", "starts_at_ms", "ends_at_ms",
            )}, "sender_binding_ref": self.binding},
        }
        self.account = {"integration_id": "matrix-connection", "homeserver": "https://example.test",
                        "homeserver_id": matrix.HOMESERVER, "account_id": "@frank:example.test", "device_id": "reviewed-device"}
        self.intent, self.ack = self.dispatch_records(scope, body)
        self.frank = FrankReader({"intent": self.intent, "state": "acknowledged", "ack": self.ack})
        self.event_source = {"homeserver_id": self.ack["homeserver_id"], "room_id": self.ack["room_id"], "event_id": "$reply"}
        self.event_record = {**{key: self.event_source[key] for key in ("homeserver_id", "room_id")}, "event": {
            "type": "m.room.message", "event_id": "$reply", "sender": scoped_sender["matrix_user_id"],
            "room_id": self.ack["room_id"], "origin_server_ts": matrix.AT,
            "content": {"msgtype": RESPONSE_TYPE, RESPONSE_TYPE: {
                "schema": "frank.case-dispatch-response.v1", "correlation_id": self.ack["correlation_id"],
                "case_id": "case-1", "release_id": "release-matrix", "plan_sha256": self.plan_ref["sha256"],
                "node_id": "matrix-review", "route_id": "review-room",
                "result": {"source_id": "matrix-result", "kind": "original", "media_type": "text/plain",
                           "body": {"answer": "A synthetic reply"}, "source_refs": []},
            }, "m.relates_to": {"m.in_reply_to": {"event_id": self.ack["event_id"]}}},
        }}
        self.matrix = MatrixReader(self.event_record)
        self.owner.service.frank_ack_reader = self.frank
        self.owner.service.matrix_event_reader = self.matrix

    def dispatch_records(self, scope, body):
        route = scope["route"]
        slot = content_digest({
            "service_store": {key: scope["service_store"][key] for key in ("store_id", "dataset_epoch")},
            "case_id": scope["case_ref"]["canonical_id"], "release_id": scope["release_id"], "node_id": scope["node_id"],
        })
        delivery = "case-delivery-" + content_digest({"slot": slot, "admission_id": scope["admission_id"]})
        correlation = "case-response-" + content_digest(delivery)
        intent = {"schema": "frank.case-matrix-intent.v1", "delivery_id": delivery, "correlation_id": correlation,
                  "slot": slot, "owner_scope": scope, "account": self.account,
                  "message_bytes": canonical({"msgtype": DISPATCH_TYPE, "body": body, DISPATCH_TYPE: {
                      "delivery_id": delivery, "correlation_id": correlation, "case_id": scope["case_ref"]["canonical_id"],
                      "release_id": scope["release_id"], "plan_sha256": scope["plan_ref"]["sha256"],
                      "node_id": scope["node_id"], "route_id": route["route_id"], "response_schema": route["response_schema"],
                  }})}
        ack = {"schema": "frank.case-matrix-ack.v1", "delivery_id": delivery, "correlation_id": correlation,
               "intent_sha256": content_digest(intent), "homeserver_id": route["homeserver_id"],
               "room_id": route["room_id"], "event_id": "$delivery"}
        return intent, ack

    def delivery_command(self, *, id="record-delivery", **changes):
        return self.owner.v2(DELIVERY, {"request_version": 4, "policy_ref": self.owner.policy,
            "release_id": self.release["release_id"], "delivery_id": self.ack["delivery_id"],
            "intent_sha256": self.ack["intent_sha256"], **changes}, id=id)

    def response_command(self, delivery_ref, *, id="record-response", **changes):
        return self.owner.v2(RESPONSE, {"request_version": 4, "policy_ref": self.owner.policy,
            "delivery_ref": delivery_ref, "source_event": deepcopy(self.event_source), **changes}, id=id)

    def send(self, value):
        return validate_result(value, self.owner.service.execute_v2(canonical(value).encode()))

    def acknowledge(self):
        return self.send(self.delivery_command())["artifact_ref"]

    def test_pre_send_admission_rechecks_exact_current_binding_and_has_no_owner_effect(self):
        with TemporaryDirectory(prefix="d1-") as directory:
            root = Path(directory).resolve()
            cap, config = root/"cap", root/"review.json"
            secret = "c"*64
            cap.write_text(secret)
            cap.chmod(0o600)
            store = self.intent["owner_scope"]["service_store"]
            review = {"schema":"service.case-matrix-dispatch-review.v1","review_id":"fixture-dispatch","subject":"operator",
                      "expires_at_ms":matrix.AT+1000,"socket":str(root/"s.sock"),"capability_file":str(cap),
                      "capability_sha256":sha256(secret.encode()).hexdigest(),"mode":"megolm","intent":self.intent,
                      "intent_sha256":self.ack["intent_sha256"]}
            raw = canonical(review)
            config.write_text(raw)
            config.chmod(0o600)
            admission = CaseMatrixAdmission(str(config),sha256(raw.encode()).hexdigest(),self.owner.service,store,clock=lambda:matrix.AT/1000)
            selector = {"schema":DISPATCH_CHECK,"review_id":"fixture-dispatch","capability":secret,
                        "transaction_id":self.ack["delivery_id"],"intent_sha256":self.ack["intent_sha256"]}
            before = self.counts()
            self.assertEqual(admission.read(selector)["intent"],self.intent)
            self.assertEqual(self.counts(),before)
            with self.assertRaises(PermissionError):
                admission.read(selector|{"intent_sha256":"d"*64})
            self.owner.execute(matrix.OPERATION,{"action":"revoke","request_version":4,"previous_ref":self.binding,
                "policy_ref":self.owner.policy,"reason":"Fixture revoked pre-send scope"})
            self.owner.error("forbidden",lambda:admission.read(selector))

    def lookup(self, **changes):
        scope = ReadScope("matrix-evidence-lookup", ("requests",), False, frozenset({LOOKUP}), frozenset(),
                          self.owner.metadata.store_id, self.owner.metadata.dataset_epoch)
        self.owner.service.read_verifier = ScopedReadVerifier(self.owner.receiver, lambda actor, query, now: scope)
        query = {"schema": "service.query.v2", "request_id": "lookup-matrix-delivery", "operation": LOOKUP,
                 "resource": {"kind": "Case", "id": "case-1"},
                 "expected_store": {key: getattr(self.owner.metadata,key) for key in ("store_id","dataset_epoch")},
                 "payload": {"ack_source": {key: self.ack[key] for key in matrix_evidence.SOURCE_EVENT_FIELDS},
                             "correlation_id": self.ack["correlation_id"], **changes}}
        return ReadClient(lambda path, body, evidence: self.owner.service.query_v2(body, evidence)).query(query)["data"]

    def test_delivery_lookup_resolves_only_exact_current_case_scoped_ack_without_body(self):
        register_namespace(self.owner.store,"requests","request-")
        self.owner.error("not_found", self.lookup)
        reference = self.acknowledge()
        found = self.lookup()
        self.assertEqual(found["delivery_ref"],reference)
        self.assertEqual(found["case_ref"],self.case_ref)
        self.assertEqual(found["policy_ref"],self.owner.policy)
        self.assertEqual(found["route"]["sender_binding_ref"],self.binding)
        self.assertEqual(found,self.lookup(correlation_id=None))
        self.assertNotIn("message_bytes",canonical(found))
        self.assertNotIn("observation",set(found))
        self.owner.error("not_found",lambda: self.lookup(correlation_id="case-response-"+"0"*64))
        self.owner.error("not_found",lambda: self.lookup(ack_source=found["ack_source"]|{"event_id":"$other"}))

        self.owner.execute(matrix.OPERATION,{"action":"revoke","request_version":4,"previous_ref":self.binding,
            "policy_ref":self.owner.policy,"reason":"Owner withdrawn route"})
        self.owner.error("forbidden",self.lookup)

    def counts(self):
        tables = ("owner_case_artifacts", "owner_guarded_decisions", "owner_guarded_releases", "service_outbox")
        return self.owner.store.transact(lambda tx: tuple(
            tx._connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables))

    def body(self, result, case_id="case-1"):
        return self.directory_owner.document(result["artifact_ref"], case_id)["record"]["body"]

    def recover(self, command):
        register_namespace(self.owner.store, "requests", "request-")
        scope = ReadScope("matrix-evidence-reader", ("requests",), False,
                          frozenset({"command.result.get"}), frozenset({DELIVERY, RESPONSE}),
                          self.owner.metadata.store_id, self.owner.metadata.dataset_epoch)
        self.owner.service.read_verifier = ScopedReadVerifier(self.owner.receiver, lambda actor, query, now: scope)
        query = {"schema": "service.query.v2", "request_id": "recover-matrix-evidence", "operation": "command.result.get",
                 "resource": command["resource"], "expected_store": command["expected_store"],
                 "payload": {"command": command}}
        return ReadClient(lambda path, body, evidence: self.owner.service.query_v2(body, evidence)).query(query)["data"]["result"]

    def test_ack_and_reply_are_distinct_scoped_effect_free_records(self):
        before = self.counts()
        ack_command = self.delivery_command()
        delivered = self.send(ack_command)
        self.assertEqual(self.body(delivered)["schema"], DELIVERY_SCHEMA)
        self.assertEqual(self.body(delivered)["observation"]["ack"], self.ack)
        self.assertEqual(self.matrix.calls, [])
        self.assertEqual(self.counts(), (before[0] + 1, *before[1:]))
        response_command = self.response_command(delivered["artifact_ref"])
        result = self.send(response_command)
        body = self.body(result)
        self.assertEqual(body["schema"], RESPONSE_SCHEMA)
        self.assertEqual(body["delivery_ref"], delivered["artifact_ref"])
        self.assertEqual(body["event_observation"], self.event_record)
        self.assertEqual(body["result"], self.event_record["event"]["content"][RESPONSE_TYPE]["result"])
        self.assertEqual(self.frank.calls, [{
            "delivery_id": self.ack["delivery_id"], "intent_sha256": self.ack["intent_sha256"],
            "subject": "operator", "case_ref": self.case_ref,
        }] * 2)
        self.assertEqual(self.matrix.calls, [{"source_event": self.event_source, "subject": "operator",
                                              "case_ref": self.case_ref}])
        self.assertEqual(self.counts(), (before[0] + 2, *before[1:]))
        for key in ("review_ref", "decision_ref", "plan_ref", "release"):
            self.assertIsNone(result[key])
        self.assertEqual(self.owner.runtime.owner_sent, [])
        self.owner.service.frank_ack_reader = self.owner.service.matrix_event_reader = None
        self.assertEqual(self.send(response_command), result)
        self.assertEqual(self.recover(ack_command), delivered)
        self.assertEqual(self.recover(response_command), result)

    def test_mismatched_or_uncommitted_frank_intent_never_creates_ack(self):
        before = self.counts()
        self.frank.record["state"] = "unknown"
        self.owner.error("invalid_transition", self.acknowledge)
        self.frank.record["state"] = "acknowledged"
        self.ack["correlation_id"] = "case-response-" + "e" * 64
        self.owner.error("runtime_contract", self.acknowledge)
        self.assertEqual(self.counts(), before)

    def test_response_must_match_authentic_selector_sender_room_relation_and_schema(self):
        ref = self.acknowledge()
        original = deepcopy(self.event_record)
        before = self.counts()
        for key, bad in (
            ("sender", "@outsider:example.test"), ("room_id", "!wrong:example.test"), ("event_id", "$forged"),
        ):
            with self.subTest(key=key):
                self.matrix.record = deepcopy(original)
                self.matrix.record["event"][key] = bad
                self.owner.error("forbidden", lambda: self.send(self.response_command(ref)))
        self.matrix.record = deepcopy(original)
        self.matrix.record["event"]["content"]["m.relates_to"]["m.in_reply_to"]["event_id"] = "$unrelated"
        self.owner.error("semantic_mismatch", lambda: self.send(self.response_command(ref)))
        self.matrix.record = deepcopy(original)
        self.matrix.record["event"]["content"][RESPONSE_TYPE]["result"] = {"fake": "valid label"}
        self.owner.error("semantic_mismatch", lambda: self.send(self.response_command(ref)))
        self.assertEqual(self.counts(), before)

    def test_bindings_and_actor_rechecked_after_trusted_event_read(self):
        ref = self.acknowledge()
        before = self.counts()
        command = self.response_command(ref)
        self.matrix.hook = lambda: setattr(self.owner.receiver, "allowed", False)
        self.owner.error("forbidden", lambda: self.send(command))
        self.owner.receiver.allowed = True

        def revoke():
            self.owner.execute(matrix.OPERATION, {"action": "revoke", "request_version": 4,
                "previous_ref": self.binding, "policy_ref": self.owner.policy, "reason": "Owner withdrew access"})

        self.matrix.hook = revoke
        self.owner.error("forbidden", lambda: self.send(command))
        self.assertEqual(self.counts(), (before[0] + 1, *before[1:]))

    def test_same_event_changed_observation_and_forged_ack_fail(self):
        ref = self.acknowledge()
        self.send(self.response_command(ref))
        before = self.counts()
        self.event_record["event"]["content"][RESPONSE_TYPE]["result"]["body"] = {"answer": "Conflict"}
        self.owner.error("idempotency_conflict", lambda: self.send(self.response_command(ref, id="replayed-event")))
        fake = self.owner.execute("case.source.publish", {"request_version": 4, "kind": "sop",
            "body": {"schema": DELIVERY_SCHEMA, "observation": self.frank.record}})["artifact_ref"]
        self.owner.error("not_found", lambda: self.send(self.response_command(fake, id="forged-delivery-ref")))
        self.assertEqual(self.counts(), (before[0] + 1, *before[1:]))

    def test_cross_case_cannot_use_retained_ack_or_adopt_same_event_key(self):
        ref = self.acknowledge()
        retained = self.send(self.response_command(ref))
        other = "request-other"
        for raw in [
            legacy_command("request.create", "create-other", payload={"summary": "Second request"}, resource_id=other),
            legacy_command("request.qualify", "qualify-other", 1, {"qualification": "Fits"}, resource_id=other),
            legacy_command("request.accept", "accept-other", 2, {"acceptance": "Accepted"}, resource_id=other),
            legacy_command("request.convert", "convert-other", 3,
                           {"case_id": "case-other", "obligation": "Second obligation"}, resource_id=other),
        ]:
            self.owner.service.execute(raw)
        forged = self.response_command(ref, id="claim-from-other-case")
        forged.update(resource={"kind": "Case", "id": "case-other"}, expected_version=1)
        count = len(self.frank.calls)
        self.owner.error("not_found", lambda: self.send(forged))
        self.assertEqual(len(self.frank.calls), count)

        # Exercise the global uniqueness key inside the owner writer as well.
        stored_body = self.body(retained)
        self.owner.error("idempotency_conflict", lambda: self.owner.store.transact(lambda tx:
            matrix_evidence.publish_event(self.owner.repo, tx._connection, source=self.event_source,
                case_id="case-other", body=stored_body, references=[], observed_at="2030-01-01T00:00:00Z")))
        self.owner.error("not_found", lambda: self.body(retained, "case-other"))

    def test_missing_ports_and_unverified_principals_cannot_admit(self):
        baseline = self.counts()
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", self.acknowledge)
        self.assertEqual(self.frank.calls, [])
        self.owner.receiver.allowed = True
        self.owner.service.frank_ack_reader = None
        self.owner.error("unsupported_capability", self.acknowledge)
        self.assertEqual(self.counts(), baseline)

    def test_service_rejects_validly_hashed_intent_for_other_scope(self):
        before = self.counts()
        initial = self.intent["owner_scope"]
        for changes in (
            {"service_store": {**initial["service_store"], "activation_id": initial["service_store"]["store_id"]}},
            {"release_sha256": "a" * 64}, {"node_sha256": "a" * 64}, {"recipient": matrix.AGENT},
        ):
            with self.subTest(changes=changes):
                intent, ack = self.dispatch_records({**initial, **changes}, "Provide the reviewed information.")
                self.frank.record = {"intent": intent, "state": "acknowledged", "ack": ack}
                command = self.delivery_command(delivery_id=ack["delivery_id"], intent_sha256=ack["intent_sha256"])
                self.owner.error("semantic_mismatch", lambda: self.send(command))
        self.assertEqual(self.counts(), before)

    def test_response_requires_fresh_exact_ack_and_matrix_port(self):
        ref = self.acknowledge()
        self.owner.service.matrix_event_reader = None
        self.owner.error("unsupported_capability", lambda: self.send(self.response_command(ref)))
        self.assertEqual(len(self.frank.calls), 1)
        self.owner.service.matrix_event_reader = self.matrix
        self.ack["event_id"] = "$different-delivery"
        self.owner.error("runtime_contract", lambda: self.send(self.response_command(ref)))
        self.assertEqual(self.matrix.calls, [])

    def test_directory_successor_cannot_implicitly_admit_old_response(self):
        ref = self.acknowledge()
        self.directory_owner.send(self.directory_owner.command(
            {**self.directory_owner.payload, "previous_ref": self.directory}, id="publish-new-directory"))
        self.owner.error("forbidden", lambda: self.send(self.response_command(ref)))

    def test_wire_accepts_selectors_and_rejects_caller_witnesses(self):
        valid = self.delivery_command()
        self.assertTrue(StrictValidator(command_v2_schema()).is_valid(valid))
        self.assertEqual(operation_name(GuardedCommand.parse(canonical(valid).encode())),
                         "service.case.matrix.delivery.record.v2")
        invalid = {**valid, "payload": {**valid["payload"], "ack": self.ack}}
        self.assertFalse(StrictValidator(command_v2_schema()).is_valid(invalid))
        self.owner.error("invalid_command", lambda: self.send(invalid))
