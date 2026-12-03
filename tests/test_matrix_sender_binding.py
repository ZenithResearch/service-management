"""Disposable owner binding and exact result/readback tests."""
from copy import deepcopy
import unittest

from service_management.contracts import canonical
from service_management.guarded_client import StrictValidator, validate_result
from service_management.guarded_contracts import GuardedCommand
from service_management.guarded_schema import command_v2_schema
from service_management.guarded_storage import artifact_scope
from service_management.matrix_sender_binding import OPERATION, SCHEMA, require_current_binding
from service_management.native_authority import operation_name, resource_for
from service_management.queries_v2 import ReadScope, ScopedReadVerifier, register_namespace
from service_management.read_client import ReadClient
from service_management.semantic_profile import DIRECTORY_SCHEMA, SOURCE_SCHEMA, ZN
import test_guarded_service as fixtures

PERSON = {"iri": "urn:fixture:reviewer", "type": "zn:Person"}
AGENT = {"iri": "urn:fixture:agent", "type": "zn:Agent"}
UNASSIGNED = {"iri": "urn:fixture:observer", "type": "zn:Person"}
HOMESERVER = "urn:zenith:hub:homeserver:" + "b" * 64
AT = int(fixtures.NOW * 1000)
OBSERVED = "2030-01-01T00:00:00Z"


class MatrixSenderBindingTests(unittest.TestCase):
    def setUp(self):
        self.owner = fixtures.GuardedTests()
        self.owner.setUp()
        self.addCleanup(self.owner.doCleanups)
        self.response = {"id": SOURCE_SCHEMA, "sha256": self.owner.repo.profile.schema_hashes[SOURCE_SCHEMA]}
        self.content = {
            "directory_id": "case-routes", "source_refs": [],
            "entities": [PERSON, AGENT, UNASSIGNED],
            "roles": [{"role_id": "review", "entities": [PERSON, AGENT]}],
            "routes": [{"route_id": "review-room", "transport": "matrix", "recipient": None,
                        "role_id": "review", "destination": "!fixture:example.test", "response_schema": self.response}],
        }
        self.directory = self.publish_directory(self.content)
        self.issue = {
            "action": "issue", "previous_ref": None, "request_version": 4, "policy_ref": self.owner.policy,
            "directory_ref": self.directory, "route_id": "review-room", "entity": PERSON,
            "homeserver_id": HOMESERVER, "room_id": "!fixture:example.test",
            "matrix_user_id": "@reviewer:remote.example.test", "response_schema": self.response,
            "starts_at_ms": AT, "ends_at_ms": AT + 60_000,
        }

    def publish_directory(self, content, *, version=1, case_id="case-1"):
        def write(tx):
            ref = self.owner.repo._publish(
                tx._connection, ZN + "Artifact", content["directory_id"], version, DIRECTORY_SCHEMA, content, OBSERVED)
            if case_id is not None:
                artifact_scope(tx._connection, ref, case_id)
            return ref
        return self.owner.store.transact(write)

    def command(self, payload=None, *, request_id="binding-command"):
        return self.owner.v2(OPERATION, deepcopy(self.issue if payload is None else payload), id=request_id)

    def send(self, command):
        return validate_result(command, self.owner.service.execute_v2(canonical(command).encode()))

    def current(self, ref, *, now=AT, case_id="case-1"):
        return self.owner.store.transact(
            lambda tx: require_current_binding(self.owner.repo, tx._connection, case_id, ref, now_ms=now))

    def revoke(self, ref):
        return {"action": "revoke", "previous_ref": ref, "reason": "Owner revoked the route",
                "request_version": 4, "policy_ref": self.owner.policy}

    def read_result(self, command, *, operations=None):
        register_namespace(self.owner.store, "requests", "request-")
        scope = ReadScope("scope-one", ("requests",), False, frozenset({"command.result.get"}),
                          frozenset({OPERATION}) if operations is None else operations,
                          self.owner.metadata.store_id, self.owner.metadata.dataset_epoch)
        self.owner.service.read_verifier = ScopedReadVerifier(self.owner.receiver, lambda actor, action, now: scope)
        query = {"schema": "service.query.v2", "request_id": "recover-matrix-binding",
                 "operation": "command.result.get", "expected_store": command["expected_store"],
                 "resource": command["resource"], "payload": {"command": command}}
        return ReadClient(lambda path, body, evidence: self.owner.service.query_v2(body, evidence)).query(query)["data"]["result"]

    def test_exact_people_agent_routes_and_separate_native_owner(self):
        command = self.command()
        action = GuardedCommand.parse(canonical(command).encode())
        self.assertEqual((operation_name(action), resource_for(action)),
                         ("service.case.matrix.sender-binding.record.v2", "cases/case-1"))
        result = self.send(command)
        ref = result["artifact_ref"]
        issued = self.current(ref)
        self.assertEqual(issued["schema"], SCHEMA)
        self.assertEqual(issued["revision"], 1)
        self.assertEqual(issued["entity"], PERSON)
        self.assertEqual(issued["matrix_user_id"], "@reviewer:remote.example.test")
        self.assertEqual(issued["homeserver_id"], HOMESERVER)
        self.assertEqual((issued["owner_subject"], issued["owner_entity"]), ("operator", fixtures.ENTITY))
        self.assertEqual(issued["native_command_digest"], action.digest)
        self.assertEqual((issued["case_ref"], issued["request_ref"]), (result["case_ref"], result["source_request_ref"]))
        self.assertEqual((issued["directory_ref"], issued["room_id"], issued["response_schema"]),
                         (self.directory, self.issue["room_id"], self.response))
        visible = self.owner.read("case.object.read", {"ref": ref})
        self.assertEqual(visible["document"]["record"]["body"], issued)
        agent = self.send(self.command({**self.issue, "entity": AGENT, "matrix_user_id": "@agent:example.test"},
                                       request_id="bind-agent"))
        self.assertEqual(self.current(agent["artifact_ref"])["entity"], AGENT)
        self.assertNotEqual(agent["artifact_ref"]["object_id"], ref["object_id"])
        self.assertEqual(self.owner.store.transact(lambda tx: tx._connection.execute(
            "SELECT count(*) FROM service_outbox").fetchone()), (0,))
        self.assertIsNone(result["release"])

    def test_successor_supersedes_old_ref_and_retains_original_results(self):
        issue_command = self.command()
        issue = self.send(issue_command)
        old_ref = issue["artifact_ref"]
        successor_dir = self.publish_directory(self.content, version=2)
        successor_payload = {**self.issue, "directory_ref": successor_dir, "previous_ref": old_ref,
                             "matrix_user_id": "@alternate:example.test"}
        successor_command = self.command(successor_payload, request_id="replace-binding")
        successor = self.send(successor_command)
        ref = successor["artifact_ref"]
        self.assertEqual((ref["object_id"], ref["canonical_version"]), (old_ref["object_id"], 2))
        self.assertEqual(self.current(ref)["directory_ref"], successor_dir)
        self.owner.error("forbidden", lambda: self.current(old_ref))
        self.owner.error("version_conflict", lambda: self.send(
            self.command(successor_payload, request_id="stale-replacement")))
        revoke = self.command(self.revoke(ref), request_id="withdraw-binding")
        removed = self.send(revoke)["artifact_ref"]
        self.assertEqual((removed["object_id"], removed["canonical_version"]), (old_ref["object_id"], 3))
        for stale in (old_ref, ref, removed):
            self.owner.error("forbidden", lambda: self.current(stale))
        withdrawn = self.owner.read("case.object.read", {"ref": removed})["document"]["record"]["body"]
        self.assertEqual((withdrawn["status"], withdrawn["previous_ref"]), ("revoked", ref))
        self.assertEqual(self.read_result(issue_command), issue)
        self.assertEqual(self.read_result(successor_command), successor)
        self.assertEqual(self.send(successor_command), successor)
        changed = deepcopy(successor_command)
        changed["payload"]["matrix_user_id"] = "@forged:example.test"
        self.owner.error("idempotency_conflict", lambda: self.send(changed))
        self.owner.error("forbidden", lambda: self.read_result(successor_command, operations=frozenset()))

    def test_bad_case_request_policy_and_native_subject_never_issue(self):
        original = self.command()
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", lambda: self.send(original))
        self.owner.receiver.allowed = True
        self.owner.receiver.subject = "observer"
        self.owner.error("wrong_reviewer", lambda: self.send(original))
        self.owner.receiver.subject = "operator"
        mismatch = deepcopy(original)
        mismatch["expected_version"] += 1
        self.owner.error("version_conflict", lambda: self.send(mismatch))
        self.owner.error("version_conflict", lambda: self.send(
            self.command({**self.issue, "request_version": 3})))
        changed_policy = {**self.owner.policy, "sha256": "a" * 64}
        self.owner.error("policy_changed", lambda: self.send(self.command({**self.issue, "policy_ref": changed_policy})))
        issued = self.send(original)
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", lambda: self.send(original))
        self.owner.error("forbidden", lambda: self.read_result(original))
        self.assertEqual(self.current(issued["artifact_ref"])["matrix_user_id"], self.issue["matrix_user_id"])

    def test_exact_room_schema_and_role_membership_and_expiry(self):
        for key, value in (("entity", UNASSIGNED), ("route_id", "wrong-route"), ("room_id", "!wrong:example.test"),
                           ("response_schema", {**self.response, "sha256": "a" * 64})):
            with self.subTest(key=key):
                self.owner.error("semantic_mismatch", lambda: self.send(self.command({**self.issue, key: value})))
        beginning = self.send(self.command({**self.issue, "starts_at_ms": AT + 1000}))["artifact_ref"]
        self.owner.error("forbidden", lambda: self.current(beginning))
        self.assertEqual(self.current(beginning, now=AT + 1000)["status"], "active")
        self.owner.error("forbidden", lambda: self.current(beginning, now=AT + 60_000))
        self.owner.error("not_found", lambda: self.current(beginning, case_id="case-different"))

    def test_explicit_recipient_cannot_be_replaced_by_a_member_of_its_role(self):
        addressed = self.publish_directory(
            {**self.content, "directory_id": "person-routes",
             "routes": [{**self.content["routes"][0], "recipient": PERSON}]})
        payload = {**self.issue, "directory_ref": addressed}
        self.owner.error("semantic_mismatch", lambda: self.send(self.command({**payload, "entity": AGENT})))
        self.assertEqual(self.current(self.send(self.command(payload))["artifact_ref"])["entity"], PERSON)

    def test_caller_source_body_and_unscoped_directory_cannot_mint_authority(self):
        fake = self.owner.execute("case.source.publish", {"request_version": 4, "kind": "sop",
            "body": {"schema": SCHEMA, "status": "active", "entity": PERSON, "matrix_user_id": "@fake:example.test"}})
        self.owner.error("not_found", lambda: self.current(fake["artifact_ref"]))
        self.owner.error("invalid_command", lambda: self.owner.execute(
            "case.source.publish", {"request_version": 4, "kind": "route-directory", "body": {"schema": SCHEMA}}))
        unscoped = self.publish_directory({**self.content, "directory_id": "unshared-routes"}, case_id=None)
        self.owner.error("not_found", lambda: self.send(self.command({**self.issue, "directory_ref": unscoped})))

    def test_closed_operation_variant_matches_portable_schema(self):
        validator = StrictValidator(command_v2_schema())
        self.assertTrue(validator.is_valid(self.command()))
        for change in ({"native_subject": "@forged:example.test"}, {"room_id": "#not-a-room"},
                       {"homeserver_id": "bare-homeserver"},
                       {"entity": {"iri": PERSON["iri"], "type": "matrix-user"}}, {"action": "pretend"}):
            with self.subTest(change=change):
                value = self.command({**self.issue, **change})
                self.assertFalse(validator.is_valid(value))
                self.owner.error("invalid_command", lambda: self.send(value))
