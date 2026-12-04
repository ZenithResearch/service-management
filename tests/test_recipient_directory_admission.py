"""Owner-authorized recipient-directory contract and retained evidence."""
from copy import deepcopy
import unittest

from service_management.authority import LocalDevUntrustedVerifier
from service_management.contracts import canonical
from service_management.guarded_client import StrictValidator, validate_result
from service_management.guarded_contracts import GuardedCommand
from service_management.guarded_schema import command_v2_schema
from service_management.matrix_sender_binding import OPERATION as BIND_SENDER, require_current_binding
from service_management.native_authority import operation_name, resource_for
from service_management.queries_v2 import ReadScope, ScopedReadVerifier, register_namespace
from service_management.read_client import ReadClient
from service_management.recipient_directory_admission import OPERATION, PROVENANCE_SCHEMA
from service_management.runtime_port import content_digest
from service_management.semantic_profile import DIRECTORY_SCHEMA, SOURCE_SCHEMA
import test_guarded_service as fixtures
import test_matrix_sender_binding as matrix_fixtures


class RecipientDirectoryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.owner = fixtures.GuardedTests()
        self.owner.setUp()
        self.addCleanup(self.owner.doCleanups)
        self.origin = self.owner.execute("case.source.publish", {
            "request_version": 4, "kind": "sop", "body": {"instructions": "Synthetic reviewed route"},
        })["artifact_ref"]
        self.response = {"id": SOURCE_SCHEMA, "sha256": self.owner.repo.profile.schema_hashes[SOURCE_SCHEMA]}
        self.content = {
            "directory_id": "approved-routes", "source_refs": [self.origin],
            "entities": [matrix_fixtures.PERSON, matrix_fixtures.AGENT],
            "roles": [{"role_id": "review", "entities": [matrix_fixtures.PERSON, matrix_fixtures.AGENT]}],
            "routes": [{"route_id": "review-room", "transport": "matrix", "recipient": None,
                        "role_id": "review", "destination": "!fixture:example.test", "response_schema": self.response}],
        }
        self.payload = {"request_version": 4, "policy_ref": self.owner.policy,
                        "previous_ref": None, "content": self.content}

    def command(self, payload=None, *, id="publish-directory", case_id="case-1"):
        command = self.owner.v2(OPERATION, deepcopy(self.payload if payload is None else payload), id=id)
        command["resource"]["id"] = case_id
        return command

    def send(self, command):
        return validate_result(command, self.owner.service.execute_v2(canonical(command).encode()))

    def document(self, ref, case_id="case-1"):
        return self.owner.read("case.object.read", {"ref": ref}, case_id)["document"]

    def bind(self, directory, *, room="!fixture:example.test", previous=None, id="bind-sender"):
        return self.owner.execute(BIND_SENDER, {
            "action": "issue", "previous_ref": previous, "request_version": 4, "policy_ref": self.owner.policy,
            "directory_ref": directory, "route_id": "review-room", "entity": matrix_fixtures.PERSON,
            "homeserver_id": matrix_fixtures.HOMESERVER, "room_id": room,
            "matrix_user_id": "@reviewer:example.test", "response_schema": self.response,
            "starts_at_ms": matrix_fixtures.AT, "ends_at_ms": matrix_fixtures.AT + 60_000,
        }, id=id)["artifact_ref"]

    def current_binding(self, ref):
        return self.owner.store.transact(lambda tx: require_current_binding(
            self.owner.repo, tx._connection, "case-1", ref, now_ms=matrix_fixtures.AT))

    def recovery(self, original):
        register_namespace(self.owner.store, "requests", "request-")
        scope = ReadScope("recover-directory-scope", ("requests",), False,
                          frozenset({"command.result.get"}), frozenset({OPERATION}),
                          self.owner.metadata.store_id, self.owner.metadata.dataset_epoch)
        self.owner.service.read_verifier = ScopedReadVerifier(self.owner.receiver, lambda call, query, now: scope)
        query = {"schema": "service.query.v2", "request_id": "recover-directory", "operation": "command.result.get",
                 "resource": original["resource"], "expected_store": original["expected_store"],
                 "payload": {"command": original}}
        return ReadClient(lambda path, body, evidence: self.owner.service.query_v2(body, evidence)).query(query)["data"]["result"]

    def test_exact_directory_and_provenance_feed_sender_binding(self):
        command = self.command()
        self.assertTrue(StrictValidator(command_v2_schema()).is_valid(command))
        parsed = GuardedCommand.parse(canonical(command).encode())
        self.assertEqual((operation_name(parsed), resource_for(parsed)),
                         ("service.case.recipient-directory.publish.v2", "cases/case-1"))
        result = self.send(command)
        ref = result["artifact_ref"]
        doc = self.document(ref)
        self.assertEqual(doc["recordSchema"], DIRECTORY_SCHEMA)
        self.assertEqual(doc["record"], self.content)
        self.assertEqual(doc["binding"]["validation_context"], {
            "schema": PROVENANCE_SCHEMA, "case_ref": result["case_ref"], "request_ref": result["source_request_ref"],
            "policy_ref": self.owner.policy, "previous_ref": None, "directory_sha256": content_digest(self.content),
            "native_command_digest": parsed.digest, "owner_subject": "operator", "owner_entity": fixtures.ENTITY,
        })
        binding = self.current_binding(self.bind(ref))
        self.assertEqual(binding["directory_ref"], ref)
        self.assertIsNone(result["release"])
        self.assertIsNone(result["review_ref"])
        self.assertEqual(self.owner.store.transact(lambda tx: tx._connection.execute(
            "SELECT count(*) FROM service_outbox").fetchone()), (0,))

    def test_same_logical_directory_successor_has_exact_original_recovery(self):
        original = self.command()
        first = self.send(original)
        prior = first["artifact_ref"]
        first_binding = self.bind(prior)
        next_content = deepcopy(self.content)
        next_content["routes"][0]["destination"] = "!updated:example.test"
        changed = {**self.payload, "previous_ref": prior, "content": next_content}
        successor = self.command(changed, id="replace-directory")
        second = self.send(successor)
        reference = second["artifact_ref"]
        self.assertEqual((reference["object_id"], reference["canonical_version"]), (prior["object_id"], 2))
        self.assertEqual(self.document(prior)["record"], self.content)
        self.assertEqual(self.document(reference)["record"], next_content)
        self.assertEqual(self.document(reference)["binding"]["validation_context"]["previous_ref"], prior)
        self.assertEqual(self.current_binding(first_binding)["directory_ref"], prior)
        next_binding = self.bind(reference, previous=first_binding, room="!updated:example.test", id="replace-binding")
        self.assertEqual(self.current_binding(next_binding)["directory_ref"], reference)
        self.owner.error("forbidden", lambda: self.current_binding(first_binding))
        self.owner.error("version_conflict", lambda: self.send(self.command(changed, id="stale-directory")))
        changed_id = {**next_content, "directory_id": "different-directory"}
        self.owner.error("version_conflict", lambda: self.send(self.command(
            {**changed, "content": changed_id}, id="foreign-lineage")))
        self.assertEqual(self.recovery(original), first)
        self.assertEqual(self.recovery(successor), second)
        self.assertEqual(self.send(successor), second)
        mutated = deepcopy(successor)
        mutated["payload"]["content"]["routes"][0]["destination"] = "!different:example.test"
        self.owner.error("idempotency_conflict", lambda: self.send(mutated))

    def test_current_native_subject_policy_case_and_request_required(self):
        original = self.command()
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", lambda: self.send(original))
        self.owner.receiver.allowed = True
        self.owner.receiver.subject = "not-an-owner"
        self.owner.error("wrong_reviewer", lambda: self.send(original))
        self.owner.receiver.subject = "operator"
        different_case_version = {**original, "expected_version": original["expected_version"] + 1}
        self.owner.error("version_conflict", lambda: self.send(different_case_version))
        self.owner.error("version_conflict", lambda: self.send(self.command({**self.payload, "request_version": 3})))
        policy = {**self.owner.policy, "sha256": "a" * 64}
        self.owner.error("policy_changed", lambda: self.send(self.command({**self.payload, "policy_ref": policy})))
        self.owner.service.allow_local_dev = True
        self.owner.service.verifier = LocalDevUntrustedVerifier("operator")
        self.owner.error("forbidden", lambda: self.send(original))
        self.owner.service.verifier = self.owner.receiver
        result = self.send(original)
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", lambda: self.send(original))
        self.owner.error("forbidden", lambda: self.recovery(original))
        self.owner.receiver.allowed = True
        self.assertEqual(self.recovery(original), result)

    def test_cross_case_scope_and_same_directory_name_do_not_alias(self):
        other = "request-other"
        for raw in [
            fixtures.command("request.create", "make-other", payload={"summary": "Other request"}, resource_id=other),
            fixtures.command("request.qualify", "qualify-other", 1, {"qualification": "Fits"}, resource_id=other),
            fixtures.command("request.accept", "accept-other", 2, {"acceptance": "Accepted"}, resource_id=other),
            fixtures.command("request.convert", "convert-other", 3,
                             {"case_id": "case-other", "obligation": "Other obligation"}, resource_id=other),
        ]:
            self.owner.service.execute(raw)
        self.owner.error("not_found", lambda: self.send(self.command(case_id="case-other", id="cross-source")))
        first = self.send(self.command())["artifact_ref"]
        second = self.send(self.command({**self.payload, "content": {**self.content, "source_refs": []}},
                                        case_id="case-other", id="publish-other"))["artifact_ref"]
        self.assertNotEqual(first["object_id"], second["object_id"])
        self.owner.error("not_found", lambda: self.document(first, "case-other"))
        self.assertEqual(self.document(second, "case-other")["record"]["directory_id"], self.content["directory_id"])

    def test_generic_sources_cannot_mint_directory_provenance_or_routes(self):
        body = {"schema": PROVENANCE_SCHEMA, "owner_subject": "operator", "content": self.content}
        self.owner.error("invalid_command", lambda: self.owner.execute(
            "case.source.publish", {"request_version": 4, "kind": "route-directory", "body": body}))
        fake = self.owner.execute(
            "case.source.publish", {"request_version": 4, "kind": "sop", "body": body})["artifact_ref"]
        self.assertEqual(self.document(fake)["recordSchema"], SOURCE_SCHEMA)
        self.owner.error("semantic_mismatch", lambda: self.bind(fake))
        self.owner.error("version_conflict", lambda: self.send(self.command({**self.payload, "previous_ref": fake})))
        self.assertEqual(self.document(self.send(self.command())["artifact_ref"])["record"], self.content)

    def test_unpinned_or_invented_directory_fields_reject(self):
        bad_route = {**self.content["routes"][0], "response_schema": {**self.response, "sha256": "a" * 64}}
        invalid = self.command({**self.payload, "content": {**self.content, "routes": [bad_route]}})
        self.owner.error("semantic_mismatch", lambda: self.send(invalid))
        spoof = self.command({**self.payload, "owner_subject": "impostor"})
        self.assertFalse(StrictValidator(command_v2_schema()).is_valid(spoof))
        self.owner.error("invalid_command", lambda: self.send(spoof))
