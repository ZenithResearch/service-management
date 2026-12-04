"""Anima response validation through the disposable guarded Service owner."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from service_management.case_matrix_evidence import RESPONSE_SCHEMA, RESPONSE_TYPE
from service_management.handling_content import validate_requirements
from service_management.matrix_response_profile import supports_matrix_response_schema
from service_management.semantic_profile import SemanticError, SemanticProfile

import test_case_matrix_evidence as evidence_fixtures
import test_recipient_directory_admission as directory_fixtures


PINS = (
    ({"id": "urn:zenith:frank:anima:narrative-development:response:v1",
      "sha256": "be0cb49361aca4e17d5af687a993ceb606a5b13ac1a436bfcf21610a3fbdc751"},
     ("narrative_handoff", "writing_summary")),
    ({"id": "urn:zenith:frank:anima:qa:response:v1",
      "sha256": "c759fd1e5114c11b73cd737c056e40878bc08bb81b86662dee5d5c58ebb0697b"},
     ("updated_package", "qa_report")),
)


class AnimaMatrixResponseProfileTests(TestCase):
    def test_owner_records_only_closed_result_for_exact_route_pin(self):
        for pin, outputs in PINS:
            with self.subTest(schema=pin["id"]):
                self.check_owner_records_only_closed_result_for_exact_route_pin(pin, outputs)

    def check_owner_records_only_closed_result_for_exact_route_pin(self, pin, outputs):
        directory_setup = directory_fixtures.RecipientDirectoryAdmissionTests.setUp

        def setup_selected_directory(owner):
            directory_setup(owner)
            owner.response = dict(pin)
            owner.content["routes"][0]["response_schema"] = dict(pin)

        fixture = evidence_fixtures.CaseMatrixEvidenceTests()
        try:
            with patch.object(directory_fixtures.RecipientDirectoryAdmissionTests, "setUp", setup_selected_directory):
                fixture.setUp()
            profile = fixture.owner.repo.profile
            original_identity = (profile.profile_hash, profile.definition_digest, list(profile.definition_pins))
            assert pin["id"] not in profile.schema_hashes
            assert supports_matrix_response_schema(profile, pin)
            assert not supports_matrix_response_schema(profile, {**pin, "sha256": "0" * 64})
            assert not supports_matrix_response_schema(profile, {**pin, "id": pin["id"] + ":unknown"})
            accepted_route = fixture.directory_owner.document(fixture.directory)["record"]["routes"][0]
            assert accepted_route["response_schema"] == pin == fixture.intent["owner_scope"]["route"]["response_schema"]
            before = fixture.counts()
            delivery = fixture.acknowledge()
            body = fixture.event_record["event"]["content"][RESPONSE_TYPE]
            scoped_source = fixture.directory_owner.origin
            result = dict.fromkeys(outputs, scoped_source)
            response = fixture.response_command(delivery)

            malformed = {**result, "additional_output": scoped_source}
            body["result"] = malformed
            fixture.owner.error("semantic_mismatch", lambda: fixture.send(response))
            body["result"] = {outputs[0]: scoped_source}
            fixture.owner.error("semantic_mismatch", lambda: fixture.send(response))
            body["result"] = {**result, outputs[1]: {**scoped_source, "schema_id": pin["id"]}}
            fixture.owner.error("semantic_mismatch", lambda: fixture.send(response))
            assert fixture.counts() == (before[0] + 1, *before[1:])

            body["result"] = result
            retained = fixture.send(response)
            assert fixture.body(retained)["schema"] == RESPONSE_SCHEMA
            assert fixture.body(retained)["result"] == result
            assert fixture.recover(response) == retained
            assert (retained["review_ref"], retained["decision_ref"], retained["release"]) == (None, None, None)
            assert fixture.counts() == (before[0] + 2, *before[1:])
            assert (profile.profile_hash, profile.definition_digest, profile.definition_pins) == original_identity
            with self.assertRaisesRegex(SemanticError, "unsupported_semantic_schema"):
                profile.validate(result, pin["id"])
        finally:
            fixture.doCleanups()

    def test_new_pins_do_not_grant_non_matrix_directory_or_review_schema(self):
        fixture = directory_fixtures.RecipientDirectoryAdmissionTests()
        try:
            fixture.setUp()
            changed = deepcopy(fixture.payload)
            changed["content"]["routes"][0].update({
                "transport": "local-subagent", "destination": "fixture-review",
                "response_schema": PINS[0][0],
            })
            fixture.owner.error("semantic_mismatch", lambda: fixture.send(fixture.command(changed)))
            profile = SemanticProfile()
            with self.assertRaisesRegex(SemanticError, "unsupported_semantic_schema"):
                validate_requirements([{
                    "requirement_id": "fixture-review", "reviewer_entities": [], "node_ids": [],
                    "evidence_schema": PINS[0][0], "role_source_ref": None,
                }], None, profile)
            assert profile.profile_hash == "2e282ee5749e6cac60d8782b4d71b2e9a8ecad9e984ca327c4305942f582acad"
            assert all(pin["id"] not in {row["id"] for row in profile.definition_pins} for pin, _ in PINS)
        finally:
            fixture.doCleanups()
