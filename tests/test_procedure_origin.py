"""Disposable generated-proposal admission through the Service owner."""
from copy import deepcopy
from dataclasses import replace
import unittest

from service_management.contracts import canonical
from service_management.guarded_client import StrictValidator, validate_result
from service_management.guarded_contracts import GuardedCommand
from service_management.guarded_schema import command_v2_schema
from service_management.procedure_origin import (
    GENERATED_PROPOSAL, MANIFEST_MEDIA_TYPE, ORIGIN_SCHEMA, PUBLICATION_GET, is_owner_origin,
)
from service_management.runtime_port import content_digest
import test_guarded_service as fixtures


def jsonld_ref(value, id, revision):
    raw = canonical(value).encode()
    return {"id": id, "revisionId": revision, "mediaType": "application/ld+json",
            "sha256": content_digest(value), "byteLength": len(raw)}


def handling_node(id, kind="task"):
    return {"id": id, "label": id, "kind": kind, "instructions": "Follow the reviewed handling",
            "content_refs": [], "responsibility": None, "evidence_requirements": [], "review_requirement_ids": []}


class PublicationReader:
    def __init__(self, observation):
        self.observation = observation
        self.calls = []
        self.before_reply = None

    def query(self, request, *, subject, case_ref):
        self.calls.append((request, subject, case_ref))
        if self.before_reply is not None:
            self.before_reply()
        return {"schema": "procedure.query-result.v1", "operation": request["operation"],
                "request_id": request["request_id"], "store": request["expected_store"],
                "namespace": request["namespace"], "data": deepcopy(self.observation)}


class GeneratedProposalTests(unittest.TestCase):
    def setUp(self):
        self.owner = fixtures.GuardedTests()
        self.owner.setUp()
        self.addCleanup(self.owner.doCleanups)
        runtime = self.owner.runtime
        self.binding = deepcopy(runtime.expected_store)
        self.pin = runtime.publish("procedure-v1", {"manifest": {"kind": "artifact"}, "other": {"kind": "artifact"}})
        self.draft = {"synthetic": "Reviewed source draft"}
        retained = runtime.versions[self.pin["process_version"]]
        retained["source_draft"] = self.draft
        retained["compiled"]["steps"] = [
            {"step_id": "capture", "bindings": {"source": {"source": "run_input", "name": "manifest"}}},
            {"step_id": "review", "bindings": {"source": {"source": "run_input", "name": "manifest"}}},
            {"step_id": "other-only", "bindings": {"source": {"source": "run_input", "name": "other"}}},
        ]
        self.pin["compilation_hash"] = content_digest(retained["compiled"])
        self.support = [{"node_id": "intake", "step_id": "capture"}, {"node_id": "quality", "step_id": "review"}]
        b = dict(self.binding)
        manifest = {"content_hash": "a" * 64, "media_type": MANIFEST_MEDIA_TYPE, "byte_length": 123}
        manifest_ref = self.owner.execute("case.plan.manifest.prepare", {
            "request_version": 4, "runtime_store": b, "pin": self.pin,
        })["artifact_ref"]

        def projections(tx):
            case, request = tx.get_case("case-1"), tx.get_request("request-1")
            case_ref = self.owner.repo.validate_projection(tx._connection, "Case", case.as_dict())
            request_ref = self.owner.repo.validate_projection(tx._connection, "Request", request.as_dict())
            return case, case_ref, request_ref

        case, case_ref, request_ref = self.owner.store.transact(projections)
        self.content = {
            "schema": "case-handling-plan.v1", "case_ref": case_ref, "request_ref": request_ref,
            "obligation": case.obligation, "instructions": "Inspect and prepare a quote",
            "inputs": {}, "constraints": [], "source_refs": [], "review_requirements": [],
            "handling_graph": {
                "nodes": [handling_node("intake"), handling_node("quality"), handling_node("contact", "milestone")],
                "edges": [{"id": "capture-first", "from": "quality", "to": "intake", "kind": "depends_on"}],
            },
            "runtime": {"runtime_store": b, "pin": self.pin, "inputs": {"manifest": manifest, "other": manifest},
                        "manifest_ref": manifest_ref},
        }
        store_id = b["store_id"]
        stable = f"urn:zenith:runtime:procedure:{store_id}:anima:reviewed"
        source = jsonld_ref({"@id": stable + ":v2"}, stable, stable + ":v2")
        version = f"urn:zenith:runtime:version:{store_id}:{self.pin['process_version']}"
        publication_id = version + ":procedure-binding"
        schema = {"id": "urn:example:frank-manifest", "sha256": "c" * 64}
        projection = {
            "@id": publication_id, "@context": {"pr": "urn:example:procedure:"}, "@type": ["zn:Artifact"],
            "dcterms:subject": {"@id": stable}, "dcterms:source": {"@id": source["revisionId"]},
            "pr:processVersion": {"@id": version},
            "pr:executionManifest": {"@id": f"urn:zenith:runtime:artifact:{store_id}:{manifest['content_hash']}"},
            "pr:manifestSchema": {"@id": schema["id"]}, "pr:manifestSchemaSha256": schema["sha256"],
            "pr:draftRevision": 1, "pr:draftSha256": content_digest(self.draft), "pr:compilationHash": self.pin["compilation_hash"],
            "pr:manifestSha256": manifest["content_hash"], "pr:manifestInput": "manifest",
            "pr:authenticatedSubmitter": "publisher", "pr:recordedAtMs": 1000,
        }
        publication_ref = jsonld_ref(projection, publication_id, publication_id + ":v1")
        self.origin = {
            "runtime_store": b, "namespace": "anima", "procedure_id": "reviewed", "source_ref": source,
            "publication_ref": publication_ref, "pin": self.pin, "manifest": manifest,
            "manifest_input": "manifest", "manifest_schema_ref": schema,
        }
        binding = {key: self.origin[key] for key in
                   ("namespace", "procedure_id", "source_ref", "pin", "manifest", "manifest_input", "manifest_schema_ref")}
        binding.update(schema="procedure.publication.v1", draft_revision=1, draft_sha256=content_digest(self.draft),
                       published_by="publisher", published_at_ms=1000)
        self.reader = PublicationReader({"binding": deepcopy(binding), "binding_ref": deepcopy(publication_ref),
                                         "jsonld": projection})
        self.owner.service.procedure_origin_reader = self.reader

    def command(self, *, origin=None, content=None, support=None, id="generated"):
        return self.owner.v2(GENERATED_PROPOSAL, {
            "request_version": 4, "content": content if content is not None else deepcopy(self.content),
            "procedure_origin": origin if origin is not None else deepcopy(self.origin),
            "runtime_support": support if support is not None else deepcopy(self.support),
        }, id=id)

    def send(self, command=None):
        command = command or self.command()
        return validate_result(command, self.owner.service.execute_v2(canonical(command).encode()))

    def read(self, value):
        return self.owner.store.transact(lambda tx: self.owner.repo.read_ref(tx._connection, value))

    def counts(self):
        tables = ("owner_case_artifacts", "owner_guarded_releases", "service_outbox")
        return self.owner.store.transact(lambda tx: tuple(
            tx._connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables
        ))

    def test_exact_read_creates_only_proposal_and_scoped_provenance(self):
        command = self.command()
        self.assertTrue(StrictValidator(command_v2_schema()).is_valid(command))
        before = self.counts()
        result = self.send(command)
        self.assertEqual(before, (1, 0, 0))
        self.assertEqual(self.counts(), (3, 0, 0))
        self.assertEqual(result["case"]["version"], 1)
        self.assertIsNone(result["case"]["current_plan_revision_id"])
        self.assertTrue(all(result[key] is None for key in ("release", "plan_ref", "decision_ref", "replacement_intent")))
        self.assertEqual(self.owner.runtime.owner_sent, [])
        self.assertEqual(len(self.reader.calls), 1)
        query, actor, case_ref = self.reader.calls[0]
        self.assertEqual((actor, case_ref), ("operator", self.content["case_ref"]))
        self.assertEqual(query, {
            "schema": "procedure.query.v1", "operation": PUBLICATION_GET, "request_id": query["request_id"],
            "namespace": "anima", "expected_store": self.binding,
            "payload": {key: self.origin[key] for key in ("procedure_id", "source_ref", "pin")},
        })
        proposal = self.owner.read("case.object.read", {"ref": result["artifact_ref"]})["document"]["record"]
        origin_ref, = proposal["source_refs"]
        origin_observation = self.owner.read("case.object.read", {"ref": origin_ref})
        self.assertEqual(origin_observation["object_ref"], origin_ref)
        proof = origin_observation["document"]
        self.assertTrue(is_owner_origin(proof))
        self.assertEqual(proof["record"]["source_refs"], [self.content["runtime"]["manifest_ref"]])
        self.assertEqual(proof["record"]["body"], {
            "schema": ORIGIN_SCHEMA, "classification": "generated",
            "proposal_artifact_id": result["artifact_ref"]["canonical_id"], "case_ref": self.content["case_ref"],
            "request_ref": self.content["request_ref"], "policy_ref": self.owner.policy, "subject_id": "operator",
            "command_digest": GuardedCommand.parse(canonical(command).encode()).digest,
            "handling_sha256": content_digest(self.content), "procedure": self.origin,
            "publication": self.reader.observation, "runtime_support": self.support,
            "runtime_support_sha256": content_digest(self.support),
        })
        scope = self.owner.store.transact(lambda tx: tx._connection.execute(
            "SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?",
            (origin_ref["object_id"], origin_ref["object_revision"])).fetchone())
        self.assertEqual(scope, ("case-1",))
        self.assertEqual({**proposal, "source_refs": []}, self.content)

    def test_discovery_excludes_generic_proposals_and_preserves_exact_owner_evidence(self):
        payload = {"limit": 10, "cursor": None}
        list_proposals = lambda: self.owner.read("case.plan.proposal.list", payload)
        self.assertEqual(list_proposals()["rows"], [])
        self.owner.execute("case.plan.proposal.publish", {"request_version": 4, "content": self.content}, id="generic")
        self.assertEqual(list_proposals()["rows"], [])
        result = self.send()
        proposal = result["artifact_ref"]
        origin, = self.read(proposal)["record"]["source_refs"]
        page = list_proposals()
        self.assertEqual(page["rows"], [{"proposal_ref": proposal, "origin_ref": origin,
                                        "initial_release_candidate": True, "procedure_id": "reviewed",
                                        "process_version": self.pin["process_version"]}])
        self.assertIsNone(page["next_cursor"])
        self.assertTrue(page["complete"])
        self.owner.error("not_found", lambda: self.owner.read("case.plan.proposal.list", payload, "case-absent"))

    def test_discovery_cursor_preserves_exact_order_and_rejects_changed_snapshot(self):
        first = self.send()["artifact_ref"]
        second = self.send(self.command(id="second"))["artifact_ref"]
        def page(cursor=None):
            return self.owner.read("case.plan.proposal.list", {"limit": 1, "cursor": cursor})
        first_page = page()
        cursor = first_page["next_cursor"]
        self.assertEqual(first_page["rows"][0]["proposal_ref"], second)
        self.assertFalse(first_page["complete"])
        second_page = page(cursor)
        self.assertEqual(second_page["visibility_revision"], first_page["visibility_revision"])
        self.assertEqual(second_page["rows"][0]["proposal_ref"], first)
        self.assertTrue(second_page["complete"])
        self.owner.error("invalid_cursor", lambda: page(cursor + "x"))
        self.send(self.command(id="third"))
        self.owner.error("cursor_stale", lambda: page(cursor))

    def test_discovery_keeps_previous_proposal_but_disables_initial_release_after_approval(self):
        proposal = self.send()["artifact_ref"]
        self.owner.execute("case.plan.approve-and-release", {**self.owner.common(),
            "proposal_ref": proposal, "release_id": "release-one", "plan_id": "plan-one",
            "runtime_store": self.binding, "expected_previous_plan": None})
        page = self.owner.read("case.plan.proposal.list", {"limit": 1, "cursor": None})
        self.assertEqual(page["rows"][0]["proposal_ref"], proposal)
        self.assertFalse(page["rows"][0]["initial_release_candidate"])

    def test_requires_trusted_reader_and_current_subject_before_query(self):
        self.owner.service.procedure_origin_reader = None
        self.owner.error("unsupported_capability", self.send)
        self.owner.service.procedure_origin_reader = self.reader
        self.owner.receiver.subject = "not-in-policy"
        self.owner.error("wrong_reviewer", self.send)
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", self.send)
        self.assertEqual(self.reader.calls, [])
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_owner_transport_denial_preserves_no_artifacts(self):
        def denied():
            raise PermissionError()
        self.reader.before_reply = denied
        self.owner.error("forbidden", self.send)
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_revocation_and_request_change_during_query(self):
        self.reader.before_reply = lambda: setattr(self.owner.receiver, "allowed", False)
        self.owner.error("forbidden", self.send)
        self.owner.receiver.allowed = True
        previous = self.command()

        def advance_request():
            def update(tx):
                request = tx.get_request("request-1")
                changed = replace(request, version=request.version + 1)
                self.owner.repo.publish_record(tx._connection, "Request", changed.as_dict(), observed_at="2030-01-01T00:00:00Z")
                tx.update_request(changed, request.version)
            self.owner.store.transact(update)

        self.reader.before_reply = advance_request
        self.owner.error("version_conflict", lambda: self.send(previous))
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_case_change_during_query(self):
        command = self.command()

        def advance_case():
            def update(tx):
                case = tx.get_case("case-1")
                changed = replace(case, version=case.version + 1)
                self.owner.repo.publish_record(tx._connection, "Case", changed.as_dict(), observed_at="2030-01-01T00:00:00Z")
                tx.update_case(changed, case.version)
            self.owner.store.transact(update)

        self.reader.before_reply = advance_case
        self.owner.error("version_conflict", lambda: self.send(command))
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_malformed_nested_service_reference_fails_before_owner_read(self):
        content = deepcopy(self.content)
        content["inputs"]["fake-ref"] = {"schema": "service.object-ref.v1"}
        self.owner.error("invalid_command", lambda: self.send(self.command(content=content)))
        self.assertEqual(self.reader.calls, [])
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_exact_retry_bypasses_unavailable_transport_but_enforces_current_authority(self):
        command = self.command()
        original = self.send(command)
        self.owner.service.procedure_origin_reader = None
        self.assertEqual(self.send(command), original)
        self.assertEqual(len(self.reader.calls), 1)
        changed = deepcopy(command)
        changed["payload"]["runtime_support"][0]["node_id"] = "quality"
        self.owner.error("idempotency_conflict", lambda: self.send(changed))
        self.owner.receiver.allowed = False
        self.owner.error("forbidden", lambda: self.send(command))
        self.assertEqual(self.counts(), (3, 0, 0))

    def test_caller_mismatches_cannot_be_admitted(self):
        for key, value in (("manifest_input", "other"), ("namespace", "different")):
            with self.subTest(key=key):
                origin = {**deepcopy(self.origin), key: value}
                support = [{"node_id": "intake", "step_id": "other-only"}] if key == "manifest_input" else self.support
                self.owner.error("runtime_contract", lambda: self.send(self.command(origin=origin, support=support)))
        for key in ("source_ref", "publication_ref"):
            with self.subTest(key=key):
                origin = deepcopy(self.origin)
                origin[key]["sha256"] = "d" * 64
                self.owner.error("runtime_contract", lambda: self.send(self.command(origin=origin)))
        for key, value in (("manifest_input", "missing"), ("runtime_store", {**self.binding, "activation_id": self.binding["store_id"]})):
            with self.subTest(key=key, value=value):
                origin = {**deepcopy(self.origin), key: value}
                self.owner.error("semantic_mismatch", lambda: self.send(self.command(origin=origin)))
        self.assertEqual(len(self.reader.calls), 4)
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_rejects_corrupt_projection_and_native_draft_disagreement(self):
        self.reader.observation["jsonld"]["pr:manifestInput"] = "other"
        self.owner.error("runtime_contract", self.send)
        self.reader.observation["jsonld"]["pr:manifestInput"] = "manifest"
        self.reader.observation["binding"]["draft_sha256"] = "d" * 64
        self.owner.error("runtime_contract", self.send)
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_caller_sources_cannot_impersonate_or_reuse_owner_origin(self):
        result = self.send()
        origin_ref = self.read(result["artifact_ref"])["record"]["source_refs"][0]
        payload = {"request_version": 4, "content": {**self.content, "source_refs": [origin_ref]}}
        self.owner.error("semantic_mismatch", lambda: self.owner.execute("case.plan.proposal.publish", payload))
        self.owner.error("semantic_mismatch", lambda: self.send(self.command(id="new", content=payload["content"])))
        self.owner.error("invalid_command", lambda: self.owner.execute("case.source.publish", {
            "request_version": 4, "kind": "manifest", "body": {"schema": ORIGIN_SCHEMA},
        }))
        ordinary = self.owner.execute("case.source.publish", {
            "request_version": 4, "kind": "sop", "body": {"schema": ORIGIN_SCHEMA, "classification": "generated"},
        })["artifact_ref"]
        self.assertFalse(is_owner_origin(self.read(ordinary)))
        content = {**self.content, "source_refs": [ordinary]}
        legacy = self.owner.execute("case.plan.proposal.publish", {"request_version": 4, "content": content})
        self.assertEqual(self.read(legacy["artifact_ref"])["record"], content)

    def test_support_requires_exact_compiled_coverage_and_authored_nodes(self):
        unknown_node = [{"node_id": "missing", "step_id": "capture"}, self.support[1]]
        unknown_step = [*self.support, {"node_id": "quality", "step_id": "missing"}]
        unbound_step = [*self.support, {"node_id": "quality", "step_id": "other-only"}]
        absent_step = self.support[:1]
        for support in (unknown_node, unknown_step, unbound_step, absent_step):
            with self.subTest(support=support):
                self.owner.error("semantic_mismatch", lambda: self.send(self.command(support=support)))
        self.owner.error("semantic_mismatch", lambda: self.send(
            self.command(content={**self.content, "handling_graph": None})))
        self.assertEqual(self.reader.calls, [])
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_support_requires_bounded_unique_closed_pairs(self):
        schema = StrictValidator(command_v2_schema())
        too_many = [{"node_id": "intake", "step_id": f"step-{index}"} for index in range(513)]
        extra_field = [{**self.support[0], "approval": True}, self.support[1]]
        duplicate = [*self.support, self.support[0]]
        for support in ([], too_many, extra_field, duplicate):
            with self.subTest(case=len(support)):
                command = self.command(support=support)
                self.assertFalse(schema.is_valid(command))
                self.owner.error("invalid_command", lambda: self.send(command))
        missing = self.command()
        del missing["payload"]["runtime_support"]
        self.assertFalse(schema.is_valid(missing))
        self.owner.error("invalid_command", lambda: self.send(missing))
        self.assertEqual(self.reader.calls, [])
        self.assertEqual(self.counts(), (1, 0, 0))

    def test_origin_shape_is_closed_in_parser_and_portable_schema(self):
        close = self.command()
        for field, value in (("classification", "generated"), ("manifest_input", "manifest\n")):
            with self.subTest(field=field):
                malformed = deepcopy(close)
                malformed["payload"]["procedure_origin"][field] = value
                self.assertFalse(StrictValidator(command_v2_schema()).is_valid(malformed))
                self.owner.error("invalid_command", lambda: self.send(malformed))
        base = deepcopy(close)
        base["operation"] = "case.plan.proposal.publish"
        self.assertFalse(StrictValidator(command_v2_schema()).is_valid(base))
        self.owner.error("invalid_command", lambda: self.send(base))
        self.assertEqual(self.reader.calls, [])
