"""Immutable JSON-LD publications and transaction-local validated owner projections.

This is an internal storage port, not an authorization boundary. Service admits the
command, source scope and policy before calling it. No method commits SQLite.
"""
from dataclasses import dataclass
from contextvars import ContextVar
from datetime import datetime, UTC
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid

from .contracts import canonical, identifier
from .integration_schema import revision_schema
from .store_identity import StoreMetadata
from .semantic_profile import (SemanticError, SemanticProfile, ObjectRef, PROFILE_ID, CONTEXT_ID,
    DOCUMENT_SCHEMA, REQUEST_SCHEMA, CASE_SCHEMA, PLAN_SCHEMA, HANDLING_SCHEMA, POLICY_SCHEMA,
    REVIEW_SCHEMA, DECISION_SCHEMA, SNAPSHOT_SCHEMA, SOURCE_SCHEMA, DIRECTORY_SCHEMA, SUPERSESSION_SCHEMA,
    ARTIFACT_SCHEMAS, MAX_DOCUMENT_BYTES, ZN, parse_ref, bounded_copy, decode_document, digest, fail, instant)
from .handling_content import validate_handling_content, validate_directory, validate_requirements, retained_source_refs

_READ_SESSION = ContextVar("service_semantic_read_session", default=None)

DDL = (
    "CREATE TABLE IF NOT EXISTS semantic_definition_sets(definition_set_digest TEXT PRIMARY KEY,manifest_json TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS semantic_definitions(definition_id TEXT NOT NULL,sha256 TEXT NOT NULL,byte_length INTEGER NOT NULL,media_type TEXT NOT NULL,file_name TEXT NOT NULL,PRIMARY KEY(definition_id,sha256))",
    "CREATE TABLE IF NOT EXISTS semantic_iris(object_type TEXT NOT NULL,canonical_id TEXT NOT NULL,object_id TEXT NOT NULL UNIQUE,PRIMARY KEY(object_type,canonical_id))",
    "CREATE TABLE IF NOT EXISTS semantic_objects(object_id TEXT NOT NULL,object_revision INTEGER NOT NULL CHECK(object_revision>0),object_type TEXT NOT NULL,canonical_id TEXT NOT NULL,canonical_version INTEGER NOT NULL CHECK(canonical_version>0),ref_json TEXT NOT NULL,PRIMARY KEY(object_id,object_revision),UNIQUE(object_type,canonical_id,canonical_version))",
    "CREATE TABLE IF NOT EXISTS semantic_current(object_type TEXT NOT NULL,canonical_id TEXT NOT NULL,object_id TEXT NOT NULL,object_revision INTEGER NOT NULL,PRIMARY KEY(object_type,canonical_id),FOREIGN KEY(object_id,object_revision) REFERENCES semantic_objects(object_id,object_revision))",
)


def connection_of(value):
    return value if isinstance(value, sqlite3.Connection) else value._connection


def install_semantic_schema(connection):
    connection = connection_of(connection)
    if not connection.in_transaction: fail("semantic_transaction_required")
    for statement in DDL: connection.execute(statement)


def _data(record):
    return bounded_copy(record.as_dict() if hasattr(record, "as_dict") else record)


def _class(kind):
    if kind in {"Request", "ServiceRequest", ZN + "Request"}: return ZN + "Request"
    if kind in {"Case", ZN + "Case"}: return ZN + "Case"
    if kind in {"CasePlan", ZN + "CasePlan"}: return ZN + "CasePlan"
    if kind in {"Artifact", ZN + "Artifact"}: return ZN + "Artifact"
    fail("invalid_semantic_type")


@dataclass(frozen=True)
class PreparedSemanticPlan:
    _value: str
    @property
    def value(self): return json.loads(self._value)
    def as_dict(self): return self.value
    def __getattr__(self, key):
        value = self.value
        if key in value: return value[key]
        raise AttributeError(key)


@dataclass(frozen=True)
class PreparedSemanticClosure:
    _value: str
    @property
    def value(self): return json.loads(self._value)
    def as_dict(self): return self.value
    def __getattr__(self, key):
        value = self.value
        if key in value: return value[key]
        raise AttributeError(key)


class SemanticRepository:
    def __init__(self, root, metadata, *, entity_iris=None):
        self.root = Path(root)
        if not self.root.is_absolute() or self.root.resolve() != self.root: fail("unsafe_semantic_storage")
        self.metadata = metadata if isinstance(metadata, StoreMetadata) else StoreMetadata.parse(metadata)
        self.profile = SemanticProfile()
        self.entity_iris = dict(entity_iris or {})
        self._root_identity = None
        self._readers = {}
        if self.root.exists(): self._root_identity = self._directory_identity()

    def _repository_for(self, value):
        identity = value.profile_id if isinstance(value, ObjectRef) else value.get('profile_id') if isinstance(value, dict) else None
        if identity == self.profile.profile_id: return self
        if identity in self._readers: return self._readers[identity]
        from .execution_map_profile import EXECUTION_PROFILE_ID, ExecutionMapRepository
        if identity == PROFILE_ID: reader = SemanticRepository(self.root, self.metadata, entity_iris=self.entity_iris)
        elif identity == EXECUTION_PROFILE_ID: reader = ExecutionMapRepository(self.root, self.metadata, entity_iris=self.entity_iris)
        else: fail('unsupported_semantic_profile')
        # All supported closures share the original root admission, never a new
        # path/inode observation taken during an asynchronous read.
        reader._root_identity=self._root_identity
        self._readers[self.profile.profile_id]=self;self._readers[identity]=reader;reader._readers=self._readers
        return reader

    def verify_ref(self, value):
        return self._repository_for(value).profile.verify_pins(value)

    def initialize_root(self):
        """Explicit migration/startup action. Reads never create an object directory."""
        if self.root.parent.resolve() != self.root.parent: fail("unsafe_semantic_storage")
        try: self.root.mkdir(mode=0o700)
        except FileExistsError: pass
        self._root_identity = self._directory_identity()

    def _directory_identity(self):
        try:
            info = os.lstat(self.root)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or self.root.resolve() != self.root:
                fail("unsafe_semantic_storage")
            return info.st_dev, info.st_ino
        except OSError: fail("unsafe_semantic_storage")

    def _open_root(self):
        if self._root_identity is None or self._directory_identity() != self._root_identity: fail("unsafe_semantic_storage")
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != self._root_identity:
                os.close(fd); fail("unsafe_semantic_storage")
            return fd
        except OSError: fail("unsafe_semantic_storage")

    def _read_bytes(self, sha, suffix=".jsonld"):
        directory = self._open_root()
        try:
            fd = os.open(sha + suffix, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_mode & 0o077 or before.st_nlink != 1 or before.st_size > MAX_DOCUMENT_BYTES:
                    fail("unsafe_semantic_storage")
                with os.fdopen(os.dup(fd), "rb") as stream: value = stream.read(MAX_DOCUMENT_BYTES + 1)
                after = os.fstat(fd)
                current = os.stat(sha + suffix, dir_fd=directory, follow_symlinks=False)
                facts = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
                if facts(before) != facts(after) or facts(before) != facts(current) or digest(value) != sha: fail("semantic_file_mismatch")
                return value
            finally: os.close(fd)
        except OSError: fail("semantic_file_unavailable")
        finally: os.close(directory)

    def _publish_bytes(self, value, suffix=".jsonld"):
        sha = digest(value)
        directory = self._open_root()
        temporary = "." + uuid.uuid4().hex + ".pending"
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(value); stream.flush(); os.fsync(stream.fileno())
            try: os.link(temporary, sha + suffix, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            except FileExistsError: pass
            os.unlink(temporary, dir_fd=directory)
            os.fsync(directory)
        except OSError: fail("semantic_file_unavailable")
        finally:
            try: os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError: pass
            os.close(directory)
        if self._read_bytes(sha, suffix) != value: fail("semantic_file_mismatch")
        return sha

    def _scope_connection(self, connection):
        connection = connection_of(connection)
        try:
            row = connection.execute("SELECT metadata_json FROM owner_store_metadata WHERE singleton=1").fetchone()
            found = StoreMetadata.parse(json.loads(row[0])) if row else None
        except (sqlite3.Error, ValueError, TypeError): fail("semantic_store_mismatch")
        if found != self.metadata: fail("semantic_store_mismatch")
        return connection

    def _writer(self, connection):
        connection = self._scope_connection(connection)
        if not connection.in_transaction: fail("semantic_transaction_required")
        return connection

    def _current(self, connection, object_type, local_id):
        row = connection.execute("SELECT o.ref_json FROM semantic_current c JOIN semantic_objects o ON o.object_id=c.object_id AND o.object_revision=c.object_revision WHERE c.object_type=? AND c.canonical_id=?", (object_type, local_id)).fetchone()
        return self.verify_ref(json.loads(row[0])) if row else None

    def _by_iri(self, connection, iri, expected_type=None):
        row = connection.execute("SELECT ref_json FROM semantic_objects WHERE object_id=? ORDER BY object_revision DESC LIMIT 1", (iri,)).fetchone()
        if row is None: fail("missing_authoritative_revision")
        ref = self.verify_ref(json.loads(row[0]))
        if expected_type is not None and not self.profile.is_a(ref.object_type, expected_type): fail("invalid_semantic_type")
        return ref

    def _iri(self, connection, object_type, local_id, *, basis="native-command"):
        if not identifier(local_id): fail("invalid_semantic_reference")
        row = connection.execute("SELECT object_id FROM semantic_iris WHERE object_type=? AND canonical_id=?", (object_type, local_id)).fetchone()
        owner_kind = "ServiceRequest" if object_type == ZN + "Request" else "Case" if object_type == ZN + "Case" else None
        historical = connection.execute("SELECT iri FROM owner_iri_assignments WHERE kind=? AND id=?", (owner_kind, local_id)).fetchone() if owner_kind else None
        if row:
            if historical and historical[0] != row[0]: fail("semantic_identity_conflict")
            return row[0]
        if basis == "legacy-adoption" and owner_kind and not historical: fail("semantic_adoption_mapping_required")
        suffix = {ZN + "Request": "requests", ZN + "Case": "cases", ZN + "CasePlan": "case-plans", ZN + "Artifact": "artifacts"}[object_type]
        iri = historical[0] if historical else self.metadata.iri_namespace + suffix + "/" + local_id
        try: connection.execute("INSERT INTO semantic_iris VALUES(?,?,?)", (object_type, local_id, iri))
        except sqlite3.IntegrityError: fail("semantic_identity_conflict")
        return iri

    def _native_schema(self, kind):
        return {ZN + "Request": REQUEST_SCHEMA, ZN + "Case": CASE_SCHEMA}.get(kind)

    def _make_document(self, connection, object_type, iri, record, schema_id, binding):
        self.profile.validate(record, schema_id)
        doc = {"@context": bounded_copy(self.profile.context), "id": iri, "type": object_type, "profile": self.profile.profile_id,
               "binding": binding, "recordSchema": schema_id, "record": record, "projection": {}}
        if object_type in {ZN + "Request", ZN + "Case"} and (record["id"] != binding["canonical_id"] or record["version"] != binding["canonical_version"] or type(record["version"]) is not int): fail("semantic_projection_mismatch")
        if object_type == ZN + "Request":
            if schema_id != REQUEST_SCHEMA: fail("invalid_semantic_type")
            if (record["state"] in {"qualified", "accepted"} and not record["qualification"] or record["state"] == "accepted" and not record["acceptance"] or record["state"] == "rejected" and not record["rejection_reason"] or record["case_id"] is not None and record["state"] != "accepted"): fail("semantic_projection_mismatch")
            projection = {"id": iri, "type": object_type, "label": record["summary"], "requestedOutcome": record["summary"]}
            self.profile.validate(projection, "https://zenith-research.ca/ontology/normalized/v0.1.0/schemas/request.schema.json#/$defs/RequestCore")
            doc.update(projection=projection, label=record["summary"], description=record["details"] or record["summary"])
        elif object_type == ZN + "Case":
            if schema_id != CASE_SCHEMA: fail("invalid_semantic_type")
            if record["state"] == "planned" and not record["plan_scope"] or record["state"] == "closed" and not record["closure_resolution"]: fail("semantic_projection_mismatch")
            first = connection.execute("SELECT ref_json FROM semantic_objects WHERE object_type=? AND canonical_id=? ORDER BY object_revision LIMIT 1", (ZN + "Request", record["service_request_id"])).fetchone()
            request_ref = self.verify_ref(json.loads(first[0])) if first else None
            if request_ref is None: fail("missing_authoritative_revision")
            self.read_ref(connection, request_ref, expected_type=ZN + "Request")
            request_iri = request_ref.object_id
            projection = {"id": iri, "type": object_type, "requests": [request_iri]}
            self.profile.validate(projection, "urn:service-management:ontology-projections:v1#/$defs/Case")
            doc.update(projection=projection, requests=[request_iri], description=record["obligation"])
            if record["current_plan_revision_id"] is not None:
                context = binding.get("validation_context")
                if not isinstance(context, dict) or set(context) != {"selected_plan_ref", "legacy_plan"}: fail("semantic_projection_mismatch")
                if context["selected_plan_ref"] is not None:
                    selected = self.profile.parse_ref(context["selected_plan_ref"])
                    if context["legacy_plan"] is not None or selected.canonical_id != record["current_plan_revision_id"]: fail("semantic_projection_mismatch")
                    plan = self.read_ref(connection, selected, expected_type=ZN + "CasePlan")
                    if plan["record"]["case"] != iri: fail("invalid_semantic_type")
                    doc["currentApprovedPlan"] = selected.object_id
                else:
                    native = context["legacy_plan"]
                    self._validate_legacy_native(record, native)
                    doc["legacyPlan"] = {"state": "native-only", "record": native}
        elif object_type == ZN + "CasePlan":
            if schema_id != PLAN_SCHEMA or record["id"] != iri or record["type"] != "zn:CasePlan" or record["revision"]["revisionNumber"] != binding["canonical_version"]: fail("invalid_semantic_type")
            source_case = self.verify_ref(record["content"]["value"]["case_ref"])
            if source_case.object_id != record["case"] or source_case.object_type != ZN + "Case": fail("invalid_semantic_type")
            if record["content"]["schema"] != HANDLING_SCHEMA: fail("unsupported_semantic_schema")
            validate_handling_content(record["content"]["value"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
            doc.update(projection=record, case=record["case"], content=record["content"], revisionMetadata=record["revision"], sourceEvidence=record.get("sourceEvidence", []), createdBy=record["revision"]["createdBy"])
            roles = {}
            role_snapshots = {}
            for target in record.get("sourceEvidence", []):
                ref = self._by_iri(connection, target, ZN + "Artifact")
                evidence = self.read_ref(connection, ref, expected_type=ZN + "Artifact")
                if evidence["recordSchema"] == SNAPSHOT_SCHEMA:
                    snapshot = evidence["record"]
                    field = {"case-snapshot": "caseSnapshot", "request-snapshot": "requestSnapshot", "policy-snapshot": "policySnapshot", "manifest-snapshot": "manifestSnapshot", "plan-snapshot": "planSnapshot", "carry-forward-output": "carryForwardOutputs"}[snapshot["role"]]
                    if field == "carryForwardOutputs":
                        roles.setdefault(field, []).append(target)
                        role_snapshots.setdefault(field, []).append(snapshot)
                    else:
                        if field in roles: fail("invalid_semantic_snapshot")
                        roles[field] = target
                        role_snapshots[field] = snapshot
                    if field == "caseSnapshot" and snapshot["subject"] != record["case"]: fail("invalid_semantic_type")
            if "caseSnapshot" not in roles or "requestSnapshot" not in roles: fail("invalid_semantic_snapshot")
            doc.update(roles)
            lineage = binding.get("validation_context", {})
            if set(lineage) != {"previous_plan_ref", "derivation", "native_projection_ref", "decision_ref", "supplemental_source_refs"}: fail("invalid_plan_lineage")
            approved_doc = self.read_ref(connection, lineage["decision_ref"], expected_type=ZN + "Artifact")
            if approved_doc["recordSchema"] != DECISION_SCHEMA: fail("invalid_semantic_type")
            approved = approved_doc["record"]
            proposal = self.read_ref(connection, approved["proposal_ref"], expected_type=ZN + "Artifact")
            if (approved_doc["id"] not in record.get("sourceEvidence", []) or proposal["id"] not in record.get("sourceEvidence", [])
                    or proposal["recordSchema"] != HANDLING_SCHEMA or proposal["record"] != record["content"]["value"]
                    or approved["kind"] not in {"initial_release", "replacement"}
                    or approved["decision_entity_iri"] != record["revision"]["createdBy"]
                    or not instant(approved["decided_at"]) <= instant(record["revision"]["createdAt"]) < instant(approved["valid_until"])):
                fail("semantic_projection_mismatch")
            expected_snapshots = {"caseSnapshot": record["content"]["value"]["case_ref"], "requestSnapshot": record["content"]["value"]["request_ref"], "policySnapshot": approved["policy_ref"]}
            runtime = record["content"]["value"]["runtime"]
            if runtime is not None: expected_snapshots["manifestSnapshot"] = runtime["manifest_ref"]
            if lineage["previous_plan_ref"] is not None and "planSnapshot" in role_snapshots: expected_snapshots["planSnapshot"] = lineage["previous_plan_ref"]
            for role, expected_ref in expected_snapshots.items():
                if role not in role_snapshots or role_snapshots[role]["target_ref"] != expected_ref: fail("invalid_semantic_snapshot")
            if set(role_snapshots) - set(expected_snapshots) - {"carryForwardOutputs"}: fail("invalid_semantic_snapshot")
            actual_outputs = [s["target_ref"] for s in role_snapshots.get("carryForwardOutputs", [])]
            if actual_outputs != lineage["supplemental_source_refs"]: fail("invalid_carry_forward_evidence")
            predecessor = None if lineage["previous_plan_ref"] is None else self.profile.parse_ref(lineage["previous_plan_ref"]).object_id
            if predecessor is not None:
                prior = lineage["previous_plan_ref"]
                prior_doc = self.read_ref(connection, prior, expected_type=ZN + "CasePlan")
                if prior_doc["record"]["case"] != record["case"] or prior_doc["record"]["revision"]["revisionNumber"] + 1 != record["revision"]["revisionNumber"]: fail("invalid_plan_lineage")
                doc["chronologicalPredecessor"] = predecessor
                if lineage["derivation"] == "revision":
                    if record["revision"].get("previousRevision") != predecessor: fail("invalid_plan_lineage")
                    doc["wasRevisionOf"] = predecessor
                elif lineage["derivation"] == "derivation": doc["wasDerivedFrom"] = predecessor
                elif lineage["derivation"] is not None: fail("invalid_plan_lineage")
                elif "previousRevision" in record["revision"]: fail("invalid_plan_lineage")
            elif lineage["derivation"] is not None or "previousRevision" in record["revision"]: fail("invalid_plan_lineage")
            if lineage["native_projection_ref"] is not None:
                native = self.read_ref(connection, lineage["native_projection_ref"], expected_type=ZN + "Artifact")
                if native["recordSchema"] != SOURCE_SCHEMA or native["record"]["kind"] != "plan-approval": fail("semantic_projection_mismatch")
                self._validate_native_plan(record, native["record"]["body"], approved, [self.read_ref(connection, ref, expected_type=ZN + "Artifact") for ref in lineage["supplemental_source_refs"]])
                doc["nativeApproval"] = native["id"]
            elif lineage["supplemental_source_refs"]: fail("invalid_carry_forward_evidence")
        else:
            if schema_id not in ARTIFACT_SCHEMAS: fail("invalid_semantic_type")
            doc["projection"] = {"id": iri, "type": ZN + "Artifact"}
            if schema_id == SNAPSHOT_SCHEMA:
                target = self.read_ref(connection, record["target_ref"], expected_type=record["subject_type"])
                if record["subject"] != target["id"]: fail("invalid_semantic_snapshot")
                doc.update(subject=record["subject"], snapshot=record, references=[record["subject"]])
            elif schema_id == HANDLING_SCHEMA:
                validate_handling_content(record, lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
                doc.update(subject=record["case_ref"]["object_id"], content={"schema": HANDLING_SCHEMA, "value": record}, references=[r["object_id"] for r in [record["case_ref"], record["request_ref"], *record["source_refs"]]])
            elif schema_id == DIRECTORY_SCHEMA:
                validate_directory(record, lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
                doc["references"] = [r["object_id"] for r in record["source_refs"]]
            elif schema_id == SOURCE_SCHEMA:
                for ref in record["source_refs"]: self.read_ref(connection, ref, expected_type=ZN + "Artifact")
                doc["references"] = [r["object_id"] for r in record["source_refs"]]
            elif schema_id == SUPERSESSION_SCHEMA:
                older, replacement, selected_case, decision = self._supersession(connection, record, current=False)
                normalized = {"olderVersion": older["id"], "replacementVersion": replacement["id"], "approvalEvidence": [decision["id"]]}
                self.profile.validate(normalized, PLAN_SCHEMA + "#/$defs/Supersession")
                doc.update(subject=selected_case["id"], assertion={"id": older["id"], "supersededBy": replacement["id"]}, content={"schema": PLAN_SCHEMA + "#/$defs/Supersession", "value": normalized}, references=[older["id"], replacement["id"], decision["id"]])
            elif schema_id == POLICY_SCHEMA:
                validate_requirements(record["release_review_requirements"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
                validate_requirements(record["closure_review_requirements"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
            elif schema_id in {REVIEW_SCHEMA, DECISION_SCHEMA}:
                if schema_id == REVIEW_SCHEMA:
                    context = binding.get("validation_context")
                    self._review(connection, record, context, now=record["reviewed_at"])
                else:
                    context = binding.get("validation_context")
                    if not isinstance(context, dict) or set(context) != {"owner_observation"}: fail("invalid_review_scope")
                    self._decision(connection, record, current=False, owner_observation=context["owner_observation"])
                refs = [record["case_ref"], record["request_ref"]]
                if record["proposal_ref"] is not None: refs.append(record["proposal_ref"])
                refs.extend(record.get("review_refs", record.get("evidence_refs", [])))
                if schema_id == DECISION_SCHEMA: refs.append(record["policy_ref"])
                for ref in refs: self.read_ref(connection, ref)
                doc.update(subject=record["case_ref"]["object_id"], references=list(dict.fromkeys(r["object_id"] for r in refs)))
        self.profile.validate(doc, DOCUMENT_SCHEMA)
        return doc

    def _publish(self, connection, object_type, local_id, canonical_version, schema_id, record, observed_at, *, basis="native-command", immutable=False, validation_context=None):
        connection = self._writer(connection)
        record = bounded_copy(record)
        if type(canonical_version) is not int or canonical_version < 1: fail("invalid_semantic_reference")
        self.profile.validate(record, schema_id)
        self._ensure_definition_set(connection)
        prior = self._current(connection, object_type, local_id)
        if prior is not None:
            existing = self.read_ref(connection, prior, expected_type=object_type)
            if prior.canonical_version == canonical_version:
                if (existing["record"] != record or prior.schema_id != schema_id
                        or validation_context is not None and existing["binding"].get("validation_context") != validation_context): fail("semantic_identity_conflict")
                return prior.as_dict()
            if immutable or canonical_version != prior.canonical_version + 1: fail("semantic_identity_conflict")
            if object_type == ZN + "Case" and record["service_request_id"] != existing["record"]["service_request_id"]: fail("semantic_identity_conflict")
        if prior is None and object_type in {ZN + "Request", ZN + "Case"} and canonical_version != 1 and basis != "legacy-adoption": fail("semantic_adoption_required")
        iri = self._iri(connection, object_type, local_id, basis=basis)
        binding = {"store_id": self.metadata.store_id, "dataset_epoch": self.metadata.dataset_epoch, "canonical_id": local_id,
                   "canonical_version": canonical_version, "basis": basis, "observed_at": observed_at}
        if object_type == ZN + "Case" and record["current_plan_revision_id"] is not None:
            selected = self._current(connection, ZN + "CasePlan", record["current_plan_revision_id"])
            validation_context = {"selected_plan_ref": selected.as_dict() if selected else None, "legacy_plan": None if selected else self._legacy_native(connection, record)}
        if validation_context is not None: binding["validation_context"] = bounded_copy(validation_context)
        doc = self._make_document(connection, object_type, iri, record, schema_id, binding)
        data = canonical(doc).encode("utf-8")
        if len(data) > MAX_DOCUMENT_BYTES: fail("semantic_content_limit")
        sha = self._publish_bytes(data)
        ref = ObjectRef("service.object-ref.v1", self.metadata.store_id, self.metadata.dataset_epoch, iri,
                        prior.object_revision + 1 if prior else 1, sha, len(data), object_type, local_id, canonical_version,
                        schema_id, self.profile.schema_hashes[schema_id], self.profile.context_id, self.profile.context_hash,
                        self.profile.definition_digest, self.profile.profile_id, self.profile.profile_hash)
        # Both file durability and content validation precede any application ref row.
        if self._read_bytes(ref.sha256) != data: fail("semantic_file_mismatch")
        connection.execute("INSERT INTO semantic_objects VALUES(?,?,?,?,?,?)", (iri, ref.object_revision, object_type, local_id, canonical_version, canonical(ref.as_dict())))
        connection.execute("INSERT INTO semantic_current VALUES(?,?,?,?) ON CONFLICT(object_type,canonical_id) DO UPDATE SET object_id=excluded.object_id,object_revision=excluded.object_revision", (object_type, local_id, iri, ref.object_revision))
        return ref.as_dict()

    def publish_record(self, connection, kind, native_record, *, observed_at, basis="native-command"):
        record, object_type = _data(native_record), _class(kind)
        schema_id = self._native_schema(object_type)
        if schema_id is None: fail("invalid_semantic_type")
        result = self._publish(connection, object_type, record["id"], record["version"], schema_id, record, observed_at, basis=basis)
        connection = connection_of(connection)
        connection.execute("CREATE TEMP TABLE IF NOT EXISTS semantic_pending_validation(object_type TEXT NOT NULL,canonical_id TEXT NOT NULL,PRIMARY KEY(object_type,canonical_id))")
        connection.execute("INSERT OR IGNORE INTO semantic_pending_validation VALUES(?,?)", (object_type, record["id"]))
        return result

    def publish_artifact(self, connection, content, *, artifact_id, content_schema, observed_at):
        if content_schema not in ARTIFACT_SCHEMAS: fail("unsupported_semantic_schema")
        return self._publish(connection, ZN + "Artifact", artifact_id, 1, content_schema, content, observed_at, immutable=True)

    def read_ref(self, connection, value, *, expected_type=None):
        reader = self._repository_for(value)
        if reader is not self: return reader.read_ref(connection, value, expected_type=expected_type)
        connection = connection_of(connection)
        session = _READ_SESSION.get()
        token = _READ_SESSION.set({"values": {}, "pending": set(), "definitions": set()}) if session is None else None
        session = _READ_SESSION.get()
        try:
            ref = self.verify_ref(value)
            if expected_type is not None and not self.profile.is_a(ref.object_type, _class(expected_type)): fail("invalid_semantic_type")
            key = (id(connection), ref)
            if key in session["pending"]: fail("semantic_reference_cycle")
            if key not in session["values"]:
                session["pending"].add(key)
                try: session["values"][key] = self._read_ref_uncached(connection, ref, expected_type=expected_type)
                finally: session["pending"].remove(key)
            return bounded_copy(session["values"][key])
        finally:
            if token is not None: _READ_SESSION.reset(token)

    def _read_ref_uncached(self, connection, value, *, expected_type=None):
        connection = self._scope_connection(connection)
        ref = self.verify_ref(value)
        self._validate_definition_set(connection)
        if ref.store_id != self.metadata.store_id or ref.dataset_epoch not in {o["dataset_epoch"] for o in self._owner_observations(connection)}: fail("semantic_store_mismatch")
        if expected_type is not None and not self.profile.is_a(ref.object_type, _class(expected_type)): fail("invalid_semantic_type")
        row = connection.execute("SELECT object_type,canonical_id,canonical_version,ref_json FROM semantic_objects WHERE object_id=? AND object_revision=?", (ref.object_id, ref.object_revision)).fetchone()
        if row is None: fail("missing_authoritative_revision")
        if row[:3] != (ref.object_type, ref.canonical_id, ref.canonical_version) or self.profile.parse_ref(json.loads(row[3])) != ref: fail("semantic_projection_mismatch")
        assignment = connection.execute("SELECT object_id FROM semantic_iris WHERE object_type=? AND canonical_id=?", (ref.object_type, ref.canonical_id)).fetchone()
        if assignment is None or assignment[0] != ref.object_id: fail("semantic_identity_conflict")
        owner_kind = "ServiceRequest" if ref.object_type == ZN + "Request" else "Case" if ref.object_type == ZN + "Case" else None
        historical = connection.execute("SELECT iri FROM owner_iri_assignments WHERE kind=? AND id=?", (owner_kind, ref.canonical_id)).fetchone() if owner_kind else None
        if historical is not None and historical[0] != ref.object_id: fail("semantic_identity_conflict")
        data = self._read_bytes(ref.sha256)
        if len(data) != ref.byte_length: fail("semantic_file_mismatch")
        doc = decode_document(data)
        self.profile.validate(doc, DOCUMENT_SCHEMA)
        expected_binding = {"store_id": ref.store_id, "dataset_epoch": ref.dataset_epoch, "canonical_id": ref.canonical_id, "canonical_version": ref.canonical_version}
        if (doc["id"] != ref.object_id or doc["type"] != ref.object_type or doc["recordSchema"] != ref.schema_id
                or any(doc["binding"].get(k) != v for k, v in expected_binding.items())): fail("semantic_projection_mismatch")
        # Recompute semantic projections/links from authoritative complete content,
        # independently of its claimed IDs, byte hash and mirrored DB metadata.
        expected = self._make_document(connection, ref.object_type, ref.object_id, doc["record"], ref.schema_id, doc["binding"])
        if expected != doc: fail("semantic_projection_mismatch")
        return bounded_copy(doc)

    def validate_projection(self, connection, kind, native_record):
        connection = connection_of(connection)
        record, object_type = _data(native_record), _class(kind)
        ref = self._current(connection, object_type, record["id"])
        if ref is None: fail("missing_authoritative_revision")
        doc = self.read_ref(connection, ref, expected_type=object_type)
        if ref.canonical_version != record["version"] or doc["record"] != record: fail("semantic_projection_mismatch")
        self._validate_record_links(connection, object_type, record)
        if "legacyPlan" in doc and self._legacy_native(connection, record) != doc["legacyPlan"]["record"]: fail("semantic_projection_mismatch")
        return ref.as_dict()

    def read_policy(self, connection, policy_ref):
        doc = self.read_ref(connection, policy_ref, expected_type=ZN + "Artifact")
        if doc["recordSchema"] != POLICY_SCHEMA: fail("invalid_guarded_policy")
        value = doc["record"]
        validate_requirements(value["release_review_requirements"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
        validate_requirements(value["closure_review_requirements"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
        return bounded_copy(value)

    def _binding(self, connection, *, purpose, case_ref, request_ref, proposal_ref, resolution, policy_ref, current, owner_observation=None):
        if purpose not in {"plan", "closure"}: fail("invalid_review_scope")
        case = self.read_ref(connection, case_ref, expected_type=ZN + "Case")
        request = self.read_ref(connection, request_ref, expected_type=ZN + "Request")
        if case["record"]["service_request_id"] != request["record"]["id"]: fail("invalid_review_scope")
        if current:
            if self.validate_projection(connection, "Case", case["record"]) != case_ref or self.validate_projection(connection, "Request", request["record"]) != request_ref:
                fail("semantic_snapshot_stale")
        policy = self.read_policy(connection, policy_ref)
        requirements = list(policy["release_review_requirements"] if purpose == "plan" else policy["closure_review_requirements"])
        if purpose == "plan":
            if proposal_ref is None or resolution is not None: fail("invalid_review_scope")
            proposal = self.read_ref(connection, proposal_ref, expected_type=ZN + "Artifact")
            if proposal["recordSchema"] != HANDLING_SCHEMA: fail("invalid_semantic_type")
            content = validate_handling_content(proposal["record"], lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
            if content["case_ref"] != case_ref or content["request_ref"] != request_ref: fail("semantic_snapshot_stale")
            for requirement in content["review_requirements"]:
                prior = next((r for r in requirements if r["requirement_id"] == requirement["requirement_id"]), None)
                if prior is not None and prior != requirement: fail("invalid_review_requirement")
                if prior is None: requirements.append(requirement)
        elif proposal_ref is not None or not isinstance(resolution, str) or not resolution.strip(): fail("invalid_review_scope")
        validate_requirements(requirements, lambda r, **kw: self.read_ref(connection, r, **kw), self.profile)
        active = {"store_id": self.metadata.store_id, "dataset_epoch": self.metadata.dataset_epoch, "activation_id": self.metadata.activation_id}
        observation = active if current or owner_observation is None else bounded_copy(owner_observation)
        if observation not in self._owner_observations(connection) or current and owner_observation is not None and owner_observation != active:
            fail("semantic_store_mismatch")
        scope = {"owner_observation": observation, "purpose": purpose, "case_ref": case_ref, "request_ref": request_ref, "proposal_ref": proposal_ref,
                 "resolution": resolution, "policy_ref": policy_ref}
        return {**scope, "scope_hash": digest(canonical(scope).encode()), "requirements": requirements}

    def review_binding(self, connection, *, purpose, case_record, request_record, proposal_ref, resolution, policy_ref, now):
        instant(now)
        case_ref = self.validate_projection(connection, "Case", case_record)
        request_ref = self.validate_projection(connection, "Request", request_record)
        policy_ref = self.profile.parse_ref(policy_ref).as_dict()
        proposal_ref = None if proposal_ref is None else self.profile.parse_ref(proposal_ref).as_dict()
        value = self._binding(connection, purpose=purpose, case_ref=case_ref, request_ref=request_ref,
                              proposal_ref=proposal_ref, resolution=resolution, policy_ref=policy_ref, current=True)
        return PreparedSemanticClosure(canonical(value))

    def _review(self, connection, content, binding, *, now, current=False):
        self.profile.validate(content, REVIEW_SCHEMA)
        if not isinstance(binding, dict) or set(binding) != {"owner_observation", "purpose", "case_ref", "request_ref", "proposal_ref", "resolution", "policy_ref", "scope_hash", "requirements"}: fail("invalid_review_scope")
        expected = self._binding(connection, **{k: binding[k] for k in ("owner_observation", "purpose", "case_ref", "request_ref", "proposal_ref", "resolution", "policy_ref")}, current=current)
        if expected != binding or any(content[k] != binding[k] for k in ("case_ref", "request_ref", "proposal_ref", "scope_hash")): fail("invalid_review_scope")
        requirement = next((r for r in binding["requirements"] if r["requirement_id"] == content["requirement_id"]), None)
        if requirement is None: fail("invalid_review_requirement")
        policy = self.read_policy(connection, binding["policy_ref"])
        identity = policy["decision_subjects"].get(content["native_subject"])
        selected = {"iri": content["reviewer_entity_iri"], "type": content["reviewer_entity_type"]}
        if identity != selected or selected not in requirement["reviewer_entities"]: fail("invalid_review_identity")
        reviewed, until = instant(content["reviewed_at"]), instant(content["valid_until"])
        if not reviewed < until or until - reviewed > min(requirement["max_age_seconds"], policy["max_decision_seconds"]): fail("invalid_review_time")
        if not reviewed <= instant(now) < until or instant(now) - reviewed > requirement["max_age_seconds"]: fail("review_expired")
        seen = set()
        for ref in content["evidence_refs"]:
            evidence = self.profile.parse_ref(ref)
            doc = self.read_ref(connection, evidence, expected_type=ZN + "Artifact")
            if evidence.schema_id != requirement["evidence_schema"]["id"] or evidence.schema_sha256 != requirement["evidence_schema"]["sha256"]: fail("invalid_review_evidence")
            key = (evidence.object_id, evidence.object_revision)
            if key in seen: fail("invalid_review_evidence")
            seen.add(key)
        return bounded_copy(content)

    def publish_review(self, connection, content, *, policy_ref, binding):
        value = binding.as_dict() if hasattr(binding, "as_dict") else bounded_copy(binding)
        if self.profile.parse_ref(policy_ref).as_dict() != value["policy_ref"]: fail("invalid_review_scope")
        content = bounded_copy(content)
        self._review(connection, content, value, now=content["reviewed_at"], current=True)
        return self._publish(connection, ZN + "Artifact", content["review_id"], 1, REVIEW_SCHEMA, content,
                             content["reviewed_at"], immutable=True, validation_context=value)

    def _accepted_reviews(self, connection, binding, review_refs, *, now):
        satisfied, seen = set(), set()
        for value in review_refs:
            ref = self.profile.parse_ref(value)
            key = ref.object_id, ref.object_revision
            if key in seen: fail("invalid_review_evidence")
            seen.add(key)
            doc = self.read_ref(connection, ref, expected_type=ZN + "Artifact")
            if doc["recordSchema"] != REVIEW_SCHEMA: fail("invalid_review_evidence")
            self._review(connection, doc["record"], binding, now=now)
            if doc["record"]["outcome"] != "accepted": fail("review_rejected")
            satisfied.add(doc["record"]["requirement_id"])
        required = {r["requirement_id"] for r in binding["requirements"]}
        if not required <= satisfied: fail("review_required")
        return [self.profile.parse_ref(ref).as_dict() for ref in review_refs]

    def prepare_proposal(self, connection, proposal_ref, *, case_record, request_record, review_refs=(), policy_ref=None, now):
        binding = self.review_binding(connection, purpose="plan", case_record=case_record, request_record=request_record,
                                      proposal_ref=proposal_ref, resolution=None, policy_ref=policy_ref, now=now).as_dict()
        reviews = self._accepted_reviews(connection, binding, review_refs, now=now)
        proposal = self.read_ref(connection, proposal_ref, expected_type=ZN + "Artifact")
        content = proposal["record"]
        runtime = content["runtime"]
        value = {**binding, "content_schema": HANDLING_SCHEMA, "content": content,
                 "content_hash": digest(canonical(content).encode()), "scope_text": content["instructions"],
                 "source_refs": retained_source_refs(content), "review_requirements": binding["requirements"], "review_refs": reviews,
                 "runtime_store": runtime["runtime_store"] if runtime else None, "pin": runtime["pin"] if runtime else None,
                 "inputs": runtime["inputs"] if runtime else {}, "manifest_ref": runtime["manifest_ref"] if runtime else None}
        return PreparedSemanticPlan(canonical(value))

    def prepare_closure(self, connection, case_record, request_record, review_refs, policy_ref, *, resolution, now):
        binding = self.review_binding(connection, purpose="closure", case_record=case_record, request_record=request_record,
                                      proposal_ref=None, resolution=resolution, policy_ref=policy_ref, now=now).as_dict()
        reviews = self._accepted_reviews(connection, binding, review_refs, now=now)
        return PreparedSemanticClosure(canonical({**binding, "review_refs": reviews, "review_requirements": binding["requirements"]}))

    def _decision(self, connection, content, *, current, owner_observation=None):
        self.profile.validate(content, DECISION_SCHEMA)
        purpose = "closure" if content["kind"] == "closure" else "plan"
        binding = self._binding(connection, purpose=purpose, **{k: content[k] for k in ("case_ref", "request_ref", "proposal_ref", "resolution", "policy_ref")}, current=current, owner_observation=owner_observation)
        if binding["scope_hash"] != content["scope_hash"]: fail("invalid_review_scope")
        self._accepted_reviews(connection, binding, content["review_refs"], now=content["decided_at"])
        policy = self.read_policy(connection, content["policy_ref"])
        identity = policy["decision_subjects"].get(content["native_subject"])
        if not identity or identity["iri"] != content["decision_entity_iri"]: fail("invalid_review_identity")
        decided, until = instant(content["decided_at"]), instant(content["valid_until"])
        if not decided < until or until - decided > policy["max_decision_seconds"]: fail("invalid_review_time")
        if purpose == "closure":
            if content["release_id"] is not None or content["replacement_intent_id"] is not None: fail("invalid_review_scope")
        elif content["release_id"] is None: fail("invalid_review_scope")
        return binding

    def publish_decision(self, connection, content):
        content = bounded_copy(content)
        binding = self._decision(connection, content, current=True)
        return self._publish(connection, ZN + "Artifact", content["decision_id"], 1, DECISION_SCHEMA, content, content["decided_at"], immutable=True, validation_context={"owner_observation": binding["owner_observation"]})

    def _snapshot(self, connection, ref, role, observed_at):
        ref = self.profile.parse_ref(ref)
        self.read_ref(connection, ref)
        value = {"role": role, "subject": ref.object_id, "subject_type": ref.object_type, "target_ref": ref.as_dict()}
        snapshot_id = "snapshot-" + digest(canonical(value).encode())[:48]
        return self.publish_artifact(connection, value, artifact_id=snapshot_id, content_schema=SNAPSHOT_SCHEMA, observed_at=observed_at)

    def publish_plan(self, connection, prepared, *, plan_id, revision_number, created_at, created_by, decision_ref,
                     release_ref=None, previous_plan_ref=None, derivation=None, native_revision=None, supplemental_source_refs=()):
        value = prepared.as_dict() if hasattr(prepared, "as_dict") else bounded_copy(prepared)
        if supplemental_source_refs and native_revision is None: fail("invalid_carry_forward_evidence")
        # Recheck exactly the prepared source versions in the final writer, without resolving latest plans.
        case = self.read_ref(connection, value["case_ref"], expected_type=ZN + "Case")
        request = self.read_ref(connection, value["request_ref"], expected_type=ZN + "Request")
        current = self.prepare_proposal(connection, value["proposal_ref"], case_record=case["record"], request_record=request["record"],
                                        review_refs=value["review_refs"], policy_ref=value["policy_ref"], now=created_at).as_dict()
        if current != value: fail("semantic_snapshot_stale")
        decision = self.read_ref(connection, decision_ref, expected_type=ZN + "Artifact")
        if decision["recordSchema"] != DECISION_SCHEMA: fail("invalid_semantic_type")
        approved = decision["record"]
        self._decision(connection, approved, current=True)
        if (approved["kind"] not in {"initial_release", "replacement"} or approved["scope_hash"] != value["scope_hash"]
                or approved["decision_entity_iri"] != created_by or not instant(approved["decided_at"]) <= instant(created_at) < instant(approved["valid_until"])):
            fail("invalid_review_scope")
        if type(revision_number) is not int or revision_number < 1 or not identifier(plan_id): fail("invalid_semantic_reference")
        iri = self._iri(connection, ZN + "CasePlan", plan_id)
        revision = {"revisionNumber": revision_number, "createdBy": created_by, "createdAt": created_at, "changeReason": approved["reason"]}
        previous = None
        if previous_plan_ref is not None:
            previous = self.read_ref(connection, previous_plan_ref, expected_type=ZN + "CasePlan")
            if previous["record"]["case"] != case["id"] or previous["record"]["revision"]["revisionNumber"] + 1 != revision_number:
                fail("invalid_plan_lineage")
            if derivation == "revision": revision["previousRevision"] = previous["id"]
            elif derivation not in {None, "derivation"}: fail("invalid_plan_lineage")
        elif derivation is not None: fail("invalid_plan_lineage")
        case_snapshot = self._snapshot(connection, value["case_ref"], "case-snapshot", created_at)
        request_snapshot = self._snapshot(connection, value["request_ref"], "request-snapshot", created_at)
        policy_snapshot = self._snapshot(connection, value["policy_ref"], "policy-snapshot", created_at)
        refs = [case_snapshot, request_snapshot, policy_snapshot, decision_ref, value["proposal_ref"], *value["source_refs"], *value["review_refs"]]
        if value["manifest_ref"] is not None: refs.append(self._snapshot(connection, value["manifest_ref"], "manifest-snapshot", created_at))
        if release_ref is not None:
            self.read_ref(connection, release_ref, expected_type=ZN + "Artifact"); refs.append(release_ref)
        for output_ref in supplemental_source_refs:
            output = self.read_ref(connection, output_ref, expected_type=ZN + "Artifact")
            if output["recordSchema"] != SOURCE_SCHEMA or output["record"]["kind"] != "outcome": fail("invalid_carry_forward_evidence")
            refs.append(self._snapshot(connection, output_ref, "carry-forward-output", created_at))
        native_projection_ref = None
        if native_revision is not None:
            native_evidence_id = "native-" + digest(canonical({"plan_id": plan_id, "revision_number": revision_number}).encode())[:48]
            native_projection_ref = self.publish_artifact(connection, {"source_id": native_evidence_id, "kind": "plan-approval", "media_type": "application/json", "body": bounded_copy(native_revision), "source_refs": [decision_ref, *supplemental_source_refs]}, artifact_id=native_evidence_id, content_schema=SOURCE_SCHEMA, observed_at=created_at)
            refs.append(native_projection_ref)
        record = {"id": iri, "type": "zn:CasePlan", "case": case["id"], "revision": revision,
                  "content": {"schema": HANDLING_SCHEMA, "value": value["content"]},
                  "sourceEvidence": list(dict.fromkeys(self.profile.parse_ref(ref).object_id for ref in refs))}
        context = {"previous_plan_ref": self.profile.parse_ref(previous_plan_ref).as_dict() if previous else None, "derivation": derivation, "native_projection_ref": native_projection_ref, "decision_ref": self.profile.parse_ref(decision_ref).as_dict(), "supplemental_source_refs": [self.profile.parse_ref(r).as_dict() for r in supplemental_source_refs]}
        return self._publish(connection, ZN + "CasePlan", plan_id, revision_number, PLAN_SCHEMA, record, created_at,
                             immutable=True, validation_context=context)

    def rdf_links(self, connection, ref):
        """Traverse ID-coerced predicates in this admitted inline-context profile.

        This bounded helper is not a general JSON-LD processor. Its result is also
        what an ordinary JSON-LD processor sees for these pinned @id properties.
        """
        doc = self.read_ref(connection, ref)
        result = []
        for key, value in doc.items():
            context = self.profile.context.get(key)
            if not isinstance(context, dict) or context.get("@type") != "@id": continue
            predicate = context["@id"]
            prefix, sep, local = predicate.partition(":")
            if sep and prefix in self.profile.context and isinstance(self.profile.context[prefix], str): predicate = self.profile.context[prefix] + local
            for target in value if isinstance(value, list) else [value]:
                if isinstance(target, str): result.append((doc["id"], predicate, target))
        if "assertion" in doc:
            assertion = doc["assertion"]
            result.extend([(doc["id"], "urn:service-management:terms:assertion", assertion["id"]), (assertion["id"], ZN + "supersededBy", assertion["supersededBy"])])
        return result


    def _validate_native_plan(self, envelope, native, decision=None, supplements=()):
        try:
            from jsonschema import Draft202012Validator
            Draft202012Validator(revision_schema()).validate(native)
        except Exception: fail("semantic_projection_mismatch")
        content = envelope["content"]["value"]
        runtime = content["runtime"]
        if runtime is None: fail("semantic_projection_mismatch")
        if (native["id"] != envelope["id"].rsplit("/", 1)[-1]
                or native["case_id"] != content["case_ref"]["canonical_id"]
                or native["case_version_before"] != content["case_ref"]["canonical_version"]
                or native["revision_number"] != envelope["revision"]["revisionNumber"]
                or native["created_at"] != envelope["revision"]["createdAt"]
                or native["reason"] != envelope["revision"].get("changeReason")
                or native["new_pin"] != runtime["pin"]): fail("semantic_projection_mismatch")
        if decision is not None and (native["author"] != decision["native_subject"] or native["authority_mode"] != decision["authority_mode"]): fail("semantic_projection_mismatch")
        targets = {selection["target_input"] for selection in native["carry_forward"]}
        if targets & set(runtime["inputs"]) or set(native["inputs"]) != set(runtime["inputs"]) | targets:
            fail("semantic_projection_mismatch")
        if any(native["inputs"].get(key) != value for key, value in runtime["inputs"].items()): fail("semantic_projection_mismatch")
        if len(targets) != len(native["carry_forward"]) or len(supplements) != len(native["carry_forward"]): fail("invalid_carry_forward_evidence")
        remaining = {selection["target_input"]: selection for selection in native["carry_forward"]}
        for supplement in supplements:
            if supplement["recordSchema"] != SOURCE_SCHEMA or supplement["record"]["kind"] != "outcome": fail("invalid_carry_forward_evidence")
            body = supplement["record"]["body"]
            if not isinstance(body, dict) or set(body) != {"selection", "output", "receipt", "runtime_store"}: fail("invalid_carry_forward_evidence")
            selection, output, receipt = body["selection"], body["output"], body["receipt"]
            if (not isinstance(selection, dict) or remaining.pop(selection.get("target_input"), None) != selection
                    or body["runtime_store"] != runtime["runtime_store"] or not isinstance(output, dict) or not isinstance(receipt, dict)):
                fail("invalid_carry_forward_evidence")
            if not isinstance(output.get("outputs"), dict) or not isinstance(output.get("output_types"), dict): fail("invalid_carry_forward_evidence")
            keys = ("run_id", "step_id", "attempt_id", "output_id", "receipt_id", "actor_id", "fence", "committed_at_ms")
            if (any(output.get(k) != selection.get(k) for k in keys) or output.get("pin") != selection["source_pin"]
                    or output.get("output_digest") != selection["expected_output_digest"]
                    or digest(canonical(output.get("outputs")).encode()) != selection["expected_output_digest"]
                    or output.get("output_types", {}).get(selection["output_name"]) != selection["output_type"]
                    or selection["output_name"] not in output.get("outputs", {})
                    or native["inputs"][selection["target_input"]] != output["outputs"][selection["output_name"]]
                    or receipt.get("schema") != "runtime.receipt.v1" or receipt.get("outcome") != "succeeded"
                    or receipt.get("input_digest") != output.get("inputs_digest")
                    or any(receipt.get(k) != output.get(k) for k in ("receipt_id", "pin", "run_id", "step_id", "attempt_id", "fence", "actor_id", "output_digest"))):
                fail("invalid_carry_forward_evidence")
        if remaining: fail("invalid_carry_forward_evidence")

    def validate_plan_projection(self, connection, native_revision_row):
        connection = connection_of(connection)
        native = _data(native_revision_row)
        ref = self._current(connection, ZN + "CasePlan", native["id"])
        if ref is None: fail("missing_authoritative_revision")
        doc = self.read_ref(connection, ref, expected_type=ZN + "CasePlan")
        projection_ref = doc["binding"]["validation_context"]["native_projection_ref"]
        if projection_ref is None: fail("missing_authoritative_revision")
        source = self.read_ref(connection, projection_ref, expected_type=ZN + "Artifact")
        if source["record"]["body"] != native: fail("semantic_projection_mismatch")
        self._validate_native_plan(doc["record"], native, self.read_ref(connection, doc["binding"]["validation_context"]["decision_ref"])["record"], [self.read_ref(connection, r) for r in doc["binding"]["validation_context"]["supplemental_source_refs"]])
        return ref.as_dict()


    def _ensure_definition_set(self, connection):
        manifest = canonical(self.profile.definition_pins)
        saved = connection.execute("SELECT manifest_json FROM semantic_definition_sets WHERE definition_set_digest=?", (self.profile.definition_digest,)).fetchone()
        if saved is not None:
            if saved[0] != manifest: fail("unsupported_semantic_profile")
            self._validate_definition_set(connection)
            return
        # Publish the actual schema/context/vocabulary bytes, not just opaque digests.
        for pin in self.profile.definition_pins:
            data = self.profile.documents[pin["id"]]
            sha = self._publish_bytes(data, ".definition.json")
            if sha != pin["sha256"]: fail("unsupported_semantic_profile")
            media = "application/json" if pin["id"] in {PROFILE_ID, self.profile.profile_id} else "application/schema+json" if pin["id"] in self.profile.schemas else "application/ld+json"
            connection.execute("INSERT OR IGNORE INTO semantic_definitions VALUES(?,?,?,?,?)", (pin["id"], sha, len(data), media, sha + ".definition.json"))
        connection.execute("INSERT INTO semantic_definition_sets VALUES(?,?)", (self.profile.definition_digest, manifest))
        self._validate_definition_set(connection)

    def _validate_definition_set(self, connection):
        key = (id(connection), self.profile.definition_digest, self._root_identity)
        session = _READ_SESSION.get()
        if session is not None and key in session["definitions"]: return
        saved = connection.execute("SELECT manifest_json FROM semantic_definition_sets WHERE definition_set_digest=?", (self.profile.definition_digest,)).fetchone()
        if saved is None or saved[0] != canonical(self.profile.definition_pins): fail("unsupported_semantic_profile")
        for pin in self.profile.definition_pins:
            row = connection.execute("SELECT byte_length,media_type,file_name FROM semantic_definitions WHERE definition_id=? AND sha256=?", (pin["id"], pin["sha256"])).fetchone()
            expected = self.profile.documents[pin["id"]]
            media = "application/json" if pin["id"] in {PROFILE_ID, self.profile.profile_id} else "application/schema+json" if pin["id"] in self.profile.schemas else "application/ld+json"
            if row != (len(expected), media, pin["sha256"] + ".definition.json") or self._read_bytes(pin["sha256"], ".definition.json") != expected:
                fail("unsupported_semantic_profile")
        if session is not None: session["definitions"].add(key)

    def definition_references(self, connection, ref):
        """Return exact definition-file pointers only after normal ref validation."""
        reader = self._repository_for(ref)
        if reader is not self: return reader.definition_references(connection, ref)
        self.read_ref(connection, ref)
        return [{**pin, "byte_length": len(self.profile.documents[pin["id"]]),
                 "file_name": pin["sha256"] + ".definition.json"} for pin in self.profile.definition_pins]


    def _owner_observations(self, connection):
        """Only reviewed same-store restore history admits an old commit epoch.

        Request/query observation context always comes from current owner metadata;
        historical file epochs do not become fresh operational authorization.
        """
        current = {"store_id": self.metadata.store_id, "dataset_epoch": self.metadata.dataset_epoch, "activation_id": self.metadata.activation_id}
        observations = [current]
        exists = connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='owner_identity_history'").fetchone()
        if exists:
            for (raw,) in connection.execute("SELECT metadata_json FROM owner_identity_history"):
                try: metadata = StoreMetadata.parse(json.loads(raw))
                except Exception: fail("semantic_store_mismatch")
                if metadata.store_id == self.metadata.store_id and metadata.iri_namespace == self.metadata.iri_namespace:
                    value = {"store_id": metadata.store_id, "dataset_epoch": metadata.dataset_epoch, "activation_id": metadata.activation_id}
                    if value not in observations: observations.append(value)
        return observations


    def _supersession(self, connection, content, *, current):
        self.profile.validate(content, SUPERSESSION_SCHEMA)
        older = self.read_ref(connection, content["older_plan_ref"], expected_type=ZN + "CasePlan")
        replacement = self.read_ref(connection, content["replacement_plan_ref"], expected_type=ZN + "CasePlan")
        case = self.read_ref(connection, content["case_ref"], expected_type=ZN + "Case")
        decision = self.read_ref(connection, content["decision_ref"], expected_type=ZN + "Artifact")
        if (decision["recordSchema"] != DECISION_SCHEMA or decision["record"]["kind"] != "replacement"
                or older["record"]["case"] != case["id"] or replacement["record"]["case"] != case["id"]
                or case["record"]["current_plan_revision_id"] != content["replacement_plan_ref"]["canonical_id"]
                or replacement["binding"]["validation_context"]["previous_plan_ref"] != content["older_plan_ref"]
                or replacement["binding"]["validation_context"]["decision_ref"] != content["decision_ref"]): fail("invalid_plan_supersession")
        if current and self.validate_projection(connection, "Case", case["record"]) != content["case_ref"]: fail("semantic_snapshot_stale")
        return older, replacement, case, decision

    def publish_supersession(self, connection, older_plan_ref, replacement_plan_ref, decision_ref, *, case_record, observed_at):
        case_ref = self.validate_projection(connection, "Case", case_record)
        relation_id = "supersession-" + digest(canonical({"older": older_plan_ref, "replacement": replacement_plan_ref, "decision": decision_ref}).encode())[:48]
        content = {"relation_id": relation_id, "older_plan_ref": self.profile.parse_ref(older_plan_ref).as_dict(),
                   "replacement_plan_ref": self.profile.parse_ref(replacement_plan_ref).as_dict(), "case_ref": case_ref,
                   "decision_ref": self.profile.parse_ref(decision_ref).as_dict()}
        self._supersession(connection, content, current=True)
        return self.publish_artifact(connection, content, artifact_id=relation_id, content_schema=SUPERSESSION_SCHEMA, observed_at=observed_at)


    def _validate_record_links(self, connection, object_type, record):
        if object_type == ZN + "Case":
            request_ref = self._current(connection, ZN + "Request", record["service_request_id"])
            if request_ref is None: fail("missing_authoritative_revision")
            request = self.read_ref(connection, request_ref, expected_type=ZN + "Request")["record"]
            if request["case_id"] != record["id"]: fail("semantic_projection_mismatch")
        elif object_type == ZN + "Request" and record["case_id"] is not None:
            case_ref = self._current(connection, ZN + "Case", record["case_id"])
            if case_ref is None: fail("missing_authoritative_revision")
            case = self.read_ref(connection, case_ref, expected_type=ZN + "Case")["record"]
            if case["service_request_id"] != record["id"]: fail("semantic_projection_mismatch")

    def validate_pending(self, connection):
        """Validate only this writer's affected native targets before owner COMMIT."""
        connection = self._writer(connection)
        exists = connection.execute("SELECT 1 FROM sqlite_temp_schema WHERE type='table' AND name='semantic_pending_validation'").fetchone()
        if not exists: return
        for object_type, local_id in connection.execute("SELECT object_type,canonical_id FROM semantic_pending_validation").fetchall():
            ref = self._current(connection, object_type, local_id)
            if ref is None: fail("missing_authoritative_revision")
            record = self.read_ref(connection, ref, expected_type=object_type)["record"]
            self._validate_record_links(connection, object_type, record)
        connection.execute("DELETE FROM semantic_pending_validation")


    def _validate_legacy_native(self, case, native):
        try:
            from jsonschema import Draft202012Validator
            Draft202012Validator(revision_schema()).validate(native)
        except Exception: fail("semantic_projection_mismatch")
        if native["id"] != case["current_plan_revision_id"] or native["case_id"] != case["id"]: fail("semantic_projection_mismatch")

    def _legacy_native(self, connection, case):
        try:
            row = connection.execute("SELECT case_id,revision_number,data_json FROM case_plan_revisions WHERE id=?", (case["current_plan_revision_id"],)).fetchone()
            if row is None: fail("missing_authoritative_revision")
            native = json.loads(row[2])
            self._validate_legacy_native(case, native)
            if row[:2] != (native["case_id"], native["revision_number"]): fail("semantic_projection_mismatch")
            return bounded_copy(native)
        except sqlite3.Error: fail("missing_authoritative_revision")
