"""Offline, pinned Service consuming profile. It adds bindings, never domain classes."""
from dataclasses import asdict, dataclass
from datetime import datetime, UTC
from importlib.resources import files
from functools import lru_cache
import hashlib
import json
import math
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from .contracts import canonical, _unique_pairs
from .zenith_projection import FORMAT_CHECKER, _offline, _resources, _iri, ZN, SCHEMA_ROOT

PROFILE_ID = "urn:service-management:semantic-profile:v1"
CONTEXT_ID = "urn:service-management:semantic-context:v1"
PROFILE_LOCK_SHA256 = "2e282ee5749e6cac60d8782b4d71b2e9a8ecad9e984ca327c4305942f582acad"
REF_SCHEMA = "urn:service-management:object-ref:v1"
DOCUMENT_SCHEMA = "urn:service-management:semantic-document:v1"
REQUEST_SCHEMA = "urn:service-management:native-request-record:v1"
CASE_SCHEMA = "urn:service-management:native-case-record:v1"
HANDLING_SCHEMA = "urn:service-management:case-handling-plan:v1"
POLICY_SCHEMA = "urn:service-management:guarded-policy:v1"
REVIEW_SCHEMA = "urn:service-management:handling-review:v1"
DECISION_SCHEMA = "urn:service-management:handling-decision:v1"
SNAPSHOT_SCHEMA = "urn:service-management:snapshot-evidence:v1"
SUPERSESSION_SCHEMA = "urn:service-management:supersession-evidence:v1"
SOURCE_SCHEMA = "urn:service-management:source-evidence:v1"
DIRECTORY_SCHEMA = "urn:service-management:recipient-directory:v1"
PLAN_SCHEMA = SCHEMA_ROOT + "case-plan.schema.json"
ARTIFACT_SCHEMAS = {HANDLING_SCHEMA, POLICY_SCHEMA, REVIEW_SCHEMA, DECISION_SCHEMA, SNAPSHOT_SCHEMA, SOURCE_SCHEMA, DIRECTORY_SCHEMA, SUPERSESSION_SCHEMA}
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024


class SemanticError(ValueError):
    """Stable internal failure code; the Service boundary owns public redaction."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def fail(code):
    raise SemanticError(code)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def bounded_copy(value: Any):
    """Reject hidden cycles/NaN/excessive nesting and return isolated JSON values."""
    def visit(item, depth=0):
        if depth > 48:
            fail("semantic_content_limit")
        if isinstance(item, dict):
            if len(item) > 4096 or any(not isinstance(k, str) for k in item): fail("semantic_content_limit")
            for child in item.values(): visit(child, depth + 1)
        elif isinstance(item, list):
            if len(item) > 40000: fail("semantic_content_limit")
            for child in item: visit(child, depth + 1)
        elif isinstance(item, str):
            if len(item) > MAX_DOCUMENT_BYTES or any(ord(c) < 32 and c not in "\t\r\n" for c in item): fail("invalid_semantic_content")
        elif item is not None and type(item) not in {bool, int, float}: fail("invalid_semantic_content")
        elif type(item) is float and not math.isfinite(item): fail("invalid_semantic_content")
    try:
        visit(value)
        data = canonical(value).encode("utf-8")
        if len(data) > MAX_DOCUMENT_BYTES: fail("semantic_content_limit")
        return json.loads(data)
    except (RecursionError, UnicodeError, TypeError):
        fail("invalid_semantic_content")


def decode_document(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_DOCUMENT_BYTES: fail("semantic_content_limit")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _: fail("invalid_semantic_content"))
        if not isinstance(value, dict): fail("invalid_semantic_content")
        return bounded_copy(value)
    except (ValueError, UnicodeError, RecursionError):
        fail("invalid_semantic_content")


def instant(value):
    if type(value) in {int, float} and math.isfinite(value): return float(value)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is None: fail("invalid_semantic_time")
        return parsed.timestamp()
    except (ValueError, TypeError, AttributeError): fail("invalid_semantic_time")


@dataclass(frozen=True)
class ObjectRef:
    schema: str
    store_id: str
    dataset_epoch: str
    object_id: str
    object_revision: int
    sha256: str
    byte_length: int
    object_type: str
    canonical_id: str
    canonical_version: int
    schema_id: str
    schema_sha256: str
    context_id: str
    context_sha256: str
    definition_set_digest: str
    profile_id: str
    profile_sha256: str

    def as_dict(self): return asdict(self)


class SemanticProfile:
    profile_id = PROFILE_ID
    context_id = CONTEXT_ID
    """The complete resolver is packaged and hash pinned. No retrieval fallback."""
    def __init__(self):
        root = files("service_management").joinpath("ontology")
        lock_bytes = root.joinpath("semantic-profile.lock.json").read_bytes()
        if digest(lock_bytes) != PROFILE_LOCK_SHA256: fail("unsupported_semantic_profile")
        lock = decode_document(lock_bytes)
        base_lock, schemas, base_documents, local_projection = _resources()
        if (lock["profile_id"] != PROFILE_ID or lock["normalized_bundle_digest"] != base_lock["bundleDigest"]
                or lock["normalized_lock_sha256"] != digest(root.joinpath("zenith.lock.json").read_bytes())
                or lock["local_projection_sha256"] != digest(root.joinpath("projections.schema.json").read_bytes())):
            fail("unsupported_semantic_profile")
        self.class_parents = {}
        for document in base_documents.values():
            for node in document.get("@graph", []):
                if node.get("@type") != "owl:Class": continue
                child, parent = node["@id"], node.get("subClassOf")
                if isinstance(parent, str):
                    self.class_parents[child.replace("zn:", ZN, 1)] = parent.replace("zn:", ZN, 1)
        self.schemas = dict(schemas)
        self.schemas[local_projection["$id"]] = local_projection
        self.schema_hashes = {}
        self.documents = {local_projection["$id"]: root.joinpath("projections.schema.json").read_bytes()}
        pins = [{"id": local_projection["$id"], "sha256": lock["local_projection_sha256"]}]
        self.schema_hashes[local_projection["$id"]] = lock["local_projection_sha256"]
        for path in base_lock["vendoredFiles"]:
            data = root.joinpath("zenith-v0.1.0").joinpath(path).read_bytes()
            value = decode_document(data)
            identity = value.get("$id")
            if identity is None:
                identity = next(n["versionIRI"] for n in value["@graph"] if n.get("@type") == "owl:Ontology")
            pins.append({"id": identity, "sha256": digest(data)})
            self.documents[identity] = data
            if "$id" in value: self.schema_hashes[identity] = digest(data)
        for entry in lock["files"]:
            data = root.joinpath(entry["path"]).read_bytes()
            if digest(data) != entry["sha256"]: fail("unsupported_semantic_profile")
            value = decode_document(data)
            if value.get("$id", value.get("@id")) != entry["id"]: fail("unsupported_semantic_profile")
            pins.append({"id": entry["id"], "sha256": entry["sha256"]})
            self.documents[entry["id"]] = data
            if "$id" in value:
                Draft202012Validator.check_schema(value)
                self.schemas[entry["id"]] = value
                self.schema_hashes[entry["id"]] = entry["sha256"]
        self.profile_hash = digest(lock_bytes)
        self.documents[PROFILE_ID] = lock_bytes
        pins.append({"id": PROFILE_ID, "sha256": self.profile_hash})
        self.context_hash = digest(self.documents[CONTEXT_ID])
        self.context = decode_document(self.documents[CONTEXT_ID])["@context"]
        self.definition_pins = sorted(pins, key=lambda p: p["id"])
        self.definition_digest = digest(canonical(self.definition_pins).encode())
        self.registry = Registry(retrieve=_offline).with_resources((uri, Resource.from_contents(doc)) for uri, doc in self.schemas.items())

    def is_a(self, actual, expected):
        actual = actual.replace("zn:", ZN, 1)
        expected = expected.replace("zn:", ZN, 1)
        seen = set()
        while actual not in seen:
            if actual == expected: return True
            seen.add(actual)
            actual = self.class_parents.get(actual)
            if actual is None: return False
        return False

    def validate(self, value, schema_id):
        if schema_id.split("#", 1)[0] not in self.schemas: fail("unsupported_semantic_schema")
        try:
            Draft202012Validator(self.schemas[schema_id] if schema_id in self.schemas else {"$ref": schema_id}, registry=self.registry, format_checker=FORMAT_CHECKER).validate(value)
        except Exception as error:
            if isinstance(error, SemanticError): raise
            fail("invalid_semantic_content")
        return value

    def parse_ref(self, value):
        value = value.as_dict() if isinstance(value, ObjectRef) else bounded_copy(value)
        self.validate(value, REF_SCHEMA)
        if any(type(value[k]) is not int for k in ("object_revision", "canonical_version", "byte_length")):
            fail("invalid_semantic_reference")
        return ObjectRef(**value)

    def verify_pins(self, value):
        ref = self.parse_ref(value)
        if (ref.profile_id != self.profile_id or ref.profile_sha256 != self.profile_hash or ref.context_id != self.context_id
                or ref.context_sha256 != self.context_hash or ref.definition_set_digest != self.definition_digest
                or ref.schema_id not in self.schema_hashes or ref.schema_sha256 != self.schema_hashes[ref.schema_id]):
            fail("unsupported_semantic_profile")
        return ref


@lru_cache(maxsize=1)
def _reference_parser():
    # Only the immutable v1 scalar schema is cached. This is never read admission.
    return SemanticProfile()

def parse_ref(value):
    """Scalar/closed reference parsing. read_ref additionally verifies pins/bytes/meaning."""
    return _reference_parser().parse_ref(value)
