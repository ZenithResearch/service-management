"""Admission of immutable Procedure publication evidence for a generated proposal."""
from copy import deepcopy
from functools import lru_cache
import json
import re
from typing import Protocol

from .contracts import _closed, canonical, MAX_VERSION
from .errors import ServiceError
from .runtime_port import RuntimeCallError, content_digest, json_value, runtime_id, runtime_owner_binding

GENERATED_PROPOSAL = "case.plan.generated-proposal.publish"
ORIGIN_SCHEMA = "service.case-proposal-procedure-origin.v1"
MANIFEST_MEDIA_TYPE = "application/vnd.zenith.frank-execution-manifest+json"
PUBLICATION_GET = "procedure.publication.get"
BINDING_KEYS = ("namespace", "procedure_id", "source_ref", "pin", "manifest",
                "manifest_input", "manifest_schema_ref")
MAX_RUNTIME_SUPPORT = 512


class ProcedureOriginReader(Protocol):
    """Service-owner port for a verified, exact Runtime Procedure read.

    Implementations must authorize the verified Service subject and exact Case
    scope for this namespace and source, make an authenticated Runtime query,
    verify the owner's response, and never create or publish a Procedure.
    """

    def query(self, request: dict, *, subject: str, case_ref: dict) -> dict:
        ...


def origin_schema():
    from .guarded_schema import STORE

    key = {"type": "string", "pattern": r"^[a-z][a-z0-9._-]{0,63}(?![\s\S])"}
    uri = {"type": "string", "format": "uri", "minLength": 1, "maxLength": 384,
           "pattern": r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+(?![\s\S])"}
    digest = {"type": "string", "pattern": r"^[a-f0-9]{64}(?![\s\S])"}
    name = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(?![\s\S])"}
    pin = _closed({"process_id": name, "process_version": name, "compilation_hash": digest})
    ref = _closed({"id": uri, "revisionId": uri, "sha256": digest,
                   "mediaType": {"const": "application/ld+json"},
                   "byteLength": {"type": "integer", "minimum": 1, "maximum": 2 * 1024 * 1024}})
    manifest = _closed({"content_hash": digest, "media_type": {"const": MANIFEST_MEDIA_TYPE},
                        "byte_length": {"type": "integer", "minimum": 1, "maximum": 1024 * 1024}})
    return _closed({"runtime_store": STORE, "namespace": key, "procedure_id": key,
                    "source_ref": ref, "publication_ref": ref, "pin": pin,
                    "manifest": manifest, "manifest_input": name,
                    "manifest_schema_ref": _closed({"id": uri, "sha256": digest})})


def runtime_support_schema():
    node = {"type": "string", "pattern": r"^[a-z0-9][a-z0-9._-]{0,127}(?![\s\S])"}
    step = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(?![\s\S])"}
    return {"type": "array", "minItems": 1, "maxItems": MAX_RUNTIME_SUPPORT, "uniqueItems": True,
            "items": _closed({"node_id": node, "step_id": step})}


@lru_cache(maxsize=2)
def _validator(schema):
    from jsonschema import FormatChecker
    from .guarded_client import StrictValidator
    return StrictValidator(schema(), format_checker=FormatChecker())


def validate_origin(value):
    if not _validator(origin_schema).is_valid(value):
        raise ServiceError("invalid_command")
    try:
        runtime_owner_binding(value["runtime_store"])
    except ValueError:
        raise ServiceError("invalid_command") from None


def validate_runtime_support(value):
    if not _validator(runtime_support_schema).is_valid(value):
        raise ServiceError("invalid_command")


def _object(value, keys):
    return type(value) is dict and value.keys() == set(keys)


def _artifact_input(compiled, name):
    if not isinstance(compiled, dict) or not isinstance(compiled.get("inputs"), dict):
        return False
    spec = compiled["inputs"].get(name)
    return isinstance(spec, dict) and spec.get("kind") == "artifact"


def assert_proposal_binding(content: dict, origin: dict, body: dict, runtime_store: dict):
    runtime = content.get("runtime")
    if (not isinstance(runtime, dict) or not isinstance(runtime.get("inputs"), dict)
            or runtime.get("runtime_store") != runtime_store or origin["runtime_store"] != runtime_store
            or runtime.get("pin") != origin["pin"] or runtime["inputs"].get(origin["manifest_input"]) != origin["manifest"]):
        raise ServiceError("semantic_mismatch")
    if not isinstance(body, dict):
        raise ServiceError("semantic_mismatch")
    compiled = body.get("compiled")
    if (body.get("runtime_store") != runtime_store or body.get("pin") != origin["pin"]
            or content_digest(compiled) != origin["pin"]["compilation_hash"]
            or not _artifact_input(compiled, origin["manifest_input"])):
        raise ServiceError("semantic_mismatch")


def assert_runtime_support(graph, support: list, compiled: dict, manifest_input: str):
    if graph is None:
        raise ServiceError("semantic_mismatch")
    steps = compiled.get("steps")
    if not isinstance(steps, list) or any(
        not isinstance(step, dict) or not runtime_id(step.get("step_id"))
        or not isinstance(step.get("bindings"), dict) for step in steps
    ):
        raise ServiceError("runtime_contract")
    input_binding = {"source": "run_input", "name": manifest_input}
    step_ids = {step["step_id"] for step in steps if input_binding in step["bindings"].values()}
    node_ids = {node["id"] for node in graph["nodes"]}
    if {row["step_id"] for row in support} != step_ids or any(row["node_id"] not in node_ids for row in support):
        raise ServiceError("semantic_mismatch")


def _check_response(request: dict, origin: dict, body: dict, response: dict) -> dict:
    if not _object(response, ("schema", "request_id", "operation", "store", "namespace", "data")):
        raise ServiceError("runtime_contract")
    expected = {"schema": "procedure.query-result.v1", "request_id": request["request_id"],
                "operation": PUBLICATION_GET, "store": request["expected_store"], "namespace": request["namespace"]}
    if any(response[key] != value for key, value in expected.items()):
        raise ServiceError("runtime_contract")
    data = response["data"]
    if not _object(data, ("binding", "binding_ref", "jsonld")) or data["binding_ref"] != origin["publication_ref"]:
        raise ServiceError("runtime_contract")
    binding = data["binding"]
    if (not _object(binding, (*BINDING_KEYS, "schema", "draft_revision", "draft_sha256",
                              "published_by", "published_at_ms"))
            or binding["schema"] != "procedure.publication.v1"
            or any(binding[key] != origin[key] for key in BINDING_KEYS)
            or type(binding["draft_revision"]) is not int
            or type(body.get("source_revision")) is not int
            or binding["draft_revision"] != body["source_revision"]
            or binding["draft_sha256"] != content_digest(body.get("source_draft"))
            or not isinstance(body.get("source_draft"), dict)
            or not runtime_id(binding["published_by"])
            or type(binding["published_at_ms"]) is not int
            or not 1 <= binding["published_at_ms"] <= MAX_VERSION):
        raise ServiceError("runtime_contract")
    store_id = origin["runtime_store"]["store_id"]
    source = f"urn:zenith:runtime:procedure:{store_id}:{origin['namespace']}:{origin['procedure_id']}"
    version = f"urn:zenith:runtime:version:{store_id}:{origin['pin']['process_version']}"
    publication_id = version + ":procedure-binding"
    source_ref, publication_ref = origin["source_ref"], origin["publication_ref"]
    if (source_ref["id"] != source or not re.fullmatch(re.escape(source) + r":v[1-9][0-9]{0,15}", source_ref["revisionId"])
            or publication_ref["id"] != publication_id or publication_ref["revisionId"] != publication_id + ":v1"):
        raise ServiceError("runtime_contract")
    projection = data["jsonld"]
    manifest = f"urn:zenith:runtime:artifact:{store_id}:{origin['manifest']['content_hash']}"
    terms = {
        "@id": publication_id, "@type": ["zn:Artifact"],
        "dcterms:subject": {"@id": source}, "dcterms:source": {"@id": source_ref["revisionId"]},
        "pr:processVersion": {"@id": version}, "pr:executionManifest": {"@id": manifest},
        "pr:manifestSchema": {"@id": origin["manifest_schema_ref"]["id"]},
        "pr:manifestSchemaSha256": origin["manifest_schema_ref"]["sha256"],
        "pr:draftRevision": binding["draft_revision"], "pr:draftSha256": binding["draft_sha256"],
        "pr:compilationHash": origin["pin"]["compilation_hash"], "pr:manifestSha256": origin["manifest"]["content_hash"],
        "pr:manifestInput": origin["manifest_input"], "pr:authenticatedSubmitter": binding["published_by"],
        "pr:recordedAtMs": binding["published_at_ms"],
    }
    if (not _object(projection, (*terms, "@context")) or not isinstance(projection["@context"], dict)
            or any(projection[key] != value for key, value in terms.items())
            or content_digest(projection) != publication_ref["sha256"]
            or len(canonical(projection).encode()) != publication_ref["byteLength"]):
        raise ServiceError("runtime_contract")
    return data


def verify_publication(reader: ProcedureOriginReader | None, origin: dict, body: dict, *,
                       subject: str, case_ref: dict, command_digest: str) -> dict:
    if reader is None or not callable(getattr(reader, "query", None)):
        raise ServiceError("unsupported_capability")
    request = {"schema": "procedure.query.v1", "operation": PUBLICATION_GET,
               "request_id": "proposal-origin-" + content_digest([command_digest, subject])[:48],
               "expected_store": origin["runtime_store"], "namespace": origin["namespace"],
               "payload": {key: origin[key] for key in ("procedure_id", "source_ref", "pin")}}
    try:
        response = reader.query(deepcopy(request), subject=subject, case_ref=deepcopy(case_ref))
    except RuntimeCallError as error:
        if error.code in {"forbidden", "not_found"}:
            raise ServiceError(error.code) from None
        raise ServiceError("runtime_unavailable" if error.retryable or error.uncertain
                           else "runtime_contract") from None
    except PermissionError:
        raise ServiceError("forbidden") from None
    except (TimeoutError, ConnectionError, OSError):
        raise ServiceError("runtime_unavailable") from None
    try:
        # Snapshot the trusted adapter's reply for use inside the writer.
        json_value(response)
        response = json.loads(canonical(response))
    except (ServiceError, TypeError, ValueError, UnicodeError):
        raise ServiceError("runtime_contract") from None
    return _check_response(request, origin, body, response)


def is_owner_origin(document: dict) -> bool:
    from .semantic_profile import SOURCE_SCHEMA
    record = document.get("record", {})
    body = record.get("body") if isinstance(record, dict) else None
    return (document.get("recordSchema") == SOURCE_SCHEMA and record.get("kind") == "manifest"
            and isinstance(body, dict) and body.get("schema") == ORIGIN_SCHEMA)
