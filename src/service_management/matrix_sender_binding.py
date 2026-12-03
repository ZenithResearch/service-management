"""Case-scoped owner binding of an exact Matrix sender to a route and Entity."""
import re

from .contracts import _closed, identifier, MAX_VERSION
from .errors import ServiceError
from .handling_content import validate_directory
from .runtime_port import content_digest
from .semantic_profile import DIRECTORY_SCHEMA, SOURCE_SCHEMA, ZN

OPERATION = "case.matrix.sender-binding.record"
SCHEMA = "service.case-matrix-sender-binding.v1"
KIND = "route-directory"
COMMON = frozenset(("request_version", "policy_ref", "action", "previous_ref"))
ROUTE_FIELDS = ("directory_ref", "route_id", "entity", "homeserver_id", "room_id",
                "matrix_user_id", "response_schema", "starts_at_ms", "ends_at_ms")
ISSUE_FIELDS = COMMON | frozenset(ROUTE_FIELDS)
REVOKE_FIELDS = COMMON | {"reason"}
ENTITY_TYPES = ("zn:Entity", "zn:Person", "zn:Agent")
ADDRESS = r"[^\s:\x00-\x1f\x7f]+:[^\s\x00-\x1f\x7f]+"


def payload_schema(ref, positive, identity, iri, digest, reason):
    common = {"request_version": positive, "policy_ref": ref}
    return {"oneOf": [
        _closed({**common, "action": {"const": "issue"},
                 "previous_ref": {"oneOf": [ref, {"type": "null"}]}, "directory_ref": ref,
                 "route_id": identity, "entity": _closed({"iri": iri, "type": {"enum": list(ENTITY_TYPES)}}),
                 "homeserver_id": iri,
                 "room_id": {"type": "string", "maxLength": 512, "pattern": "^!" + ADDRESS + r"(?![\s\S])"},
                 "matrix_user_id": {"type": "string", "maxLength": 512, "pattern": "^@" + ADDRESS + r"(?![\s\S])"},
                 "response_schema": _closed({"id": iri, "sha256": digest}),
                 "starts_at_ms": positive, "ends_at_ms": positive}),
        _closed({**common, "action": {"const": "revoke"}, "previous_ref": ref, "reason": reason}),
    ]}


def _address(value, prefix):
    return isinstance(value, str) and len(value) <= 512 and re.fullmatch(re.escape(prefix) + ADDRESS, value) is not None


def validate_payload(payload):
    from .guarded_contracts import invalid, iri, positive, ref_shape, text

    action = payload.get("action")
    if action == "revoke" and set(payload) == REVOKE_FIELDS:
        ref_shape(payload["previous_ref"])
        if not text(payload["reason"], 4096):
            invalid()
        return
    if action != "issue" or set(payload) != ISSUE_FIELDS:
        invalid()
    ref_shape(payload["directory_ref"])
    if payload["previous_ref"] is not None:
        ref_shape(payload["previous_ref"])
    entity, pin = payload["entity"], payload["response_schema"]
    if (not isinstance(entity, dict) or set(entity) != {"iri", "type"}
            or not iri(entity["iri"]) or entity["type"] not in ENTITY_TYPES
            or not isinstance(pin, dict) or set(pin) != {"id", "sha256"}
            or not iri(pin["id"]) or not isinstance(pin["sha256"], str)
            or re.fullmatch("[a-f0-9]{64}", pin["sha256"]) is None
            or not identifier(payload["route_id"]) or not iri(payload["homeserver_id"])
            or not _address(payload["room_id"], "!") or not _address(payload["matrix_user_id"], "@")
            or any(not positive(payload[k]) for k in ("starts_at_ms", "ends_at_ms"))
            or payload["starts_at_ms"] >= payload["ends_at_ms"]):
        invalid()


def _case_scope(connection, case_id, value):
    row = connection.execute("SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?",
                             (value["object_id"], value["object_revision"])).fetchone()
    if row != (case_id,):
        raise ServiceError("not_found")


def binding_id(case_id, route):
    return "matrix-binding-" + content_digest([case_id, route["directory_ref"]["object_id"],
                                              route["route_id"], route["entity"]["iri"]])[:48]


def _directory_owner_binding(repository, connection, case_id, value):
    _case_scope(connection, case_id, value["directory_ref"])
    document = repository.read_ref(connection, value["directory_ref"], expected_type=ZN + "Artifact")
    if document["recordSchema"] != DIRECTORY_SCHEMA:
        raise ServiceError("semantic_mismatch")
    directory = validate_directory(
        document["record"], lambda ref, **kwargs: repository.read_ref(connection, ref, **kwargs), repository.profile)
    entity = value["entity"]
    route = next((row for row in directory["routes"] if row["route_id"] == value["route_id"]), None)
    if (route is None or route["transport"] != "matrix" or route["destination"] != value["room_id"]
            or route["response_schema"] != value["response_schema"] or entity not in directory["entities"]):
        raise ServiceError("semantic_mismatch")
    if route["recipient"] is not None and route["recipient"] != entity:
        raise ServiceError("semantic_mismatch")
    if route["role_id"] is not None:
        role = next(row for row in directory["roles"] if row["role_id"] == route["role_id"])
        if entity not in role["entities"]:
            raise ServiceError("semantic_mismatch")


def _retained_binding(repository, connection, case_id, reference):
    _case_scope(connection, case_id, reference)
    document = repository.read_ref(connection, reference, expected_type=ZN + "Artifact")
    record = document["record"]
    body = record.get("body")
    if (document["recordSchema"] != SOURCE_SCHEMA or record.get("kind") != KIND
            or not isinstance(body, dict) or body.get("schema") != SCHEMA
            or body["case_ref"]["canonical_id"] != case_id or body["revision"] != reference["canonical_version"]
            or binding_id(case_id, body) != reference["canonical_id"]):
        raise ServiceError("not_found")
    return body


def _current(repository, connection, binding_id):
    current = repository._current(connection, ZN + "Artifact", binding_id)
    return current.as_dict() if current is not None else None


def require_current_binding(repository, connection, case_id, reference, *, now_ms):
    """Verify an exact observation target inside the Service owner transaction."""
    retained = _retained_binding(repository, connection, case_id, reference)
    if (_current(repository, connection, reference["canonical_id"]) != reference or retained["status"] != "active"
            or type(now_ms) is not int or not retained["starts_at_ms"] <= now_ms < retained["ends_at_ms"]):
        raise ServiceError("forbidden")
    _directory_owner_binding(repository, connection, case_id, retained)
    return retained


def record_binding(repository, connection, *, payload, case_ref, request_ref, policy_ref,
                   actor_subject, actor_entity, command_digest, observed_at, now_ms):
    """Issue or revoke a binding after the guarded receiver authorizes this call."""
    from .guarded_storage import artifact_scope

    case_id = case_ref["canonical_id"]
    previous = payload["previous_ref"]
    revoked = payload["action"] == "revoke"
    if previous is not None:
        prior = _retained_binding(repository, connection, case_id, previous)
    if revoked:
        if prior["status"] != "active":
            raise ServiceError("invalid_transition")
        route = {key: prior[key] for key in ROUTE_FIELDS}
    else:
        route = {key: payload[key] for key in ROUTE_FIELDS}
        if route["ends_at_ms"] <= now_ms:
            raise ServiceError("approval_expired")
        _directory_owner_binding(repository, connection, case_id, route)
    local_id = binding_id(case_id, route)
    if _current(repository, connection, local_id) != previous:
        raise ServiceError("version_conflict")
    revision = previous["canonical_version"] + 1 if previous is not None else 1
    if revision > MAX_VERSION:
        raise ServiceError("invalid_transition")
    body = {**route, "schema": SCHEMA, "status": "revoked" if revoked else "active",
            "revision": revision, "previous_ref": previous, "reason": payload.get("reason"),
            "case_ref": case_ref, "request_ref": request_ref, "policy_ref": policy_ref,
            "owner_subject": actor_subject, "owner_entity": actor_entity,
            "native_command_digest": command_digest, "recorded_at_ms": now_ms}
    record = {"source_id": local_id, "kind": KIND, "media_type": "application/json",
              "body": body, "source_refs": [route["directory_ref"]]}
    value = repository._publish(connection, ZN + "Artifact", local_id, revision, SOURCE_SCHEMA, record, observed_at)
    artifact_scope(connection, value, case_id)
    return value
