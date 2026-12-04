"""Exact owner evidence for a Case Matrix delivery and its authenticated reply."""
from copy import deepcopy
from hashlib import sha256
import json
import re
from typing import Protocol
from urllib.parse import urlsplit

from . import guarded_storage as gs
from .contracts import _closed, canonical, identifier
from .errors import ServiceError
from .matrix_response_profile import supports_matrix_response_schema, validate_matrix_response
from .matrix_sender_binding import require_current_binding
from .runtime_port import RuntimeCallError, content_digest, json_value, runtime_id
from .semantic_profile import SOURCE_SCHEMA, ZN

DELIVERY = "case.matrix.delivery.record"
RESPONSE = "case.matrix.response.record"
LOOKUP = "case.matrix.delivery.lookup"
DELIVERY_SCHEMA = "service.case-matrix-delivery-evidence.v1"
RESPONSE_SCHEMA = "service.case-matrix-response-evidence.v1"
DISPATCH_TYPE = "org.zenith.frank.case_dispatch.v1"
RESPONSE_TYPE = "org.zenith.frank.case_response.v1"
_RESPONSE_BODY = "frank.case-dispatch-response.v1"
DELIVERY_FIELDS = frozenset(("request_version", "policy_ref", "release_id", "delivery_id", "intent_sha256"))
RESPONSE_FIELDS = frozenset(("request_version", "policy_ref", "delivery_ref", "source_event"))
SOURCE_EVENT_FIELDS = ("homeserver_id", "room_id", "event_id")
ROUTE_FIELDS = ("route_id", "directory_ref", "sender_binding_ref", "matrix_user_id", "room_id", "homeserver_id",
                "response_schema", "starts_at_ms", "ends_at_ms")


class FrankAckReader(Protocol):
    """Return authenticated committed evidence of an owner-admitted Frank intent for this Case scope."""

    def read_ack(self, *, delivery_id: str, intent_sha256: str, subject: str, case_ref: dict) -> dict:
        ...


class MatrixEventReader(Protocol):
    """Return the original authenticated Matrix message for an authorized Case scope."""

    def read_event(self, *, source_event: dict, subject: str, case_ref: dict) -> dict:
        ...


def _token_schema(prefix):
    return {"type": "string", "maxLength": 512,
            "pattern": r"^" + re.escape(prefix) + r"[^\s\x00-\x1f\x7f]+(?![\s\S])"}


def _source_schema(iri):
    return _closed({"homeserver_id": iri, "room_id": _token_schema("!"), "event_id": _token_schema("$")})


def payload_schemas(ref, positive, identity, iri, digest):
    common = {"request_version": positive, "policy_ref": ref}
    return {
        DELIVERY: _closed({**common, "release_id": identity,
                           "delivery_id": {"type": "string", "pattern": r"^case-delivery-[a-f0-9]{64}(?![\s\S])"},
                           "intent_sha256": digest}),
        RESPONSE: _closed({**common, "delivery_ref": ref,
                           "source_event": _source_schema(iri)}),
    }


def lookup_schemas(common, ref, positive, identity, iri, digest):
    correlation = {"type": "string", "pattern": r"^case-response-[a-f0-9]{64}(?![\s\S])"}
    source = _source_schema(iri)
    route = _closed({"route_id": identity, "directory_ref": ref, "sender_binding_ref": ref,
                     "matrix_user_id": _token_schema("@"), "room_id": _token_schema("!"), "homeserver_id": iri,
                     "response_schema": _closed({"id": iri, "sha256": digest}),
                     "starts_at_ms": positive, "ends_at_ms": positive})
    return (_closed({"ack_source": source, "correlation_id": {"anyOf": [correlation, {"type": "null"}]}}),
            _closed({**common, "ack_source": source, "delivery_ref": ref, "case_ref": ref,
                     "request_version": positive, "policy_ref": ref, "release_id": identity, "plan_ref": ref,
                     "node_id": identity, "correlation_id": correlation, "route": route,
                     "recipient": _closed({"iri": iri, "type": {"enum": ["zn:Entity", "zn:Person", "zn:Agent"]}})}))


def _exact(value, keys):
    return type(value) is dict and value.keys() == set(keys)


def _token(value, prefix, maximum=512):
    return (type(value) is str and len(prefix) < len(value) <= maximum
            and value.startswith(prefix) and not re.search(r"[\s\x00-\x1f\x7f]", value))


def _digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _valid_source(source):
    from .guarded_contracts import iri
    return (_exact(source, SOURCE_EVENT_FIELDS) and iri(source["homeserver_id"])
            and _token(source["room_id"], "!") and _token(source["event_id"], "$"))


def validate_lookup(payload):
    _reject(_exact(payload, ("ack_source", "correlation_id")) and _valid_source(payload["ack_source"]), "invalid_command")
    correlation = payload["correlation_id"]
    _reject(correlation is None or type(correlation) is str
            and re.fullmatch(r"case-response-[a-f0-9]{64}", correlation) is not None, "invalid_command")


def validate_payload(operation, payload):
    from .guarded_contracts import invalid, ref_shape
    if operation == DELIVERY:
        if (not identifier(payload["release_id"]) or not _digest(payload["intent_sha256"])
                or type(payload["delivery_id"]) is not str
                or re.fullmatch(r"case-delivery-[a-f0-9]{64}", payload["delivery_id"]) is None):
            invalid()
    else:
        ref_shape(payload["delivery_ref"])
        if not _valid_source(payload["source_event"]):
            invalid()


def _reject(condition, code="semantic_mismatch"):
    if not condition:
        raise ServiceError(code)


def _observation(value):
    try:
        json_value(value)
        raw = canonical(value).encode()
        if type(value) is not dict or len(raw) > 262144:
            raise ValueError("bounded Matrix observation required")
        return json.loads(raw)
    except (ServiceError, ValueError, TypeError, RecursionError):
        raise ServiceError("runtime_contract") from None


def _read(reader, method, **scope):
    call = getattr(reader, method, None)
    if not callable(call):
        raise ServiceError("unsupported_capability")
    try:
        value = call(**deepcopy(scope))
    except RuntimeCallError as error:
        if error.code in ("forbidden", "not_found"):
            raise ServiceError(error.code) from None
        raise ServiceError("runtime_unavailable" if error.retryable or error.uncertain else "runtime_contract") from None
    except PermissionError:
        raise ServiceError("forbidden") from None
    except OSError:
        raise ServiceError("runtime_unavailable") from None
    except ValueError:
        raise ServiceError("runtime_contract") from None
    return _observation(value)


def read_ack(reader, *, delivery_id, intent_sha256, subject, case_ref):
    value = _read(reader, "read_ack", delivery_id=delivery_id, intent_sha256=intent_sha256,
                  subject=subject, case_ref=case_ref)
    _reject(_exact(value, ("intent", "state", "ack")), "runtime_contract")
    _reject(value["state"] == "acknowledged", "invalid_transition")
    intent, ack = value["intent"], value["ack"]
    validate_dispatch_intent(intent, delivery_id=delivery_id, intent_sha256=intent_sha256)
    route = intent["owner_scope"]["route"]
    expected_ack = {"schema": "frank.case-matrix-ack.v1", "delivery_id": delivery_id,
                    "correlation_id": intent["correlation_id"], "intent_sha256": intent_sha256,
                    "homeserver_id": route["homeserver_id"], "room_id": route["room_id"]}
    _reject(_exact(ack, (*expected_ack, "event_id")) and _token(ack["event_id"], "$")
            and all(ack[key] == expected for key, expected in expected_ack.items()), "runtime_contract")
    return value


def validate_dispatch_intent(intent, *, delivery_id, intent_sha256):
    from .guarded_contracts import iri, positive, ref_shape

    _reject(_exact(intent, ("schema", "delivery_id", "correlation_id", "slot", "owner_scope", "account", "message_bytes"))
            and intent["schema"] == "frank.case-matrix-intent.v1" and content_digest(intent) == intent_sha256,
            "runtime_contract")
    scope, account = intent["owner_scope"], intent["account"]
    _reject(_exact(scope, ("service_store", "case_ref", "proposal_ref", "plan_ref", "release_id", "release_sha256",
                          "node_id", "node_sha256", "admission_id", "message_sha256", "recipient", "route")),
            "runtime_contract")
    _reject(_exact(scope["service_store"], ("store_id", "dataset_epoch", "activation_id"))
            and _exact(scope["route"], ROUTE_FIELDS)
            and all(identifier(scope[key]) for key in ("release_id", "node_id")) and runtime_id(scope["admission_id"])
            and all(_digest(scope[key]) for key in ("release_sha256", "node_sha256", "message_sha256")),
            "runtime_contract")
    route = scope["route"]
    try:
        for reference in (scope["case_ref"], scope["proposal_ref"], scope["plan_ref"],
                          route["directory_ref"], route["sender_binding_ref"]):
            ref_shape(reference)
    except ServiceError:
        raise ServiceError("runtime_contract") from None
    pin = route["response_schema"]
    recipient = scope["recipient"]
    _reject(_exact(pin, ("id", "sha256")) and iri(pin["id"]) and _digest(pin["sha256"])
            and _exact(recipient, ("iri", "type")) and iri(recipient["iri"])
            and recipient["type"] in ("zn:Entity", "zn:Person", "zn:Agent")
            and identifier(route["route_id"]) and _token(route["matrix_user_id"], "@")
            and _token(route["room_id"], "!") and iri(route["homeserver_id"])
            and positive(route["starts_at_ms"]) and positive(route["ends_at_ms"])
            and route["starts_at_ms"] < route["ends_at_ms"], "runtime_contract")
    _reject(_exact(account, ("integration_id", "homeserver", "homeserver_id", "account_id", "device_id"))
            and account["homeserver_id"] == route["homeserver_id"] and _token(account["account_id"], "@", 1024)
            and runtime_id(account["integration_id"]) and type(account["device_id"]) is str
            and 0 < len(account["device_id"]) <= 1024 and iri(account["homeserver"]), "runtime_contract")
    try:
        address = urlsplit(account["homeserver"])
    except ValueError:
        raise ServiceError("runtime_contract") from None
    _reject(address.scheme == "https" and address.hostname and not
            (address.username or address.password or address.path or address.query or address.fragment),
            "runtime_contract")
    slot = content_digest({
        "service_store": {key: scope["service_store"][key] for key in ("store_id", "dataset_epoch")},
        "case_id": scope["case_ref"]["canonical_id"], "release_id": scope["release_id"], "node_id": scope["node_id"],
    })
    expected_delivery = "case-delivery-" + content_digest({"slot": slot, "admission_id": scope["admission_id"]})
    correlation = "case-response-" + content_digest(expected_delivery)
    _reject((intent["slot"], intent["delivery_id"], intent["correlation_id"], delivery_id)
            == (slot, expected_delivery, correlation, expected_delivery), "runtime_contract")
    raw = intent["message_bytes"]
    _reject(type(raw) is str and 0 < len(raw.encode()) <= 262144, "runtime_contract")
    message = _observation(json_message(raw))
    dispatch = {"delivery_id": expected_delivery, "correlation_id": correlation,
                "case_id": scope["case_ref"]["canonical_id"], "release_id": scope["release_id"],
                "plan_sha256": scope["plan_ref"]["sha256"], "node_id": scope["node_id"],
                "route_id": route["route_id"], "response_schema": pin}
    _reject(_exact(message, ("msgtype", "body", DISPATCH_TYPE)) and message["msgtype"] == DISPATCH_TYPE
            and canonical(message) == raw and message[DISPATCH_TYPE] == dispatch
            and type(message["body"]) is str and 0 < len(message["body"]) <= 32768
            and sha256(message["body"].encode()).hexdigest() == scope["message_sha256"], "runtime_contract")
    return message


def json_message(raw):
    try:
        return json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        raise ServiceError("runtime_contract") from None


def read_event(reader, *, source_event, subject, case_ref):
    return _read(reader, "read_event", source_event=source_event, subject=subject, case_ref=case_ref)


def event_artifact_id(source_event):
    # Both kinds share the same uniqueness domain. The same Matrix event cannot
    # acquire a second identity in another Case or with a different evidence role.
    return "case-matrix-event-" + content_digest([source_event[key] for key in SOURCE_EVENT_FIELDS])[:48]


def lookup_delivery(repository, tx, context, *, store, payload, now_ms):
    """Current guarded dispatch projection from one already-committed ACK event."""
    case, request, policy, _, case_ref, _ = context
    source, correlation = payload["ack_source"], payload["correlation_id"]
    connection = tx._connection
    value = repository._current(connection, ZN + "Artifact", event_artifact_id(source))
    _reject(value is not None, "not_found")
    delivery_ref = value.as_dict()
    artifact = load_delivery(repository, connection, case.id, delivery_ref)
    observation = artifact["observation"]
    ack, scope = observation["ack"], observation["intent"]["owner_scope"]
    _reject(source == artifact["source_event"] == {key: ack[key] for key in SOURCE_EVENT_FIELDS}
            and (correlation is None or ack["correlation_id"] == correlation), "not_found")
    release = selected_release(tx, context, artifact["release_id"])
    check_owner_scope(repository, tx, context, store=store, release=release, observation=observation, now_ms=now_ms)
    return {"case_id": case.id, "owner_observation": store, "ack_source": source, "delivery_ref": delivery_ref,
            "case_ref": case_ref, "request_version": request.version, "policy_ref": policy,
            "release_id": scope["release_id"], "plan_ref": scope["plan_ref"], "node_id": scope["node_id"],
            "correlation_id": ack["correlation_id"], "route": scope["route"], "recipient": scope["recipient"]}


def selected_release(tx, context, release_id):
    case, request, policy, *_ = context
    release = gs.read_record(tx._connection, "owner_guarded_releases", release_id)
    _reject(release is not None and release["case_id"] == case.id, "not_found")
    _reject(release["plan_id"] == case.current_plan_revision_id and release["request_version"] == request.version
            and release["policy_ref"] == policy and release["plan_ref"] is not None
            and release["proposal_ref"] is not None and release["decision_ref"] is not None, "version_conflict")
    return release


def check_owner_scope(repository, tx, context, *, store, release, observation, now_ms):
    """Rebuild authorization from the current Service-owned Case and route."""
    check_dispatch_scope(repository, tx, context, store=store, release=release,
                         scope=observation["intent"]["owner_scope"], now_ms=now_ms)


def check_dispatch_scope(repository, tx, context, *, store, release, scope, now_ms):
    route = scope["route"]
    _reject(scope["service_store"] == store and scope["case_ref"] == context[4]
            and scope["release_id"] == release["release_id"] and scope["release_sha256"] == gs.digest(release)
            and [scope[key] for key in ("plan_ref", "proposal_ref")] == [release[key] for key in ("plan_ref", "proposal_ref")])
    connection = tx._connection
    native = tx.get_revision(release["plan_id"])
    _reject(native is not None and repository.validate_plan_projection(connection, native) == scope["plan_ref"])
    plan = repository.read_ref(connection, scope["plan_ref"], expected_type="CasePlan")
    proposal = repository.read_ref(connection, scope["proposal_ref"], expected_type="Artifact")
    content = plan["record"]["content"]["value"]
    _reject(content == proposal["record"]
            and plan["binding"]["validation_context"]["decision_ref"] == release["decision_ref"])
    graph = content["handling_graph"]
    _reject(graph is not None)
    node = next((node for node in graph["nodes"] if node["id"] == scope["node_id"]), None)
    _reject(node is not None and content_digest(node) == scope["node_sha256"])
    responsibility = node["responsibility"]
    _reject(responsibility is not None
            and responsibility["route"] == {"source_ref": route["directory_ref"], "route_id": route["route_id"],
                                            "transport": "matrix"}
            and (responsibility["entity"] is None or responsibility["entity"] == scope["recipient"]))
    binding = require_current_binding(repository, connection, context[0].id, route["sender_binding_ref"], now_ms=now_ms)
    _reject(binding["entity"] == scope["recipient"]
            and all(binding[key] == route[key] for key in ROUTE_FIELDS if key != "sender_binding_ref"))
    directory = repository._current(connection, ZN + "Artifact", route["directory_ref"]["canonical_id"])
    _reject(directory is not None and directory.as_dict() == route["directory_ref"], "forbidden")


def check_response(repository, *, source, observation, event_observation, now_ms):
    from .guarded_contracts import positive

    scope, ack = observation["intent"]["owner_scope"], observation["ack"]
    route = scope["route"]
    _reject(_exact(event_observation, ("homeserver_id", "room_id", "event")), "runtime_contract")
    _reject(all(event_observation[key] == ack[key] == source[key] for key in ("homeserver_id", "room_id")), "forbidden")
    event = event_observation["event"]
    _reject(type(event) is dict and event.get("event_id") == source["event_id"] != ack["event_id"]
            and event.get("room_id", source["room_id"]) == source["room_id"]
            and event.get("sender") == route["matrix_user_id"] and event.get("type") == "m.room.message"
            and "state_key" not in event, "forbidden")
    stamp, unsigned, content = event.get("origin_server_ts"), event.get("unsigned", {}), event.get("content")
    _reject(positive(stamp) and route["starts_at_ms"] <= stamp < route["ends_at_ms"] and stamp <= now_ms,
            "forbidden")
    _reject(type(unsigned) is dict and "redacted_because" not in unsigned and type(content) is dict)
    relation = content.get("m.relates_to")
    _reject(type(relation) is dict and relation.get("rel_type") not in ("m.replace", "m.annotation", "m.reference")
            and relation.get("m.in_reply_to") == {"event_id": ack["event_id"]})
    response = content.get(RESPONSE_TYPE)
    expected = {"schema": _RESPONSE_BODY, "correlation_id": ack["correlation_id"], "case_id": scope["case_ref"]["canonical_id"],
                "release_id": scope["release_id"], "plan_sha256": scope["plan_ref"]["sha256"],
                "node_id": scope["node_id"], "route_id": route["route_id"]}
    _reject(_exact(response, (*expected, "result")) and len(canonical(response).encode()) <= 8192
            and all(response[key] == value for key, value in expected.items()))
    pin = route["response_schema"]
    _reject(supports_matrix_response_schema(repository.profile, pin))
    validate_matrix_response(repository.profile, pin, response["result"])
    return response["result"]


def load_delivery(repository, connection, case_id, reference):
    row = connection.execute("SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?",
                             (reference["object_id"], reference["object_revision"])).fetchone()
    _reject(row == (case_id,), "not_found")
    doc = repository.read_ref(connection, reference, expected_type="Artifact")
    value = doc["record"]
    _reject(doc["recordSchema"] == SOURCE_SCHEMA and value.get("kind") == "outcome"
            and isinstance(value.get("body"), dict) and value["body"].get("schema") == DELIVERY_SCHEMA,
            "not_found")
    body = value["body"]
    _reject(body["case_ref"]["canonical_id"] == case_id and event_artifact_id(body["source_event"]) == reference["canonical_id"],
            "not_found")
    return body


def publish_event(repository, connection, *, source, case_id, body, references, observed_at):
    artifact_id = event_artifact_id(source)
    _reject(repository._current(connection, ZN + "Artifact", artifact_id) is None, "idempotency_conflict")
    record = {"source_id": artifact_id, "kind": "outcome", "media_type": "application/json",
              "body": body, "source_refs": references}
    reference = repository.publish_artifact(connection, record, artifact_id=artifact_id,
                                            content_schema=SOURCE_SCHEMA, observed_at=observed_at)
    gs.artifact_scope(connection, reference, case_id)
    return reference
