"""Case-scoped discovery of proposals with receiver-attested generation evidence."""

import base64
import hashlib
import hmac
import json
import math

from .contracts import canonical, identifier
from .errors import ServiceError
from .procedure_origin import is_owner_origin
from .runtime_port import content_digest
from .semantic_profile import HANDLING_SCHEMA, SOURCE_SCHEMA, ZN

OPERATION = "case.plan.proposal.list"

_PROPOSALS = """
  FROM owner_case_artifacts a
  JOIN semantic_objects o ON o.object_id=a.object_id AND o.object_revision=a.object_revision
  JOIN semantic_objects e ON e.object_type=o.object_type AND e.canonical_version=1
    AND e.canonical_id='procedure-origin-' || substr(o.canonical_id, 10)
  JOIN owner_case_artifacts w ON w.case_id=a.case_id AND w.object_id=e.object_id AND w.object_revision=e.object_revision
  WHERE a.case_id=? AND o.object_type=? AND o.canonical_version=1
    AND substr(o.canonical_id, 1, 9)='artifact-'
    AND json_extract(o.ref_json, '$.schema_id')=?
    AND json_extract(e.ref_json, '$.schema_id')=?
"""


def _digest(key, body):
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def _position(cursor, *, key, binding, revision, now):
    if cursor is None:
        return None
    try:
        body, signature = cursor.split(".")
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        if not hmac.compare_digest(_digest(key, raw), signature):
            raise ValueError("unverified cursor")
        token = json.loads(raw)
        if (set(token) != {"binding", "revision", "position", "expires"} or token["binding"] != binding
                or type(token["position"]) is not int or token["position"] < 1
                or type(token["expires"]) not in {int, float} or not math.isfinite(token["expires"])
                or now >= token["expires"]):
            raise ValueError("invalid cursor")
    except (TypeError, ValueError, KeyError):
        raise ServiceError("invalid_cursor") from None
    if token["revision"] != revision:
        raise ServiceError("cursor_stale")
    return token["position"]


def _entry(repository, connection, proposal_ref, origin_ref, *, case_ref, request_ref, policy, open_initial):
    kind = ZN + "Artifact"
    document = repository.read_ref(connection, proposal_ref, expected_type=kind)
    origin_document = repository.read_ref(connection, origin_ref, expected_type=kind)
    content = document["record"]
    if document["recordSchema"] != HANDLING_SCHEMA or not is_owner_origin(origin_document):
        raise ServiceError("semantic_mismatch")
    proof = origin_document["record"]["body"]
    refs = content["source_refs"]
    support = proof.get("runtime_support")
    procedure = proof.get("procedure")
    if (not refs or refs[-1] != origin_ref or proof.get("classification") != "generated"
            or proof.get("proposal_artifact_id") != proposal_ref["canonical_id"]
            or proof.get("handling_sha256") != content_digest({**content, "source_refs": refs[:-1]})
            or proof.get("case_ref") != content["case_ref"] or proof.get("request_ref") != content["request_ref"]
            or content["case_ref"]["canonical_id"] != case_ref["canonical_id"]
            or content["request_ref"]["canonical_id"] != request_ref["canonical_id"]
            or origin_ref["dataset_epoch"] != proposal_ref["dataset_epoch"]
            or not isinstance(procedure, dict) or not identifier(procedure.get("procedure_id"))
            or procedure.get("pin") != content["runtime"]["pin"]
            or not isinstance(support, list) or not support
            or proof.get("runtime_support_sha256") != content_digest(support)):
        raise ServiceError("semantic_mismatch")
    eligible = (open_initial and content["case_ref"] == case_ref and content["request_ref"] == request_ref
                and proof.get("policy_ref") == policy and proposal_ref["dataset_epoch"] == case_ref["dataset_epoch"])
    return {"proposal_ref": proposal_ref, "origin_ref": origin_ref, "initial_release_candidate": eligible,
            "procedure_id": procedure["procedure_id"], "process_version": procedure["pin"]["process_version"]}


def list_proposals(repository, connection, query, *, observation, case, case_ref, request_ref,
                   policy, initial_release, verified, key, now):
    scope = verified.scope
    limit = query.payload["limit"]
    args = (case.id, ZN + "Artifact", HANDLING_SCHEMA, SOURCE_SCHEMA)
    maximum, total = connection.execute("SELECT max(a.rowid),count(*)" + _PROPOSALS, args).fetchone()
    binding = _digest(key, canonical([OPERATION, observation, case.id, verified.call.subject,
                                      scope.authority_epoch, scope.namespace_ids, scope.store_wide,
                                      sorted(scope.operations), limit]).encode())
    revision = _digest(key, canonical([maximum, total, case_ref, request_ref, policy, initial_release]).encode())
    last = _position(query.payload["cursor"], key=key, binding=binding, revision=revision, now=now)
    clause, position_args = (" AND a.rowid<?", (last,)) if last is not None else ("", ())
    rows = connection.execute("SELECT a.rowid,o.ref_json,e.ref_json" + _PROPOSALS + clause
                              + " ORDER BY a.rowid DESC LIMIT ?", (*args, *position_args, limit + 1)).fetchall()
    candidates = [_entry(repository, connection, json.loads(proposal), json.loads(origin),
                         case_ref=case_ref, request_ref=request_ref, policy=policy, open_initial=initial_release)
                  for _, proposal, origin in rows[:limit]]
    cursor = None
    if len(rows) > limit:
        raw = canonical({"binding": binding, "revision": revision, "position": rows[limit - 1][0], "expires": now + 900}).encode()
        cursor = base64.urlsafe_b64encode(raw).decode().rstrip("=") + "." + _digest(key, raw)
    return {"case_id": case.id, "owner_observation": observation, "rows": candidates,
            "next_cursor": cursor, "visibility_revision": revision, "complete": cursor is None}
