"""Case-scoped native publication of the existing immutable directory profile."""
from .contracts import MAX_VERSION
from .errors import ServiceError
from .guarded_storage import artifact_scope
from .runtime_port import content_digest
from .semantic_profile import DIRECTORY_SCHEMA, ZN

OPERATION = "case.recipient-directory.publish"
PROVENANCE_SCHEMA = "service.case-recipient-directory-admission.v1"


def directory_id(case_id, content):
    """Qualified artifact identity, independent from the directory's raw content."""
    return "case-directory-" + content_digest([case_id, content["directory_id"]])[:48]


def _require_scope(connection, case_id, reference):
    for table in ("owner_case_artifacts", "owner_case_evidence"):
        row = connection.execute(
            f"SELECT 1 FROM {table} WHERE case_id=? AND object_id=? AND object_revision=?",
            (case_id, reference["object_id"], reference["object_revision"]),
        ).fetchone()
        if row is not None:
            return
    raise ServiceError("not_found")


def publish_directory(repository, connection, *, payload, case_ref, request_ref, policy_ref,
                      actor_subject, actor_entity, command_digest, observed_at):
    content = payload["content"]
    previous = payload["previous_ref"]
    repository.profile.validate(content, DIRECTORY_SCHEMA)
    case_id = case_ref["canonical_id"]
    local_id = directory_id(case_id, content)
    current = repository._current(connection, ZN + "Artifact", local_id)
    if (current.as_dict() if current is not None else None) != previous:
        raise ServiceError("version_conflict")
    revision = 1
    if previous is not None:
        _require_scope(connection, case_id, previous)
        prior = repository.read_ref(connection, previous, expected_type=ZN + "Artifact")
        provenance = prior["binding"].get("validation_context")
        if (prior["recordSchema"] != DIRECTORY_SCHEMA or not isinstance(provenance, dict)
                or provenance.get("schema") != PROVENANCE_SCHEMA
                or provenance["case_ref"]["canonical_id"] != case_id):
            raise ServiceError("not_found")
        revision = previous["canonical_version"] + 1
        if revision > MAX_VERSION:
            raise ServiceError("invalid_transition")
    for source_ref in content["source_refs"]:
        _require_scope(connection, case_id, source_ref)
    provenance = {
        "schema": PROVENANCE_SCHEMA, "case_ref": case_ref, "request_ref": request_ref,
        "policy_ref": policy_ref, "previous_ref": previous, "directory_sha256": content_digest(content),
        "native_command_digest": command_digest, "owner_subject": actor_subject, "owner_entity": actor_entity,
    }
    # The repository validates every directory rule and exact Artifact source.
    reference = repository._publish(connection, ZN + "Artifact", local_id, revision, DIRECTORY_SCHEMA,
                                    content, observed_at, validation_context=provenance)
    artifact_scope(connection, reference, case_id)
    return reference
