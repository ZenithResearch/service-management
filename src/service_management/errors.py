"""Stable public failures; storage and authority details never become wire text."""

ERRORS = {
    'unsupported_capability': (409, 'This dataset has not enabled the requested owner read capability.'),
    'invalid_cursor': (400, 'The cursor is invalid for this reader, scope or observation.'),
    'cursor_stale': (409, 'Visible data changed; refresh this authorized collection.'),

    'store_identity_migration_required': (409, 'This legacy dataset requires an explicit owner identity migration.'),
    'store_activation_required': (409, 'This dataset has no admitted owner activation.'),
    'store_identity_mismatch': (409, 'The dataset does not match its admitted identity or physical activation.'),
    'unsafe_store_identity': (409, 'Owner identity artifacts are not safely bound.'),
    'invalid_store_identity': (409, 'The dataset identity metadata is invalid.'),
    'invalid_store_alias': (409, 'The declared historical identity mapping is invalid or conflicting.'),
    'identity_plan_exists': (409, 'The owner migration artifact already exists.'),
    'invalid_identity_plan': (409, 'The owner migration plan is invalid.'),
    'identity_backup_changed': (409, 'The reviewed migration backup no longer matches.'),
    'identity_recovery_required': (409, 'Complete the original owner identity operation first.'),
    'identity_source_changed': (409, 'The dataset changed after the owner migration was reviewed.'),
    'store_already_identified': (409, 'This dataset already has an owner identity.'),
    'unsupported_store_schema': (409, 'The dataset schema is not supported by this operation.'),

    "invalid_command": (400, "The command does not match service.command.v1."),
    "invalid_json": (400, "The request must contain bounded, unambiguous UTF-8 JSON."),
    "forbidden": (403, "The command is not authorized."),
    "not_found": (404, "The service resource does not exist."),
    "version_conflict": (409, "The expected resource version is stale."),
    "resource_conflict": (409, "The resource identity is already in use."),
    "idempotency_conflict": (409, "The request identity was committed with different content."),
    "invalid_transition": (409, "The command is not valid in the current lifecycle state."),
    "already_converted": (409, "The accepted request already has a Case."),
    "storage_unavailable": (503, "Canonical service storage is unavailable."),
    "internal_error": (500, "The command could not be completed."),
    "runtime_unavailable": (503, "The runtime boundary is unavailable."),
    "runtime_rejected": (409, "The runtime boundary rejected this operation."),
    "runtime_contract": (502, "The runtime response does not match the required contract."),
    "handoff_unresolved": (409, "The previous runtime handoff must be reconciled first."),
    "invalid_carry_forward": (409, "Selected output evidence cannot satisfy this replacement plan."),
    "invalid_plan_inputs": (400, "Inputs do not match the selected published process."),
    "projection_gap": (409, "The progress projection requires replay from retained runtime events."),
}


class ServiceError(Exception):
    def __init__(self, code: str, *, details: dict | None = None):
        self.code = code
        self.status, self.message = ERRORS[code]
        self.details = details or {}
        self.request_id = None
        super().__init__(self.message)

    def envelope(self, request_id: str | None = None) -> dict:
        return {
            "schema": "service.error.v1", "request_id": request_id or self.request_id,
            "error": {"code": self.code, "message": self.message, "details": self.details},
        }
