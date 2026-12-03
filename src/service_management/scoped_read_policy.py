"""Receiver-owned visibility for a separately verified native Service read."""

from hashlib import sha256
from math import isfinite
from pathlib import Path

from .authority import VerifiedCall
from .contracts import MAX_VERSION, canonical, identifier, load_json
from .errors import ServiceError
from .queries_v2 import QueryV2, ReadScope
from .store_identity import _private_read, _uuid


SCHEMA = "service.scoped-read-policy.v1"
GRANT_FIELDS = {"subject", "store", "namespaces", "operations", "recover_operations",
                "not_before_ms", "not_after_ms"}
STORE_FIELDS = {"store_id", "dataset_epoch", "activation_id"}


def _names(value):
    if type(value) is not list or len(value) > 64 or not all(identifier(name) for name in value):
        raise ValueError("invalid read scope names")
    if len(set(value)) != len(value):
        raise ValueError("read scope names must be unique")
    return tuple(sorted(value))


class FileScopedReadPolicy:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("read scope policy path must be absolute")

    def load(self):
        value = load_json(_private_read(self.path, limit=65536))
        if set(value) != {"schema", "grants"} or value["schema"] != SCHEMA:
            raise ValueError("unsupported read scope policy")
        rows = value["grants"]
        if type(rows) is not list or len(rows) > 64:
            raise ValueError("invalid scoped read grant list")
        grants = {}
        for grant in rows:
            if type(grant) is not dict or set(grant) != GRANT_FIELDS or not identifier(grant["subject"]):
                raise ValueError("invalid scoped read grant")
            subject, store = grant["subject"], grant["store"]
            if subject in grants or type(store) is not dict or set(store) != STORE_FIELDS or not all(_uuid(v) for v in store.values()):
                raise ValueError("read scope grants require unique subjects and an exact owner activation")
            start, end = grant["not_before_ms"], grant["not_after_ms"]
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= MAX_VERSION:
                raise ValueError("invalid scoped read permission window")
            namespaces = _names(grant["namespaces"])
            operations, recovery = _names(grant["operations"]), _names(grant["recover_operations"])
            if not namespaces or not operations or ("command.result.get" in operations) != bool(recovery):
                raise ValueError("explicit namespaces, operations and recovery operations required")
            epoch = sha256(canonical(grant).encode()).hexdigest()
            scope = ReadScope(epoch, namespace_ids=namespaces, operations=frozenset(operations),
                              recover_operations=frozenset(recovery), **store)
            grants[subject] = (scope, start, end)
        return grants

    def __call__(self, call, query, now):
        if (not isinstance(call, VerifiedCall) or call.mode != "verified_call" or call.replay is None
                or not isinstance(query, QueryV2) or type(now) not in (int, float) or not isfinite(now)):
            raise ServiceError("forbidden")
        grant = self.load().get(call.subject)
        if grant is None:
            raise ServiceError("forbidden")
        scope, start, end = grant
        if not start <= now * 1000 < end or query.operation not in scope.operations:
            raise ServiceError("forbidden")
        return scope
