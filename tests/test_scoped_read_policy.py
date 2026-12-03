from dataclasses import replace
from uuid import uuid4

import pytest

from service_management import __main__
from service_management.application import Service
from service_management.authority import AUDIENCE, ReplayScope, VerifiedCall
from service_management.contracts import canonical
from service_management.domain import Case, ServiceRequest
from service_management.errors import ServiceError
from service_management.queries_v2 import QueryV2, ScopedReadVerifier, register_namespace
from service_management.scoped_read_policy import FileScopedReadPolicy, SCHEMA
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.store_identity import StoreIdentity


def save(path, value):
    path.write_text(canonical(value))
    path.chmod(0o600)


@pytest.fixture
def reader(tmp_path):
    database = tmp_path.resolve() / "service.sqlite"
    SQLiteUnitOfWork(database)
    identity = StoreIdentity(database)
    plan = database.with_name("identity-plan.json")
    identity.plan(plan)
    identity.apply(plan)
    store = SQLiteUnitOfWork(database)
    metadata = identity.read()
    store_binding = {key: getattr(metadata, key) for key in ("store_id", "dataset_epoch", "activation_id")}
    scope_path = database.with_name("read-policy.json")
    policy = {"schema": SCHEMA, "grants": [
        {"subject": "fixture-reader", "store": store_binding, "namespaces": ["visible"],
         "operations": ["case.inspect"], "recover_operations": [],
         "not_before_ms": 1_000_000, "not_after_ms": 1_060_000},
    ]}
    save(scope_path, policy)
    for prefix in ("visible", "hidden"):
        register_namespace(store, prefix, prefix + "-")
        now = "2026-12-01T00:00:00Z"
        request = ServiceRequest(prefix + "-request", "Summary", "Details", "accepted", 1, now, now,
                                 "Qualified", "Accepted", case_id=prefix + "-case")
        case = Case(prefix + "-case", request.id, "Obligation", "open", 1, now, now)
        store.transact(lambda tx: (tx.insert_request(request), tx.insert_case(case)))
    return store, store_binding, scope_path, policy


class FixtureNative:
    def __init__(self, hook=lambda count: None):
        self.hook = hook
        self.count = 0

    def verify(self, query, evidence, now):
        self.count += 1
        self.hook(self.count)
        if evidence != b"fixture-native-evidence":
            raise ServiceError("forbidden")
        return VerifiedCall("fixture-reader", AUDIENCE, query.digest, now + 60, "verified_call",
                            ReplayScope("01" * 16, 112, "02" * 12))


def query(binding, *, case="visible-case", operation="case.inspect", payload=None):
    return {"schema": "service.query.v2", "request_id": "read-original", "operation": operation,
            "resource": {"kind": "Case", "id": case},
            "expected_store": {key: binding[key] for key in ("store_id", "dataset_epoch")},
            "payload": payload if payload is not None else {}}


def run(service, value):
    return service.query_v2(canonical(value).encode(), b"fixture-native-evidence")


def denied(code, action, *args):
    with pytest.raises(ServiceError) as failure:
        action(*args)
    assert failure.value.code == code


def test_current_scope_binds_subject_store_activation_namespace_and_operation(reader):
    store, binding, path, policy = reader
    verification = ScopedReadVerifier(FixtureNative(), FileScopedReadPolicy(path))
    service = Service(store, read_verifier=verification, clock=lambda: 1001)
    denied("not_found", run, service, query(binding, case="hidden-case"))
    denied("forbidden", run, service, query(binding, operation="case.activity", payload={"limit": 2, "after_sequence": 0}))
    policy["grants"][0]["store"] = {**binding, "activation_id": str(uuid4())}
    save(path, policy)
    denied("forbidden", run, service, query(binding))
    policy["grants"][0]["store"] = binding
    save(path, policy)
    assert run(service, query(binding))["data"]["case"]["id"] == "visible-case"


def test_mid_read_revocation_denies_the_result_and_does_not_consume_the_nonce(reader):
    store, binding, path, policy = reader

    def revoke(second):
        if second == 2:
            save(path, {"schema": SCHEMA, "grants": []})

    verification = ScopedReadVerifier(FixtureNative(revoke), FileScopedReadPolicy(path))
    service = Service(store, read_verifier=verification, clock=lambda: 1001)
    denied("forbidden", run, service, query(binding))
    save(path, policy)
    assert run(service, query(binding))["data"]["case"]["id"] == "visible-case"
    denied("forbidden", run, service, query(binding))


def test_missing_expired_or_unqualified_scope_denies_and_recovery_is_explicit(reader):
    _, binding, path, policy = reader
    action = QueryV2.parse(canonical(query(binding)).encode())
    original = FixtureNative().verify(action, b"fixture-native-evidence", 1001)
    scope_policy = FileScopedReadPolicy(path)
    assert not scope_policy(original, action, 1001).recover_operations
    for call, now in [(replace(original, mode="local_dev_untrusted"), 1001),
                      (replace(original, subject="another-reader"), 1001), (original, 1060)]:
        denied("forbidden", scope_policy, call, action, now)
    policy["grants"][0]["operations"].append("command.result.get")
    save(path, policy)
    with pytest.raises(ValueError, match="recovery operations required"):
        scope_policy.load()
    policy["grants"][0]["recover_operations"] = ["case.plan.approve-and-release"]
    save(path, policy)
    assert scope_policy(original, action, 1001).recover_operations == {"case.plan.approve-and-release"}
    path.chmod(0o644)
    with pytest.raises(ServiceError):
        scope_policy.load()


def test_cli_refuses_new_read_scope_without_native_receiver_before_storage(tmp_path, monkeypatch):
    database = tmp_path / "untouched.db"
    monkeypatch.setattr("sys.argv", ["service-management", "--database", str(database), "--read-scope-policy", "/unused.json"])
    with pytest.raises(SystemExit) as denied:
        __main__.main()
    assert denied.value.code == 2
    assert not database.exists()


def test_cli_composes_explicit_scope_with_the_same_native_verifier(reader, monkeypatch):
    from dataclasses import asdict
    from test_native_authority import policy as fixture_native_policy

    store, _, path, _ = reader
    native = fixture_native_policy()
    native_path = path.with_name("receiver.json")
    save(native_path, {"schema": "service.receiver-policy.v1", "audience": AUDIENCE,
                      "keys": [asdict(key) for key in native.keys],
                      "descriptors": [asdict(item) for item in native.descriptors],
                      "rules": [asdict(rule) for rule in native.rules], "revoked_subject_keys": []})

    class Composed(Exception):
        pass

    def inspect(config, *, inbound_verifier, read_verifier, runtime_authority):
        assert read_verifier.native_verifier is inbound_verifier
        assert read_verifier.scope_resolver.path == path
        assert config.identity_mode == "required"
        raise Composed

    monkeypatch.setattr(__main__, "build_application", inspect)
    monkeypatch.setattr("sys.argv", ["service-management", "--database", str(store.database),
                        "--identity-mode", "required", "--read-scope-policy", str(path),
                        "--receiver-policy", str(native_path), "--native-verifier", "/fixture-verifier",
                        "--native-verifier-sha256", "a" * 64])
    with pytest.raises(Composed):
        __main__.main()
