"""Service startup composition for one owner-reviewed Procedure publication scope."""

from pathlib import Path

from .client_intake import UnknownAdmissionOutcome
from .contracts import canonical, identifier, load_json
from .errors import ServiceError
from .guarded_contracts import ref_shape
from .procedure_origin import PUBLICATION_GET
from .semantic_profile import ZN
from .store_identity import store_selector
from .wallet_service_authority import (CastaliaWalletRuntimeAuthority, HEX64, _read_pinned,
    MAX_CONFIGURATION_BYTES, MAX_EXECUTABLE_BYTES)


def _exact(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise ServiceError("forbidden")
    return value


class _ProcedureReadAuthority(CastaliaWalletRuntimeAuthority):
    def __init__(self, *, store, resource, **selection):
        self.store, self.resource = store, resource
        super().__init__(**selection)

    def _check_profile(self):
        _read_pinned(self.executable, self.executable_sha256, MAX_EXECUTABLE_BYTES, executable=True)
        profile = load_json(_read_pinned(self.configuration, self.configuration_sha256,
                                         MAX_CONFIGURATION_BYTES, executable=False))
        _exact(profile, ("schema", "native_configuration", "native_configuration_sha256",
                         "wallet_root", "application", "store_binding", "expected_state", "runtime_procedure"))
        expected = {"expected_store": self.store, "grants": [{"operation": f"runtime.{PUBLICATION_GET}.v1", "resource": self.resource}]}
        if (profile["schema"] != "castalia.wallet-service-command.runtime-procedure.v1"
                or profile["application"] != "runtime" or not isinstance(profile["store_binding"], dict)
                or profile["store_binding"].get("application") != "runtime"
                or profile["runtime_procedure"] != expected):
            raise ServiceError("forbidden")

    def issue(self, command):
        raise ServiceError("forbidden")

    resume = issue

    def __call__(self, query):
        from process_runtime_client.procedure_contract import resource_for, validate_wire
        validate_wire(query, "query")
        if (query["operation"] != PUBLICATION_GET or query["expected_store"] != self.store
                or resource_for(query) != self.resource):
            raise ServiceError("forbidden")
        return self._invoke_runtime("query", canonical(query).encode("utf-8"))


def load_procedure_origin_reader(file, sha256, *, timeout=5):
    from process_runtime_client.procedure import ProcedureClient

    path = Path(file)
    if not isinstance(sha256, str) or HEX64.fullmatch(sha256) is None:
        raise ServiceError("forbidden")

    def current():
        return _read_pinned(path, sha256, MAX_CONFIGURATION_BYTES, executable=False)

    config = _exact(load_json(current()), ("schema", "endpoint", "native_subject", "case_ref",
        "runtime_store", "namespace", "procedure_id", "wallet"))
    if config["schema"] != "service.procedure-origin-reader.v1" or not identifier(config["native_subject"]):
        raise ServiceError("forbidden")
    case_ref = config["case_ref"]
    ref_shape(case_ref)
    if case_ref["object_type"] != ZN + "Case":
        raise ServiceError("forbidden")
    store = store_selector(config["runtime_store"])
    namespace, procedure_id = config["namespace"], config["procedure_id"]
    if not all(isinstance(name, str) and 0 < len(name) <= 64 and identifier(name) and name[0].islower()
               for name in (namespace, procedure_id)):
        raise ServiceError("forbidden")
    wallet = _exact(config["wallet"], ("executable", "executable_sha256", "configuration", "configuration_sha256"))
    authority = _ProcedureReadAuthority(store=store, resource=f"procedures/{namespace}/sources/{procedure_id}",
                                        timeout=timeout, **wallet)
    client = ProcedureClient(config["endpoint"], timeout=timeout)

    class ScopedPublicationReader:
        def query(self, request, *, subject, case_ref):
            if subject != config["native_subject"] or case_ref != config["case_ref"]:
                raise ServiceError("forbidden")
            current()
            try:
                return client.query(request, evidence=authority(request))
            except UnknownAdmissionOutcome:
                raise ServiceError("runtime_unavailable") from None
            finally:
                current()

    return ScopedPublicationReader()
