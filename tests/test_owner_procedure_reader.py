"""Only a pinned publication query can leave the Service owner proof port."""

from copy import deepcopy
import hashlib
from subprocess import CompletedProcess
from unittest.mock import patch

from service_management.contracts import canonical
from service_management.owner_procedure_reader import load_procedure_origin_reader
import test_procedure_origin as procedure_fixtures


def private_json(path, value):
    raw = canonical(value).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


def test_exact_pinned_procedure_reader_is_read_only_and_case_scoped():
    fixture = procedure_fixtures.GeneratedProposalTests()
    fixture.setUp()
    try:
        owner = fixture.owner
        root = owner.root
        signer = root / "fixture-issuer"
        signer.write_bytes(b"fixture authority binary")
        signer.chmod(0o700)
        config_file, profile_file = root / "reader.json", root / "wallet.json"
        origin, store = fixture.origin, fixture.binding
        ref = fixture.content["case_ref"]
        config = {"schema":"service.procedure-origin-reader.v1", "endpoint":"http://127.0.0.1:9010",
                  "native_subject":"operator", "case_ref":ref, "runtime_store":store,
                  "namespace":origin["namespace"], "procedure_id":origin["procedure_id"],
                  "wallet":{"executable":str(signer), "executable_sha256":hashlib.sha256(signer.read_bytes()).hexdigest(),
                            "configuration":str(profile_file)}}
        profile = {"schema":"castalia.wallet-service-command.runtime-procedure.v1", "native_configuration":"fixture-native",
                   "native_configuration_sha256":"a"*64, "wallet_root":"fixture", "application":"runtime",
                   "store_binding":{"application":"runtime"}, "expected_state":{},
                   "runtime_procedure":{"expected_store":store,"grants":[{
                     "operation":"runtime.procedure.publication.get.v1", "resource":"procedures/anima/sources/reviewed"}]}}
        config["wallet"]["configuration_sha256"] = private_json(profile_file, profile)
        config_sha = private_json(config_file, config)
        evidence = canonical({"schema":"runtime.secs-envelope.v1","packet_hex":"01","signed_context_hex":"02"}).encode()
        with patch("process_runtime_client.procedure.ProcedureClient") as transport, patch(
                "service_management.wallet_service_authority.subprocess.run", return_value=CompletedProcess([], 0, evidence, b"")) as issuer:
            def publication(request, *, evidence):
                return fixture.reader.query(request, subject="operator", case_ref=ref)

            transport.return_value.query.side_effect = publication
            reader = load_procedure_origin_reader(config_file, config_sha)
            owner.service.procedure_origin_reader = reader
            result = fixture.send()
            assert result["release"] is None
            request = transport.return_value.query.call_args.args[0]
            assert issuer.call_args.args[0][1] == "query"
            assert issuer.call_args.kwargs["input"] == canonical(request).encode()
            owner.error("forbidden", lambda:reader.query(request, subject="wrong", case_ref=ref))
            owner.error("forbidden", lambda:reader.query(request, subject="operator", case_ref={**ref,"canonical_version":2}))
            owner.error("forbidden", lambda:reader.query({**request,"payload":{**request["payload"],"procedure_id":"other"}},
                                                          subject="operator", case_ref=ref))
            changed = deepcopy(profile)
            changed["runtime_procedure"]["grants"].append({"operation":"runtime.procedure.source.catalog.v1", "resource":"procedures/anima/catalog"})
            config["wallet"]["configuration_sha256"] = private_json(profile_file, changed)
            private_json(config_file, config)
            owner.error("forbidden", lambda:reader.query(request, subject="operator", case_ref=ref))
            owner.error("forbidden", lambda:load_procedure_origin_reader(config_file, hashlib.sha256(config_file.read_bytes()).hexdigest()))
            assert issuer.call_count == transport.return_value.query.call_count == 1
    finally:
        fixture.doCleanups()
