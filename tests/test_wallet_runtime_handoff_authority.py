from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from service_management.contracts import canonical
from service_management.errors import ServiceError
from service_management.runtime_port import RuntimeCallError
from service_management.wallet_service_authority import (
    RUNTIME_HANDOFF_PROFILE, CastaliaWalletRuntimeAuthority,
)


class WalletRuntimeHandoffAuthorityTests(TestCase):
    store = {
        "store_id": "123e4567-e89b-42d3-a456-426614174000",
        "dataset_epoch": "d2483146-3f67-4d03-ac20-b6615be6dc8c",
    }

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.executable = self.root / "wallet-test-executable"
        self.executable.write_bytes(b"test executable bytes")
        self.executable.chmod(0o700)
        self.configuration = self.root / "wallet-test-configuration"
        self.binary_sha = sha256(self.executable.read_bytes()).hexdigest()

    def adapter(self, **changes):
        shape = {"schema": RUNTIME_HANDOFF_PROFILE, "native_configuration": "/test",
                 "native_configuration_sha256": "a" * 64, "wallet_root": "/test",
                 "application": "runtime", "store_binding": {"application": "runtime"},
                 "expected_state": {}, "owner_runtime_store": self.store}
        shape.update(changes)
        if shape["schema"] == "castalia.wallet-service-command.v1":
            del shape["owner_runtime_store"]
        raw = canonical(shape).encode()
        self.configuration.write_bytes(raw)
        self.configuration.chmod(0o600)
        return CastaliaWalletRuntimeAuthority(
            executable=self.executable, executable_sha256=self.binary_sha,
            configuration=self.configuration, configuration_sha256=sha256(raw).hexdigest(),
        )

    def test_original_command_and_bound_query_use_pinned_modes_and_runtime_size(self):
        authority = self.adapter()
        request = {"schema": "owner.runtime-command.v1", "operation": "handoff.consume",
                   "request_id": "reviewed-original", "expected_store": self.store,
                   "payload": {"inputs": {"body": "例" * 30_000}}}
        query = {"schema": "owner.store-query.v1", "operation": "store.describe",
                 "request_id": "reviewed-probe", "expected_store": self.store}
        response = canonical({"schema": "runtime.secs-envelope.v1", "packet_hex": "00" * 90_000,
                              "signed_context_hex": "aa"}).encode()
        with patch("service_management.wallet_service_authority.subprocess.run",
                   return_value=CompletedProcess([], 0, response, b"")) as native:
            self.assertEqual(authority(request), response)
            self.assertEqual(authority.resume(request), response)
            self.assertEqual(authority(query), response)
        self.assertEqual([call.args[0][1] for call in native.call_args_list],
                         ["issue", "resume", "query"])
        self.assertEqual(native.call_args_list[0].kwargs["input"], canonical(request).encode())
        self.assertEqual(native.call_args_list[0].kwargs["input"],
                         native.call_args_list[1].kwargs["input"])
        for call in native.call_args_list:
            self.assertEqual(call.args[0][-2:], ["--config-sha256", authority.configuration_sha256])

    def test_wrong_store_unrelated_query_and_legacy_command_never_reach_wallet(self):
        authority = self.adapter()
        wrong_epoch = dict(self.store, dataset_epoch="123e4567-e89b-42d3-a456-426614174111")
        rows = [
            ("owner.store-query.v1", "store.describe", wrong_epoch),
            ("owner.runtime-query.v1", "run.observation", self.store),
            ("runtime.command.v1", "run.cancel", self.store),
        ]
        with patch("service_management.wallet_service_authority.subprocess.run") as native:
            for schema, operation, store in rows:
                with self.subTest(schema=schema, operation=operation):
                    with self.assertRaisesRegex(RuntimeCallError, "forbidden"):
                        authority({"schema": schema, "operation": operation, "expected_store": store})
        native.assert_not_called()

    def test_closed_new_profile_and_unchanged_legacy_profile(self):
        for changes in (
            {"owner_runtime_store": dict(self.store, additional="unknown")},
            {"owner_runtime_store": dict(self.store, dataset_epoch="INVALID")},
            {"unknown": "not admitted"},
        ):
            with self.assertRaises(ServiceError) as caught:
                self.adapter(**changes)
            self.assertEqual(caught.exception.code, "forbidden")
        self.assertIsNone(self.adapter(schema="castalia.wallet-service-command.v1")._check_profile())
