"""Optional SDK is checked offline before explicit map setup, never base setup."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from service_management.errors import ServiceError
from service_management.execution_map_dependency import require_execution_map_sdk
from service_management.guarded_admin import setup_plan, setup_apply
import test_guarded_service as fixtures


class ExecutionMapDependencyTests(unittest.TestCase):
    def required(self, action):
        with self.assertRaises(ServiceError) as caught:
            action()
        self.assertEqual(caught.exception.code, 'execution_map_sdk_required')
        self.assertNotIn('/', str(caught.exception))

    def test_missing_sdk_fails_plan_before_store_backup_or_object_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); storage = Mock()
            with patch('service_management.execution_map_dependency.import_module', side_effect=ModuleNotFoundError):
                self.required(lambda: setup_plan(storage, root/'objects', root/'plan.json', {}, clock=lambda: 0, execution_maps=True))
            storage.transact.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_old_sdk_or_wrong_schema_is_explicitly_incompatible(self):
        with patch('service_management.execution_map_dependency.import_module', return_value=SimpleNamespace()):
            self.required(require_execution_map_sdk)
        with patch('service_management.execution_map_dependency.files') as resource:
            resource.return_value.joinpath.return_value.read_bytes.return_value = b'{}'
            self.required(require_execution_map_sdk)

    def test_matching_sdk_passes_without_connection_or_runtime_process(self):
        owner = require_execution_map_sdk()
        self.assertTrue(callable(owner.OwnerRuntimeClient.version_graph))

    def test_base_semantic_setup_and_cases_reads_do_not_load_optional_sdk(self):
        with patch('service_management.execution_map_dependency.import_module', side_effect=ModuleNotFoundError) as load:
            fixture = fixtures.GuardedTests(); fixture.setUp()
            try:
                self.assertEqual(fixture.read('case.handling.inspect', {})['case_id'], 'case-1')
                self.assertEqual(setup_apply(fixture.store, fixture.root/'setup.json', clock=lambda: fixture.clock[0]), fixture.setup)
                load.assert_not_called()
            finally:
                fixture.doCleanups()

    def test_sdk_removed_after_plan_cannot_enable_unreadable_extension(self):
        fixture = fixtures.GuardedTests(); fixture.setUp()
        try:
            plan = fixture.root/'maps.json'
            setup_plan(fixture.store, fixture.root/'objects', plan, fixture.policy_content, clock=lambda: fixture.clock[0], execution_maps=True)
            before = fixture.path.read_bytes()
            with patch('service_management.execution_map_dependency.import_module', side_effect=ModuleNotFoundError):
                self.required(lambda: setup_apply(fixture.store, plan, clock=lambda: fixture.clock[0]))
            self.assertEqual(fixture.path.read_bytes(), before)
            self.assertIsNone(fixture.store.transact(lambda tx: tx._connection.execute("SELECT 1 FROM sqlite_schema WHERE name='owner_execution_maps'").fetchone()))
        finally:
            fixture.doCleanups()

    def test_real_cli_without_optional_sdk_rejects_extension_but_allows_base_setup(self):
        source = str(Path(__file__).resolve().parents[1]/'src')
        environment = {**os.environ, 'PYTHONPATH': source}
        available = subprocess.run([sys.executable, '-c', "import importlib.util; raise SystemExit(0 if importlib.util.find_spec('process_runtime_client') else 1)"], env=environment, capture_output=True)
        if available.returncode == 0:
            self.skipTest('requires a Service-only installed dependency closure')
        fixture = fixtures.GuardedTests(); fixture.setUp()
        try:
            from service_management.contracts import canonical
            policy = fixture.root/'policy.json'; policy.write_text(canonical(fixture.policy_content)); policy.chmod(0o600)
            plan = fixture.root/'cli-setup.json'
            command = [sys.executable, '-B', '-m', 'service_management.guarded_admin',
                       '--database', str(fixture.path), '--objects', str(fixture.root/'objects'),
                       'setup-plan', '--plan', str(plan), '--policy', str(policy)]
            extension = subprocess.run([*command, '--execution-maps'], env=environment, capture_output=True, text=True)
            self.assertNotEqual(extension.returncode, 0)
            self.assertIn('execution_map_sdk_required', extension.stderr)
            self.assertFalse(plan.exists()); self.assertFalse(plan.with_name(plan.name+'.backup.sqlite').exists())
            base = subprocess.run(command, env=environment, capture_output=True, text=True)
            self.assertEqual(base.returncode, 0, base.stderr)
            self.assertTrue(plan.exists())
        finally:
            fixture.doCleanups()
