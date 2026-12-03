"""Read-only transition reconciliation with real disposable owner stores."""
from copy import deepcopy
from dataclasses import asdict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from service_management.contracts import canonical
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.store_identity import StoreIdentity, _atomic
import test_store_identity as fixtures


class TransitionInspectionTests(unittest.TestCase):
    setUp = fixtures.StoreIdentityTests.setUp
    activate = fixtures.StoreIdentityTests.activate
    assertCode = fixtures.StoreIdentityTests.assertCode

    def prepare(self, operation='restore', stop_after=None):
        self.activate(); self.before = asdict(self.identity.read())
        if operation == 'move':
            target = self.root/'moved.sqlite'
            os.rename(self.db, target)
            owner = StoreIdentity(target)
            os.rename(self.identity.activation_file, owner.activation_file)
            self.identity = owner; self.db = target
        self.review = self.root/'transition.json'
        self.transition = self.identity.transition_plan(operation, self.review)
        self.sha = hashlib.sha256(self.review.read_bytes()).hexdigest()
        self.identity.transition_apply(self.review, stop_after=stop_after)

    def inspect(self, **overrides):
        return self.identity.transition_inspect(self.review, expected_plan_id=overrides.get('id', self.transition['plan_id']), expected_plan_sha256=overrides.get('sha', self.sha))

    def files(self):
        return {str(p.relative_to(self.root)): (p.stat().st_mode, p.stat().st_size, p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in self.root.rglob('*') if p.is_file()}

    def test_active_move_and_restore_inspect_closed_path_free_owner_proof(self):
        from jsonschema import Draft202012Validator, FormatChecker
        schema = json.loads((Path(__file__).resolve().parents[1]/'contracts/owner.identity-transition-inspection.v1.schema.json').read_text())
        for operation in ('move', 'restore'):
            fixture = TransitionInspectionTests(); fixture.setUp()
            try:
                fixture.prepare(operation)
                before = fixture.files(); value = fixture.inspect()
                Draft202012Validator(schema, format_checker=FormatChecker()).validate(value)
                self.assertEqual(value['before'], fixture.before)
                self.assertEqual(value['after'], fixture.transition['metadata'])
                self.assertEqual(value['plan_sha256'], fixture.sha)
                self.assertNotIn(str(fixture.root), canonical(value))
                self.assertEqual(fixture.files(), before)
                wrong = {**value, 'database': str(fixture.db)}
                self.assertFalse(Draft202012Validator(schema).is_valid(wrong))
            finally:
                fixture.doCleanups()

    def test_inspection_never_calls_apply_recover_or_writing_helpers(self):
        self.prepare(); before = self.files()
        with patch.object(StoreIdentity, 'apply', side_effect=AssertionError), patch.object(StoreIdentity, 'transition_apply', side_effect=AssertionError), patch.object(StoreIdentity, 'recover', side_effect=AssertionError), patch('service_management.store_identity._atomic', side_effect=AssertionError), patch.object(StoreIdentity, '_connection', side_effect=AssertionError):
            self.assertEqual(self.inspect()['state'], 'activated')
        self.assertEqual(self.files(), before)

    def test_incomplete_transition_stays_incomplete_until_explicit_recovery(self):
        for stage in ('prepared', 'committed'):
            fixture = TransitionInspectionTests(); fixture.setUp()
            try:
                fixture.prepare(stop_after=stage); before = fixture.files()
                fixture.assertCode('identity_recovery_required', fixture.inspect)
                self.assertEqual(fixture.files(), before)
                fixture.identity.recover()
                self.assertEqual(fixture.inspect()['after'], fixture.transition['metadata'])
            finally:
                fixture.doCleanups()

    def test_expected_plan_id_hash_and_caller_operation_labels_cannot_substitute(self):
        self.prepare()
        self.assertCode('invalid_identity_plan', lambda: self.inspect(sha='0'*64))
        self.assertCode('invalid_identity_plan', lambda: self.inspect(id='11111111-1111-4111-8111-111111111111'))
        changed = deepcopy(self.transition); changed['operation'] = 'move'
        _atomic(self.review, changed); self.sha = hashlib.sha256(self.review.read_bytes()).hexdigest()
        self.assertCode('invalid_identity_plan', self.inspect)

    def test_tampered_journal_backup_and_historical_lineage_are_rejected(self):
        self.prepare(); raw = self.identity.journal_file.read_bytes()
        journal = json.loads(raw); journal['caller_label'] = 'approved'
        _atomic(self.identity.journal_file, journal)
        self.assertCode('identity_recovery_required', self.inspect)
        self.identity.journal_file.write_bytes(raw)
        backup = self.review.with_name(self.review.name+'.backup.sqlite')
        saved = backup.read_bytes(); backup.write_bytes(b'tampered')
        self.assertCode('identity_backup_changed', self.inspect); backup.write_bytes(saved)
        with sqlite3.connect(self.db) as c:
            altered = deepcopy(self.before); altered['dataset_epoch'] = '11111111-1111-4111-8111-111111111111'
            c.execute('UPDATE owner_identity_history SET metadata_json=? WHERE activation_id=?', (canonical(altered), self.before['activation_id']))
        c.close()
        self.assertCode('store_identity_mismatch', self.inspect)

    def test_plan_parser_uses_exact_approved_bytes_and_final_hash_recheck(self):
        self.prepare()
        import service_management.identity_transition_inspection as module
        original = module._private_read; changed = deepcopy(self.transition)
        approved_raw = self.review.read_bytes()
        changed['operation'] = 'move'; calls = [0]
        def read(path, **kwargs):
            if Path(path) == self.review:
                calls[0] += 1
                if calls[0] == 2:
                    return canonical(changed).encode()
            return original(path, **kwargs)
        with patch.object(module, '_private_read', side_effect=read), patch.object(module, 'load_json', wraps=module.load_json) as decoder:
            self.assertCode('invalid_identity_plan', self.inspect)
        self.assertEqual(decoder.call_args_list[0].args[0], approved_raw)
        self.assertEqual(calls[0], 2)

    def test_backup_change_during_current_owner_read_is_rejected_before_return(self):
        self.prepare()
        import service_management.identity_transition_inspection as module
        original = module._immutable_connection
        backup = self.review.with_name(self.review.name+'.backup.sqlite')
        def connect(path):
            if path == self.db:
                backup.write_bytes(backup.read_bytes()+b'late-unreviewed-backup-change')
            return original(path)
        with patch.object(module, '_immutable_connection', side_effect=connect):
            self.assertCode('identity_backup_changed', self.inspect)

    def test_backup_wal_after_sql_or_during_owner_read_is_rejected(self):
        import service_management.identity_transition_inspection as module
        for timing in ('backup-close', 'current-open'):
            fixture = TransitionInspectionTests(); fixture.setUp()
            try:
                fixture.prepare(); backup = fixture.review.with_name(fixture.review.name+'.backup.sqlite')
                wal = backup.with_name(backup.name+'-wal'); original = module._immutable_connection
                def write_wal():
                    fd = os.open(wal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    try:os.write(fd, b'late-uncheckpointed-backup-wal')
                    finally:os.close(fd)
                class BackupConnection:
                    def __init__(self, connection):self.connection = connection
                    def execute(self, *args):return self.connection.execute(*args)
                    def close(self):self.connection.close(); write_wal()
                def connect(path):
                    if timing == 'current-open' and path == fixture.db:write_wal()
                    connection = original(path)
                    return BackupConnection(connection) if timing == 'backup-close' and path == backup else connection
                with patch.object(module, '_immutable_connection', side_effect=connect):
                    fixture.assertCode('identity_inspection_unavailable', fixture.inspect)
            finally:
                fixture.doCleanups()

    def test_schema5_restore_keeps_old_semantic_snapshots_readable(self):
        import test_guarded_service as guarded
        from service_management.semantic_repository import SemanticRepository
        fixture = guarded.GuardedTests(); fixture.setUp()
        try:
            case = fixture.store.transact(lambda tx: tx.get_case('case-1'))
            reference = fixture.store.transact(lambda tx: fixture.repo.validate_projection(tx._connection, 'Case', case.as_dict()))
            original = fixture.store.transact(lambda tx: fixture.repo.read_ref(tx._connection, reference))
            review = fixture.root/'semantic-restore.json'
            owner = fixture.store.identity; plan = owner.transition_plan('restore', review); owner.transition_apply(review)
            before = {str(p): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in fixture.root.rglob('*') if p.is_file()}
            value = owner.transition_inspect(review, expected_plan_id=plan['plan_id'], expected_plan_sha256=hashlib.sha256(review.read_bytes()).hexdigest())
            after = {str(p): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in fixture.root.rglob('*') if p.is_file()}
            self.assertEqual(before, after)
            repository = SemanticRepository(fixture.root/'objects', owner.read())
            store = SQLiteUnitOfWork(fixture.path, identity_mode='required')
            retained = store.transact(lambda tx: repository.read_ref(tx._connection, reference))
            self.assertEqual(retained, original)
            self.assertNotEqual(reference['dataset_epoch'], value['after']['dataset_epoch'])
        finally:
            fixture.doCleanups()

    def test_later_transition_makes_old_inspection_stale(self):
        self.prepare(); newer = self.root/'later-restore.json'
        self.identity.transition_plan('restore', newer); self.identity.transition_apply(newer)
        self.assertCode('identity_recovery_required', self.inspect)

    def test_copied_snapshot_and_same_path_file_replacement_are_not_current_activation(self):
        self.prepare(); copied = self.root/'old-snapshot.sqlite'
        source = sqlite3.connect(self.db); target = sqlite3.connect(copied)
        source.backup(target); source.close(); target.close(); os.chmod(copied, 0o600)
        other = StoreIdentity(copied)
        self.assertCode('identity_recovery_required', lambda: other.transition_inspect(self.review, expected_plan_id=self.transition['plan_id'], expected_plan_sha256=self.sha))
        os.replace(copied, self.db)
        self.assertCode('store_identity_mismatch', self.inspect)

    def test_missing_inputs_do_not_create_dirs_locks_or_database(self):
        before = self.files(); absent = self.root/'missing'/'owner.sqlite'
        owner = StoreIdentity(absent)
        self.assertCode('identity_recovery_required', lambda: owner.transition_inspect(self.root/'absent.json', expected_plan_id='11111111-1111-4111-8111-111111111111', expected_plan_sha256='a'*64))
        self.assertEqual(self.files(), before); self.assertFalse(absent.parent.exists())

    def test_nonempty_wal_is_rejected_without_creating_or_modifying_files(self):
        self.prepare(); c = sqlite3.connect(self.db)
        try:
            c.execute('INSERT INTO authority_replays VALUES(?,?,?,?,?)', ('a', 's', 1, 'n', 'a'*64)); c.commit()
            self.assertGreater(self.db.with_name(self.db.name+'-wal').stat().st_size, 0)
            before = self.files(); self.assertCode('identity_inspection_unavailable', self.inspect)
            self.assertEqual(self.files(), before)
        finally:
            c.close()
        # Current business rows can change after activation; the retained before
        # backup and owner lineage still prove the same completed transition.
        self.assertEqual(self.inspect()['after'], self.transition['metadata'])

    def test_concurrent_owner_transition_lock_is_not_stolen_or_recreated(self):
        self.prepare(); fd = os.open(self.identity.lock_file, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.files(); self.assertCode('identity_inspection_unavailable', self.inspect)
            self.assertEqual(self.files(), before)
        finally:
            os.close(fd)

    def test_cli_requires_exact_review_and_returns_no_paths(self):
        self.prepare(); before = self.files()
        call = [sys.executable, '-B', '-m', 'service_management.identity_cli', '--database', str(self.db), 'transition-inspect', '--plan', str(self.review), '--expected-plan-id', self.transition['plan_id'], '--expected-plan-sha256', self.sha]
        result = subprocess.run(call, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), self.inspect())
        self.assertEqual(self.files(), before)
