import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.store_identity import StoreIdentity
from service_management.errors import ServiceError


class StoreIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.db = self.root / "service.sqlite"
        self.store = SQLiteUnitOfWork(self.db)
        self.identity = StoreIdentity(self.db)
        self.plan = self.root / "migration.json"

    def assertCode(self, code, operation):
        with self.assertRaises(ServiceError) as context:
            operation()
        self.assertEqual(code, context.exception.code)

    def activate(self):
        self.identity.plan(self.plan)
        result=self.identity.apply(self.plan)
        self.store=SQLiteUnitOfWork(self.db)
        return result

    def test_legacy_does_not_promote_and_required_rejects(self):
        self.store.transact(lambda tx: None)
        self.assertCode("store_identity_migration_required", lambda: SQLiteUnitOfWork(self.db, identity_mode="required"))
        with sqlite3.connect(self.db) as c:
            self.assertEqual(3, c.execute("PRAGMA user_version").fetchone()[0])
        self.assertFalse(self.identity.activation_file.exists())

    def test_restart_and_exact_recovery_are_stable(self):
        first = self.activate()
        self.assertEqual(first, self.identity.recover())
        self.assertTrue(SQLiteUnitOfWork(self.db, identity_mode="required").health())
        self.assertEqual(first["store_id"], self.identity.read().store_id)

    def test_each_crash_stage_recovers_same_ids(self):
        self.identity.plan(self.plan)
        planned = json.loads(self.plan.read_text())["metadata"]
        self.identity.apply(self.plan, stop_after="prepared")
        self.identity.apply(self.plan, stop_after="committed")
        self.assertCode("store_activation_required", lambda: self.store.transact(lambda tx: None))
        result = self.identity.recover()
        self.assertEqual(planned["dataset_epoch"], result["dataset_epoch"])

    def test_missing_and_unsafe_activation_block_legacy_adapter(self):
        self.activate()
        os.chmod(self.identity.activation_file, 0o644)
        self.assertCode("unsafe_store_identity", lambda: self.store.transact(lambda tx: None))
        self.identity.activation_file.unlink()
        self.assertCode("store_activation_required", lambda: self.store.transact(lambda tx: None))

    def test_database_copy_without_admission_is_inactive(self):
        self.activate()
        copied = self.root / "copy.sqlite"
        source = sqlite3.connect(self.db)
        target = sqlite3.connect(copied)
        source.backup(target)
        source.close(); target.close()
        os.chmod(copied, 0o600)
        self.assertCode("store_activation_required", lambda: SQLiteUnitOfWork(copied))

    def test_same_identity_replacement_cannot_be_recovered(self):
        self.activate()
        replacement = self.root / "replacement.sqlite"
        source = sqlite3.connect(self.db)
        target = sqlite3.connect(replacement)
        source.backup(target)
        source.close(); target.close()
        os.chmod(replacement, 0o600)
        os.replace(replacement, self.db)
        self.assertCode("store_identity_mismatch", self.identity.recover)
        self.assertCode("store_identity_mismatch", lambda: self.store.transact(lambda tx: None))

    def test_plan_rejects_conflicting_original_iri(self):
        assignments = [{"kind": "Case", "id": "case-a", "iri": "urn:old:a"}, {"kind": "Case", "id": "case-a", "iri": "urn:old:b"}]
        self.assertCode("invalid_store_alias", lambda: self.identity.plan(self.plan, iri_assignments=assignments))

    def test_plan_rejects_changes_and_allocates_no_new_id_on_retry(self):
        plan = self.identity.plan(self.plan)
        self.store.transact(lambda tx: tx._connection.execute("INSERT INTO authority_replays VALUES('a','s',1,'n',?)", ('a'*64,)))
        self.assertCode("identity_source_changed", lambda: self.identity.apply(self.plan))
        self.assertEqual(plan["metadata"], json.loads(self.plan.read_text())["metadata"])

    def test_owner_descriptor_has_no_private_path(self):
        self.activate()
        value = self.identity.describe({"schema": "owner.store-query.v1", "request_id": "inspect", "operation": "store.describe", "expected_store": None})
        self.assertEqual("owner.store-info.v1", value["schema"])
        self.assertNotIn(str(self.root), json.dumps(value))
        self.assertCode("invalid_command", lambda: self.identity.describe({**value, "path": str(self.db)}))

    def test_old_process_cannot_adopt_restored_epoch_without_restart(self):
        self.activate()
        path=self.root/"restore-pin.json"
        self.identity.transition_plan("restore",path)
        self.identity.transition_apply(path)
        self.assertCode("store_identity_mismatch",lambda:self.store.transact(lambda tx:None))
        self.assertTrue(SQLiteUnitOfWork(self.db,identity_mode="required").health())

    def test_fifo_activation_does_not_block_or_become_trusted(self):
        self.activate();self.identity.activation_file.unlink()
        os.mkfifo(self.identity.activation_file,0o600)
        self.assertCode('unsafe_store_identity',lambda:self.store.transact(lambda tx:None))

    def test_exact_historical_aliases_iris_and_business_bytes_survive(self):
        from service_management.domain import Case,ServiceRequest
        now='2026-11-30T01:02:03Z'
        request=ServiceRequest('legacy-r','Original','Retained','accepted',4,now,now,'Qualified','Accepted',case_id='legacy-case')
        case=Case('legacy-case','legacy-r','Deliver','open',1,now,now)
        self.store.transact(lambda tx:(tx.insert_request(request),tx.insert_case(case)))
        with sqlite3.connect(self.db) as c:before=c.execute('SELECT data_json FROM cases').fetchone()[0]
        alias='urn:zenith:hub:service-store:original-hash'
        mapping=[{'kind':'Case','id':'legacy-case','iri':alias+':cases:legacy-case'},{'kind':'ServiceRequest','id':'legacy-r','iri':'urn:zenith:hub:receiver:original:requests:legacy-r'}]
        plan=self.identity.plan(self.plan,aliases=[alias],iri_assignments=mapping)
        self.assertEqual(1,plan['inventory']['counts']['cases'])
        self.identity.apply(self.plan)
        with sqlite3.connect(self.db) as c:
            self.assertEqual(before,c.execute('SELECT data_json FROM cases').fetchone()[0])
            self.assertEqual(set((a['kind'],a['id'],a['iri']) for a in mapping),set(c.execute('SELECT kind,id,iri FROM owner_iri_assignments')))

    def test_fresh_descendant_has_new_identity_and_no_mutable_namespace(self):
        self.activate();original=self.identity.read();destination=self.root/'descendant.sqlite'
        result=self.identity.fresh_descendant(destination)
        self.assertNotEqual(original.store_id,result['store_id'])
        child=SQLiteUnitOfWork(destination,identity_mode='required')
        with sqlite3.connect(destination) as c:
            self.assertEqual(0,c.execute('SELECT count(*) FROM command_results').fetchone()[0])
            self.assertEqual(0,c.execute('SELECT count(*) FROM cases').fetchone()[0])
            self.assertEqual(0,c.execute('SELECT count(*) FROM owner_store_aliases').fetchone()[0])
            ancestry=json.loads(c.execute('SELECT ancestry_json FROM owner_store_ancestry').fetchone()[0])
            self.assertEqual(original.store_id,ancestry['source_store_id'])

    def test_restore_of_copy_cannot_coexist_with_original_activation(self):
        self.activate();original=self.identity.read()
        copied=self.root/'restore-copy.sqlite'
        source=sqlite3.connect(self.db);target=sqlite3.connect(copied)
        source.backup(target);source.close();target.close();os.chmod(copied,0o600)
        candidate=StoreIdentity(copied)
        shutil.copyfile(self.identity.activation_file,candidate.activation_file);os.chmod(candidate.activation_file,0o600)
        self.assertCode('store_identity_mismatch',lambda:candidate.transition_plan('restore',self.root/'bad-restore.json'))
        self.assertTrue(self.store.health());self.assertEqual(original,self.identity.read())

    def test_restore_apply_rechecks_retirement_after_review(self):
        self.activate();copied=self.root/'reviewed-copy.sqlite'
        source=sqlite3.connect(self.db);target=sqlite3.connect(copied)
        source.backup(target);source.close();target.close();os.chmod(copied,0o600)
        candidate=StoreIdentity(copied)
        shutil.copyfile(self.identity.activation_file,candidate.activation_file);os.chmod(candidate.activation_file,0o600)
        retired=self.root/'retired-original.sqlite';os.rename(self.db,retired)
        review=self.root/'copy-review.json';candidate.transition_plan('restore',review)
        os.rename(retired,self.db)
        self.assertCode('store_identity_mismatch',lambda:candidate.transition_apply(review))
        self.assertFalse(candidate.journal_file.exists());self.assertTrue(self.store.health())

    def test_stale_plan_rejection_does_not_publish_fence_or_block_replanning(self):
        self.identity.plan(self.plan)
        self.store.transact(lambda tx:tx._connection.execute("INSERT INTO authority_replays VALUES('a','s',1,'n',?)",('a'*64,)))
        self.assertCode('identity_source_changed',lambda:self.identity.apply(self.plan))
        self.assertFalse(self.identity.journal_file.exists())
        self.assertTrue(self.store.health())
        replacement=self.root/'replacement-review.json'
        plan=self.identity.plan(replacement)
        applied=self.identity.apply(replacement)
        self.assertEqual(plan['metadata']['store_id'],applied['store_id'])

    def test_fresh_initialize_is_explicit_and_empty(self):
        fresh=self.root/'fresh.sqlite'
        store=SQLiteUnitOfWork.initialize(fresh)
        self.assertTrue(store.health())
        self.assertIsNone(store.transact(lambda tx:tx.get_case('absent')))
        with self.assertRaises(FileExistsError): SQLiteUnitOfWork.initialize(fresh)

    def test_metadata_removal_never_falls_back_to_legacy(self):
        self.activate()
        with sqlite3.connect(self.db) as c:
            c.execute('DROP TABLE owner_store_metadata')
            c.execute('PRAGMA user_version=3')
        self.assertCode('store_identity_mismatch',lambda:self.store.transact(lambda tx:None))

    def test_restore_changes_epoch_and_recovery_keeps_allocated_epoch(self):
        self.activate();before=self.identity.read()
        path=self.root/'restore.json'
        plan=self.identity.transition_plan('restore',path)
        self.identity.transition_apply(path,stop_after='committed')
        self.assertCode('store_activation_required',lambda:self.store.transact(lambda tx:None))
        self.identity.recover();after=self.identity.read()
        self.assertEqual(before.store_id,after.store_id)
        self.assertNotEqual(before.dataset_epoch,after.dataset_epoch)
        self.assertEqual(plan['metadata']['dataset_epoch'],after.dataset_epoch)
        self.assertEqual(after,self.identity.read())

    def test_move_retains_store_and_epoch_but_retires_old_location(self):
        self.activate();before=self.identity.read()
        moved=self.root/'moved.sqlite'
        os.rename(self.db,moved)
        new=StoreIdentity(moved)
        os.rename(self.identity.activation_file,new.activation_file)
        plan=self.root/'move.json'
        new.transition_plan('move',plan);new.transition_apply(plan)
        after=new.read()
        self.assertEqual(before.store_id,after.store_id)
        self.assertEqual(before.dataset_epoch,after.dataset_epoch)
        self.assertNotEqual(before.activation_id,after.activation_id)
        self.assertTrue(SQLiteUnitOfWork(moved,identity_mode='required').health())

    def test_copy_cannot_be_mislabelled_move_while_original_path_exists(self):
        self.activate();copied=self.root/'copied.sqlite'
        source=sqlite3.connect(self.db);target=sqlite3.connect(copied)
        source.backup(target);source.close();target.close();os.chmod(copied,0o600)
        new=StoreIdentity(copied);shutil.copyfile(self.identity.activation_file,new.activation_file);os.chmod(new.activation_file,0o600)
        self.assertCode('store_identity_mismatch',lambda:new.transition_plan('move',self.root/'bad-move.json'))

    def test_readonly_clone_is_not_an_admitted_writer(self):
        self.activate();destination=self.root/'archive.sqlite'
        result=self.identity.readonly_clone(destination)
        self.assertFalse(result['active'])
        self.assertFalse(StoreIdentity(destination).activation_file.exists())
        self.assertCode('store_activation_required',lambda:SQLiteUnitOfWork(destination))


if __name__ == "__main__": unittest.main()
