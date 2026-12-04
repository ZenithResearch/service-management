"""A policy schema transition must fence already-running older code too."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.store_identity import StoreIdentity
from service_management.errors import ServiceError


class IdentifiedSchemaFenceTests(unittest.TestCase):
    def test_newer_schema_blocks_running_writer_and_identity_reads_before_action(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();database=root/'service.sqlite'
            SQLiteUnitOfWork(database)
            identity=StoreIdentity(database);plan=root/'identity.json'
            identity.plan(plan);identity.apply(plan)
            running=SQLiteUnitOfWork(database,identity_mode='required')
            self.assertTrue(running.health())
            with sqlite3.connect(database) as connection:connection.execute('PRAGMA user_version=5')
            calls=[]
            with self.assertRaises(ServiceError) as error:running.transact(lambda tx:calls.append('executed'))
            self.assertEqual('unsupported_store_schema',error.exception.code);self.assertEqual([],calls)
            self.assertFalse(running.health())
            with self.assertRaises(ServiceError) as error:identity.read()
            self.assertEqual('unsupported_store_schema',error.exception.code)
            with self.assertRaises(ServiceError):running.audit_history('Case','anything')
            with sqlite3.connect(database) as connection:self.assertEqual(0,connection.execute('SELECT count(*) FROM command_results').fetchone()[0])
