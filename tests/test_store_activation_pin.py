"""A prior owner binding must survive construction/activation races."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.errors import ServiceError

class ActivationPinTests(unittest.TestCase):
    def test_constructor_cannot_adopt_move_between_binding_read_and_startup(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();database=root/'service.sqlite'
            storage=SQLiteUnitOfWork.initialize(database);bound=storage.identity.read()
            plan=root/'move.json';storage.identity.transition_plan('move',plan)
            migrate=SQLiteUnitOfWork._migrate
            def moved(current):
                storage.identity.transition_apply(plan)
                return migrate(current)
            with patch.object(SQLiteUnitOfWork,'_migrate',moved):
                with self.assertRaises(ServiceError) as caught:
                    SQLiteUnitOfWork(database,identity_mode='required',expected_metadata=bound)
            self.assertEqual(caught.exception.code,'store_identity_mismatch')
            current=SQLiteUnitOfWork(database,identity_mode='required')
            self.assertNotEqual(current.identity.read().activation_id,bound.activation_id)
            self.assertTrue(current.health())
            self.assertTrue(SQLiteUnitOfWork(database,identity_mode='required',expected_metadata=current.identity.read()).health())
