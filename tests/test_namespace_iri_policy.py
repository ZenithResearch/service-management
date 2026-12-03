"""Cross-producer identity remains stable after explicit namespace setup."""
from pathlib import Path
import tempfile
import unittest
from service_management.application import Service
from service_management.authority import LocalDevUntrustedVerifier
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.queries_v2 import register_namespace
from service_management.errors import ServiceError
from test_service import command

REQUEST_BASE='urn:zenith:hub:receiver:example-receiver:requests:'
CASE_BASE='urn:zenith:hub:service-store:'+('a'*64)+':cases:'

class NamespaceIriPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.path=self.root/'service.sqlite';self.store=SQLiteUnitOfWork.initialize(self.path);self.service=self.client()
    def client(self):return Service(self.store,verifier=LocalDevUntrustedVerifier(),environment='test',allow_local_dev_untrusted=True)
    def seed(self,request,case):
        for raw in [command('request.create','create-'+request,payload={'summary':'Synthetic Request'},resource_id=request),command('request.qualify','qualify-'+request,1,{'qualification':'Fits'},resource_id=request),command('request.accept','accept-'+request,2,{'acceptance':'Accepted'},resource_id=request),command('request.convert','convert-'+request,3,{'case_id':case,'obligation':'Synthetic obligation'},resource_id=request)]:self.service.execute(raw)
    def refs(self,request,case):return self.store.transact(lambda tx:(tx._connection.execute("SELECT iri FROM owner_iri_assignments WHERE kind='ServiceRequest' AND id=?",(request,)).fetchone()[0],tx._connection.execute("SELECT iri FROM owner_iri_assignments WHERE kind='Case' AND id=?",(case,)).fetchone()[0]))
    def test_post_cutover_request_convert_matches_hub_equations_after_move_restore(self):
        register_namespace(self.store,'web','web-',request_iri_base=REQUEST_BASE,case_iri_base=CASE_BASE)
        first=self.store.identity.read()
        for index,operation in enumerate((None,'move','restore'),1):
            if operation:
                plan=self.root/(operation+'.json');self.store.identity.transition_plan(operation,plan);self.store.identity.transition_apply(plan)
                self.store=SQLiteUnitOfWork(self.path,identity_mode='required');self.service=self.client()
                register_namespace(self.store,'web','web-',request_iri_base=REQUEST_BASE,case_iri_base=CASE_BASE)
            request,case='web-'+str(index),'case-'+str(index);self.seed(request,case)
            self.assertEqual(self.refs(request,case),(REQUEST_BASE+request,CASE_BASE+case))
        self.assertEqual(self.store.identity.read().store_id,first.store_id);self.assertNotEqual(self.store.identity.read().dataset_epoch,first.dataset_epoch)
        self.assertEqual(self.refs('web-1','case-1'),(REQUEST_BASE+'web-1',CASE_BASE+'case-1'))
    def test_unmapped_namespace_uses_native_defaults_and_registered_bases_are_immutable(self):
        register_namespace(self.store,'native','native-');metadata=self.store.identity.read();self.seed('native-one','case-one')
        self.assertEqual(self.refs('native-one','case-one'),(metadata.iri_namespace+'requests:native-one',metadata.iri_namespace+'cases:case-one'))
        with self.assertRaises(ServiceError) as caught:register_namespace(self.store,'native','native-',request_iri_base=REQUEST_BASE,case_iri_base=CASE_BASE)
        self.assertEqual(caught.exception.code,'resource_conflict')
    def test_late_custom_mapping_cannot_rename_a_previously_assigned_native_aggregate(self):
        self.seed('early-one','case-one');original=self.refs('early-one','case-one')
        with self.assertRaises(ServiceError) as caught:register_namespace(self.store,'early','early-',request_iri_base=REQUEST_BASE,case_iri_base=CASE_BASE)
        self.assertEqual(caught.exception.code,'resource_conflict');self.assertEqual(self.refs('early-one','case-one'),original)
        self.assertIsNone(self.store.transact(lambda tx:tx._connection.execute("SELECT 1 FROM owner_visibility_namespaces WHERE namespace_id='early'").fetchone()))
    def test_incomplete_policy_pair_is_rejected_atomically(self):
        with self.assertRaises(ValueError):register_namespace(self.store,'web','web-',request_iri_base=REQUEST_BASE)
        self.assertIsNone(self.store.transact(lambda tx:tx._connection.execute("SELECT 1 FROM owner_visibility_namespaces WHERE namespace_id='web'").fetchone()))
