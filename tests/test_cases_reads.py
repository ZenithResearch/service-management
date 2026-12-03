import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from dataclasses import replace

from service_management.application import Service
from service_management.authority import LocalDevUntrustedVerifier
from service_management.contracts import canonical
from service_management.domain import Case, ServiceRequest
from service_management.errors import ServiceError
from service_management.queries_v2 import ReadScope, ScopedReadVerifier, register_namespace
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.store_identity import StoreIdentity


class CasesReadsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name).resolve()/"service.sqlite"
        self.store=SQLiteUnitOfWork(self.db)
        owner=StoreIdentity(self.db);plan=self.db.parent/"plan.json";owner.plan(plan);owner.apply(plan)
        self.store=SQLiteUnitOfWork(self.db)
        self.meta=owner.read();self.clock=1000
        self.scope=ReadScope("epoch-1",("alpha",),False,frozenset({"store.describe","case.list","case.inspect","case.activity","request.inspect","command.result.get"}),frozenset({"case.plan"}))
        self.native=LocalDevUntrustedVerifier("reader")
        self.verifier=ScopedReadVerifier(self.native,lambda call,q,now:self.scope)
        self.service=Service(self.store,environment="test",allow_local_dev_untrusted=True,clock=lambda:self.clock,read_verifier=self.verifier)
        register_namespace(self.store,"alpha","alpha-")
        register_namespace(self.store,"hidden","hidden-")
        self.seed("alpha-r1","case-1");self.seed("alpha-r2","case-2");self.seed("hidden-r1","hidden-case")

    def seed(self,request,case):
        now="2026-12-01T00:00:00Z"
        r=ServiceRequest(request,"Summary","Details","accepted",1,now,now,"Qualified","Accepted",case_id=case)
        c=Case(case,request,"Obligation","open",1,now,now)
        self.store.transact(lambda tx:(tx.insert_request(r),tx.insert_case(c)))

    def query(self,op="case.list",id="cases",payload=None,kind=None,expected=None):
        kind=kind or {"case.list":"CaseCollection","store.describe":"Store","request.inspect":"ServiceRequest"}.get(op,"Case")
        if payload is None: payload={"limit":1,"cursor":None,"state":None} if op=="case.list" else {}
        value={"schema":"service.query.v2","request_id":"read-1","operation":op,"resource":{"kind":kind,"id":id},"expected_store":expected or {"store_id":self.meta.store_id,"dataset_epoch":self.meta.dataset_epoch},"payload":payload}
        return self.service.query_v2(canonical(value).encode())

    def error(self,code,action):
        with self.assertRaises(ServiceError) as found: action()
        self.assertEqual(code,found.exception.code)

    def test_all_read_results_match_closed_owner_export(self):
        from jsonschema import Draft202012Validator,FormatChecker
        from service_management.read_contract import query_result_v2_schema
        validator=Draft202012Validator(query_result_v2_schema(),format_checker=FormatChecker())
        for value in (self.query(),self.query('case.inspect','case-1'),self.query('request.inspect','alpha-r1'),self.query('case.activity','case-1',{'limit':25,'after_sequence':0}),self.query('store.describe','self')):
            validator.validate(value)

    def test_client_rejects_wrong_detail_target_reference_roles_versions_and_extras(self):
        from copy import deepcopy
        from service_management import ReadClient
        from jsonschema.exceptions import ValidationError
        query={"schema":"service.query.v2","request_id":"read-1","operation":"case.inspect","resource":{"kind":"Case","id":"case-1"},"expected_store":{"store_id":self.meta.store_id,"dataset_epoch":self.meta.dataset_epoch},"payload":{}}
        good=self.query('case.inspect','case-1')
        self.assertEqual('case-1',ReadClient(lambda *args:good).query(query)['data']['case']['id'])
        def negative(change):
            response=deepcopy(good);change(response['data'])
            with self.assertRaises((ValueError,ValidationError)):
                ReadClient(lambda *args:response).query(query)
        negative(lambda d:d['case'].update(id='case-other'))
        negative(lambda d:d['case_ref'].update(kind='ServiceRequest'))
        negative(lambda d:d['case_ref'].update(id='case-other'))
        negative(lambda d:d['source_request_ref'].update(kind='Case'))
        negative(lambda d:d['source_request_ref'].update(id='another-request'))
        negative(lambda d:d['case'].update(version=0))
        negative(lambda d:d['case'].update(version='1'))
        negative(lambda d:d['case'].pop('version'))
        negative(lambda d:d['case'].update(extra='untrusted'))
        negative(lambda d:d['case_ref'].update(version=1))
        negative(lambda d:d.update(extra='untrusted'))

    def test_client_rejects_wrong_request_target_and_reference(self):
        from copy import deepcopy
        from service_management import ReadClient
        from jsonschema.exceptions import ValidationError
        query={"schema":"service.query.v2","request_id":"read-1","operation":"request.inspect","resource":{"kind":"ServiceRequest","id":"alpha-r1"},"expected_store":{"store_id":self.meta.store_id,"dataset_epoch":self.meta.dataset_epoch},"payload":{}}
        good=self.query('request.inspect','alpha-r1')
        for field,value in [('kind','Case'),('id','another-request')]:
            changed=deepcopy(good);changed['data']['request_ref'][field]=value
            with self.assertRaises((ValueError,ValidationError)):ReadClient(lambda *args:changed).query(query)
        changed=deepcopy(good);changed['data']['request']['id']='another-request'
        with self.assertRaises(ValueError):ReadClient(lambda *args:changed).query(query)

    def test_client_rejects_duplicate_unordered_filtered_or_misbound_list_rows(self):
        from copy import deepcopy
        from service_management import ReadClient
        from jsonschema.exceptions import ValidationError
        query={"schema":"service.query.v2","request_id":"read-1","operation":"case.list","resource":{"kind":"CaseCollection","id":"cases"},"expected_store":{"store_id":self.meta.store_id,"dataset_epoch":self.meta.dataset_epoch},"payload":{"limit":25,"cursor":None,"state":None}}
        good=self.query(payload=query['payload'])
        ReadClient(lambda *args:good).query(query)
        for mutate in (lambda rows:rows.append(deepcopy(rows[0])),lambda rows:rows.reverse(),lambda rows:rows[0]['case_ref'].update(id='other-case'),lambda rows:rows[0]['source_request_ref'].update(kind='Case')):
            changed=deepcopy(good);mutate(changed['data']['rows'])
            with self.assertRaises((ValueError,ValidationError)):ReadClient(lambda *args:changed).query(query)
        query['payload']['state']='closed'
        with self.assertRaises(ValueError):ReadClient(lambda *args:good).query(query)

    def test_activity_ordinals_do_not_reveal_hidden_audit_gaps(self):
        self.service.verifier=self.native
        def command(op,id,version,payload,request_id):
            return self.service.execute(canonical({'schema':'service.command.v1','request_id':request_id,'operation':op,'resource':{'kind':'Case' if op.startswith('case.') else 'ServiceRequest','id':id},'expected_version':version,'payload':payload}).encode())
        command('case.plan','case-1',1,{'scope':'Scope'},'visible-plan')
        first=self.query('case.activity','case-1',{'limit':1,'after_sequence':0})['data']
        for n in range(5):command('request.create','hidden-extra-'+str(n),None,{'summary':'Hidden'},'hidden-command-'+str(n))
        command('case.close','case-1',2,{'resolution':'Done'},'visible-close')
        second=self.query('case.activity','case-1',{'limit':25,'after_sequence':first['next_sequence']})['data']
        self.assertEqual([1],[e['sequence'] for e in first['events']])
        self.assertEqual([2],[e['sequence'] for e in second['events']])
        self.assertEqual(2,second['next_sequence'])

    def test_directory_pages_exact_persisted_times_and_refs(self):
        first=self.query()["data"]
        self.assertEqual(["case-2"],[r["id"] for r in first["rows"]])
        self.assertEqual("2026-12-01T00:00:00Z",first["rows"][0]["created_at"])
        self.assertIn("iri",first["rows"][0]["case_ref"])
        second=self.query(payload={"limit":1,"cursor":first["next_cursor"],"state":None})["data"]
        self.assertEqual(["case-1"],[r["id"] for r in second["rows"]])
        self.assertEqual("authorized_scope",second["coverage"])

    def test_hidden_namespace_writes_do_not_invalidate_page_or_revision(self):
        first=self.query()["data"]
        self.seed("hidden-r2","hidden-case-2")
        second=self.query(payload={"limit":1,"cursor":first["next_cursor"],"state":None})["data"]
        self.assertEqual(first["visibility_revision"],second["visibility_revision"])

    def test_visible_mutation_invalidates_cursor(self):
        first=self.query()["data"]
        self.store.transact(lambda tx:tx.update_case(tx.get_case("case-1").plan("Scope","2026-12-02T00:00:00Z"),1))
        self.error("cursor_stale",lambda:self.query(payload={"limit":1,"cursor":first["next_cursor"],"state":None}))

    def test_hidden_details_activity_and_source_are_not_found(self):
        self.error("not_found",lambda:self.query("case.inspect","hidden-case"))
        self.error("not_found",lambda:self.query("case.activity","hidden-case",{"limit":25,"after_sequence":0}))
        self.error("not_found",lambda:self.query("request.inspect","hidden-r1"))

    def test_cursor_other_viewer_epoch_limit_and_expiry_fail(self):
        first=self.query()["data"];cursor=first["next_cursor"]
        self.scope=replace(self.scope,authority_epoch="epoch-2")
        self.error("invalid_cursor",lambda:self.query(payload={"limit":1,"cursor":cursor,"state":None}))
        self.scope=replace(self.scope,authority_epoch="epoch-1")
        self.error("invalid_cursor",lambda:self.query(payload={"limit":2,"cursor":cursor,"state":None}))
        self.clock=1901
        self.error("invalid_cursor",lambda:self.query(payload={"limit":1,"cursor":cursor,"state":None}))

    def test_forged_cursor_and_different_dataset_are_rejected(self):
        self.error("invalid_cursor",lambda:self.query(payload={"limit":1,"cursor":"x.y","state":None}))
        self.error("store_identity_mismatch",lambda:self.query(expected={"store_id":"11111111-1111-4111-8111-111111111111","dataset_epoch":self.meta.dataset_epoch}))

    def test_unknown_namespace_and_default_verifier_deny(self):
        self.scope=replace(self.scope,namespace_ids=("unknown",))
        self.error("forbidden",self.query)
        self.service.read_verifier=None
        self.error("forbidden",self.query)

    def test_read_scope_rechecked_before_response(self):
        calls=[]
        def revoke(call,q,now):
            calls.append(1)
            return self.scope if len(calls)==1 else replace(self.scope,authority_epoch="revoked")
        self.service.read_verifier=ScopedReadVerifier(self.native,revoke)
        self.error("forbidden",self.query)

    def test_namespace_prefix_overlap_and_caller_prefix_are_rejected(self):
        self.error("resource_conflict",lambda:register_namespace(self.store,"overlap","alpha-r"))
        self.error("invalid_command",lambda:self.query(payload={"limit":25,"cursor":None,"state":None,"prefix":"hidden-"}))

    def test_list_does_not_read_audit_or_fingerprint_full_rows(self):
        sql=[]
        original=self.store._connect
        def connect():
            c=original();c.set_trace_callback(sql.append);return c
        self.store._connect=connect
        self.query()
        self.assertFalse(any("FROM audit_events" in statement or "SELECT * FROM" in statement for statement in sql))

    def test_no_plan_detail_and_request_need_no_runtime(self):
        result=self.query("case.inspect","case-1")["data"]
        self.assertIsNone(result["case"]["current_plan_revision_id"])
        self.assertEqual("Details",self.query("request.inspect","alpha-r1")["data"]["request"]["details"])
        self.assertEqual([],self.query("case.activity","case-1",{"limit":25,"after_sequence":0})["data"]["events"])

    def test_client_recovery_binds_exact_digest_result_and_target(self):
        from copy import deepcopy
        from service_management import ReadClient
        original={'schema':'service.command.v1','request_id':'original-client','operation':'case.plan','resource':{'kind':'Case','id':'case-1'},'expected_version':1,'payload':{'scope':'Scope'}}
        self.service.verifier=self.native;self.service.execute(canonical(original).encode())
        query={'schema':'service.query.v2','request_id':'read-1','operation':'command.result.get','resource':{'kind':'Case','id':'case-1'},'expected_store':{'store_id':self.meta.store_id,'dataset_epoch':self.meta.dataset_epoch},'payload':{'command':original}}
        good=self.query('command.result.get','case-1',query['payload'])
        ReadClient(lambda *args:good).query(query)
        for mutate in (lambda d:d.update(command_digest='a'*64),lambda d:d['result'].update(request_id='other-command'),lambda d:d['result']['case'].update(id='other-case')):
            changed=deepcopy(good);mutate(changed['data'])
            with self.assertRaises(ValueError):ReadClient(lambda *args:changed).query(query)

    def test_recovery_requires_current_original_operation_subject_and_digest(self):
        command={"schema":"service.command.v1","request_id":"original","operation":"case.plan","resource":{"kind":"Case","id":"case-1"},"expected_version":1,"payload":{"scope":"Scope"}}
        self.service.verifier=self.native
        expected=self.service.execute(canonical(command).encode())
        recovered=self.query("command.result.get","case-1",{"command":command})["data"]
        self.assertEqual(expected,recovered["result"])
        self.scope=replace(self.scope,recover_operations=frozenset())
        self.error("forbidden",lambda:self.query("command.result.get","case-1",{"command":command}))
        self.scope=replace(self.scope,recover_operations=frozenset({"case.plan"}))
        command["payload"]["scope"]="Changed"
        self.error("idempotency_conflict",lambda:self.query("command.result.get","case-1",{"command":command}))

    def test_unknown_historical_iri_stays_admin_only(self):
        self.store.transact(lambda tx:tx._connection.execute("DELETE FROM owner_request_visibility WHERE request_id='alpha-r1'"))
        self.store.transact(lambda tx:tx._connection.execute("UPDATE owner_case_directory SET namespace_id=NULL WHERE case_id='case-1'"))
        self.error("not_found",lambda:self.query("case.inspect","case-1"))
        self.scope=replace(self.scope,namespace_ids=(),store_wide=True)
        self.assertEqual("case-1",self.query("case.inspect","case-1")["data"]["case"]["id"])


if __name__=="__main__":unittest.main()
