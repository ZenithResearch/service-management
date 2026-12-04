"""Disposable owner-policy/release qualification. No live grants or effects."""
from copy import deepcopy
from datetime import UTC,datetime
import json
from pathlib import Path
import tempfile
import unittest

from service_management import Service,ServiceError
from service_management.authority import LocalDevUntrustedVerifier,VerifiedCall
from service_management.contracts import canonical
from service_management.sqlite_store import SQLiteUnitOfWork
from service_management.delivery import OutboxDelivery
from service_management.guarded_admin import setup_plan,setup_apply
from service_management.guarded_storage import activation_plan,activation_apply,lane
from service_management.semantic_repository import SemanticRepository
from service_management.semantic_profile import ZN
from service_management.runtime_port import RuntimeCallError,content_digest,expected_run_id
from test_service import command
from test_integration import FakeRuntime

NOW=datetime(2030,1,1,tzinfo=UTC).timestamp()
BINDING={'store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222','activation_id':'33333333-3333-4333-8333-333333333333'}
ENTITY={'iri':'urn:example:operator','type':'zn:Agent'}

class Receiver:
    subject='operator'
    def __init__(self):self.allowed=True;self.hook=None
    def verify(self,command,evidence,now):
        if self.hook:self.hook(command)
        if not self.allowed:raise ServiceError('forbidden')
        return VerifiedCall(self.subject,'service-management',command.digest,now+60,'verified_call')

class OwnerRuntime(FakeRuntime):
    supports_guarded_dispatch=True
    def __init__(self):
        super().__init__();self.expected_store=deepcopy(BINDING);self.retirements={};self.cancelled=[];self.retire_sent=[];self.owner_sent=[];self.owner_resumed=[];self.settlements={};self.describe_hook=None;self.cancel_failure=None
    def describe_store(self,*,request_id,expected_store=None):
        if len(request_id)>128:raise RuntimeCallError('incompatible_version')
        if self.describe_hook:self.describe_hook()
        return {'schema':'owner.store-info.v1','request_id':request_id,'service':'process-runtime',**self.expected_store,'capabilities':['handoff.consume','run.cancel','handoff.retire','run.effect-settlement','handoff.inspect']}
    def consume_handoff(self,envelope):
        self.owner_sent.append(deepcopy(envelope));event=envelope['payload'];eventid=event['event_id']
        if eventid in self.retirements:raise RuntimeCallError('handoff_retired')
        duplicate=eventid in self.inbox;self.inbox[eventid]=deepcopy(envelope);runid=expected_run_id(event)
        self.runs.setdefault(runid,{'run_id':runid,'pin':event['pin'],'inputs':event['inputs'],'state':'pending','version':1,'source_ref':eventid,'steps':[]})
        if self.lost_response:self.lost_response=False;raise TimeoutError('lost owner response')
        return {'schema':'owner.runtime-result.v1','request_id':envelope['request_id'],'operation':'handoff.consume','duplicate':duplicate,'result':{'store':deepcopy(self.expected_store),'run_id':runid,'pin':event['pin'],'state':'pending','source_event_id':eventid,'run_version':1}}
    def resume_consume_handoff(self,envelope):self.owner_resumed.append(deepcopy(envelope));return self.consume_handoff(envelope)
    def cancel_run(self,envelope,*,before_dispatch=None):
        if before_dispatch:before_dispatch()
        self.cancelled.append(deepcopy(envelope))
        if self.cancel_failure:raise self.cancel_failure
        p=envelope['payload'];run=self.runs[p['run_id']]
        if run['version']!=p['expected_run_version']:raise RuntimeCallError('version_conflict')
        run.update(state='cancelled',version=run['version']+1)
        return {'schema':'owner.runtime-result.v1','request_id':envelope['request_id'],'operation':'run.cancel','duplicate':False,'result':{'store':deepcopy(self.expected_store),'run_id':run['run_id'],'run_version':run['version'],'pin':run['pin'],'state':'cancelled'}}
    def resume_cancel_run(self,envelope,**kw):return self.cancel_run(envelope,**kw)
    def retire_handoff(self,envelope,*,before_dispatch=None):
        if before_dispatch:before_dispatch()
        self.retire_sent.append(deepcopy(envelope));p=envelope['payload'];event=self.inbox.get(p['event_id'])
        data={**p,'store':deepcopy(self.expected_store),'disposition':'admitted' if event else 'retired'}
        if event:
            run=self.runs[expected_run_id(event['payload'])];data.update(run_id=run['run_id'],pin=run['pin'],run_version=run['version'])
        else:data.update(retirement_id='retirement-one',retired_at_ms=1000,subject_id='runtime-worker');self.retirements[p['event_id']]=deepcopy(envelope)
        return {'schema':'owner.runtime-result.v1','request_id':envelope['request_id'],'operation':'handoff.retire','duplicate':False,'result':data}
    def resume_retire_handoff(self,envelope,**kw):return self.retire_handoff(envelope,**kw)
    def effect_settlement(self,envelope):
        p=envelope['payload'];run=self.runs[p['run_id']]
        proof={'store':deepcopy(self.expected_store),'run':{k:run[k] for k in ('run_id','version','state','pin')},'steps':[],'attempts':[],'effects':[],'complete':True,'settled':run['state'] in ('cancelled','succeeded','failed'),'blockers':[],'attempt_count':0,'effect_count':0,'cursor':5,'high_watermark':5,'effect_inventory_digest':'a'*64}
        proof.update(deepcopy(self.settlements.get(run['run_id'],{})))
        return {'schema':'owner.runtime-query-result.v1','request_id':envelope['request_id'],'operation':'run.effect-settlement','data':proof}
    def handoff_inspect(self,envelope):
        p=envelope['payload'];event=self.inbox.get(p['event_id']);data={**p,'store':deepcopy(self.expected_store),'disposition':'admitted' if event else 'not_admitted'}
        if event:
            run=self.runs[expected_run_id(event['payload'])];data.update(run_id=run['run_id'],pin=run['pin'],run_version=run['version'])
        return {'schema':'owner.runtime-query-result.v1','request_id':envelope['request_id'],'operation':'handoff.inspect','data':data}

class GuardedTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.path=self.root/'service.sqlite'
        self.clock=[NOW];self.receiver=Receiver();self.runtime=OwnerRuntime();self.pin=self.runtime.publish('inspection-v1',{'location':{'kind':'string'}})
        legacy=SQLiteUnitOfWork(self.path);service=Service(legacy,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime)
        for raw in [command('request.create','create',payload={'summary':'Synthetic request'}),command('request.qualify','qualify',1,{'qualification':'Fits scope'}),command('request.accept','accept',2,{'acceptance':'Accepted'}),command('request.convert','convert',3,{'case_id':'case-1','obligation':'Prepare a quote'})]:service.execute(raw)
        legacy.identity.plan(self.root/'identity.json',iri_assignments=[{'kind':'ServiceRequest','id':'request-1','iri':'urn:legacy:requests:request-1'},{'kind':'Case','id':'case-1','iri':'urn:legacy:cases:case-1'}]);legacy.identity.apply(self.root/'identity.json')
        self.store=SQLiteUnitOfWork(self.path,identity_mode='required')
        self.policy_content={'policy_id':'policy-one','revision':1,'decision_subjects':{'operator':ENTITY},'max_decision_seconds':3600,'release_review_requirements':[],'closure_review_requirements':[]}
        setup_plan(self.store,self.root/'objects',self.root/'setup.json',self.policy_content,clock=lambda:self.clock[0]);self.setup=setup_apply(self.store,self.root/'setup.json',clock=lambda:self.clock[0]);self.policy=self.setup['policy_ref']
        self.repo=SemanticRepository(self.root/'objects',self.store.identity.read())
        self.service=Service(self.store,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime,semantic_repository=self.repo)
        self.activation=activation_plan(self.service,self.policy,['case-1']);activation_apply(self.service,self.activation)
        self.metadata=self.store.identity.read();self.count=0
    def v2(self,op,payload,*,id=None,version=None):
        self.count+=1
        if version is None:version=self.store.transact(lambda tx:tx.get_case('case-1')).version
        return {'schema':'service.command.v2','request_id':id or 'command-'+str(self.count),'operation':op,'expected_store':{'store_id':self.metadata.store_id,'dataset_epoch':self.metadata.dataset_epoch},'resource':{'kind':'Case','id':'case-1'},'expected_version':version,'payload':payload}
    def execute(self,op,payload,**kw):
        from service_management.guarded_client import validate_result
        value=self.v2(op,payload,**kw)
        return validate_result(value,self.service.execute_v2(canonical(value).encode()))
    def error(self,code,action):
        with self.assertRaises(ServiceError) as caught:action()
        self.assertEqual(caught.exception.code,code)
    def common(self,suffix='one'):
        return {'decision_id':'decision-'+suffix,'request_version':4,'policy_ref':self.policy,'review_refs':[],'reason':'Approve exact retained handling','valid_until':datetime.fromtimestamp(self.clock[0]+600,UTC).isoformat()}
    def proposal(self,suffix='one',runtime_inputs=None):
        source=self.execute('case.source.publish',{'request_version':4,'kind':'sop','body':{'instructions':'Inspect and prepare a quote'}})['artifact_ref']
        manifest=self.execute('case.plan.manifest.prepare',{'request_version':4,'runtime_store':self.runtime.expected_store,'pin':self.pin})['artifact_ref']
        case,request=self.store.transact(lambda tx:(tx.get_case('case-1'),tx.get_request('request-1')))
        cr,rr=self.store.transact(lambda tx:(self.repo.validate_projection(tx._connection,'Case',case.as_dict()),self.repo.validate_projection(tx._connection,'Request',request.as_dict())))
        content={'schema':'case-handling-plan.v1','case_ref':cr,'request_ref':rr,'obligation':case.obligation,'instructions':'Inspect and prepare a quote','inputs':{},'constraints':['No automatic reply'],'source_refs':[source],'runtime':{'runtime_store':self.runtime.expected_store,'pin':self.pin,'inputs':{'location':'onsite'} if runtime_inputs is None else runtime_inputs,'manifest_ref':manifest},'review_requirements':[],'handling_graph':None}
        return self.execute('case.plan.proposal.publish',{'request_version':4,'content':content})['artifact_ref']
    def approval(self,suffix='one'):
        return self.v2('case.plan.approve-and-release',{**self.common(suffix),'release_id':'release-'+suffix,'plan_id':'plan-'+suffix,'proposal_ref':self.proposal(suffix),'runtime_store':self.runtime.expected_store,'expected_previous_plan':None},id='approve-'+suffix)
    def release(self):
        from service_management.guarded_client import validate_result
        c=self.approval();return validate_result(c,self.service.execute_v2(canonical(c).encode())),c

    def test_guarded_approval_fences_same_epoch_activation_change_after_preflight(self):
        from dataclasses import replace
        from unittest.mock import patch
        command = self.approval()
        self.service.guarded_store = {key:getattr(self.metadata,key) for key in ("store_id","dataset_epoch","activation_id")}
        guard = self.store.identity.guard
        observed = [False]
        self.runtime.describe_hook = lambda: observed.__setitem__(0, True)

        def reactivated(*args, **kwargs):
            current = guard(*args, **kwargs)
            return replace(current, activation_id="11111111-1111-4111-8111-111111111111") if observed[0] else current

        with patch.object(self.store.identity, "guard", side_effect=reactivated):
            self.error("store_identity_mismatch", lambda:self.service.execute_v2(canonical(command).encode()))
        self.assertTrue(observed[0])
        self.assertEqual(self.store.transact(lambda tx:tx.get_case("case-1")).state, "open")
        self.assertEqual(self.store.transact(lambda tx:tx._connection.execute("SELECT count(*) FROM service_outbox").fetchone()[0]), 0)
    def replace(self,release,*,disposition='after_terminal',suffix='two'):
        event=release['release']['event_id'];handoff=self.store.transact(lambda tx:tx.get_handoff(event))
        run=None if disposition=='retire_unadmitted' else self.runtime.runs[handoff['run_id']]
        result=self.execute('case.plan.replacement.prepare',{**self.common(suffix),'intent_id':'intent-'+suffix,'release_id':'release-'+suffix,'plan_id':'plan-'+suffix,'proposal_ref':self.proposal(suffix),'runtime_store':self.runtime.expected_store,'old_release_id':release['release']['release_id'],'old_plan_id':release['release']['plan_id'],'disposition':disposition,'old_run_id':None if run is None else run['run_id'],'old_run_version':None if run is None else run['version'],'carry_forward':[]})
        return result
    def advance(self,value):
        intent=value['replacement_intent'];return self.execute('case.plan.replacement.advance',{'intent_id':intent['intent_id'],'intent_version':intent['version']})
    def test_setup_exact_retry_and_no_native_record_rewrite(self):
        self.assertEqual(setup_apply(self.store,self.root/'setup.json',clock=lambda:self.clock[0]),self.setup)
        document=self.store.transact(lambda tx:self.repo.read_ref(tx._connection,self.repo.validate_projection(tx._connection,'Case',tx.get_case('case-1').as_dict())))
        self.assertEqual(document['id'],'urn:legacy:cases:case-1')
    def test_initial_release_atomic_and_exact_retry_after_revocation(self):
        result,raw=self.release();self.assertEqual(result['case']['version'],2);self.assertEqual(result['release']['ordinal'],1)
        self.assertEqual(self.runtime.owner_sent,[]);self.assertEqual(self.service.execute_v2(canonical(raw).encode()),result)
        self.receiver.allowed=False;self.error('forbidden',lambda:self.service.execute_v2(canonical(raw).encode()))
    def test_first_release_cannot_be_used_as_replacement(self):
        self.release();self.error('release_exists',lambda:self.service.execute_v2(canonical(self.approval('other')).encode()))
    def test_legacy_lane_downgrade_and_fresh_mutation_are_blocked_but_exact_result_preserved(self):
        self.error('guarded_policy_required',lambda:self.service.execute(command('case.plan','scope',1,{'scope':'Bypass guarded decision'},resource_id='case-1')))
        self.assertEqual(self.service.execute(command('request.convert','convert',3,{'case_id':'case-1','obligation':'Prepare a quote'}))['case']['version'],1)
        self.error('policy_downgrade',lambda:activation_apply(self.service,activation_plan(self.service,self.policy,[],new_case_lane='legacy_v1')))
    def test_manual_unplanned_closure_has_evidence_without_fake_plan(self):
        p=self.common();p.pop('reason');p['resolution']='Supplied the quote manually'
        result=self.execute('case.close',p);self.assertEqual(result['case']['state'],'closed');self.assertIsNone(result['case']['current_plan_revision_id']);self.assertIsNone(result['plan_ref']);self.assertIsNotNone(result['decision_ref'])
    def test_current_authority_rechecked_after_runtime_preflight(self):
        raw=self.approval();self.runtime.describe_hook=lambda:setattr(self.receiver,'allowed',False)
        self.error('forbidden',lambda:self.service.execute_v2(canonical(raw).encode()))
        self.assertIsNone(self.store.transact(lambda tx:tx.get_case('case-1')).current_plan_revision_id)
    def test_owner_outbox_lost_response_recovers_same_intent(self):
        release,_=self.release();event=release['release']['event_id'];self.runtime.lost_response=True;delivery=OutboxDelivery(self.store,self.runtime)
        self.assertEqual(delivery.reconcile(event)['state'],'pending');self.assertEqual(delivery.reconcile(event)['state'],'started')
        self.assertEqual(self.runtime.owner_sent[0],self.runtime.owner_sent[1]);self.assertEqual(self.runtime.owner_resumed,[self.runtime.owner_sent[0]])
    def test_after_terminal_replacement_releases_only_once_after_barriers(self):
        release,_=self.release();delivery=OutboxDelivery(self.store,self.runtime);delivery.reconcile(release['release']['event_id'])
        intent=self.replace(release);waiting=self.advance(intent);self.assertIsNone(waiting['release']);self.assertEqual(waiting['replacement_intent']['state'],'waiting_terminal')
        self.runtime.runs[next(iter(self.runtime.runs))].update(state='succeeded',version=2)
        replaced=self.advance(waiting);self.assertEqual(replaced['release']['ordinal'],2);self.assertIsNotNone(replaced['supersession_ref']);self.assertEqual(len(self.runtime.owner_sent),1)
    def test_retirement_barrier_blocks_old_delivery_and_releases_new(self):
        release,_=self.release();intent=self.replace(release,disposition='retire_unadmitted');replaced=self.advance(intent)
        self.assertEqual(replaced['release']['ordinal'],2);self.assertEqual(len(self.runtime.retire_sent),1)
        self.error('handoff_retired',lambda:OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id'],retry_failed=True));self.assertEqual(self.runtime.owner_sent,[])
    def test_cancellation_conflict_requires_new_explicit_decision(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        self.runtime.runs[next(iter(self.runtime.runs))]['version']=2
        conflict=self.advance(intent);self.assertEqual(conflict['replacement_intent']['state'],'cancellation_conflict');self.assertIsNone(conflict['release'])
        self.error('version_conflict',lambda:self.advance(conflict));self.assertEqual(len(self.runtime.cancelled),1)
    def test_unknown_dispatched_effect_prevents_replacement_and_closure(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);runid=next(iter(self.runtime.runs));self.runtime.runs[runid].update(state='cancelled',version=2)
        self.runtime.settlements[runid]={'settled':False,'effects':[{'state':'dispatched'}],'effect_count':1,'blockers':['effect-outcome-unknown']}
        blocked=self.advance(self.replace(release));self.assertEqual(blocked['replacement_intent']['state'],'blocked_effects');self.assertIsNone(blocked['release'])
        p=self.common();p.pop('reason');p['resolution']='Cannot conceal unresolved provider effect';self.error('replacement_blocked',lambda:self.execute('case.close',p))
    def test_activation_tampered_inventory_does_not_grandfather_arbitrary_outbox(self):
        plan=activation_plan(self.service,self.policy,['case-1']);plan['retained_outboxes']=[{'event_id':'invented','command_digest':'a'*64}]
        self.error('invalid_command',lambda:activation_apply(self.service,plan))

    def test_new_requests_cases_inherit_guarded_lane_and_semantic_revisions(self):
        for raw in [command('request.create','create-new',payload={'summary':'Another synthetic Request'},resource_id='request-new'),command('request.qualify','qualify-new',1,{'qualification':'Fits scope'},resource_id='request-new'),command('request.accept','accept-new',2,{'acceptance':'Accepted'},resource_id='request-new'),command('request.convert','convert-new',3,{'case_id':'case-new','obligation':'Prepare another quote'},resource_id='request-new')]:self.service.execute(raw)
        def inspect(tx):
            case=tx.get_case('case-new');request=tx.get_request('request-new')
            return lane(tx._connection,'case-new'),self.repo.validate_projection(tx._connection,'Case',case.as_dict()),self.repo.validate_projection(tx._connection,'Request',request.as_dict())
        policy,case,request=self.store.transact(inspect);self.assertEqual(policy,'guarded_v2');self.assertEqual(case['canonical_version'],1);self.assertEqual(request['canonical_version'],4)
    def test_old_adapter_without_semantic_repository_cannot_change_or_read_new_dataset(self):
        fresh=SQLiteUnitOfWork(self.path,identity_mode='required');old=Service(fresh,verifier=self.receiver)
        self.error('unsupported_capability',lambda:old.execute(command('request.create','old-write',payload={'summary':'Unmirrored'} ,resource_id='old-request')))
        self.error('unsupported_capability',lambda:fresh.transact(lambda tx:tx.get_case('case-1')))
    def test_full_schema_fence_rejects_future_schema_on_running_writer(self):
        import sqlite3
        c=sqlite3.connect(self.path);c.execute('PRAGMA user_version=6');c.close()
        self.assertFalse(self.store.health());self.error('unsupported_store_schema',lambda:self.store.transact(lambda tx:None))
    def test_case_release_publication_failure_rolls_back_every_database_effect(self):
        raw=self.approval();original=self.repo.publish_plan
        self.repo.publish_plan=lambda *a,**k:(_ for _ in ()).throw(RuntimeError('disposable publication fault'))
        with self.assertRaises(RuntimeError):self.service.execute_v2(canonical(raw).encode())
        self.repo.publish_plan=original
        self.assertIsNone(self.store.transact(lambda tx:tx.get_case('case-1')).current_plan_revision_id)
        self.assertEqual(self.store.transact(lambda tx:tx._connection.execute('SELECT count(*) FROM owner_guarded_decisions').fetchone()[0]),0)
        self.assertEqual(self.store.transact(lambda tx:tx._connection.execute('SELECT count(*) FROM service_outbox').fetchone()[0]),0)
        self.assertEqual(self.service.execute_v2(canonical(raw).encode())['release']['ordinal'],1)
    def test_expired_conditional_decision_causes_no_cancellation_or_new_release(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        self.clock[0]+=601;expired=self.advance(intent);self.assertEqual(expired['replacement_intent']['state'],'expired');self.assertIsNone(expired['release']);self.assertEqual(self.runtime.cancelled,[])
    def test_revocation_after_cancel_retains_exact_pending_identity_for_recovery(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        original=self.runtime.cancel_run
        def revoke(value,**kw):
            result=original(value,**kw);self.receiver.allowed=False;return result
        self.runtime.cancel_run=revoke
        raw=self.v2('case.plan.replacement.advance',{'intent_id':intent['replacement_intent']['intent_id'],'intent_version':1},id='advance-once')
        self.error('forbidden',lambda:self.service.execute_v2(canonical(raw).encode()));self.assertEqual(len(self.runtime.cancelled),1)
        saved=self.store.transact(lambda tx:__import__('service_management.guarded_storage',fromlist=['read_record']).read_record(tx._connection,'owner_replacement_intents','intent-two'))
        self.assertEqual(saved['pending_advance']['request_id'],'advance-once');self.assertEqual(saved['cancellation_command'],self.runtime.cancelled[0])
        self.receiver.allowed=True
        self.clock[0]+=601
        selector={'intent_id':saved['intent_id'],'intent_version':saved['version']}
        self.error('handoff_unresolved',lambda:self.execute('case.plan.replacement.abandon',{**selector,'reason':'Stop replacement'}))
        self.error('handoff_unresolved',lambda:self.execute('case.plan.replacement.reauthorize',{**self.common('late'),**selector,'old_run_version':2}))
        self.error('handoff_unresolved',lambda:self.service.execute_v2(canonical(raw).encode()))
        self.error('handoff_unresolved',lambda:self.replace(release,suffix='competing'))
        self.assertEqual(len(self.runtime.cancelled),1)
        from service_management.guarded_storage import read_record
        self.assertEqual(self.store.transact(lambda tx:read_record(tx._connection,'owner_replacement_intents','intent-two')),saved)
    def test_incomplete_settlement_cannot_close_or_replace_even_if_marked_settled(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);runid=next(iter(self.runtime.runs));self.runtime.runs[runid].update(state='succeeded',version=2);self.runtime.settlements[runid]={'complete':False,'settled':True}
        blocked=self.advance(self.replace(release));self.assertIsNone(blocked['release']);self.assertEqual(blocked['replacement_intent']['last_error'],'runtime_contract')
    def test_forged_or_extra_client_payloads_and_result_references_are_rejected(self):
        from service_management.guarded_contracts import GuardedCommand
        from service_management.guarded_client import validate_result
        raw=self.approval();bad=deepcopy(raw);bad['payload']['lane']='legacy_v1';self.error('invalid_command',lambda:GuardedCommand.parse(canonical(bad).encode()))
        result=self.service.execute_v2(canonical(raw).encode());bad=deepcopy(result);bad['case_ref']['object_type']=ZN+'Artifact'
        with self.assertRaises(ValueError):validate_result(raw,bad)
        bad=deepcopy(result);bad['case']['id']='another-case'
        with self.assertRaises(ValueError):validate_result(raw,bad)
    def test_fresh_policy_activation_cannot_override_successful_competing_activation(self):
        original=activation_plan(self.service,self.policy,['case-1']);other=activation_plan(self.service,self.policy,['case-1']);activation_apply(self.service,other)
        self.error('version_conflict',lambda:activation_apply(self.service,original));self.assertEqual(activation_apply(self.service,other),other)

    def test_cancel_conflict_explicit_reauthorization_retains_original_command(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        runid=next(iter(self.runtime.runs));self.runtime.runs[runid]['version']=2;conflict=self.advance(intent)
        reauthorized=self.execute('case.plan.replacement.reauthorize',{**self.common('continued'),'intent_id':'intent-two','intent_version':conflict['replacement_intent']['version'],'old_run_version':2})
        done=self.advance(reauthorized);self.assertEqual(done['release']['ordinal'],2);self.assertEqual(len(self.runtime.cancelled),2)
        self.assertNotEqual(self.runtime.cancelled[0]['request_id'],self.runtime.cancelled[1]['request_id']);self.assertEqual(self.runtime.cancelled[0]['payload']['expected_run_version'],1);self.assertEqual(self.runtime.cancelled[1]['payload']['expected_run_version'],2)
    def test_expired_no_run_retirement_can_be_explicitly_reauthorized(self):
        release,_=self.release();intent=self.replace(release,disposition='retire_unadmitted');self.clock[0]+=601;expired=self.advance(intent)
        reauthorized=self.execute('case.plan.replacement.reauthorize',{**self.common('renewed'),'intent_id':'intent-two','intent_version':expired['replacement_intent']['version'],'old_run_version':None})
        done=self.advance(reauthorized);self.assertEqual(done['release']['ordinal'],2);self.assertEqual(len(self.runtime.retire_sent),1)

    def test_abandon_is_one_terminal_decision_for_the_exact_untouched_intent(self):
        release,_=self.release()
        intent=self.replace(release,disposition='retire_unadmitted')['replacement_intent']
        raw=self.v2('case.plan.replacement.abandon',{'intent_id':intent['intent_id'],'intent_version':intent['version'],'reason':'Keep the original plan'})
        result=self.service.execute_v2(canonical(raw).encode())
        saved=result['replacement_intent']
        self.assertEqual((saved['state'],saved['version'],saved['last_error']),('invalidated',2,'replacement_abandoned'))
        self.assertEqual(self.service.execute_v2(canonical(raw).encode()),result)
        self.assertEqual(result['case']['current_plan_revision_id'],release['release']['plan_id'])
        self.error('invalid_transition',lambda:self.execute('case.plan.replacement.reauthorize',{
            **self.common('renewed'),'intent_id':saved['intent_id'],'intent_version':saved['version'],'old_run_version':None}))
        self.assertEqual(self.runtime.retire_sent,[])

    def test_abandon_cannot_drop_acknowledged_cancellation_while_effects_remain(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id'])
        self.runtime.settlements[next(iter(self.runtime.runs))]={'settled':False}
        intent=self.advance(self.replace(release,disposition='cancel_then_replace'))['replacement_intent']
        self.assertEqual(intent['state'],'blocked_effects')
        self.error('replacement_blocked',lambda:self.execute('case.plan.replacement.abandon',{
            'intent_id':intent['intent_id'],'intent_version':intent['version'],'reason':'Keep the original plan'}))
        self.assertEqual(len(self.runtime.cancelled),1)

    def test_new_replacement_fences_disposition_of_an_expired_older_intent(self):
        release,_=self.release()
        original=self.replace(release,disposition='retire_unadmitted')
        self.clock[0]+=601
        expired=self.advance(original)['replacement_intent']
        self.replace(release,disposition='retire_unadmitted',suffix='new')
        selector={'intent_id':expired['intent_id'],'intent_version':expired['version']}
        self.error('version_conflict',lambda:self.execute('case.plan.replacement.abandon',{**selector,'reason':'Stop replacement'}))
        self.error('version_conflict',lambda:self.execute('case.plan.replacement.reauthorize',{**self.common('renewed'),**selector,'old_run_version':None}))
        self.assertEqual(self.runtime.retire_sent,[])
    def test_replacement_worker_uses_only_preapproved_exact_decision(self):
        from service_management.guarded_worker import ReplacementContinuation
        release,_=self.release();intent=self.replace(release,disposition='retire_unadmitted')
        class Authority:
            def __init__(self):self.calls=[]
            def __call__(self,c):self.calls.append(deepcopy(c));return b'disposable-native-proof'
        authority=Authority();worker=ReplacementContinuation(self.service,authority)
        self.assertEqual([r['intent_id'] for r in worker.pending()],['intent-two'])
        result=worker.reconcile('intent-two');self.assertEqual(result['replacement_intent']['state'],'released');self.assertEqual(len(authority.calls),1)
        self.assertEqual(authority.calls[0]['operation'],'case.plan.replacement.advance');self.assertEqual(authority.calls[0]['payload'],{'intent_id':'intent-two','intent_version':1});self.assertEqual(worker.pending(),[])
    def test_schema5_restore_keeps_old_refs_and_uses_fresh_epoch_for_decisions(self):
        from dataclasses import asdict
        old=self.store.identity.read();oldcase=self.store.transact(lambda tx:self.repo.validate_projection(tx._connection,'Case',tx.get_case('case-1').as_dict()))
        self.store.identity.transition_plan('restore',self.root/'restore.json');self.store.identity.transition_apply(self.root/'restore.json')
        self.error('store_identity_mismatch',lambda:self.store.transact(lambda tx:None))
        self.error('store_identity_mismatch',lambda:SQLiteUnitOfWork(self.path,identity_mode='required',expected_metadata=old))
        self.store=SQLiteUnitOfWork(self.path,identity_mode='required');new=self.store.identity.read();self.assertNotEqual(old.dataset_epoch,new.dataset_epoch);self.assertEqual(old.store_id,new.store_id)
        self.repo=SemanticRepository(self.root/'objects',new);self.service=Service(self.store,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime,semantic_repository=self.repo);self.metadata=new
        self.assertEqual(self.store.transact(lambda tx:self.repo.read_ref(tx._connection,oldcase))['record']['id'],'case-1')
        p=self.common();p.pop('reason');p['resolution']='Manual resolution after restored epoch';result=self.execute('case.close',p)
        self.assertEqual(result['store']['dataset_epoch'],new.dataset_epoch);self.assertEqual(result['case_ref']['dataset_epoch'],new.dataset_epoch);self.assertEqual(result['source_request_ref']['dataset_epoch'],old.dataset_epoch)

    @unittest.skipUnless(__import__('os').environ.get('SERVICE_BOUND_RUNTIME_COMMAND'),'set SERVICE_BOUND_RUNTIME_COMMAND for disposable installed Runtime CLI qualification')
    def test_initial_release_cancel_and_replacement_with_installed_runtime_cli(self):
        from test_sdk_owner_adapter import PublicOwnerAdapterTests
        from service_management.sdk_adapter import SDKRuntimeAdapter
        endpoint,unbound=PublicOwnerAdapterTests.launch(self,self.root,'actual-runtime.db')
        draft={'schema':'process.draft.v1','process_id':'inspection','inputs':{'location':{'kind':'string'}},'steps':[{'step_id':'step-1','depends_on':[],'capabilities':['compute'],'resources':[],'inputs':{},'bindings':{},'outputs':{},'max_attempts':1}]}
        unbound.command(unbound.new_command('process.draft.put',request_id='draft-real',expected_version=None,payload={'draft':draft,'provenance':{'source_id':'disposable','media_type':'application/json','content_hash':content_digest(draft),'parser':'json-v1','uncertainties':[]}}))
        self.pin=unbound.command(unbound.new_command('process.publish',request_id='publish-real',expected_version=1,payload={'process_id':'inspection','draft_revision':1,'version_id':'inspection-v1'}))['result']['pin']
        info=unbound.describe_store(request_id='discover-real');binding={key:info[key] for key in BINDING}
        self.runtime=SDKRuntimeAdapter.connect(endpoint,environment='test',authority=unbound._client.authority,expected_store=binding)
        self.service=Service(self.store,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime,semantic_repository=self.repo,environment='test')
        release,_=self.release();handoff=OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);self.assertEqual(handoff['state'],'started')
        from service_management.runtime_port import query_data
        run=query_data(self.runtime,'run.get',{'run_id':handoff['run_id']})
        prepared=self.execute('case.plan.replacement.prepare',{**self.common('real-two'),'intent_id':'intent-real','release_id':'release-real','plan_id':'plan-real','proposal_ref':self.proposal('real-two'),'runtime_store':binding,'old_release_id':release['release']['release_id'],'old_plan_id':release['release']['plan_id'],'disposition':'cancel_then_replace','old_run_id':run['run_id'],'old_run_version':run['version'],'carry_forward':[]})
        result=self.advance(prepared);self.assertEqual(result['release']['ordinal'],2);self.assertEqual(result['replacement_intent']['state'],'released')

    def test_policy_required_closure_review_is_exact_and_uses_verified_entity(self):
        from service_management.semantic_profile import POLICY_SCHEMA,SOURCE_SCHEMA
        requirement={'requirement_id':'acceptance','description':'Confirm fulfillment evidence','reviewer_entities':[ENTITY],'role_source_ref':None,'evidence_schema':{'id':SOURCE_SCHEMA,'sha256':self.repo.profile.schema_hashes[SOURCE_SCHEMA]},'max_age_seconds':600,'node_ids':['acceptance']}
        policy={**self.policy_content,'policy_id':'policy-reviewed','closure_review_requirements':[requirement]}
        self.policy=self.store.transact(lambda tx:self.repo.publish_artifact(tx._connection,policy,artifact_id='policy-reviewed',content_schema=POLICY_SCHEMA,observed_at=datetime.fromtimestamp(self.clock[0],UTC).isoformat()))
        activation_apply(self.service,activation_plan(self.service,self.policy,['case-1']))
        payload=self.common();payload.pop('reason');payload['resolution']='Resolved using supplied evidence';self.error('review_required',lambda:self.execute('case.close',payload))
        evidence=self.execute('case.source.publish',{'request_version':4,'kind':'original','body':{'fulfillment':'Delivered the quote'}})['artifact_ref']
        review=self.execute('case.review.record',{'review_id':'review-one','request_version':4,'policy_ref':self.policy,'purpose':'closure','proposal_ref':None,'resolution':payload['resolution'],'requirement_id':'acceptance','outcome':'accepted','evidence_refs':[evidence],'valid_until':payload['valid_until']})
        payload['review_refs']=[review['review_ref']];wrong={**payload,'resolution':'Another resolution'};self.error('semantic_mismatch',lambda:self.execute('case.close',wrong))
        result=self.execute('case.close',payload);self.assertEqual(result['authority']['entity_iri'],ENTITY['iri']);self.assertEqual(result['case']['state'],'closed')
    def test_closing_settled_case_invalidates_pending_conditional_release(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release)
        self.runtime.runs[next(iter(self.runtime.runs))].update(state='succeeded',version=2)
        payload=self.common('closure');payload.pop('reason');payload['resolution']='Fulfilled without replacement';result=self.execute('case.close',payload)
        from service_management.guarded_storage import read_record
        saved=self.store.transact(lambda tx:read_record(tx._connection,'owner_replacement_intents','intent-two'))
        self.assertEqual(saved['state'],'invalidated');self.assertEqual(saved['last_error'],'case_closed');self.assertEqual(saved['continuations'][-1]['decision_ref'],result['decision_ref'])
        self.error('invalid_transition',lambda:self.advance({'replacement_intent':{**intent['replacement_intent'],'version':saved['version']}}))
    def test_guarded_result_recovery_requires_current_scope_and_original_actor(self):
        from service_management.queries_v2 import ScopedReadVerifier,ReadScope,register_namespace
        from service_management.read_client import ReadClient
        result,original=self.release();register_namespace(self.store,'requests','request-')
        scope=ReadScope('scope-one',('requests',),False,frozenset({'command.result.get'}),frozenset({'case.plan.approve-and-release'}),self.metadata.store_id,self.metadata.dataset_epoch)
        self.service.read_verifier=ScopedReadVerifier(self.receiver,lambda actor,action,now:scope)
        query={'schema':'service.query.v2','request_id':'recover','operation':'command.result.get','expected_store':original['expected_store'],'resource':original['resource'],'payload':{'command':original}}
        client=ReadClient(lambda path,body,evidence:self.service.query_v2(body,evidence));self.assertEqual(client.query(query)['data']['result'],result)
        self.receiver.subject='other';self.error('not_found',lambda:client.query(query));self.receiver.subject='operator';self.receiver.allowed=False;self.error('forbidden',lambda:client.query(query))

    def test_service_revocation_after_slow_runtime_preflight_prevents_cancel_dispatch(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        self.runtime.describe_hook=lambda:setattr(self.receiver,'allowed',False)
        self.error('forbidden',lambda:self.advance(intent));self.assertEqual(self.runtime.cancelled,[]);self.assertEqual(self.runtime.runs[next(iter(self.runtime.runs))]['state'],'pending')
    def test_business_expiry_after_slow_runtime_preflight_prevents_retirement(self):
        release,_=self.release();intent=self.replace(release,disposition='retire_unadmitted')
        self.runtime.describe_hook=lambda:self.clock.__setitem__(0,NOW+601)
        self.error('approval_expired',lambda:self.advance(intent));self.assertEqual(self.runtime.retire_sent,[]);self.assertEqual(self.runtime.retirements,{})

    def test_reauthorization_cannot_adopt_activation_changed_during_run_readback(self):
        release,_=self.release();OutboxDelivery(self.store,self.runtime).reconcile(release['release']['event_id']);intent=self.replace(release,disposition='cancel_then_replace')
        self.runtime.runs[next(iter(self.runtime.runs))]['version']=2;conflict=self.advance(intent);original_query=self.runtime.query
        def rebind(envelope):
            result=original_query(envelope)
            if envelope['operation']=='run.get':self.runtime.expected_store={**self.runtime.expected_store,'activation_id':'44444444-4444-4444-8444-444444444444'}
            return result
        self.runtime.query=rebind
        self.error('runtime_contract',lambda:self.execute('case.plan.replacement.reauthorize',{**self.common('continued'),'intent_id':'intent-two','intent_version':conflict['replacement_intent']['version'],'old_run_version':2}))
        from service_management.guarded_storage import read_record
        current=self.store.transact(lambda tx:read_record(tx._connection,'owner_replacement_intents','intent-two'))
        self.assertEqual(current['runtime_store'],BINDING);self.assertEqual(current['decision_id'],'decision-two')

    def test_maximum_business_command_id_uses_bounded_runtime_preflight_identity(self):
        raw=self.approval();raw['request_id']='a'*128
        result=self.service.execute_v2(canonical(raw).encode());self.assertEqual(result['request_id'],raw['request_id']);self.assertEqual(result['release']['ordinal'],1)

    def read(self,operation,payload=None,case_id='case-1'):
        from service_management.queries_v2 import ScopedReadVerifier,ReadScope,register_namespace
        from service_management.guarded_reads import OPERATIONS
        from service_management.read_client import ReadClient
        register_namespace(self.store,'requests','request-')
        scope=ReadScope('guarded-reader',('requests',),False,OPERATIONS,frozenset(),self.metadata.store_id,self.metadata.dataset_epoch)
        self.service.read_verifier=ScopedReadVerifier(self.receiver,lambda actor,action,now:scope)
        query={'schema':'service.query.v2','request_id':'read-guarded','operation':operation,'expected_store':{'store_id':self.metadata.store_id,'dataset_epoch':self.metadata.dataset_epoch},'resource':{'kind':'Case','id':case_id},'payload':payload or {}}
        return ReadClient(lambda path,body,evidence:self.service.query_v2(body,evidence)).query(query)['data']
    def test_explicit_handling_read_is_typed_and_does_not_grant_source_or_policy_details(self):
        data=self.read('case.handling.inspect');self.assertEqual(data['case']['id'],'case-1');self.assertEqual(data['case_ref']['canonical_id'],'case-1');self.assertEqual(data['lane'],'guarded_v2')
        self.assertNotIn('details',data['source_request']);self.assertNotIn('decision_subjects',data['policy']);self.assertIsNone(data['selected_plan_ref'])
        self.error('not_found',lambda:self.read('case.object.read',{'ref':data['source_request_ref']}));self.error('not_found',lambda:self.read('case.object.read',{'ref':data['policy_ref']}))
    def test_explicit_release_plan_and_evidence_reads_preserve_exact_references(self):
        released,_=self.release();data=self.read('case.handling.inspect');self.assertEqual(data['selected_plan_ref'],released['plan_ref']);self.assertEqual(data['selected_release_id'],'release-one')
        plan=self.read('case.plan.inspect',{'plan_id':'plan-one'});self.assertFalse(plan['legacy_projection_only']);self.assertEqual(plan['plan_ref'],released['plan_ref'])
        document=self.read('case.object.read',{'ref':plan['plan_ref']})['document'];self.assertEqual(document['record']['case'],released['case_ref']['object_id'])
        for iri in document['record']['sourceEvidence']:
            value=self.store.transact(lambda tx:self.repo._by_iri(tx._connection,iri).as_dict())
            evidence=self.read('case.object.read',{'ref':value});self.assertEqual(evidence['object_ref'],value)
        release=self.read('case.release.inspect',{'release_id':'release-one'});self.assertEqual(release['delivery']['state'],'pending');self.assertFalse(release['retirement_verified'])
        intent=self.replace(released,disposition='retire_unadmitted');observed=self.read('case.replacement.inspect',{'intent_id':'intent-two'});self.assertEqual(observed['retirement']['state'],'pending');self.assertIsNone(observed['cancellation']);self.assertEqual(observed['provider_evidence'],'retained_observation')
    def test_object_reads_cannot_launder_another_cases_artifact(self):
        artifact=self.execute('case.source.publish',{'request_version':4,'kind':'original','body':{'private':'Case one evidence'}})['artifact_ref']
        for raw in [command('request.create','create-other',payload={'summary':'Other Request'},resource_id='request-other'),command('request.qualify','qualify-other',1,{'qualification':'Fits'},resource_id='request-other'),command('request.accept','accept-other',2,{'acceptance':'Accepted'},resource_id='request-other'),command('request.convert','convert-other',3,{'case_id':'case-other','obligation':'Another obligation'},resource_id='request-other')]:self.service.execute(raw)
        self.error('not_found',lambda:self.read('case.object.read',{'ref':artifact},'case-other'))
    def carry_intent(self):
        original=self.runtime.versions['inspection-v1'];original['compiled']['steps']=[{'step_id':'inspect','outputs':{'finding':{'kind':'string'}}}];original['pin']['compilation_hash']=content_digest(original['compiled']);self.pin=deepcopy(original['pin'])
        released,_=self.release();handoff=OutboxDelivery(self.store,self.runtime).reconcile(released['release']['event_id']);runid=handoff['run_id'];selection=self.runtime.commit_output(runid,run_state='succeeded');self.runtime.runs[runid]['version']=2
        output=self.runtime.outputs[(runid,'inspect','attempt-1')];receipt=self.runtime.receipts[output['receipt_id']]
        selection.update(fence=output['fence'],output_id=output['output_id'],receipt_id=output['receipt_id'],output_type={'kind':'string'})
        self.runtime.settlements[runid]={'attempts':[{'run_id':runid,'step_id':'inspect','attempt_id':'attempt-1','state':'succeeded','fence':1,'receipt':{'receipt_id':receipt['receipt_id'],'digest':content_digest(receipt)}}],'attempt_count':1}
        self.pin=self.runtime.publish('inspection-v2',{'evidence':{'kind':'string'}})
        proposed=self.proposal('carried',runtime_inputs={})
        prepared=self.execute('case.plan.replacement.prepare',{**self.common('carried'),'intent_id':'intent-carried','release_id':'release-carried','plan_id':'plan-carried','proposal_ref':proposed,'runtime_store':self.runtime.expected_store,'old_release_id':'release-one','old_plan_id':'plan-one','disposition':'after_terminal','old_run_id':runid,'old_run_version':2,'carry_forward':[selection]})
        return prepared,runid,output,receipt
    def test_carry_forward_retains_exact_attempt_receipt_type_and_target_value(self):
        prepared,runid,output,receipt=self.carry_intent()
        done=self.advance(prepared);self.assertEqual(done['replacement_intent']['state'],'released')
        row=self.store.transact(lambda tx:tx.get_revision('plan-carried'));self.assertEqual(row['inputs'],{'evidence':'inspection evidence'});self.assertEqual(row['carry_forward'][0]['fence'],1);self.assertEqual(row['carry_forward'][0]['source_pin'],output['pin'])
        doc=self.read('case.object.read',{'ref':done['plan_ref']})['document'];self.assertEqual(doc['record']['content']['value']['runtime']['inputs'],{})

    def test_carry_rejects_wrong_fence_receipt_actor_and_source_type_before_release(self):
        prepared,runid,output,receipt=self.carry_intent()
        output['fence']=2;failed=self.advance(prepared);self.assertEqual(failed['replacement_intent']['last_error'],'invalid_carry_forward');self.assertIsNone(failed['release'])
        output['fence']=1;actor=receipt['actor_id'];receipt['actor_id']='foreign-actor';failed=self.advance(failed);self.assertEqual(failed['replacement_intent']['last_error'],'invalid_carry_forward');self.assertIsNone(failed['release'])
        receipt['actor_id']=actor;output['output_types']['finding']={'kind':'integer'};failed=self.advance(failed);self.assertEqual(failed['replacement_intent']['last_error'],'invalid_carry_forward');self.assertIsNone(failed['release'])
        self.assertEqual(self.store.transact(lambda tx:tx._connection.execute('SELECT count(*) FROM service_outbox').fetchone()[0]),1)
        output['output_types']['finding']={'kind':'string'};done=self.advance(failed);self.assertEqual(done['release']['ordinal'],2)

    def test_legacy_pending_promotion_requires_positive_exact_owner_admission(self):
        database=self.root/'legacy.sqlite';legacy=SQLiteUnitOfWork(database);old=Service(legacy,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime)
        for raw in [command('request.create','create',payload={'summary':'Legacy synthetic'}),command('request.qualify','qualify',1,{'qualification':'Fits'}),command('request.accept','accept',2,{'acceptance':'Accepted'}),command('request.convert','convert',3,{'case_id':'case-1','obligation':'Legacy obligation'}),command('case.plan','scope',1,{'scope':'Legacy retained scope'},resource_id='case-1')]:old.execute(raw)
        approval=command('case.plan.approve','old-approve',2,{'revision_id':'old-plan','reason':'Original approved intent','pin':self.pin,'inputs':{'location':'onsite'},'carry_forward':[]},resource_id='case-1');saved=old.execute(approval);event=saved['handoff']['event_id']
        legacy.identity.plan(self.root/'legacy-identity.json',iri_assignments=[{'kind':'ServiceRequest','id':'request-1','iri':'urn:legacy:old-request'},{'kind':'Case','id':'case-1','iri':'urn:legacy:old-case'}]);legacy.identity.apply(self.root/'legacy-identity.json')
        self.store=SQLiteUnitOfWork(database,identity_mode='required');setup_plan(self.store,self.root/'legacy-objects',self.root/'legacy-setup.json',self.policy_content,clock=lambda:self.clock[0]);setup=setup_apply(self.store,self.root/'legacy-setup.json',clock=lambda:self.clock[0]);self.policy=setup['policy_ref'];self.metadata=self.store.identity.read();self.repo=SemanticRepository(self.root/'legacy-objects',self.metadata);self.service=Service(self.store,verifier=self.receiver,clock=lambda:self.clock[0],runtime=self.runtime,semantic_repository=self.repo)
        # Activate future-Case policy without mutating the unknown existing lane.
        activation_apply(self.service,activation_plan(self.service,self.policy,[]))
        self.error('legacy_release_unreconciled',lambda:activation_plan(self.service,self.policy,['case-1']))
        absent=self.execute('case.release.reconcile',{'event_id':event,'runtime_store':self.runtime.expected_store});self.assertEqual(absent['admission_observation']['data']['disposition'],'not_admitted');self.assertIsNone(absent['release'])
        self.error('legacy_release_unreconciled',lambda:activation_plan(self.service,self.policy,['case-1']))
        self.assertEqual(self.store.transact(lambda tx:lane(tx._connection,'case-1')),'legacy_v1')
        # Exact old dispatch remains compatible while the Case is unpromoted.
        OutboxDelivery(self.store,self.runtime).reconcile(event)
        observed=self.execute('case.release.reconcile',{'event_id':event,'runtime_store':self.runtime.expected_store});self.assertEqual(observed['release']['basis'],'legacy-admission-observation')
        legacy_read=self.read('case.release.inspect',{'release_id':observed['release']['release_id']});self.assertIsNone(legacy_read['release']['plan_ref'])
        activation_apply(self.service,activation_plan(self.service,self.policy,['case-1']))
        sent=len(self.runtime.sent);self.assertEqual(OutboxDelivery(self.store,self.runtime).reconcile(event)['state'],'started');self.assertEqual(len(self.runtime.sent),sent);self.assertEqual(self.service.execute(approval),saved)
        self.runtime.runs[observed['release']['run_id']].update(state='succeeded',version=2)
        replacement=self.advance(self.replace(observed));self.assertEqual(replacement['release']['ordinal'],2);self.assertIsNone(replacement['supersession_ref'])

    def test_missing_complete_runtime_capability_blocks_release_before_outbox(self):
        raw=self.approval();original=self.runtime.describe_store
        def partial(**kw):return {**original(**kw),'capabilities':['handoff.consume']}
        self.runtime.describe_store=partial
        self.error('unsupported_capability',lambda:self.service.execute_v2(canonical(raw).encode()))
        self.assertEqual(self.store.transact(lambda tx:tx._connection.execute('SELECT count(*) FROM service_outbox').fetchone()[0]),0)

    def test_post_cutover_semantic_publisher_uses_same_hub_namespace_iris(self):
        from service_management.queries_v2 import register_namespace
        from test_namespace_iri_policy import REQUEST_BASE,CASE_BASE
        register_namespace(self.store,'web','web-',request_iri_base=REQUEST_BASE,case_iri_base=CASE_BASE)
        for raw in [command('request.create','create-web',payload={'summary':'Synthetic web request'},resource_id='web-one'),command('request.qualify','qualify-web',1,{'qualification':'Fits'},resource_id='web-one'),command('request.accept','accept-web',2,{'acceptance':'Accepted'},resource_id='web-one'),command('request.convert','convert-web',3,{'case_id':'case-web','obligation':'Prepare quote'},resource_id='web-one')]:self.service.execute(raw)
        def inspect(tx):
            request=self.repo.validate_projection(tx._connection,'Request',tx.get_request('web-one').as_dict());case=self.repo.validate_projection(tx._connection,'Case',tx.get_case('case-web').as_dict())
            return request,case,self.repo.read_ref(tx._connection,case)
        request,case,document=self.store.transact(inspect)
        self.assertEqual(request['object_id'],REQUEST_BASE+'web-one');self.assertEqual(case['object_id'],CASE_BASE+'case-web');self.assertEqual(document['id'],case['object_id']);self.assertEqual(document['requests'],[request['object_id']])
