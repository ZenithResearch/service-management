"""Wire-only owner-adapter tests; loopback accepts inert test evidence only."""
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from process_runtime_client import RuntimeClientError
from service_management.contracts import canonical
from service_management.runtime_port import RuntimeCallError, expected_run_id, content_digest, UnavailableRuntime
from service_management.sdk_adapter import SDKRuntimeAdapter

BINDING={'store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222','activation_id':'33333333-3333-4333-8333-333333333333'}
PIN={'process_id':'same-process','process_version':'version-1','compilation_hash':'a'*64}
EVENT={'schema':'service.runtime-handoff.v1','source':'service-store:source','event_id':'event-1','request_id':'request-1','case_id':'case-1','plan_revision_id':'revision-1','pin':PIN,'inputs':{},'idempotency_key':'event-1'}
EVIDENCE=b'inert-owner-adapter-test-evidence'

class Authority:
    def __init__(self):self.calls=[];self.hook=None
    def __call__(self, value):
        self.calls.append(('issue',deepcopy(value)))
        if self.hook:self.hook(value)
        return EVIDENCE
    def resume(self,value):
        self.calls.append(('resume',deepcopy(value)))
        return EVIDENCE

class OwnerAdapterTests(unittest.TestCase):
    def setUp(self):
        self.binding=deepcopy(BINDING);self.capabilities=['handoff.consume','run.cancel','handoff.retire','run.effect-settlement','handoff.inspect'];self.inspection_admitted=False
        self.received=[];self.mutations=[];self.mutate_reply=None;self.after_describe=None;self.denied=set()
        fixture=self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                outer=json.loads(self.rfile.read(int(self.headers['Content-Length'])));body=outer['request'];op=body['operation']
                fixture.received.append((self.path,deepcopy(body)))
                expected={k:fixture.binding[k] for k in ('store_id','dataset_epoch')}
                if op in fixture.denied or (body.get('expected_store') is not None and body.get('expected_store')!=expected):
                    result={'schema':'owner.runtime-error.v1','request_id':body['request_id'],'code':'forbidden' if op in fixture.denied else 'identity_mismatch','detail':'Rejected test request','retryable':False};status=409
                elif op=='store.describe':
                    result={'schema':'owner.store-info.v1','request_id':body['request_id'],'service':'process-runtime',**fixture.binding,'capabilities':fixture.capabilities};status=200
                else:
                    p=body['payload'];status=200
                    if op=='handoff.inspect':
                        data={**p,'store':deepcopy(fixture.binding),'disposition':'admitted' if fixture.inspection_admitted else 'not_admitted'}
                        if fixture.inspection_admitted:data.update(run_id=expected_run_id(p),run_version=1,pin=PIN)
                        result={'schema':'owner.runtime-query-result.v1','request_id':body['request_id'],'operation':op,'data':data}
                    elif op=='run.effect-settlement':
                        data={'store':deepcopy(fixture.binding),'run':{'run_id':p['run_id'],'version':p['expected_run_version'],'state':'cancelled','pin':PIN},'steps':[],'attempts':[],'effects':[],'complete':True,'settled':True,'blockers':[],'attempt_count':0,'effect_count':0,'effect_inventory_digest':'b'*64,'cursor':5,'high_watermark':5}
                        result={'schema':'owner.runtime-query-result.v1','request_id':body['request_id'],'operation':op,'data':data}
                    else:
                        fixture.mutations.append(deepcopy(body))
                        if op=='handoff.retire':data={**p,'disposition':'retired','retirement_id':'retired-'+content_digest(p)[:48],'retired_at_ms':1000,'subject_id':'test-subject'}
                        elif op=='handoff.consume':data={'run_id':expected_run_id(p),'run_version':1,'state':'pending','pin':p['pin'],'source_event_id':p['event_id']}
                        elif op=='run.cancel':data={'run_id':p['run_id'],'run_version':p['expected_run_version']+1,'state':'cancelled','pin':PIN}
                        else:raise AssertionError(op)
                        data['store']=deepcopy(fixture.binding)
                        result={'schema':'owner.runtime-result.v1','request_id':body['request_id'],'operation':op,'duplicate':False,'result':data}
                    if fixture.mutate_reply:fixture.mutate_reply(result)
                raw=canonical(result).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                if op=='store.describe' and fixture.after_describe:fixture.after_describe()
            def log_message(self,*args):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.01});self.thread.start()
        self.addCleanup(self.close)
        self.authority=Authority()
        self.adapter=SDKRuntimeAdapter.connect('http://127.0.0.1:'+str(self.server.server_port),authority=self.authority,expected_store=BINDING)
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(3)
    def command(self,op,payload=None):
        if payload is None:
            payload=deepcopy(EVENT) if op=='handoff.consume' else {'run_id':'same-run','expected_run_version':1,'reason':'Reviewed disposition'} if op=='run.cancel' else {'source':EVENT['source'],'event_id':EVENT['event_id'],'payload_digest':content_digest(EVENT)}
        return {'schema':'owner.runtime-command.v1','request_id':'retained-'+op,'operation':op,'expected_store':{k:BINDING[k] for k in ('store_id','dataset_epoch')},'payload':payload}
    def query(self):
        return {'schema':'owner.runtime-query.v1','request_id':'settlement','operation':'run.effect-settlement','expected_store':{k:BINDING[k] for k in ('store_id','dataset_epoch')},'payload':{'run_id':'same-run','expected_run_version':2}}
    def inspect(self):
        return {'schema':'owner.runtime-query.v1','request_id':'inspect','operation':'handoff.inspect','expected_store':{k:BINDING[k] for k in ('store_id','dataset_epoch')},'payload':{'source':EVENT['source'],'event_id':EVENT['event_id'],'payload_digest':content_digest(EVENT)}}
    def assertCode(self,code,action,uncertain=False):
        with self.assertRaises(RuntimeCallError) as caught:action()
        self.assertEqual(caught.exception.code,code);self.assertEqual(caught.exception.uncertain,uncertain)
    def test_pinned_authenticated_owner_calls_and_exact_resume_preserve_intent(self):
        for op,method in [('handoff.consume','consume_handoff'),('run.cancel','cancel_run'),('handoff.retire','retire_handoff')]:
            original=self.command(op);before=deepcopy(original)
            getattr(self.adapter,method)(original);getattr(self.adapter,'resume_'+method)(original)
            self.assertEqual(original,before)
            self.assertEqual(self.mutations[-2:],[before,before])
        proof=self.adapter.effect_settlement(self.query())
        self.assertTrue(proof['data']['complete']);self.assertTrue(proof['data']['settled'])
        self.assertEqual([mode for mode,_ in self.authority.calls].count('resume'),3)
        self.assertEqual(self.received[0][0],'/v1/store/queries')
    def test_discovery_does_not_adopt_identity_and_guarded_calls_require_explicit_pin(self):
        adapter=SDKRuntimeAdapter.connect(self.adapter._client.endpoint,authority=self.authority)
        info=adapter.describe_store(request_id='discovery')
        self.assertEqual(info['store_id'],BINDING['store_id']);self.assertIsNone(adapter.expected_store)
        self.assertCode('identity_required',lambda:adapter.consume_handoff(self.command('handoff.consume')))
        self.assertEqual(self.mutations,[])
    def test_invalid_and_wrong_pinned_envelopes_fail_before_authority(self):
        bad=self.command('run.cancel');bad['expected_store']['dataset_epoch']='44444444-4444-4444-8444-444444444444'
        self.assertCode('identity_mismatch',lambda:self.adapter.cancel_run(bad))
        malformed=self.command('run.cancel');malformed['payload']['actor']='caller'
        self.assertCode('incompatible_version',lambda:self.adapter.cancel_run(malformed))
        self.assertEqual(self.authority.calls,[]);self.assertEqual(self.received,[])
    def test_authority_mutation_does_not_change_dispatched_owner_intent(self):
        original=self.command('handoff.consume')
        def mutate(value):
            if value['operation']=='handoff.consume':value['payload']['inputs']['new']='not retained'
        self.authority.hook=mutate
        self.adapter.consume_handoff(original)
        self.assertEqual(self.mutations,[original]);self.assertEqual(original['payload']['inputs'],{})
    def test_cancelled_during_proof_acquisition_dispatches_no_mutation(self):
        cancelled=[False];self.adapter.cancelled=lambda:cancelled[0]
        def cancel(value):
            if value['operation']=='run.cancel':cancelled[0]=True
        self.authority.hook=cancel
        self.assertCode('runtime_unavailable',lambda:self.adapter.cancel_run(self.command('run.cancel')))
        self.assertEqual(self.mutations,[])
    def test_missing_capability_or_permission_remains_unsupported_or_denied(self):
        self.capabilities=[]
        self.assertCode('unsupported_contract',lambda:self.adapter.cancel_run(self.command('run.cancel')))
        self.assertEqual(self.mutations,[])
        self.capabilities=['run.cancel'];self.denied={'run.cancel'}
        self.assertCode('forbidden',lambda:self.adapter.cancel_run(self.command('run.cancel')))
    def test_dataset_substitution_after_describe_cannot_admit_equal_run_or_process_ids(self):
        def substitute():self.binding['store_id']='44444444-4444-4444-8444-444444444444'
        self.after_describe=substitute
        self.assertCode('identity_mismatch',lambda:self.adapter.cancel_run(self.command('run.cancel')))
        self.assertEqual(self.mutations,[])
    def test_response_activation_mismatch_preserves_mutation_uncertainty(self):
        def replace(result):result['result']['store']['activation_id']='44444444-4444-4444-8444-444444444444'
        self.mutate_reply=replace
        self.assertCode('identity_mismatch',lambda:self.adapter.retire_handoff(self.command('handoff.retire')),True)
        self.assertEqual(len(self.mutations),1)
    def test_incomplete_or_wrong_run_settlement_is_never_usable(self):
        for mutation in (lambda d:d.update(complete=False),lambda d:d['run'].update(run_id='other-run'),lambda d:d.update(effect_count=1),lambda d:d.update(high_watermark=6),lambda d:d['run'].update(state='running')):
            self.mutate_reply=lambda value:mutation(value['data'])
            self.assertCode('incompatible_version',lambda:self.adapter.effect_settlement(self.query()))
    def test_resume_without_recovery_does_not_issue_new_authority(self):
        calls=[];adapter=SDKRuntimeAdapter.connect(self.adapter._client.endpoint,authority=lambda value:calls.append(value) or EVIDENCE,expected_store=BINDING)
        self.assertCode('unknown_outcome',lambda:adapter.resume_cancel_run(self.command('run.cancel')),True)
        self.assertEqual(calls,[]);self.assertEqual(self.received,[])
    def test_binding_is_closed_and_cannot_be_mutated_by_a_caller(self):
        for value in ({**BINDING,'path':'/not-a-binding'},{'store_id':'missing'}, {**BINDING,'activation_id':'not-uuid'}):
            with self.assertRaises(ValueError):SDKRuntimeAdapter.connect(self.adapter._client.endpoint,authority=self.authority,expected_store=value)
        copied=self.adapter.expected_store;copied['store_id']='changed'
        self.assertEqual(self.adapter.expected_store,BINDING)
    def test_unavailable_runtime_exposes_no_guarded_capability(self):
        unavailable=UnavailableRuntime()
        self.assertCode('unsupported_contract',lambda:unavailable.consume_handoff(self.command('handoff.consume')))
        self.assertCode('unsupported_contract',lambda:unavailable.resume_retire_handoff(self.command('handoff.retire')),True)
    def test_handoff_inspection_is_readonly_bound_and_never_retirement_proof(self):
        absent=self.adapter.handoff_inspect(self.inspect())
        self.assertEqual(absent['data']['disposition'],'not_admitted');self.assertNotIn('retirement_id',absent['data'])
        self.assertEqual(self.mutations,[])
        self.inspection_admitted=True
        admitted=self.adapter.handoff_inspect(self.inspect())
        self.assertEqual(admitted['data']['run_id'],expected_run_id(EVENT))
        self.mutate_reply=lambda result:result['data'].update(run_id='another-run')
        self.assertCode('incompatible_version',lambda:self.adapter.handoff_inspect(self.inspect()))
    def test_handoff_inspection_without_capability_or_permission_is_blocked(self):
        self.capabilities=[]
        self.assertCode('unsupported_contract',lambda:self.adapter.handoff_inspect(self.inspect()))
        self.capabilities=['handoff.inspect'];self.denied={'handoff.inspect'}
        self.assertCode('forbidden',lambda:self.adapter.handoff_inspect(self.inspect()))

    def test_source_dispatch_gate_runs_after_authority_acquisition_and_before_mutation(self):
        from service_management.errors import ServiceError
        allowed=[True];checks=[]
        def revoke(value):
            if value['operation'] in ('run.cancel','handoff.retire'):allowed[0]=False
        self.authority.hook=revoke
        def check():
            checks.append(allowed[0])
            if not allowed[0]:raise ServiceError('forbidden')
        for operation,method in [('run.cancel','cancel_run'),('handoff.retire','retire_handoff')]:
            allowed[0]=True
            with self.assertRaises(ServiceError):getattr(self.adapter,method)(self.command(operation),before_dispatch=check)
        self.assertEqual(checks,[False,False]);self.assertEqual(self.mutations,[])

    def test_global_stop_during_source_dispatch_gate_does_not_send(self):
        cancelled=[False];self.adapter.cancelled=lambda:cancelled[0]
        def stop():cancelled[0]=True
        self.assertCode('runtime_unavailable',lambda:self.adapter.cancel_run(self.command('run.cancel'),before_dispatch=stop))
        self.assertEqual(self.mutations,[])

# This optional consumer qualification imports only the public SDK; the Runtime
# is launched as a separate installed CLI with disposable storage and test auth.
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

@unittest.skipUnless(os.environ.get('SERVICE_BOUND_RUNTIME_COMMAND'),'set SERVICE_BOUND_RUNTIME_COMMAND for disposable public owner-provider qualification')
class PublicOwnerAdapterTests(unittest.TestCase):
    def launch(self,root,name):
        with socket.socket() as listener:listener.bind(('127.0.0.1',0));port=listener.getsockname()[1]
        argv=json.loads(os.environ['SERVICE_BOUND_RUNTIME_COMMAND'])
        process=subprocess.Popen([*argv,'--database',str(root/name),'--port',str(port),'--identity-mode','required','--environment','test','--local-dev-untrusted'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def stop():
            if process.poll() is None:process.terminate()
            try:process.communicate(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.communicate(timeout=5)
        self.addCleanup(stop)
        endpoint='http://127.0.0.1:'+str(port);deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if process.poll() is not None:self.fail('disposable Runtime exited before readiness')
            try:
                with urlopen(endpoint+'/live',timeout=.2) as response:
                    if response.status==200:break
            except OSError:time.sleep(.03)
        else:self.fail('disposable Runtime did not become live')
        adapter=SDKRuntimeAdapter.connect(endpoint,environment='test',local_dev_untrusted=True)
        return endpoint,adapter
    def publish(self,adapter):
        draft={'schema':'process.draft.v1','process_id':'same-process','inputs':{},'steps':[{'step_id':'step-1','depends_on':[],'capabilities':['compute'],'resources':[],'inputs':{},'bindings':{},'outputs':{},'max_attempts':1}]}
        def command(op,id,payload,version=None):return adapter.command(adapter.new_command(op,request_id=id,expected_version=version,payload=payload))
        command('process.draft.put','draft',{'draft':draft,'provenance':{'source_id':'disposable-test','media_type':'application/json','content_hash':content_digest(draft),'parser':'json-v1','uncertainties':[]}})
        return command('process.publish','publish',{'process_id':'same-process','draft_revision':1,'version_id':'version-1'},1)['result']['pin']
    def test_guarded_admission_cancel_settlement_and_dataset_substitution(self):
        with tempfile.TemporaryDirectory() as temp:
            endpoint,legacy=self.launch(Path(temp),'runtime.db');published=self.publish(legacy)
            info=legacy.describe_store(request_id='discover')
            binding={k:info[k] for k in BINDING}
            adapter=SDKRuntimeAdapter.connect(endpoint,authority=legacy._client.authority,environment='test',expected_store=binding)
            event={**deepcopy(EVENT),'pin':published}
            def command(op,payload,id):return {'schema':'owner.runtime-command.v1','request_id':id,'operation':op,'expected_store':{k:binding[k] for k in ('store_id','dataset_epoch')},'payload':payload}
            consume=command('handoff.consume',event,'admit')
            inspect={'schema':'owner.runtime-query.v1','request_id':'inspect-before','operation':'handoff.inspect','expected_store':consume['expected_store'],
                     'payload':{'source':event['source'],'event_id':event['event_id'],'payload_digest':content_digest(event)}}
            self.assertEqual(adapter.handoff_inspect(inspect)['data']['disposition'],'not_admitted')
            admitted=adapter.consume_handoff(consume);run_id=admitted['result']['run_id']
            observed=adapter.handoff_inspect({**inspect,'request_id':'inspect-after'})
            self.assertEqual(observed['data']['disposition'],'admitted');self.assertEqual(observed['data']['run_id'],run_id)
            cancel=command('run.cancel',{'run_id':run_id,'expected_run_version':1,'reason':'Disposable qualification'},'cancel')
            cancelled=adapter.cancel_run(cancel);self.assertEqual(cancelled['result']['state'],'cancelled')
            proof=adapter.effect_settlement({'schema':'owner.runtime-query.v1','request_id':'settlement','operation':'run.effect-settlement','expected_store':consume['expected_store'],'payload':{'run_id':run_id,'expected_run_version':2}})
            self.assertTrue(proof['data']['complete']);self.assertTrue(proof['data']['settled'])
            retire=command('handoff.retire',{'source':event['source'],'event_id':event['event_id'],'payload_digest':content_digest(event)},'retire')
            self.assertEqual(adapter.retire_handoff(retire)['result']['disposition'],'admitted')
            self.assertEqual(adapter.resume_consume_handoff(consume),{**admitted,'duplicate':True})
            self.assertEqual(adapter.resume_cancel_run(cancel),{**cancelled,'duplicate':True})
            other_endpoint,other=self.launch(Path(temp),'other.db');self.assertEqual(self.publish(other),published)
            swapped=command('handoff.consume',{**event,'event_id':'late-swap','idempotency_key':'late-swap'},'late-swap')
            original=adapter._client.authority
            class RouteSwap:
                def __call__(self,value):
                    if value['operation']=='handoff.consume':adapter._owner_client.endpoint=other_endpoint
                    return original(value)
            adapter._client.authority=RouteSwap()
            with self.assertRaises(RuntimeCallError) as caught:adapter.consume_handoff(swapped)
            self.assertEqual(caught.exception.code,'identity_mismatch');self.assertFalse(caught.exception.uncertain)
            with self.assertRaises(RuntimeCallError) as caught:other.query({'schema':'runtime.query.v1','operation':'run.get','payload':{'run_id':expected_run_id(swapped['payload'])}})
            self.assertEqual(caught.exception.code,'not_found')
