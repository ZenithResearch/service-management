"""Disposable retained-map producer/consumer, historical profiles and scope gates."""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from service_management.contracts import canonical
from service_management import ServiceError
from service_management.runtime_port import content_digest,RuntimeCallError
from service_management.semantic_profile import DIRECTORY_SCHEMA,SOURCE_SCHEMA,PROFILE_ID,SemanticError
from service_management.execution_map_profile import EXECUTION_PROFILE_ID,MAP_SCHEMA,ExecutionMapProfile
from service_management.guarded_storage import artifact_scope
import test_guarded_service as fixtures
ENTITY=fixtures.ENTITY

class ExecutionMapTests(unittest.TestCase):
    for _name in ('v2','execute','error','common','read'):locals()[_name]=getattr(fixtures.GuardedTests,_name)
    def setUp(self):
        fixtures.GuardedTests.setUp(self)
        from service_management.guarded_admin import setup_plan,setup_apply
        setup_plan(self.store,self.root/'objects',self.root/'map-setup.json',self.policy_content,clock=lambda:self.clock[0],execution_maps=True)
        setup_apply(self.store,self.root/'map-setup.json',clock=lambda:self.clock[0])
    proposal=fixtures.GuardedTests.proposal
    def prepare(self):
        native=self.runtime.versions[self.pin['process_version']]
        native['compiled'].update(steps=[{'step_id':'compute','depends_on':[],'inputs':{},'outputs':{},'bindings':{},'capabilities':[],'resources':[],'max_attempts':1}],roots=['compute'],topological_order=['compute'])
        self.pin['compilation_hash']=content_digest(native['compiled']);native['pin']=deepcopy(self.pin)
        original=self.proposal();content=self.store.transact(lambda tx:self.repo.read_ref(tx._connection,original)['record'])
        person={'iri':'urn:example:designer','type':'zn:Person'}
        directory={'directory_id':'map-directory','source_refs':content['source_refs'],'entities':[person,ENTITY], 'roles':[], 'routes':[]}
        directory_ref=self.store.transact(lambda tx:self.repo.publish_artifact(tx._connection,directory,artifact_id='map-directory',content_schema=DIRECTORY_SCHEMA,observed_at='2030-01-01T00:00:00Z'))
        self.store.transact(lambda tx:artifact_scope(tx._connection,directory_ref,'case-1'))
        def node(key,entity):return {'id':key,'label':'Same label','kind':'task','instructions':'Retained instructions','content_refs':[],'responsibility':{'entity':entity,'role_id':None,'source_ref':directory_ref,'route':None},'evidence_requirements':[],'review_requirement_ids':[]}
        content['handling_graph']={'nodes':[node('design',person),node('review',ENTITY),node('unmapped',ENTITY)],'edges':[]}
        proposal=self.execute('case.plan.proposal.publish',{'request_version':4,'content':content})['artifact_ref']
        release=self.execute('case.plan.approve-and-release',{**self.common(),'release_id':'release-one','plan_id':'plan-one','proposal_ref':proposal,'runtime_store':self.runtime.expected_store,'expected_previous_plan':None})
        self.live_graph={'schema':'runtime.execution-graph.v1','nodes':[{'step_id':'compute','depends_on':[]}],'roots':['compute'],'topological_order':['compute']}
        def graph(q):
            return {'schema':'owner.runtime-query-result.v1','request_id':q['request_id'],'operation':'version.graph','data':{'store':deepcopy(self.runtime.expected_store),'observed_at_ms':1000,'pin':deepcopy(q['payload']['pin']),'source_revision':1,'graph':deepcopy(self.live_graph),'graph_sha256':content_digest(self.live_graph)}}
        self.runtime.version_graph=graph
        value={'schema':'case-execution-map.v1','map_id':'map-one','case_ref':content['case_ref'],'plan_ref':release['plan_ref'],'content_ref':proposal,'source_refs':content['source_refs'],'manifest_ref':content['runtime']['manifest_ref'],'runtime_store':deepcopy(self.runtime.expected_store),'pin':deepcopy(self.pin),'completion_semantics':'runtime-support-only',
               'nodes':[{'node_id':'design','step_ids':['compute'],'aggregation':'all-success'},{'node_id':'review','step_ids':['compute'],'aggregation':'observe-only'}]}
        return value,release
    def publish(self,content):return self.execute('case.execution-map.publish',{'request_version':4,'content':content})
    def test_retained_map_roundtrip_two_profiles_exact_retry_and_process_update(self):
        value,release=self.prepare();before=deepcopy(release['case_ref'])
        raw=self.v2('case.execution-map.publish',{'request_version':4,'content':value},id='publish-map')
        result=self.service.execute_v2(canonical(raw).encode());self.assertEqual(self.service.execute_v2(canonical(raw).encode()),result)
        reference=result['artifact_ref'];self.assertEqual(reference['profile_id'],EXECUTION_PROFILE_ID)
        read=self.read('case.execution-map.inspect',{'map_ref':reference});self.assertEqual(read['unmapped_node_ids'],['unmapped']);self.assertEqual(read['document']['record']['completion_semantics'],'runtime-support-only')
        self.assertEqual(self.read('case.object.read',{'ref':reference})['document'],read['document'])
        self.assertEqual(self.repo.profile.profile_id,PROFILE_ID);self.store.transact(lambda tx:self.repo.read_ref(tx._connection,before))
        definitions=self.store.transact(lambda tx:self.repo.definition_references(tx._connection,reference));self.assertTrue(any(p['id']==MAP_SCHEMA for p in definitions))
        self.runtime.publish('later',{})
        self.assertEqual(self.read('case.execution-map.inspect',{'map_ref':reference})['document'],read['document'])
        self.assertEqual(self.runtime.owner_sent,[]);self.assertEqual(self.runtime.sent,[])
    def test_wrong_node_step_pin_source_and_graph_are_rejected_without_publication(self):
        value,_=self.prepare()
        for change in (lambda v:v['nodes'][0].update(node_id='not-declared'),lambda v:v['nodes'][0].update(step_ids=['not-compiled']),lambda v:v.update(source_refs=[]),lambda v:v['pin'].update(compilation_hash='a'*64),lambda v:v['nodes'].append(deepcopy(v['nodes'][0]))):
            changed=deepcopy(value);change(changed)
            with self.assertRaises(ServiceError) as caught:self.publish(changed)
            self.assertIn(caught.exception.code,("semantic_mismatch","runtime_contract","invalid_command","invalid_semantic_content"))
        self.live_graph['nodes'][0]['step_id']='invented'
        with self.assertRaises(ServiceError):self.publish(value)
        count=self.store.transact(lambda tx:tx._connection.execute("SELECT count(*) FROM semantic_objects WHERE canonical_id='map-one'").fetchone()[0]);self.assertEqual(count,0)
    def test_revocation_during_graph_read_cannot_publish_and_source_identity_is_rechecked(self):
        value,_=self.prepare();original=self.runtime.version_graph
        def graph(q):result=original(q);self.receiver.allowed=False;return result
        self.runtime.version_graph=graph
        self.error('forbidden',lambda:self.publish(value));self.assertEqual(self.runtime.owner_sent,[])
    def test_profile_tampering_and_wrong_case_read_are_rejected(self):
        value,_=self.prepare();reference=self.publish(value)['artifact_ref'];changed=deepcopy(reference);changed['profile_sha256']='0'*64
        with self.assertRaises(Exception):self.store.transact(lambda tx:self.repo.read_ref(tx._connection,changed))
        self.error('not_found',lambda:self.read('case.execution-map.inspect',{'map_ref':reference},case_id='missing'))
    def test_map_collection_pages_stale_cursor_and_unrelated_changes(self):
        value,release=self.prepare();plan=release['plan_ref']
        empty=self.read('case.execution-map.list',{'plan_ref':plan,'limit':1,'cursor':None});self.assertEqual(empty['map_refs'],[]);self.assertTrue(empty['complete'])
        first=self.publish(value)['artifact_ref'];second_value={**deepcopy(value),'map_id':'map-two'};second=self.publish(second_value)['artifact_ref']
        page=self.read('case.execution-map.list',{'plan_ref':plan,'limit':1,'cursor':None});self.assertEqual(page['map_refs'],[first]);self.assertFalse(page['complete']);self.assertIsNotNone(page['next_cursor'])
        self.execute('case.source.publish',{'request_version':4,'kind':'sop','body':{'unrelated':'same Case, same namespace'}})
        after=self.read('case.execution-map.list',{'plan_ref':plan,'limit':1,'cursor':page['next_cursor']});self.assertEqual(after['map_refs'],[second]);self.assertTrue(after['complete']);self.assertEqual(after['visibility_revision'],page['visibility_revision'])
        self.publish({**deepcopy(value),'map_id':'map-three'})
        self.error('cursor_stale',lambda:self.read('case.execution-map.list',{'plan_ref':plan,'limit':1,'cursor':page['next_cursor']}))
        self.error('invalid_cursor',lambda:self.read('case.execution-map.list',{'plan_ref':plan,'limit':2,'cursor':page['next_cursor']}))
        self.receiver.subject='other-current-viewer'
        self.error('invalid_cursor',lambda:self.read('case.execution-map.list',{'plan_ref':plan,'limit':1,'cursor':page['next_cursor']}))

    def test_extension_setup_requires_new_pinned_review_and_old_retry_installs_nothing(self):
        from service_management.guarded_admin import setup_plan,setup_apply
        old=fixtures.GuardedTests();old.setUp()
        try:
            self.assertEqual(setup_apply(old.store,old.root/'setup.json',clock=lambda:old.clock[0]),old.setup)
            self.assertIsNone(old.store.transact(lambda tx:tx._connection.execute("SELECT 1 FROM sqlite_schema WHERE name='owner_execution_maps'").fetchone()))
        finally:old.doCleanups()
        plan=self.root/'wrong-extension.json'
        value=setup_plan(self.store,self.root/'objects',plan,self.policy_content,clock=lambda:self.clock[0],execution_maps=True)
        self.assertEqual(value['schema'],'service.semantic-setup-plan.v2')
        value['execution_profile_sha256']='0'*64;plan.write_text(canonical(value))
        self.error('invalid_identity_plan',lambda:setup_apply(self.store,plan,clock=lambda:self.clock[0]))

    def test_explicit_same_dataset_activation_rebind_preserves_retained_manifest(self):
        value,_=self.prepare();historical=deepcopy(value['runtime_store'])
        self.runtime.expected_store['activation_id']='44444444-4444-4444-8444-444444444444'
        reference=self.publish(value)['artifact_ref'];document=self.read('case.execution-map.inspect',{'map_ref':reference})['document']
        self.assertEqual(document['record']['runtime_store'],historical)
        graph=self.store.transact(lambda tx:self.repo.read_ref(tx._connection,document['record']['runtime_graph_ref']))
        self.assertEqual(graph['record']['body']['observation']['data']['store'],self.runtime.expected_store)
        self.runtime.expected_store['dataset_epoch']='55555555-5555-4555-8555-555555555555'
        self.error('runtime_contract',lambda:self.publish({**value,'map_id':'wrong-epoch'}))

    def test_publish_cannot_readmit_a_replaced_cas_root_between_evidence_and_map(self):
        import os,shutil
        value,_=self.prepare();original=self.repo.publish_artifact
        def publish(*args,**kwargs):
            result=original(*args,**kwargs)
            if kwargs['artifact_id'].startswith('map-graph-'):
                old=self.root/'replaced-objects';os.rename(self.repo.root,old);shutil.copytree(old,self.repo.root)
            return result
        self.repo.publish_artifact=publish
        self.error('semantic_mismatch',lambda:self.publish(value))
        count=self.store.transact(lambda tx:tx._connection.execute("SELECT count(*) FROM owner_execution_maps").fetchone()[0]);self.assertEqual(count,0)

    def test_new_profile_reuses_original_root_admission_and_closed_content_parser(self):
        import os,shutil
        value,_=self.prepare();reference=self.publish(value)['artifact_ref']
        old=self.root/'saved-objects';os.rename(self.repo.root,old);shutil.copytree(old,self.repo.root)
        with self.assertRaises(SemanticError) as caught:self.store.transact(lambda tx:self.repo.read_ref(tx._connection,reference))
        self.assertEqual(caught.exception.code,'unsafe_semantic_storage')

import os
@unittest.skipUnless(os.environ.get('SERVICE_BOUND_RUNTIME_COMMAND'),'set SERVICE_BOUND_RUNTIME_COMMAND for disposable public Runtime read qualification')
class RuntimeGraphAdapterTests(unittest.TestCase):
    from test_sdk_owner_adapter import PublicOwnerAdapterTests as _Fixture
    launch=_Fixture.launch;publish=_Fixture.publish
    def test_real_cli_owner_graph_and_run_observations_do_not_proxy_input_values(self):
        import tempfile
        from service_management.sdk_adapter import SDKRuntimeAdapter
        from test_sdk_owner_adapter import EVENT
        from service_management.runtime_port import expected_run_id
        with tempfile.TemporaryDirectory() as temp:
            endpoint,legacy=self.launch(Path(temp),'runtime.db');pin=self.publish(legacy)
            info=legacy.describe_store(request_id='discover-graph');binding={k:info[k] for k in ('store_id','dataset_epoch','activation_id')}
            adapter=SDKRuntimeAdapter.connect(endpoint,authority=legacy._client.authority,environment='test',expected_store=binding)
            pair={k:binding[k] for k in ('store_id','dataset_epoch')}
            q={'schema':'owner.runtime-query.v1','request_id':'read-graph','operation':'version.graph','expected_store':pair,'payload':{'pin':pin}}
            graph=adapter.version_graph(q);self.assertEqual(graph['data']['graph']['nodes'],[{'step_id':'step-1','depends_on':[]}]);self.assertNotIn('bindings',json.dumps(graph))
            event={**deepcopy(EVENT),'pin':pin}
            adapter.consume_handoff({'schema':'owner.runtime-command.v1','operation':'handoff.consume','request_id':'test-graph-admit','expected_store':pair,'payload':event})
            q.update(request_id='observe-run',operation='run.observation',payload={'run_id':expected_run_id(event),'expected_run_version':None,'pin':pin})
            run=adapter.run_observation(q);self.assertEqual(run['data']['run']['version'],1);self.assertEqual(run['data']['steps'][0]['step_id'],'step-1')
            self.assertNotIn('inputs',json.dumps(run));self.assertNotIn('outputs',json.dumps(run))
            q['payload']['pin']={**pin,'process_id':'wrong-process'}
            with self.assertRaises(RuntimeCallError):adapter.run_observation(q)
