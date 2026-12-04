"""Complete handling content, Entity recipients, scoped reviews and pinned routing."""
from copy import deepcopy
from datetime import datetime
import unittest
from service_management.semantic_profile import (SemanticError, ZN, HANDLING_SCHEMA, POLICY_SCHEMA, REVIEW_SCHEMA,
    SOURCE_SCHEMA, DIRECTORY_SCHEMA, digest)
from service_management.contracts import canonical
import test_semantic_repository as fixtures
NOW, LATER, UNTIL, STAMP, ENTITY, HASH = fixtures.NOW, fixtures.LATER, fixtures.UNTIL, fixtures.STAMP, fixtures.ENTITY, fixtures.HASH


class HandlingContentTests(unittest.TestCase):
    setUp=fixtures.SemanticFixture.setUp
    proposal=fixtures.SemanticFixture.proposal
    prepared=fixtures.SemanticFixture.prepared
    decision=fixtures.SemanticFixture.decision
    plan=fixtures.SemanticFixture.plan
    def requirement(self):
        return {'requirement_id':'quality','description':'Review supplied outcome','reviewer_entities':[ENTITY],
                'role_source_ref':None,'evidence_schema':{'id':SOURCE_SCHEMA,'sha256':self.repo.profile.schema_hashes[SOURCE_SCHEMA]},
                'max_age_seconds':600,'node_ids':[]}

    def configure_reviews(self, requirement=None):
        requirement=requirement or self.requirement()
        content={**self.policy_content,'policy_id':'review-policy','release_review_requirements':[requirement],
                 'closure_review_requirements':[requirement]}
        self.policy=self.repo.publish_artifact(self.connection,content,artifact_id='review-policy',content_schema=POLICY_SCHEMA,observed_at=NOW)

    def review(self, proposal_ref=None, resolution=None, outcome='accepted', **changes):
        purpose='plan' if proposal_ref else 'closure'
        binding=self.repo.review_binding(self.connection,purpose=purpose,case_record=self.case,request_record=self.request,
                                         proposal_ref=proposal_ref,resolution=resolution,policy_ref=self.policy,now=STAMP)
        value=binding.as_dict()
        content={'review_id':'review-one','requirement_id':'quality','case_ref':value['case_ref'],'request_ref':value['request_ref'],
                 'proposal_ref':value['proposal_ref'],'outcome':outcome,'reviewer_entity_iri':ENTITY['iri'],'reviewer_entity_type':ENTITY['type'],
                 'native_subject':'operator','reviewed_at':NOW,'valid_until':UNTIL,'scope_hash':value['scope_hash'],
                 'evidence_refs':[self.source],'native_command_digest':HASH,'authority_mode':'verified_call'}
        content.update(changes)
        return self.repo.publish_review(self.connection,content,policy_ref=self.policy,binding=binding)

    def node(self, identifier, kind='task', responsibility=None, requirements=()):
        return {'id':identifier,'label':'Declared '+identifier,'kind':kind,'instructions':'Full instructions for '+identifier,
                'content_refs':[],'responsibility':responsibility,'evidence_requirements':[], 'review_requirement_ids':list(requirements)}

    def directory(self, identifier='directory-one', transport='matrix', entity=None):
        entity=entity or ENTITY
        content={'directory_id':identifier,'source_refs':[self.source],'entities':[entity],
                 'roles':[{'role_id':'handler','entities':[entity]}],
                 'routes':[{'route_id':'dispatch','transport':transport,'recipient':entity,'role_id':'handler',
                            'destination':'!requests:example.test' if transport=='matrix' else 'runner-slot',
                            'response_schema':{'id':SOURCE_SCHEMA,'sha256':self.repo.profile.schema_hashes[SOURCE_SCHEMA]}}]}
        return self.repo.publish_artifact(self.connection,content,artifact_id=identifier,content_schema=DIRECTORY_SCHEMA,observed_at=NOW)

    def test_required_review_is_independent_of_mechanical_success_or_delivery(self):
        self.configure_reviews();proposal=self.proposal()
        with self.assertRaises(SemanticError):self.prepared(proposal)
        with self.assertRaises(SemanticError):self.prepared(proposal,[self.source])
        review=self.review(proposal_ref=proposal)
        prepared=self.prepared(proposal,[review]);self.assertEqual(prepared.review_refs,[review])
        isolated=prepared.as_dict();isolated['content']['instructions']='changed outside prepared'
        self.assertNotEqual(isolated['content'],prepared.content)

    def test_rejected_and_expired_reviews_cannot_release(self):
        self.configure_reviews();proposal=self.proposal();review=self.review(proposal_ref=proposal,outcome='rejected')
        with self.assertRaises(SemanticError):self.prepared(proposal,[review])
        self.connection.execute('SAVEPOINT new_review')
        try:
            accepted=self.review(proposal_ref=proposal,review_id='review-two')
            with self.assertRaises(SemanticError):self.repo.prepare_proposal(self.connection,proposal,case_record=self.case,request_record=self.request,review_refs=[accepted],policy_ref=self.policy,now=STAMP+601)
        finally:self.connection.execute('ROLLBACK TO new_review');self.connection.execute('RELEASE new_review')

    def test_actor_entity_mapping_is_explicit_and_generic(self):
        for entity_type in ['zn:Entity','zn:Person','zn:Agent']:
            with self.subTest(entity_type=entity_type):
                self.connection.execute('SAVEPOINT entity_test')
                try:
                    entity={'iri':'urn:example:reviewer:'+entity_type[3:].lower(),'type':entity_type}
                    requirement={**self.requirement(),'reviewer_entities':[entity]}
                    policy={**self.policy_content,'policy_id':'typed-policy','decision_subjects':{'operator':entity},'release_review_requirements':[requirement]}
                    self.policy=self.repo.publish_artifact(self.connection,policy,artifact_id='typed-policy',content_schema=POLICY_SCHEMA,observed_at=NOW)
                    proposal=self.proposal()
                    review=self.review(proposal_ref=proposal,reviewer_entity_iri=entity['iri'],reviewer_entity_type=entity_type)
                    self.assertTrue(self.prepared(proposal,[review]).scope_hash)
                finally:self.connection.execute('ROLLBACK TO entity_test');self.connection.execute('RELEASE entity_test')
        self.policy=self.repo._current(self.connection,ZN+'Artifact','policy-one').as_dict()

    def test_wrong_actor_scope_policy_resolution_and_source_revision_are_rejected(self):
        self.configure_reviews();proposal=self.proposal()
        for changes in [{'native_subject':'unmapped'},{'reviewer_entity_iri':'urn:example:other'},{'reviewer_entity_type':'zn:Person'},{'scope_hash':'0'*64}]:
            with self.subTest(changes=changes),self.assertRaises(SemanticError):self.review(proposal_ref=proposal,**changes)
        first=self.repo.review_binding(self.connection,purpose='closure',case_record=self.case,request_record=self.request,proposal_ref=None,resolution='First resolution',policy_ref=self.policy,now=STAMP).as_dict()
        second=self.repo.review_binding(self.connection,purpose='closure',case_record=self.case,request_record=self.request,proposal_ref=None,resolution='Second resolution',policy_ref=self.policy,now=STAMP).as_dict()
        self.assertNotEqual(first['scope_hash'],second['scope_hash'])
        review=self.review(resolution='First resolution')
        with self.assertRaises(SemanticError):self.repo.prepare_closure(self.connection,self.case,self.request,[review],self.policy,resolution='Second resolution',now=STAMP)

    def test_matrix_and_local_adapters_share_entity_responsibility_without_human_specific_nodes(self):
        for index,entity_type in enumerate(['zn:Person','zn:Agent']):
            entity={'iri':'urn:example:recipient:'+str(index),'type':entity_type}
            directory=self.directory('directory-'+str(index),entity=entity)
            responsibility={'entity':entity,'role_id':'handler','source_ref':directory,
                            'route':{'source_ref':directory,'route_id':'dispatch','transport':'matrix'}}
            graph={'nodes':[self.node('dispatch',responsibility=responsibility)],'edges':[]}
            ref=self.proposal('proposal-'+str(index),handling_graph=graph)
            self.assertEqual(self.repo.read_ref(self.connection,ref)['record']['handling_graph'],graph)
        directory=self.directory('local-directory',transport='local-subagent')
        responsibility={'entity':ENTITY,'role_id':'handler','source_ref':directory,'route':{'source_ref':directory,'route_id':'dispatch','transport':'local-subagent'}}
        ref=self.proposal('local-proposal',handling_graph={'nodes':[self.node('local',responsibility=responsibility)],'edges':[]})
        self.assertEqual(self.repo.read_ref(self.connection,ref)['record']['handling_graph']['nodes'][0]['kind'],'task')

    def test_changed_directory_route_or_dangling_graph_cannot_be_reinterpreted_by_local_labels(self):
        directory=self.directory()
        bad={'entity':ENTITY,'role_id':'handler','source_ref':directory,'route':{'source_ref':directory,'route_id':'missing','transport':'matrix'}}
        with self.assertRaises(SemanticError):self.proposal(handling_graph={'nodes':[self.node('one',responsibility=bad)],'edges':[]})
        a,b=self.node('a'),self.node('b')
        cyclic={'nodes':[a,b],'edges':[{'id':'a-b','from':'a','to':'b','kind':'depends_on'},{'id':'b-a','from':'b','to':'a','kind':'depends_on'}]}
        with self.assertRaises(SemanticError):self.proposal(handling_graph=cyclic)
        cyclic['edges'][1]['kind']='references'
        ref=self.proposal('references-allowed',handling_graph=cyclic)
        self.assertTrue(ref)
        cyclic['edges'][0]['to']='unknown'
        with self.assertRaises(SemanticError):self.proposal('dangling',handling_graph=cyclic)

    def test_complete_content_is_required_and_prose_does_not_create_a_graph(self):
        full=self.repo.read_ref(self.connection,self.proposal())['record']
        self.assertIsNone(full['handling_graph'])
        for field in ['instructions','inputs','constraints','review_requirements','source_refs']:
            incomplete=deepcopy(full);del incomplete[field]
            with self.subTest(field=field),self.assertRaises(SemanticError):self.repo.publish_artifact(self.connection,incomplete,artifact_id='incomplete-'+field.replace('_','-'),content_schema=HANDLING_SCHEMA,observed_at=NOW)
        with self.assertRaises(SemanticError):self.proposal('fake-review-node',handling_graph={'nodes':[self.node('review',kind='review')],'edges':[]})
