"""Private fixture qualification; no live application or filesystem is activated."""
from copy import deepcopy
from datetime import datetime, UTC
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from service_management.contracts import canonical
from service_management.store_identity import StoreMetadata
from service_management.semantic_profile import (SemanticError, SemanticProfile, ZN, HANDLING_SCHEMA, POLICY_SCHEMA,
    REVIEW_SCHEMA, DECISION_SCHEMA, SOURCE_SCHEMA, DIRECTORY_SCHEMA, SNAPSHOT_SCHEMA, digest)
from service_management.semantic_repository import SemanticRepository, install_semantic_schema

NOW = '2030-01-01T00:00:00+00:00'
LATER = '2030-01-01T00:01:00+00:00'
UNTIL = '2030-01-01T00:10:00+00:00'
STAMP = datetime.fromisoformat(NOW).timestamp()
HASH = 'a' * 64
ENTITY = {'iri':'urn:example:agent:operator','type':'zn:Agent'}


class SemanticFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.connection = sqlite3.connect(self.root/'service.sqlite', isolation_level=None)
        self.addCleanup(self.connection.close)
        self.connection.execute('PRAGMA foreign_keys=ON')
        self.connection.execute('CREATE TABLE owner_store_metadata(singleton INTEGER PRIMARY KEY,metadata_json TEXT NOT NULL)')
        self.connection.execute('CREATE TABLE owner_iri_assignments(kind TEXT,id TEXT,iri TEXT UNIQUE,PRIMARY KEY(kind,id))')
        self.metadata = StoreMetadata.new()
        self.connection.execute('INSERT INTO owner_store_metadata VALUES(1,?)',(canonical(asdict(self.metadata)),))
        self.connection.execute('BEGIN IMMEDIATE')
        install_semantic_schema(self.connection)
        self.repo = SemanticRepository(self.root/'objects', self.metadata)
        self.repo.initialize_root()
        self.request = {'id':'request-one','summary':'Quote request','details':'Full detail\nSecond line','state':'intake','version':1,
                        'created_at':NOW,'updated_at':NOW,'qualification':None,'acceptance':None,'rejection_reason':None,'case_id':None}
        self.repo.publish_record(self.connection,'Request',self.request,observed_at=NOW)
        for changes in [{'state':'qualified','qualification':'Fits scope'}, {'state':'accepted','acceptance':'Accepted'}, {'case_id':'case-one'}]:
            self.request.update(changes);self.request['version']+=1
            self.repo.publish_record(self.connection,'Request',self.request,observed_at=NOW)
        self.case = {'id':'case-one','service_request_id':'request-one','obligation':'Prepare a quote','state':'open','version':1,'created_at':NOW,'updated_at':NOW,'plan_scope':None,'closure_resolution':None,'current_plan_revision_id':None}
        self.case_ref = self.repo.publish_record(self.connection,'Case',self.case,observed_at=NOW)
        self.request_ref = self.repo.validate_projection(self.connection,'Request',self.request)
        self.source = self.repo.publish_artifact(self.connection,{'source_id':'source-one','kind':'original','media_type':'application/json','body':{'original':['complete',False,0,None]},'source_refs':[]},artifact_id='source-one',content_schema=SOURCE_SCHEMA,observed_at=NOW)
        self.policy_content = {'policy_id':'policy-one','revision':1,'decision_subjects':{'operator':ENTITY},'max_decision_seconds':3600,'release_review_requirements':[],'closure_review_requirements':[]}
        self.policy = self.repo.publish_artifact(self.connection,self.policy_content,artifact_id='policy-one',content_schema=POLICY_SCHEMA,observed_at=NOW)

    def proposal(self, identifier='proposal-one', **changes):
        value = {'schema':'case-handling-plan.v1','case_ref':self.repo.validate_projection(self.connection,'Case',self.case),
                 'request_ref':self.request_ref,'obligation':self.case['obligation'],'instructions':'Complete retained handling instructions.',
                 'inputs':{'source':{'original':['complete',False,0,None]}},'constraints':['No automatic requester reply'],
                 'source_refs':[self.source],'runtime':None,'review_requirements':[],'handling_graph':None}
        value.update(changes)
        return self.repo.publish_artifact(self.connection,value,artifact_id=identifier,content_schema=HANDLING_SCHEMA,observed_at=NOW)

    def prepared(self, proposal=None, review_refs=()):
        return self.repo.prepare_proposal(self.connection,proposal or self.proposal(),case_record=self.case,request_record=self.request,
                                          review_refs=review_refs,policy_ref=self.policy,now=STAMP)

    def decision(self, prepared, identifier='decision-one', kind='initial_release'):
        value=prepared.as_dict()
        content={'decision_id':identifier,'kind':kind,'case_ref':value['case_ref'],'request_ref':value['request_ref'],
                 'proposal_ref':value['proposal_ref'],'review_refs':value.get('review_refs',[]),'policy_ref':self.policy,'scope_hash':value['scope_hash'],
                 'reason':'Reviewed exact retained content','resolution':value.get('resolution'),'release_id':None if kind=='closure' else 'release-'+identifier,
                 'replacement_intent_id':'replacement-one' if kind=='replacement' else None,'decided_at':NOW,'valid_until':UNTIL,
                 'native_subject':'operator','decision_entity_iri':ENTITY['iri'],'native_command_digest':HASH,'authority_mode':'verified_call'}
        return self.repo.publish_decision(self.connection,content)

    def plan(self, identifier='plan-one', prepared=None, revision_number=1, previous_plan_ref=None, derivation=None):
        prepared=prepared or self.prepared()
        decision=self.decision(prepared,identifier='decision-'+identifier,kind='replacement' if previous_plan_ref else 'initial_release')
        return self.repo.publish_plan(self.connection,prepared,plan_id=identifier,revision_number=revision_number,created_at=NOW,
                                      created_by=ENTITY['iri'],decision_ref=decision,previous_plan_ref=previous_plan_ref,derivation=derivation)

    def test_initial_roundtrip_and_rdf_targets(self):
        prepared=self.prepared()
        ref=self.plan(prepared=prepared)
        doc=self.repo.read_ref(self.connection,ref,expected_type=ZN+'CasePlan')
        self.assertEqual(doc['record']['content']['value'],prepared.content)
        self.assertEqual(doc['case'],self.case_ref['object_id'])
        self.assertNotEqual(doc['caseSnapshot'],doc['case'])
        triples=set(self.repo.rdf_links(self.connection,ref))
        self.assertIn((doc['id'],'http://purl.org/dc/terms/subject',doc['case']),triples)
        snapshot_ref=self.repo._by_iri(self.connection,doc['caseSnapshot'],ZN+'Artifact')
        snapshot=self.repo.read_ref(self.connection,snapshot_ref)
        self.assertEqual(snapshot['type'],ZN+'Artifact')
        self.assertEqual(snapshot['record']['target_ref'],self.case_ref)
        self.assertIn((snapshot['id'],'http://purl.org/dc/terms/subject',doc['case']),set(self.repo.rdf_links(self.connection,snapshot_ref)))
        self.assertTrue((self.root/'objects'/(ref['sha256']+'.jsonld')).is_file())
        self.assertTrue(ref['schema_sha256'] and ref['definition_set_digest'] and ref['profile_sha256'])

    def test_newer_owner_revision_does_not_reinterpret_original_plan_or_snapshot(self):
        prepared=self.prepared();ref=self.plan(prepared=prepared);original=self.repo.read_ref(self.connection,ref)
        self.case.update(state='planned',plan_scope='Complete retained handling instructions.',current_plan_revision_id='plan-one',version=2)
        self.repo.publish_record(self.connection,'Case',self.case,observed_at=LATER)
        self.assertEqual(self.repo.read_ref(self.connection,ref),original)
        self.assertEqual(self.repo.read_ref(self.connection,self.case_ref)['record']['version'],1)
        self.assertEqual(self.repo.validate_projection(self.connection,'Case',self.case)['canonical_version'],2)
        with self.assertRaises(SemanticError):self.repo.prepare_proposal(self.connection,prepared.proposal_ref,case_record=self.case,request_record=self.request,review_refs=[],policy_ref=self.policy,now=STAMP)

    def test_changed_native_projection_is_rejected_even_with_matching_id_and_version(self):
        changed={**self.case,'obligation':'A different obligation'}
        with self.assertRaises(SemanticError):self.repo.validate_projection(self.connection,'Case',changed)
        changed={**self.request,'details':'Changed details'}
        with self.assertRaises(SemanticError):self.repo.validate_projection(self.connection,'Request',changed)

    def test_fabricated_consistent_hash_and_type_metadata_cannot_replace_semantic_projection(self):
        doc=self.repo.read_ref(self.connection,self.request_ref)
        doc['label']='Forged projection label'
        data=canonical(doc).encode();sha=self.repo._publish_bytes(data)
        ref={**self.request_ref,'sha256':sha,'byte_length':len(data)}
        self.connection.execute('UPDATE semantic_objects SET ref_json=? WHERE object_id=? AND object_revision=?',(canonical(ref),ref['object_id'],ref['object_revision']))
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,ref)

    def test_artifact_for_case_and_cross_store_substitution_fail(self):
        content=self.repo.read_ref(self.connection,self.proposal())['record']
        content['case_ref']=self.source
        with self.assertRaises(SemanticError):self.proposal('wrong-case',**content)
        foreign={**self.case_ref,'store_id':'foreign'}
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,foreign)

    def test_profile_context_and_definition_pins_are_not_fallbacks(self):
        for changes in [{'context_sha256':'0'*64},{'schema_id':'urn:unknown:schema'},{'definition_set_digest':'0'*64},{'profile_id':'urn:unknown:profile'}]:
            with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,{**self.case_ref,**changes})
        doc=self.repo.read_ref(self.connection,self.case_ref);doc['@context']['case']={'@id':'http://purl.org/dc/terms/source','@type':'@id'}
        data=canonical(doc).encode();sha=self.repo._publish_bytes(data);ref={**self.case_ref,'sha256':sha,'byte_length':len(data)}
        self.connection.execute('UPDATE semantic_objects SET ref_json=? WHERE object_id=? AND object_revision=?',(canonical(ref),ref['object_id'],ref['object_revision']))
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,ref)

    def test_orphan_files_after_failed_transaction_never_leave_committed_missing_refs(self):
        count=self.connection.execute('SELECT count(*) FROM semantic_objects').fetchone()[0]
        before=set((self.root/'objects').glob('*.jsonld'))
        ref=self.proposal();self.assertTrue((self.root/'objects'/(ref['sha256']+'.jsonld')).exists())
        self.connection.rollback()
        self.assertTrue(set((self.root/'objects').glob('*.jsonld'))-before)
        self.assertIsNone(self.connection.execute("SELECT name FROM sqlite_schema WHERE name='semantic_objects'").fetchone())

    def test_immutable_retry_preserves_original_bytes_and_identity(self):
        ref=self.proposal();self.connection.commit()
        data=(self.root/'objects'/(ref['sha256']+'.jsonld')).read_bytes()
        self.connection.execute('BEGIN IMMEDIATE')
        content=self.repo.read_ref(self.connection,ref)['record']
        retried=self.repo.publish_artifact(self.connection,content,artifact_id='proposal-one',content_schema=HANDLING_SCHEMA,observed_at=LATER)
        self.assertEqual(ref,retried);self.assertEqual(data,(self.root/'objects'/(ref['sha256']+'.jsonld')).read_bytes())
        content['instructions']='Different retained content'
        with self.assertRaises(SemanticError):self.repo.publish_artifact(self.connection,content,artifact_id='proposal-one',content_schema=HANDLING_SCHEMA,observed_at=LATER)

    def test_manual_unplanned_case_closure_has_no_invented_plan(self):
        prepared=self.repo.prepare_closure(self.connection,self.case,self.request,[],self.policy,resolution='Resolved manually with supplied evidence.',now=STAMP)
        self.decision(prepared,'decision-closure','closure')
        self.case.update(state='closed',version=2,closure_resolution=prepared.resolution)
        ref=self.repo.publish_record(self.connection,'Case',self.case,observed_at=LATER)
        self.assertIsNone(self.repo.read_ref(self.connection,ref)['record']['current_plan_revision_id'])
        self.assertEqual(self.connection.execute('SELECT count(*) FROM semantic_objects WHERE object_type=?',(ZN+'CasePlan',)).fetchone()[0],0)

    def test_normalized_inheritance_remains_owner_defined(self):
        profile=self.repo.profile
        self.assertTrue(profile.is_a(ZN+'CasePlan',ZN+'Artifact'))
        self.assertTrue(profile.is_a(ZN+'Request',ZN+'Artifact'))
        self.assertTrue(profile.is_a(ZN+'Person',ZN+'Entity'))
        self.assertTrue(profile.is_a(ZN+'Agent',ZN+'Entity'))
        self.assertFalse(profile.is_a(ZN+'Case',ZN+'Artifact'))
