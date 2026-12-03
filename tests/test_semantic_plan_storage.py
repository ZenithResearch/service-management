"""Immutable native plan projections, historical epochs and explicit lineage."""
from copy import deepcopy
from dataclasses import asdict,replace
import json
from pathlib import Path
import uuid
import unittest
from unittest.mock import patch

import test_semantic_repository as fixtures
from service_management.contracts import canonical
from service_management.semantic_profile import (SemanticError, ZN, SOURCE_SCHEMA, HANDLING_SCHEMA, POLICY_SCHEMA, digest)
from service_management.semantic_repository import SemanticRepository, install_semantic_schema

NOW,LATER,STAMP,ENTITY,HASH=fixtures.NOW,fixtures.LATER,fixtures.STAMP,fixtures.ENTITY,fixtures.HASH


class SemanticPlanStorageTests(unittest.TestCase):
    setUp=fixtures.SemanticFixture.setUp
    proposal=fixtures.SemanticFixture.proposal
    prepared=fixtures.SemanticFixture.prepared
    decision=fixtures.SemanticFixture.decision
    plan=fixtures.SemanticFixture.plan

    def executable(self):
        runtime_store={k:str(uuid.uuid4()) for k in ['store_id','dataset_epoch','activation_id']}
        pin={'process_id':'quote','process_version':'v1','compilation_hash':HASH}
        manifest=self.repo.publish_artifact(self.connection,{'source_id':'manifest-one','kind':'manifest','media_type':'application/json','body':{'runtime_store':runtime_store,'pin':pin,'manifest':{'originalFullData':['input','output']}},'source_refs':[]},artifact_id='manifest-one',content_schema=SOURCE_SCHEMA,observed_at=NOW)
        runtime={'runtime_store':runtime_store,'pin':pin,'inputs':{'brief':'A quote'},'manifest_ref':manifest}
        proposal=self.proposal(runtime=runtime)
        prepared=self.prepared(proposal)
        return prepared, runtime

    def native(self,runtime,identifier='plan-one',revision=1):
        return {'schema':'service.case-plan-revision.v1','id':identifier,'case_id':'case-one','revision_number':revision,
                'reason':'Reviewed exact retained content','author':'operator','authority_mode':'verified_call','created_at':NOW,
                'command_id':'command-one','case_version_before':self.case['version'],'prior_revision_id':None,'prior_pin':None,
                'new_pin':runtime['pin'],'superseded_run_id':None,'inputs':runtime['inputs'],'carry_forward':[]}

    def test_native_plan_row_is_a_validated_projection_not_a_replacement_for_complete_content(self):
        prepared,runtime=self.executable();native=self.native(runtime);decision=self.decision(prepared)
        ref=self.repo.publish_plan(self.connection,prepared,plan_id='plan-one',revision_number=1,created_at=NOW,created_by=ENTITY['iri'],decision_ref=decision,native_revision=native)
        self.assertEqual(self.repo.validate_plan_projection(self.connection,native),ref)
        for change in [{'inputs':{'brief':'Different'}},{'new_pin':{**runtime['pin'],'compilation_hash':'0'*64}},{'author':'another'},{'reason':'Changed reason'}]:
            with self.subTest(change=change),self.assertRaises(SemanticError):self.repo.validate_plan_projection(self.connection,{**native,**change})
        doc=self.repo.read_ref(self.connection,ref)
        self.assertEqual(doc['record']['content']['value'],prepared.content)
        approval=self.repo.read_ref(self.connection,doc['binding']['validation_context']['native_projection_ref'])
        self.assertEqual(approval['record']['body'],native)

    def test_exact_runtime_store_activation_is_part_of_the_immutable_proposal(self):
        prepared,runtime=self.executable();content=deepcopy(prepared.content)
        content['runtime']['runtime_store']['activation_id']=str(uuid.uuid4())
        with self.assertRaises(SemanticError):self.proposal('other-runtime',**content)
        self.assertEqual(prepared.runtime_store,runtime['runtime_store'])

    def test_supplemental_output_is_separate_pinned_evidence_not_a_mutated_reviewed_proposal(self):
        prepared,runtime=self.executable()
        values={'quote':'Previous verified quote'}
        output_digest=digest(canonical(values).encode())
        selection={'run_id':'run-one','step_id':'draft','attempt_id':'attempt-one','output_name':'quote','target_input':'prior-quote','expected_output_digest':output_digest,'output_id':'output-one','receipt_id':'receipt-one','actor_id':'worker-agent','fence':7,'source_pin':runtime['pin'],'output_type':{'type':'string'},'committed_at_ms':1234}
        raw_output={k:selection[k] for k in ['run_id','step_id','attempt_id','output_id','receipt_id','actor_id','fence','committed_at_ms']}
        raw_output.update(pin=runtime['pin'],output_digest=output_digest,outputs=values,output_types={'quote':{'type':'string'}},inputs_digest=HASH)
        receipt={k:raw_output[k] for k in ['receipt_id','pin','run_id','step_id','attempt_id','fence','actor_id','output_digest']}
        receipt.update(schema='runtime.receipt.v1',outcome='succeeded',input_digest=HASH)
        body={'selection':selection,'output':raw_output,'receipt':receipt,'runtime_store':runtime['runtime_store']}
        output=self.repo.publish_artifact(self.connection,{'source_id':'output-one','kind':'outcome','media_type':'application/json','body':body,'source_refs':[]},artifact_id='output-one',content_schema=SOURCE_SCHEMA,observed_at=NOW)
        native=self.native(runtime);native['carry_forward']=[selection];native['inputs']={**runtime['inputs'],'prior-quote':values['quote']}
        decision=self.decision(prepared)
        ref=self.repo.publish_plan(self.connection,prepared,plan_id='plan-one',revision_number=1,created_at=NOW,created_by=ENTITY['iri'],decision_ref=decision,supplemental_source_refs=[output],native_revision=native)
        doc=self.repo.read_ref(self.connection,ref)
        self.assertEqual(doc['record']['content']['value'],prepared.content)
        self.assertEqual(len(doc['carryForwardOutputs']),1)
        snapshot=self.repo.read_ref(self.connection,self.repo._by_iri(self.connection,doc['carryForwardOutputs'][0]))
        self.assertEqual(snapshot['record']['role'],'carry-forward-output')
        self.assertEqual(snapshot['record']['target_ref'],output)

    def test_chronology_does_not_imply_derivation_or_supersession(self):
        first=self.plan()
        self.case.update(state='planned',version=2,plan_scope='Complete retained handling instructions.',current_plan_revision_id='plan-one')
        self.repo.publish_record(self.connection,'Case',self.case,observed_at=NOW)
        second_prepared=self.prepared(self.proposal('proposal-two'))
        second=self.plan('plan-two',prepared=second_prepared,revision_number=2,previous_plan_ref=first)
        doc=self.repo.read_ref(self.connection,second)
        self.assertEqual(doc['chronologicalPredecessor'],first['object_id'])
        self.assertNotIn('previousRevision',doc['record']['revision'])
        self.assertNotIn('wasRevisionOf',doc);self.assertNotIn('wasDerivedFrom',doc)
        self.assertFalse(any(p.endswith('supersededBy') for _,p,_ in self.repo.rdf_links(self.connection,second)))
        third_prepared=self.prepared(self.proposal('proposal-three'))
        third=self.plan('plan-three',prepared=third_prepared,revision_number=3,previous_plan_ref=second,derivation='revision')
        self.assertEqual(self.repo.read_ref(self.connection,third)['wasRevisionOf'],second['object_id'])

    def test_actual_case_request_snapshot_types_are_checked_despite_consistent_new_hashes(self):
        ref=self.plan();doc=self.repo.read_ref(self.connection,ref)
        doc['record']['case']=self.source['object_id'];doc['projection']['case']=self.source['object_id'];doc['case']=self.source['object_id']
        data=canonical(doc).encode();sha=self.repo._publish_bytes(data);bad={**ref,'sha256':sha,'byte_length':len(data)}
        self.connection.execute('UPDATE semantic_objects SET ref_json=? WHERE object_id=? AND object_revision=?',(canonical(bad),bad['object_id'],bad['object_revision']))
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,bad)

    def test_native_record_and_stored_object_revision_spaces_remain_distinct_on_reviewed_adoption(self):
        case={**self.case,'id':'legacy-case','version':7,'created_at':'2028-01-01T00:00:00+00:00','updated_at':'2029-01-01T00:00:00+00:00'}
        legacy_file=self.root/'retained-legacy.jsonld';legacy_bytes=b'{"@id":"urn:legacy:case","@type":"Case"}';legacy_file.write_bytes(legacy_bytes)
        with self.assertRaises(SemanticError):self.repo.publish_record(self.connection,'Case',case,observed_at=NOW,basis='legacy-adoption')
        self.connection.execute('INSERT INTO owner_iri_assignments VALUES(?,?,?)',('Case','legacy-case','urn:legacy:case'))
        ref=self.repo.publish_record(self.connection,'Case',case,observed_at=NOW,basis='legacy-adoption')
        self.assertEqual(ref['object_id'],'urn:legacy:case');self.assertEqual(ref['canonical_version'],7);self.assertEqual(ref['object_revision'],1)
        doc=self.repo.read_ref(self.connection,ref);self.assertEqual(doc['binding']['basis'],'legacy-adoption')
        self.assertEqual(doc['record']['created_at'],case['created_at']);self.assertEqual(legacy_file.read_bytes(),legacy_bytes)

    def test_restore_retains_old_exact_refs_but_requires_new_operational_review_scope(self):
        proposal=self.proposal();before=self.repo.review_binding(self.connection,purpose='plan',case_record=self.case,request_record=self.request,proposal_ref=proposal,resolution=None,policy_ref=self.policy,now=STAMP).as_dict()
        prepared=self.prepared(proposal);decision=self.decision(prepared)
        original=self.repo.read_ref(self.connection,decision)
        self.connection.execute('CREATE TABLE owner_identity_history(activation_id TEXT PRIMARY KEY,metadata_json TEXT NOT NULL)')
        self.connection.execute('INSERT INTO owner_identity_history VALUES(?,?)',(self.metadata.activation_id,canonical(asdict(self.metadata))))
        restored=replace(self.metadata,dataset_epoch=str(uuid.uuid4()),activation_id=str(uuid.uuid4()))
        self.connection.execute('UPDATE owner_store_metadata SET metadata_json=?',(canonical(asdict(restored)),))
        new_repo=SemanticRepository(self.root/'objects',restored)
        self.assertEqual(new_repo.read_ref(self.connection,decision),original)
        after=new_repo.review_binding(self.connection,purpose='plan',case_record=self.case,request_record=self.request,proposal_ref=proposal,resolution=None,policy_ref=self.policy,now=STAMP).as_dict()
        self.assertNotEqual(before['scope_hash'],after['scope_hash'])
        fresh=new_repo.prepare_proposal(self.connection,proposal,case_record=self.case,request_record=self.request,review_refs=[],policy_ref=self.policy,now=STAMP)
        with self.assertRaises(SemanticError):new_repo.publish_plan(self.connection,fresh,plan_id='restored-plan',revision_number=1,created_at=NOW,created_by=ENTITY['iri'],decision_ref=decision)
        self.case.update(state='closed',version=2,closure_resolution='Resolved after reviewed restore')
        new_ref=new_repo.publish_record(self.connection,'Case',self.case,observed_at=LATER)
        self.assertEqual(new_ref['dataset_epoch'],restored.dataset_epoch)
        self.assertEqual(new_repo.read_ref(self.connection,self.case_ref)['record']['version'],1)
        self.assertEqual(new_repo.read_ref(self.connection,new_ref)['record']['version'],2)

    def test_unadmitted_epoch_never_becomes_history_and_definition_files_are_actual_pinned_refs(self):
        definitions=self.repo.definition_references(self.connection,self.case_ref)
        self.assertTrue(definitions)
        for ref in definitions:self.assertTrue((self.root/'objects'/ref['file_name']).is_file())
        missing=self.root/'objects'/definitions[0]['file_name'];missing.unlink()
        with patch('socket.socket',side_effect=AssertionError('network retrieval forbidden')):
            with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,self.case_ref)
        missing.write_bytes(self.repo.profile.documents[definitions[0]['id']]);missing.chmod(0o600)
        restored=replace(self.metadata,dataset_epoch=str(uuid.uuid4()),activation_id=str(uuid.uuid4()))
        self.connection.execute('UPDATE owner_store_metadata SET metadata_json=?',(canonical(asdict(restored)),))
        with self.assertRaises(SemanticError):SemanticRepository(self.root/'objects',restored).read_ref(self.connection,self.case_ref)


    def test_approved_supersession_is_separate_from_immutable_plan_files(self):
        first=self.plan();first_bytes=self.repo._read_bytes(first["sha256"])
        self.case.update(state="planned",version=2,plan_scope="Complete retained handling instructions.",current_plan_revision_id="plan-one")
        self.repo.publish_record(self.connection,"Case",self.case,observed_at=NOW)
        prepared=self.prepared(self.proposal("proposal-two"));decision=self.decision(prepared,"decision-two","replacement")
        second=self.repo.publish_plan(self.connection,prepared,plan_id="plan-two",revision_number=2,created_at=NOW,created_by=ENTITY["iri"],decision_ref=decision,previous_plan_ref=first)
        with self.assertRaises(SemanticError):self.repo.publish_supersession(self.connection,first,second,decision,case_record=self.case,observed_at=NOW)
        self.case.update(version=3,current_plan_revision_id="plan-two")
        self.repo.publish_record(self.connection,"Case",self.case,observed_at=NOW)
        relation=self.repo.publish_supersession(self.connection,first,second,decision,case_record=self.case,observed_at=NOW)
        self.assertIn((first["object_id"],ZN+"supersededBy",second["object_id"]),self.repo.rdf_links(self.connection,relation))
        self.assertEqual(self.repo._read_bytes(first["sha256"]),first_bytes)

    def test_pending_native_targets_are_checked_after_forward_conversion_writes(self):
        self.repo.validate_pending(self.connection)
        orphan_request={**self.request,"id":"orphan-request","version":1,"case_id":"missing-case"}
        self.repo.publish_record(self.connection,"Request",orphan_request,observed_at=NOW)
        with self.assertRaises(SemanticError):self.repo.validate_pending(self.connection)
        self.assertTrue(self.connection.in_transaction)

    def test_wrong_snapshot_version_cannot_be_hidden_by_a_correct_stable_case_iri(self):
        first=self.plan()
        old_snapshot=self.repo._snapshot(self.connection,self.case_ref,"case-snapshot",NOW)
        self.case.update(state="planned",version=2,plan_scope="Complete retained handling instructions.",current_plan_revision_id="plan-one")
        self.repo.publish_record(self.connection,"Case",self.case,observed_at=NOW)
        second=self.plan("plan-two",prepared=self.prepared(self.proposal("proposal-two")),revision_number=2,previous_plan_ref=first)
        doc=self.repo.read_ref(self.connection,second)
        original_snapshot=doc["caseSnapshot"]
        record=doc["record"];record["sourceEvidence"]=[old_snapshot["object_id"] if iri==original_snapshot else iri for iri in record["sourceEvidence"]]
        doc["projection"]=deepcopy(record);doc["sourceEvidence"]=record["sourceEvidence"];doc["caseSnapshot"]=old_snapshot["object_id"]
        raw=canonical(doc).encode();sha=self.repo._publish_bytes(raw);bad={**second,"sha256":sha,"byte_length":len(raw)}
        self.connection.execute("UPDATE semantic_objects SET ref_json=? WHERE object_id=? AND object_revision=?",(canonical(bad),bad["object_id"],bad["object_revision"]))
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,bad)


    def test_legacy_native_plan_is_retained_as_observed_data_not_promoted_to_caseplan(self):
        self.connection.execute("CREATE TABLE case_plan_revisions(id TEXT PRIMARY KEY,case_id TEXT,revision_number INTEGER,data_json TEXT)")
        native={"schema":"service.case-plan-revision.v1","id":"legacy-plan","case_id":"case-one","revision_number":3,"reason":"Original native reason","author":"old-provider-subject","authority_mode":"local_dev_untrusted","created_at":NOW,"command_id":"old-command","case_version_before":1,"prior_revision_id":None,"prior_pin":None,"new_pin":{"process_id":"process","process_version":"v1","compilation_hash":HASH},"superseded_run_id":None,"inputs":{"preserved":[False,0,None]},"carry_forward":[]}
        self.connection.execute("INSERT INTO case_plan_revisions VALUES(?,?,?,?)",("legacy-plan","case-one",3,canonical(native)))
        self.case.update(state="planned",version=2,plan_scope="Legacy text only",current_plan_revision_id="legacy-plan")
        ref=self.repo.publish_record(self.connection,"Case",self.case,observed_at=NOW)
        doc=self.repo.read_ref(self.connection,ref)
        self.assertEqual(doc["legacyPlan"]["record"],native);self.assertNotIn("currentApprovedPlan",doc)
        self.assertIsNone(self.repo._current(self.connection,ZN+"CasePlan","legacy-plan"))
        native["inputs"]={"changed":True}
        self.connection.execute("UPDATE case_plan_revisions SET data_json=? WHERE id=?",(canonical(native),"legacy-plan"))
        self.assertEqual(self.repo.read_ref(self.connection,ref),doc)
        with self.assertRaises(SemanticError):self.repo.validate_projection(self.connection,"Case",self.case)

    def test_complete_plan_content_cannot_change_behind_original_approval_even_when_hash_metadata_agree(self):
        ref=self.plan();doc=self.repo.read_ref(self.connection,ref)
        doc["record"]["content"]["value"]["instructions"]="Unauthorized replacement content"
        doc["projection"]=deepcopy(doc["record"]);doc["content"]=doc["record"]["content"]
        raw=canonical(doc).encode();sha=self.repo._publish_bytes(raw);bad={**ref,"sha256":sha,"byte_length":len(raw)}
        self.connection.execute("UPDATE semantic_objects SET ref_json=? WHERE object_id=? AND object_revision=?",(canonical(bad),bad["object_id"],bad["object_revision"]))
        with self.assertRaises(SemanticError):self.repo.read_ref(self.connection,bad)
