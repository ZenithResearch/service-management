"""Closed versioned contract and receiver operation regressions."""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from jsonschema import Draft202012Validator,FormatChecker
from service_management.contracts import canonical,error_schema
from service_management.guarded_contracts import GuardedCommand,OPERATIONS,parse_command
from service_management.guarded_schema import command_v2_schema,result_v2_schema
from service_management.native_authority import operation_name,resource_for,OPERATION_NAMES
from service_management.transport import transport_schema
from service_management.read_contract import query_v2_schema,query_result_v2_schema
from service_management.errors import ServiceError
from service_management.semantic_profile import ZN

ROOT=Path(__file__).resolve().parents[1]
PAIR={'store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222'}
REF={'schema':'service.object-ref.v1',**PAIR,'object_id':'urn:example:policy','object_revision':1,'sha256':'a'*64,'byte_length':100,'object_type':ZN+'Artifact','canonical_id':'policy','canonical_version':1,'schema_id':'urn:example:policy-schema','schema_sha256':'b'*64,'context_id':'urn:example:context','context_sha256':'c'*64,'definition_set_digest':'d'*64,'profile_id':'urn:example:profile','profile_sha256':'e'*64}

def close():return {'schema':'service.command.v2','request_id':'close','operation':'case.close','expected_store':PAIR,'resource':{'kind':'Case','id':'case-one'},'expected_version':1,'payload':{'decision_id':'decision-one','request_version':4,'policy_ref':REF,'review_refs':[],'resolution':'Fulfilled manually','valid_until':'2030-01-01T00:10:00Z'}}

class GuardedContractTests(unittest.TestCase):
    def invalid(self,value,code='invalid_command'):
        with self.assertRaises(ServiceError) as caught:GuardedCommand.parse(canonical(value).encode())
        self.assertEqual(caught.exception.code,code)
    def test_frozen_exports_equal_installed_factories(self):
        for name,factory in [('service.command.v2',command_v2_schema),('service.result.v2',result_v2_schema),('service.query.v2',query_v2_schema),('service.query-result.v2',query_result_v2_schema),('service.transport.v2',lambda:transport_schema(2)),('service.error.v1',error_schema)]:
            with self.subTest(name=name):
                value=factory();Draft202012Validator.check_schema(value);self.assertEqual(value,json.loads((ROOT/'contracts'/(name+'.schema.json')).read_text()))
    def test_native_name_and_resource_do_not_fall_back_to_v1(self):
        action=GuardedCommand.parse(canonical(close()).encode());self.assertEqual(operation_name(action),'service.case.close.v2');self.assertEqual(resource_for(action),'cases/case-one')
        self.assertTrue(all('service.'+op+'.v2' in OPERATION_NAMES for op in OPERATIONS));self.assertEqual(parse_command(close()),action)
        self.assertNotEqual(action.digest,__import__('hashlib').sha256(('service.command.v1\0'+canonical(close())).encode()).hexdigest())
    def test_closed_command_rejects_lane_subject_and_old_wire_shape(self):
        for where,field,value in [('root','policy_lane','legacy_v1'),('root','subject','operator'),('payload','native_subject','operator'),('payload','approval',True),('resource','iri','urn:caller:case')]:
            bad=deepcopy(close());(bad if where=='root' else bad[where])[field]=value;self.invalid(bad)
        bad=close();bad['schema']='service.command.v1';self.invalid(bad)
        bad=close();bad['resource']['kind']='ServiceRequest';self.invalid(bad)
    def test_reference_scalar_identity_version_and_utf8_negatives(self):
        for key,value in [('store_id','NOT-A-UUID'),('canonical_version',True),('object_revision',1.0),('byte_length',0),('sha256','A'*64),('object_id','relative/path'),('object_type','urn:foreign:type'),('canonical_id','Uppercase')]:
            bad=deepcopy(close());bad['payload']['policy_ref'][key]=value;self.invalid(bad)
        bad=deepcopy(close());bad['payload']['resolution']='hidden\0character';self.invalid(bad)
        bad=deepcopy(close());bad['expected_version']=True;self.invalid(bad)
        bad=deepcopy(close());bad['expected_store']['dataset_epoch']='AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA';self.invalid(bad)
    def test_duplicate_keys_and_unbounded_json_fail_before_authority(self):
        raw=canonical(close()).replace('"request_id":"close"','"request_id":"close","request_id":"other"').encode()
        with self.assertRaises(ServiceError) as caught:GuardedCommand.parse(raw)
        self.assertEqual(caught.exception.code,'invalid_json')
        value=[]
        for _ in range(40):value=[value]
        bad=close();bad['operation']='case.source.publish';bad['payload']={'request_version':4,'kind':'original','body':value};self.invalid(bad)
    def test_result_recovery_contract_is_explicit_v1_or_v2(self):
        schema=query_v2_schema();value={'schema':'service.query.v2','request_id':'recover','operation':'command.result.get','resource':close()['resource'],'expected_store':PAIR,'payload':{'command':close()}}
        Draft202012Validator(schema,format_checker=FormatChecker()).validate(value)
        bad=deepcopy(value);bad['payload']['command']['schema']='service.command.v3';self.assertFalse(Draft202012Validator(schema).is_valid(bad))

    def test_owner_generated_fixture_has_complete_pinned_document_closure(self):
        from service_management.guarded_client import validate_result
        from service_management.semantic_profile import SemanticProfile,DOCUMENT_SCHEMA
        from service_management.runtime_port import content_digest
        from service_management.read_client import ReadClient
        value=json.loads((ROOT/'contracts/examples/guarded-initial-release.v2.json').read_text())
        validate_result(value['command'],value['result']);profile=SemanticProfile()
        for ref in value['stored_refs']:
            profile.verify_pins(ref);document=value['documents'][ref['sha256']]
            self.assertEqual(content_digest(document),ref['sha256']);self.assertEqual(len(canonical(document).encode()),ref['byte_length'])
            profile.validate(document,DOCUMENT_SCHEMA);profile.validate(document['record'],ref['schema_id'])
        for record in value['reads']:
            client=ReadClient(lambda *args:deepcopy(record['result']));self.assertEqual(client.query(record['query']),record['result'])

    def test_release_read_rejects_misbound_nested_plan_references(self):
        from service_management.read_client import ReadClient
        fixture=json.loads((ROOT/'contracts/examples/guarded-initial-release.v2.json').read_text())
        record=next(row for row in fixture['reads'] if row['query']['operation']=='case.release.inspect')
        for field,value in [('canonical_id','other-plan'),('canonical_version',99),('store_id','11111111-1111-4111-8111-111111111111'),('object_type',ZN+'Artifact')]:
            with self.subTest(field=field):
                wrong=deepcopy(record['result']);wrong['data']['release']['plan_ref'][field]=value
                with self.assertRaises(ValueError):ReadClient(lambda *args:wrong).query(record['query'])
    def test_release_read_and_result_reject_wrong_artifact_roles_and_stores(self):
        from service_management.read_client import ReadClient
        from service_management.guarded_client import validate_result
        fixture=json.loads((ROOT/'contracts/examples/guarded-initial-release.v2.json').read_text())
        record=next(row for row in fixture['reads'] if row['query']['operation']=='case.release.inspect')
        for key in ('proposal_ref','policy_ref','decision_ref'):
            for field,value in [('object_type',ZN+'CasePlan'),('store_id','11111111-1111-4111-8111-111111111111')]:
                with self.subTest(reference=key,field=field):
                    wrong=deepcopy(record['result']);wrong['data']['release'][key][field]=value
                    with self.assertRaises(ValueError):ReadClient(lambda *args:wrong).query(record['query'])
                    wrong=deepcopy(fixture['result']);wrong['release'][key][field]=value
                    with self.assertRaises(ValueError):validate_result(fixture['command'],wrong)
    def test_release_read_retains_genuine_historical_reference_epochs_after_restore(self):
        from service_management.read_client import ReadClient
        fixture=json.loads((ROOT/'contracts/examples/guarded-initial-release.v2.json').read_text())
        record=next(row for row in fixture['reads'] if row['query']['operation']=='case.release.inspect');query=deepcopy(record['query']);result=deepcopy(record['result'])
        restored_epoch='99999999-9999-4999-8999-999999999999'
        query['expected_store']['dataset_epoch']=restored_epoch;result['store']['dataset_epoch']=restored_epoch;result['data']['owner_observation']['dataset_epoch']=restored_epoch;result['data']['owner_observation']['activation_id']='88888888-8888-4888-8888-888888888888'
        for key in ('plan_ref','proposal_ref','policy_ref','decision_ref'):
            self.assertNotEqual(result['data']['release'][key]['dataset_epoch'],restored_epoch)
        self.assertEqual(ReadClient(lambda *args:result).query(query),result)

    def test_map_publication_result_binds_reviewed_id_schema_and_exact_profile(self):
        from service_management.guarded_client import validate_result
        from service_management.semantic_profile import POLICY_SCHEMA,SemanticProfile
        value=json.loads((ROOT/'contracts/examples/execution-map.v1.json').read_text())
        validate_result(value['command'],value['result'])
        mutations=[lambda r:r.update(canonical_id='unrelated-map'),lambda r:r.update(schema_id=POLICY_SCHEMA,schema_sha256=SemanticProfile().schema_hashes[POLICY_SCHEMA]),lambda r:r.update(profile_sha256='0'*64),lambda r:r.update(object_revision=2),lambda r:r.update(canonical_version=2)]
        for mutate in mutations:
            bad=deepcopy(value['result']);mutate(bad['artifact_ref'])
            with self.assertRaises(ValueError):validate_result(value['command'],bad)
        historical=deepcopy(value['result']);historical['artifact_ref']['dataset_epoch']='99999999-9999-4999-8999-999999999999'
        validate_result(value['command'],historical)
        wrong=deepcopy(value['command']);wrong['payload']['content']['unexpected']='unsupported';self.invalid(wrong)
