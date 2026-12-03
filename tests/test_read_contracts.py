import json
from pathlib import Path
import unittest
from jsonschema import Draft202012Validator,FormatChecker
from service_management import ReadClient
from service_management.contracts import canonical
from service_management.read_contract import query_v2_schema,query_result_v2_schema,owner_query_schema,owner_info_schema
from service_management.store_identity import OwnerStoreQuery
from service_management.native_authority import operation_name,resource_for
from service_management.queries_v2 import QueryV2

ROOT=Path(__file__).resolve().parents[1]
class ReadContractTests(unittest.TestCase):
    def test_exported_schema_matches_owner_published_schema(self):
        for factory,file in ((query_v2_schema,'service.query.v2.schema.json'),(query_result_v2_schema,'service.query-result.v2.schema.json'),(owner_query_schema,'owner.store-query.v1.schema.json'),(owner_info_schema,'owner.store-info.v1.schema.json')):
            expected=json.loads((ROOT/'contracts'/file).read_text())
            if file=='service.query.v2.schema.json':
                expected['allOf'][-1]['then']['properties']['payload']['properties']['command']=json.loads((ROOT/'contracts/service.command.v1.schema.json').read_text())
            self.assertEqual(expected,factory())

    def test_owner_query_and_v2_use_separate_native_operations(self):
        value={'schema':'owner.store-query.v1','request_id':'identity','operation':'store.describe','expected_store':None}
        action=OwnerStoreQuery.parse(canonical(value).encode())
        self.assertEqual('store',resource_for(action))
        self.assertEqual('service.store.describe.v1',operation_name(action))
        value={'schema':'service.query.v2','request_id':'cases','operation':'case.list','expected_store':{'store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222'},'resource':{'kind':'CaseCollection','id':'cases'},'payload':{'limit':25,'cursor':None,'state':None}}
        query=QueryV2.parse(canonical(value).encode())
        Draft202012Validator(query_v2_schema(),format_checker=FormatChecker()).validate(value)
        self.assertEqual('cases',resource_for(query))
        self.assertEqual('service.case.list.v2',operation_name(query))
        self.assertNotEqual(action.digest,query.digest)

    def test_client_rejects_changed_identity_response_or_private_fields(self):
        query={'schema':'owner.store-query.v1','request_id':'identity','operation':'store.describe','expected_store':None}
        response={'schema':'owner.store-info.v1','request_id':'different','service':'service-management','store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222','activation_id':'33333333-3333-4333-8333-333333333333','capabilities':[]}
        client=ReadClient(lambda path,body,evidence:response)
        with self.assertRaises(ValueError):client.describe(query)
        response['request_id']='identity';response['database']='/private/path'
        with self.assertRaises(Exception):client.describe(query)

    def test_native_receiver_admits_exact_v2_descriptor_and_scope(self):
        from service_management.native_authority import Descriptor,ReceiverPolicy,PermissionRule,SecSServiceAuthorityVerifier,VerifierKey
        from service_management.authority import AUDIENCE
        from test_native_authority import SyntheticHelper,EVIDENCE
        value={'schema':'service.query.v2','request_id':'cases','operation':'case.list','expected_store':{'store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222'},'resource':{'kind':'CaseCollection','id':'cases'},'payload':{'limit':25,'cursor':None,'state':None}}
        query=QueryV2.parse(canonical(value).encode())
        helper=SyntheticHelper(query,opcode=113);helper.context['operation']='service.case.list.v2'
        policy=ReceiverPolicy(AUDIENCE,(VerifierKey('synthetic-verifier','a'*64),),(Descriptor('service.case.list.v2',113,'a'*64,'service-v1'),),(PermissionRule('synthetic-subject','service.case.list.v2','cases','allow',999000,1100000),))
        verified=SecSServiceAuthorityVerifier(helper,lambda:policy).verify(query,EVIDENCE,1001)
        self.assertEqual(query.digest,verified.command_digest)
        self.assertEqual(canonical(value).encode(),bytes.fromhex(helper.inputs[0]['request_hex']))

    def test_new_native_transport_schema_is_separate_from_v1(self):
        from service_management.transport import transport_schema,decode_http_request
        import base64
        schema=transport_schema(2)
        self.assertEqual(schema,json.loads((ROOT/'contracts/service.transport.v2.schema.json').read_text()))
        query={'schema':'owner.store-query.v1','request_id':'identity','operation':'store.describe','expected_store':None}
        envelope={'schema':'service.transport.v2','request':query,'authority_base64':base64.b64encode(b'private-proof').decode()}
        Draft202012Validator(schema).validate(envelope)
        body,evidence=decode_http_request(canonical(envelope).encode(),None)
        self.assertEqual(query,json.loads(body));self.assertEqual(b'private-proof',evidence)
        with self.assertRaises(Exception):Draft202012Validator(transport_schema()).validate(envelope)

    def test_service_client_rejects_runtime_identity_from_shared_owner_schema(self):
        query={'schema':'owner.store-query.v1','request_id':'identity','operation':'store.describe','expected_store':None}
        response={'schema':'owner.store-info.v1','request_id':'identity','service':'process-runtime','store_id':'11111111-1111-4111-8111-111111111111','dataset_epoch':'22222222-2222-4222-8222-222222222222','activation_id':'33333333-3333-4333-8333-333333333333','capabilities':[]}
        Draft202012Validator(owner_info_schema()).validate(response)
        with self.assertRaises(ValueError):ReadClient(lambda *args:response).describe(query)
