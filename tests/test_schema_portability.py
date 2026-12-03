"""Owner exports compile in strict consumers without mutating definition pins."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from service_management.guarded_schema import command_v2_schema, result_v2_schema
from service_management.read_contract import query_v2_schema, query_result_v2_schema
from service_management.transport import transport_schema
from service_management.schema_export import portable_schema
from service_management.execution_map_profile import ExecutionMapProfile, EXECUTION_DOCUMENT_SCHEMA

ROOT = Path(__file__).resolve().parents[1]


class SchemaPortabilityTests(unittest.TestCase):
    def test_all_v2_exports_have_only_their_outer_resource_id(self):
        for factory in (command_v2_schema, result_v2_schema, query_v2_schema,
                        query_result_v2_schema, lambda: transport_schema(2)):
            schema = factory()
            def ids(value):
                if isinstance(value, dict):
                    return ([value['$id']] if '$id' in value else []) + [item for child in value.values() for item in ids(child)]
                if isinstance(value, list):
                    return [item for child in value for item in ids(child)]
                return []
            self.assertEqual(ids(schema), [schema['$id']] if '$id' in schema else [])

    def test_literal_json_and_property_names_are_not_rewritten(self):
        schema = {'$id': 'urn:outer', 'properties': {'$id': {'type': 'string'},
                  'value': {'$id': 'urn:inner', 'const': {'$id': 'literal', '$ref': 'literal'}}},
                  'examples': [{'$id': 'example'}]}
        before = deepcopy(schema)
        result = portable_schema(schema)
        self.assertEqual(schema, before)
        self.assertEqual(result['properties']['$id'], {'type': 'string'})
        self.assertEqual(result['properties']['value'], {'const': {'$id': 'literal', '$ref': 'literal'}})
        self.assertEqual(result['examples'], before['examples'])

    def test_reference_or_anchor_addition_requires_explicit_bundling(self):
        for key, value in (('$ref', '#/$defs/object'), ('$dynamicRef', '#node'),
                           ('$ref', 'urn:external'), ('$anchor', 'node'), ('$dynamicAnchor', 'node')):
            with self.subTest(keyword=key, value=value):
                with self.assertRaisesRegex(ValueError, 'explicit reference bundling'):
                    portable_schema({'$id': 'urn:outer', 'allOf': [{'$id': 'urn:inner', key: value}]})

    def test_inlined_map_document_preserves_full_constraints_and_immutable_pins(self):
        profile = ExecutionMapProfile()
        original = json.loads(profile.documents[EXECUTION_DOCUMENT_SCHEMA])
        expected = portable_schema(original)
        expected.pop('$id')
        schema = query_result_v2_schema()
        branches = {b['if']['properties']['operation']['const']: b['then']['properties']['data'] for b in schema['allOf']}
        self.assertEqual(branches['case.execution-map.inspect']['properties']['document'], expected)
        self.assertEqual(branches['case.object.read']['properties']['document']['oneOf'][1], expected)
        fixture = json.loads((ROOT/'contracts/examples/execution-map.v1.json').read_text())
        profile.verify_pins(fixture['result']['artifact_ref'])
        self.assertEqual(json.loads(profile.documents[EXECUTION_DOCUMENT_SCHEMA]), original)
