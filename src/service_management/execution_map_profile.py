"""Additive Artifact consuming profile; the complete frozen v1 closure stays readable."""
from importlib.resources import files
from referencing import Registry, Resource
from .semantic_profile import (SemanticProfile,PROFILE_ID,DOCUMENT_SCHEMA,ZN,bounded_copy,decode_document,digest,fail,CONTEXT_ID)
from .semantic_repository import SemanticRepository
from .zenith_projection import _offline
from .contracts import canonical

MAP_SCHEMA='urn:service-management:case-execution-map:v1'
EXECUTION_PROFILE_ID='urn:service-management:execution-map-profile:v1'
EXECUTION_DOCUMENT_SCHEMA='urn:service-management:execution-map-document:v1'
LOCK_SHA256='8ce8cd941569ef8d74351fc80ad4cd32d34b8afe772212bbb5b67e52911b7e9c'

class ExecutionMapProfile(SemanticProfile):
    profile_id=EXECUTION_PROFILE_ID
    def __init__(self):
        super().__init__()
        root=files('service_management').joinpath('ontology');raw=root.joinpath('execution-map-profile.lock.json').read_bytes()
        if digest(raw)!=LOCK_SHA256:fail('unsupported_semantic_profile')
        lock=decode_document(raw)
        if lock['profile_id']!=self.profile_id or lock['base_profile']!={'id':PROFILE_ID,'sha256':self.profile_hash}:fail('unsupported_semantic_profile')
        for pin in lock['files']:
            data=root.joinpath(pin['path']).read_bytes();doc=decode_document(data)
            if digest(data)!=pin['sha256'] or doc['$id']!=pin['id']:fail('unsupported_semantic_profile')
            self.documents[pin['id']]=data;self.schemas[pin['id']]=doc;self.schema_hashes[pin['id']]=pin['sha256']
            self.definition_pins.append({'id':pin['id'],'sha256':pin['sha256']})
        self.profile_hash=digest(raw);self.documents[self.profile_id]=raw
        self.definition_pins.append({'id':self.profile_id,'sha256':self.profile_hash});self.definition_pins.sort(key=lambda p:p['id'])
        self.definition_digest=digest(canonical(self.definition_pins).encode())
        self.registry=Registry(retrieve=_offline).with_resources((uri,Resource.from_contents(doc)) for uri,doc in self.schemas.items())
    def verify_pins(self,value):
        ref=super().verify_pins(value)
        if ref.schema_id!=MAP_SCHEMA or ref.object_type!=ZN+'Artifact' or ref.canonical_version!=1 or ref.object_revision!=1:fail('unsupported_semantic_profile')
        return ref
    def validate(self,value,schema_id):
        if schema_id==DOCUMENT_SCHEMA:schema_id=EXECUTION_DOCUMENT_SCHEMA
        return super().validate(value,schema_id)

class ExecutionMapRepository(SemanticRepository):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.profile=ExecutionMapProfile()
    def _make_document(self,c,object_type,iri,record,schema_id,binding):
        if object_type!=ZN+'Artifact' or schema_id!=MAP_SCHEMA:fail('invalid_semantic_type')
        if record['map_id']!=binding['canonical_id'] or binding['canonical_version']!=1:fail('semantic_projection_mismatch')
        from .execution_maps import validate_map
        validate_map(self,c,record)
        value={'@context':bounded_copy(self.profile.context),'id':iri,'type':object_type,'profile':self.profile.profile_id,'binding':binding,'recordSchema':schema_id,'record':record,
               'projection':{'id':iri,'type':object_type},'subject':record['case_ref']['object_id'],'content':{'schema':MAP_SCHEMA,'value':record},
               'references':list(dict.fromkeys(r['object_id'] for r in [record['case_ref'],record['plan_ref'],record['content_ref'],record['manifest_ref'],record['runtime_graph_ref'],*record['source_refs']]))}
        self.profile.validate(value,DOCUMENT_SCHEMA);return value
    def publish_map(self,c,content,*,observed_at):
        return self._publish(c,ZN+'Artifact',content['map_id'],1,MAP_SCHEMA,content,observed_at,immutable=True)
