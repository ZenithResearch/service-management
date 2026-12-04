"""Closed producer-owned guarded command/result schemas; v1 stays frozen."""
from copy import deepcopy
from functools import lru_cache
from .contracts import _closed,command_schema as legacy_command_schema,result_schema as legacy_result_schema,MAX_VERSION
from .integration_schema import ID,RID,HASH,PIN,TEXT
from .guarded_contracts import PAYLOADS,OPERATIONS
from . import case_matrix_evidence as matrix_evidence
from . import matrix_sender_binding as matrix
from . import recipient_directory_admission as directories
from .procedure_origin import GENERATED_PROPOSAL, origin_schema, runtime_support_schema
from .schema_export import portable_schema

POS={'type':'integer','minimum':1,'maximum':MAX_VERSION}
TIME={'type':'string','format':'date-time'}
UUID={'type':'string','format':'uuid'}
IRI={'type':'string','format':'iri','pattern':'^[A-Za-z][A-Za-z0-9+.-]*:'}
PAIR=_closed({'store_id':UUID,'dataset_epoch':UUID})
STORE=_closed({**PAIR['properties'],'activation_id':UUID})
NULL={'type':'null'}
def nullable(v):return {'oneOf':[v,NULL]}
def arr(v,maximum=16):return {'type':'array','maxItems':maximum,'uniqueItems':True,'items':v}

def object_ref_schema():
    from .guarded_contracts import REF_FIELDS
    props={key:HASH for key in ('sha256','schema_sha256','context_sha256','context_sha256','definition_set_digest','profile_sha256')}
    props.update({key:IRI for key in ('object_id','schema_id','context_id','profile_id')})
    props.update({'schema':{'const':'service.object-ref.v1'},'store_id':UUID,'dataset_epoch':UUID,'object_revision':POS,'canonical_version':POS,'byte_length':POS,'canonical_id':ID,'object_type':{'enum':['https://zenith-research.ca/ontology/normalized#'+k for k in ('Request','Case','CasePlan','Artifact')]}})
    # The normalized namespace is owned by the pinned profile, never guessed.
    from .semantic_profile import ZN
    props['object_type']={'enum':[ZN+k for k in ('Request','Case','CasePlan','Artifact')]}
    assert set(props)==REF_FIELDS
    return _closed(props)

def _handling():
    from .semantic_profile import HANDLING_SCHEMA
    return _profile_schema(HANDLING_SCHEMA)

def _execution_document_schema():
    from .execution_map_profile import ExecutionMapProfile,EXECUTION_DOCUMENT_SCHEMA
    return deepcopy(ExecutionMapProfile().schemas[EXECUTION_DOCUMENT_SCHEMA])

def _execution_map_content_schema():
    from .execution_map_profile import ExecutionMapProfile,MAP_SCHEMA
    value=deepcopy(ExecutionMapProfile().schemas[MAP_SCHEMA]);value.pop('$id',None)
    value['properties'].pop('runtime_graph_ref');value['required'].remove('runtime_graph_ref')
    # Inline the producer-owned reference schema for portable consumer validation.
    for key in ('case_ref','plan_ref','content_ref','manifest_ref'):value['properties'][key]=object_ref_schema()
    value['properties']['source_refs']['items']=object_ref_schema()
    return value

def command_v2_schema():
    ref=object_ref_schema();common={'decision_id':ID,'request_version':POS,'policy_ref':ref,'review_refs':arr(ref),'reason':TEXT,'valid_until':TIME}
    carry=_closed({'run_id':RID,'step_id':RID,'attempt_id':RID,'fence':POS,'output_id':RID,'receipt_id':RID,'output_name':RID,'target_input':RID,'expected_output_digest':HASH,'output_type':{'type':'object'}})
    payloads={
      'case.execution-map.publish':_closed({'request_version':POS,'content':_execution_map_content_schema()}),
      matrix.OPERATION: matrix.payload_schema(ref, POS, ID, IRI, HASH, TEXT),
      **matrix_evidence.payload_schemas(ref, POS, ID, IRI, HASH),
      directories.OPERATION: _closed({'request_version': POS, 'policy_ref': ref, 'previous_ref': nullable(ref),
                                       'content': _profile_schema(directories.DIRECTORY_SCHEMA)}),
      'case.source.publish':_closed({'request_version':POS,'kind':{'enum':['original','sop','knowledge-base']},'body':{}}),
      'case.plan.proposal.publish':_closed({'request_version':POS,'content':_handling()}),
      GENERATED_PROPOSAL: _closed({'request_version': POS, 'content': _handling(), 'procedure_origin': origin_schema(),
                                   'runtime_support': runtime_support_schema()}),
      'case.plan.manifest.prepare':_closed({'request_version':POS,'runtime_store':STORE,'pin':PIN}),
      'case.release.reconcile':_closed({'event_id':ID,'runtime_store':STORE}),
      'case.review.record':_closed({'review_id':ID,'request_version':POS,'policy_ref':ref,'purpose':{'enum':['plan','closure']},'proposal_ref':nullable(ref),'resolution':nullable({'type':'string','minLength':1,'maxLength':8192}),'requirement_id':ID,'outcome':{'enum':['accepted','rejected']},'evidence_refs':arr(ref),'valid_until':TIME}),
      'case.plan.approve-and-release':_closed({**common,'release_id':ID,'plan_id':ID,'proposal_ref':ref,'runtime_store':STORE,'expected_previous_plan':NULL}),
      'case.plan.replacement.prepare':_closed({**common,'intent_id':ID,'release_id':ID,'plan_id':ID,'proposal_ref':ref,'runtime_store':STORE,'old_release_id':ID,'old_plan_id':ID,'disposition':{'enum':['after_terminal','cancel_then_replace','retire_unadmitted']},'old_run_id':nullable(RID),'old_run_version':nullable(POS),'carry_forward':arr(carry,128)}),
      'case.plan.replacement.advance':_closed({'intent_id':ID,'intent_version':POS}),
      'case.plan.replacement.reauthorize':_closed({**common,'intent_id':ID,'intent_version':POS,'old_run_version':nullable(POS)}),
      'case.plan.replacement.abandon':_closed({'intent_id':ID,'intent_version':POS,'reason':TEXT}),
      'case.close':_closed({'decision_id':ID,'request_version':POS,'policy_ref':ref,'review_refs':arr(ref),'resolution':{'type':'string','minLength':1,'maxLength':8192},'valid_until':TIME}),
    }
    assert set(payloads)==set(PAYLOADS)
    variants=[]
    for operation,payload in payloads.items():
        if operation == matrix.OPERATION:
            assert set().union(*(variant['properties'] for variant in payload['oneOf'])) == PAYLOADS[operation]
        else:
            assert set(payload['properties'])==PAYLOADS[operation]
        if operation=='case.review.record':
            payload['allOf']=[{'if':{'properties':{'purpose':{'const':'plan'}}},'then':{'properties':{'proposal_ref':ref,'resolution':NULL}},'else':{'properties':{'proposal_ref':NULL,'resolution':{'type':'string','minLength':1,'maxLength':8192}}}}]
        if operation=='case.plan.replacement.prepare':
            payload['allOf']=[{'if':{'properties':{'disposition':{'const':'retire_unadmitted'}}},'then':{'properties':{'old_run_id':NULL,'old_run_version':NULL,'carry_forward':{'maxItems':0}}},'else':{'properties':{'old_run_id':RID,'old_run_version':POS}}}]
        variants.append(_closed({'schema':{'const':'service.command.v2'},'request_id':ID,'operation':{'const':operation},'expected_store':PAIR,'resource':_closed({'kind':{'const':'Case'},'id':ID}),'expected_version':POS,'payload':payload}))
    return portable_schema({'$schema':'https://json-schema.org/draft/2020-12/schema','$id':'urn:service-management:command:v2','oneOf':variants,'$comment':'The parser additionally enforces integer tokens, canonical UUIDs, finite bounded JSON, Unicode validity, 32 nesting levels, no NUL, exact Runtime type grammar and recipient/evidence associations. Semantic content is validated against the offline pinned consuming profile before publication.'})

def release_schema():
    ref=object_ref_schema()
    props={'schema':{'const':'service.release.v2'},'release_id':ID,'case_id':ID,'ordinal':POS,'plan_id':ID,
        'plan_ref':nullable(ref),'proposal_ref':nullable(ref),'policy_ref':nullable(ref),'decision_ref':nullable(ref),'event_id':ID,
        'handoff_command_digest':HASH,'runtime_store':STORE,'pin':PIN,'request_version':nullable(POS),'case_version_before':POS,
        'created_at':TIME,'subject':ID,'entity_iri':nullable(IRI),'previous_release_id':nullable(ID),'run_id':nullable(RID)}
    normal=_closed({**props,'committed_by_native':ID})
    normal['properties'].update({k:ref for k in ('plan_ref','proposal_ref','policy_ref','decision_ref')})
    normal['properties']['entity_iri']=IRI;normal['properties']['request_version']=POS
    legacy=_closed({**props,'basis':{'const':'legacy-admission-observation'},'native_revision_digest':HASH,'original_result_digest':HASH,'admission_observation':admission_schema()})
    for key in ('plan_ref','proposal_ref','policy_ref','decision_ref','request_version','entity_iri','previous_release_id'):legacy['properties'][key]=NULL
    legacy['properties']['run_id']=RID
    return {'oneOf':[normal,legacy]}

def admission_schema():
    common={'source':{'type':'string'},'event_id':ID,'payload_digest':HASH,'store':STORE}
    data={'oneOf':[_closed({**common,'disposition':{'const':'not_admitted'}}),_closed({**common,'disposition':{'const':'admitted'},'run_id':RID,'pin':PIN,'run_version':POS})]}
    return _closed({'schema':{'const':'owner.runtime-query-result.v1'},'request_id':ID,'operation':{'const':'handoff.inspect'},'data':data})

def intent_schema():
    return _closed({'intent_id':ID,'case_id':ID,'version':POS,'state':{'enum':['prepared','retirement_pending','retirement_uncertain','needs_disposition','cancellation_pending','cancellation_conflict','cancellation_uncertain','waiting_terminal','blocked_effects','blocked_carry','settled','retired','released','expired','invalidated']},'old_release_id':ID,'old_plan_id':ID,'old_run_id':nullable(RID),'disposition':{'enum':['after_terminal','cancel_then_replace','retire_unadmitted']},'release_id':ID,'plan_id':ID,'proposal_ref':object_ref_schema(),'decision_ref':object_ref_schema(),'valid_until':TIME,'last_error':{'type':['string','null']},'uncertain':{'type':'boolean'}})

def result_v2_schema():
    legacy=legacy_result_schema()['properties'];ref=object_ref_schema()
    props={'schema':{'const':'service.result.v2'},'store':STORE,'request_id':ID,'operation':{'enum':sorted(OPERATIONS)},
        'authority':_closed({'subject':ID,'mode':{'enum':['verified_call','local_dev_untrusted']},'entity_iri':nullable(IRI)}),
        'source_request':_closed({'id':ID,'version':POS,'case_id':ID}),'case':legacy['case']['anyOf'][0],
        'case_ref':ref,'source_request_ref':ref,'release':nullable(release_schema()),'replacement_intent':nullable(intent_schema()),
        'artifact_ref':nullable(ref),'admission_observation':nullable(admission_schema()),'review_ref':nullable(ref),'decision_ref':nullable(ref),'plan_ref':nullable(ref),'supersession_ref':nullable(ref),
        'audit_event_ids':{'type':'array','minItems':1,'maxItems':1,'uniqueItems':True,'items':{'type':'string','format':'uuid'}}}
    return portable_schema({'$schema':'https://json-schema.org/draft/2020-12/schema','$id':'urn:service-management:result:v2',**_closed(props)})


@lru_cache(maxsize=32)
def _profile_schema_cached(id):
    from .semantic_profile import SemanticProfile,REF_SCHEMA
    value=deepcopy(SemanticProfile().schemas[id])
    def resolve(v):
        if isinstance(v,dict):
            if v.get('$ref')==REF_SCHEMA:return object_ref_schema()
            return {key:resolve(child) for key,child in v.items()}
        if isinstance(v,list):return [resolve(child) for child in v]
        return v
    return resolve(value)

def _profile_schema(id):
    # Only public installed definitions are cached. Authority, observations,
    # native rows and object bytes are always checked independently by the owner.
    return deepcopy(_profile_schema_cached(id))

@lru_cache(maxsize=1)
def _guarded_read_schemas_cached():
    from .semantic_profile import POLICY_SCHEMA,DOCUMENT_SCHEMA
    from .proposal_reads import OPERATION as LIST_PROPOSALS
    from .integration_schema import revision_schema,public_handoff_schema
    common={'case_id':ID,'owner_observation':STORE};ref=object_ref_schema()
    policy=_profile_schema(POLICY_SCHEMA)['properties'];policy.pop('decision_subjects')
    phase={'command_id':ID,'command_digest':HASH,'state':{'enum':['pending','uncertain','acknowledged']}}
    source=_closed({'id':ID,'version':POS,'case_id':ID})
    cases=legacy_result_schema()['properties']['case']['anyOf'][0]
    schemas={
      matrix_evidence.LOOKUP: matrix_evidence.lookup_schemas(common,ref,POS,ID,IRI,HASH),
      LIST_PROPOSALS: (_closed({'limit':{'type':'integer','minimum':1,'maximum':100},'cursor':nullable({'type':'string','maxLength':8192})}),
          _closed({**common,'rows':arr(_closed({'proposal_ref':ref,'origin_ref':ref,'initial_release_candidate':{'type':'boolean'},
                   'procedure_id':ID,'process_version':ID}),100),
                   'next_cursor':nullable({'type':'string','maxLength':8192}),'visibility_revision':HASH,'complete':{'type':'boolean'}})),
      'case.handling.inspect':(_closed({}),_closed({**common,'case':cases,'source_request':source,'case_ref':ref,'source_request_ref':ref,'lane':{'enum':['legacy_v1','guarded_v2']},'policy_ref':nullable(ref),'policy':nullable(_closed(policy)),'selected_plan_ref':nullable(ref),'legacy_plan':{'type':'boolean'},'selected_release_id':nullable(ID),'active_replacement_intent_id':nullable(ID),'latest_replacement_intent_id':nullable(ID)})),
      'case.execution-map.list':(_closed({'plan_ref':ref,'limit':{'type':'integer','minimum':1,'maximum':100},'cursor':nullable({'type':'string','maxLength':8192})}),_closed({**common,'plan_ref':ref,'map_refs':arr(ref,100),'next_cursor':nullable({'type':'string','maxLength':8192}),'visibility_revision':HASH,'coverage':{'const':'case_plan'},'complete':{'type':'boolean'}})),
      'case.execution-map.inspect':(_closed({'map_ref':ref}),_closed({**common,'map_ref':ref,'document':_execution_document_schema(),'unmapped_node_ids':arr(ID,500)})),
      'case.object.read':(_closed({'ref':ref}),_closed({**common,'object_ref':ref,'document':{'oneOf':[_profile_schema(DOCUMENT_SCHEMA),_execution_document_schema()]}})),
      'case.plan.inspect':(_closed({'plan_id':ID}),_closed({**common,'native_revision':revision_schema(),'plan_ref':nullable(ref),'legacy_projection_only':{'type':'boolean'}})),
      'case.release.inspect':(_closed({'release_id':ID}),_closed({**common,'release':release_schema(),'delivery':public_handoff_schema(),'retirement_verified':{'type':'boolean'}})),
      'case.replacement.inspect':(_closed({'intent_id':ID}),_closed({**common,'intent':intent_schema(),'pending_advance':nullable(_closed({'native_subject':ID,'command':command_v2_schema()})),
          'cancellation':nullable(_closed({**phase,'expected_run_version':POS})),
          'retirement':nullable(_closed({**phase,'disposition':{'enum':[None,'retired','admitted']}})),
          'settlement':nullable(_closed({'complete':{'type':'boolean'},'settled':{'type':'boolean'},'attempt_count':{'type':'integer','minimum':0},'effect_count':{'type':'integer','minimum':0},'cursor':{'type':'integer','minimum':0},'high_watermark':{'type':'integer','minimum':0}})),
          'provider_evidence':{'const':'retained_observation'}})),
    }
    return schemas


def guarded_read_schemas():
    return deepcopy(_guarded_read_schemas_cached())
