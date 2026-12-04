"""Wire-only guarded client; validates typed target/result association."""
import re

from jsonschema import Draft202012Validator,FormatChecker,validators
from .store_identity import _uuid

StrictValidator=validators.extend(Draft202012Validator,type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer",lambda checker,value:type(value) is int))
from .contracts import canonical
from .guarded_contracts import GuardedCommand
from . import case_matrix_evidence as matrix_evidence
from . import matrix_sender_binding as matrix
from . import recipient_directory_admission as directories
from .guarded_schema import result_v2_schema
from .procedure_origin import GENERATED_PROPOSAL
from .semantic_profile import ZN



def _release_references(release,store_id):
    # Receiving observations may follow a legitimate restore. Exact historical
    # reference epochs remain unchanged; logical owner and target roles do not.
    for key,kind in (('plan_ref','CasePlan'),('proposal_ref','Artifact'),('policy_ref','Artifact'),('decision_ref','Artifact')):
        value=release[key]
        if value is not None and (value['object_type']!=ZN+kind or value['store_id']!=store_id):
            raise ValueError('guarded release reference mismatch')
    plan=release['plan_ref']
    if plan is not None and (plan['canonical_id']!=release['plan_id'] or plan['canonical_version']!=release['ordinal']):
        raise ValueError('guarded release plan revision mismatch')

def validate_result(action,result):
    if not isinstance(action,GuardedCommand):action=GuardedCommand.parse(canonical(action).encode())
    StrictValidator(result_v2_schema(),format_checker=FormatChecker()).validate(result)
    if any(not _uuid(result["store"][k]) for k in result["store"]):raise ValueError("invalid receiving store identity")
    case,request=result['case'],result['source_request']
    if (result['request_id']!=action.request_id or result['operation']!=action.operation
            or any(result['store'][k]!=action.expected_store[k] for k in action.expected_store)
            or case['id']!=action.resource.id or request['id']!=case['service_request_id'] or request['case_id']!=case['id']):raise ValueError('guarded result target mismatch')
    for value,kind,id,version in ((result['case_ref'],'Case',case['id'],case['version']),(result['source_request_ref'],'Request',request['id'],request['version'])):
        if (value['object_type']!=ZN+kind or value['canonical_id']!=id or value['canonical_version']!=version
                or value['store_id']!=action.expected_store['store_id']):raise ValueError('guarded result reference mismatch')
    for key in ('artifact_ref','review_ref','decision_ref','supersession_ref'):
        value=result[key]
        if value is not None and (value['object_type']!=ZN+'Artifact' or value['store_id']!=action.expected_store['store_id']):raise ValueError('guarded artifact target mismatch')
    p=action.payload;release=result['release'];intent=result['replacement_intent']
    if release is not None:
        if (release['case_id']!=case['id'] or (p.get('release_id') is not None and release['release_id']!=p['release_id'])
                or (p.get('plan_id') is not None and release['plan_id']!=p['plan_id'])):raise ValueError('guarded release target mismatch')
        plan=release['plan_ref']
        _release_references(release,action.expected_store['store_id'])
        if result['plan_ref'] is not None and result['plan_ref']!=plan:raise ValueError('guarded plan result mismatch')
    elif result['plan_ref'] is not None:raise ValueError('unassociated guarded plan')
    if intent is not None:
        if intent['case_id']!=case['id'] or intent['intent_id']!=p.get('intent_id'):raise ValueError('guarded replacement target mismatch')
        if intent['state']=='released' and (release is None or release['release_id']!=intent['release_id'] or release['plan_id']!=intent['plan_id']):raise ValueError('guarded replacement receipt mismatch')
    op=action.operation
    if op=='case.plan.approve-and-release' and (release is None or release['ordinal']!=1 or release['previous_release_id'] is not None or intent is not None or case['current_plan_revision_id']!=p['plan_id']):raise ValueError('guarded initial release mismatch')
    if op.startswith('case.plan.replacement.') and intent is None:raise ValueError('missing guarded replacement receipt')
    if op=='case.close' and (case['state']!='closed' or case['closure_resolution']!=p['resolution'] or result['decision_ref'] is None):raise ValueError('guarded closure mismatch')
    if op=='case.review.record' and (result['review_ref'] is None or result['review_ref']['canonical_id']!=p['review_id'] or release is not None):raise ValueError('guarded review mismatch')
    if op in ('case.source.publish','case.plan.proposal.publish','case.plan.manifest.prepare','case.execution-map.publish',GENERATED_PROPOSAL) and (result['artifact_ref'] is None or release is not None):raise ValueError('guarded publication mismatch')
    if op == GENERATED_PROPOSAL and (case['version'] != action.expected_version
            or request['version'] != p['request_version']
            or any(result[key] is not None for key in ('replacement_intent', 'review_ref', 'decision_ref', 'supersession_ref', 'admission_observation'))):
        raise ValueError('generated proposal publication mismatch')
    if op == matrix.OPERATION:
        value = result['artifact_ref']
        previous = p['previous_ref']
        binding_id = matrix.binding_id(case['id'], p) if p['action'] == 'issue' else previous['canonical_id']
        if (result['authority']['mode'] != 'verified_call' or value is None
                or value['canonical_id'] != binding_id or value['schema_id'] != matrix.SOURCE_SCHEMA
                or case['version'] != action.expected_version or request['version'] != p['request_version']
                or any(result[key] is not None for key in ('release', 'plan_ref', 'replacement_intent', 'review_ref',
                                                           'decision_ref', 'supersession_ref', 'admission_observation'))
                or (previous is None and value['canonical_version'] != 1)
                or (previous is not None and (value['object_id'] != previous['object_id']
                    or value['canonical_version'] != previous['canonical_version'] + 1))):
            raise ValueError('Matrix sender binding result mismatch')
    if op == directories.OPERATION:
        value, previous = result['artifact_ref'], p['previous_ref']
        if (result['authority']['mode'] != 'verified_call' or value is None
                or value['schema_id'] != directories.DIRECTORY_SCHEMA
                or value['canonical_id'] != directories.directory_id(case['id'], p['content'])
                or case['version'] != action.expected_version or request['version'] != p['request_version']
                or any(result[key] is not None for key in ('release', 'plan_ref', 'replacement_intent', 'review_ref',
                                                           'decision_ref', 'supersession_ref', 'admission_observation'))
                or (previous is None and value['canonical_version'] != 1)
                or (previous is not None and (value['object_id'] != previous['object_id']
                    or value['canonical_version'] != previous['canonical_version'] + 1))):
            raise ValueError('Recipient directory publication result mismatch')
    if op in (matrix_evidence.DELIVERY, matrix_evidence.RESPONSE):
        value = result['artifact_ref']
        if (result['authority']['mode'] != 'verified_call' or value is None
                or value['schema_id'] != matrix_evidence.SOURCE_SCHEMA or value['canonical_version'] != 1
                or case['version'] != action.expected_version or request['version'] != p['request_version']
                or (op == matrix_evidence.RESPONSE
                    and value['canonical_id'] != matrix_evidence.event_artifact_id(p['source_event']))
                or any(result[key] is not None for key in ('release', 'plan_ref', 'replacement_intent', 'review_ref',
                                                           'decision_ref', 'supersession_ref', 'admission_observation'))):
            raise ValueError('Matrix evidence result mismatch')
    if op=='case.execution-map.publish':
        from .execution_map_profile import ExecutionMapProfile
        value=result['artifact_ref']
        ExecutionMapProfile().verify_pins(value)
        if value['canonical_id']!=p['content']['map_id']:raise ValueError('execution map publication identity mismatch')
    if op=='case.release.reconcile' and (result['admission_observation'] is None or result['admission_observation']['data']['event_id']!=p['event_id']):raise ValueError('guarded admission observation mismatch')
    return result


class GuardedClient:
    def __init__(self,transport):self.transport=transport
    def execute(self,value,evidence=None):
        action=GuardedCommand.parse(canonical(value).encode())
        return validate_result(action,self.transport('/v2/commands',canonical(action.as_dict()).encode(),evidence))


def validate_guarded_read(action,result):
    from .guarded_schema import guarded_read_schemas
    from .guarded_contracts import ref_shape
    from .errors import ServiceError
    from .runtime_port import content_digest
    data=result['data'];StrictValidator(guarded_read_schemas()[action.operation][1],format_checker=FormatChecker()).validate(data)
    if data['case_id']!=action.resource.id or any(data['owner_observation'][key]!=result['store'][key] for key in result['store']):raise ValueError('guarded read target mismatch')
    if any(not _uuid(data['owner_observation'][key]) for key in data['owner_observation']):raise ValueError('invalid guarded observation')
    def target(value,kind=None,id=None):
        if value is None:return
        try:ref_shape(value)
        except ServiceError:raise ValueError('invalid guarded reference') from None
        if value['store_id']!=result['store']['store_id'] or kind is not None and value['object_type']!=ZN+kind or id is not None and value['canonical_id']!=id:raise ValueError('guarded read reference mismatch')
    op=action.operation
    from .proposal_reads import OPERATION as LIST_PROPOSALS
    if op == matrix_evidence.LOOKUP:
        payload, route = action.payload, data['route']
        source = payload['ack_source']
        if (data['ack_source'] != source or any(route[key] != source[key] for key in ('homeserver_id','room_id'))
                or payload['correlation_id'] is not None and data['correlation_id'] != payload['correlation_id']):
            raise ValueError('Matrix delivery selector mismatch')
        target(data['case_ref'],'Case',action.resource.id)
        target(data['delivery_ref'],'Artifact',matrix_evidence.event_artifact_id(source))
        target(data['policy_ref'],'Artifact');target(data['plan_ref'],'CasePlan')
        target(route['directory_ref'],'Artifact');target(route['sender_binding_ref'],'Artifact')
    elif op == LIST_PROPOSALS:
        from .semantic_profile import HANDLING_SCHEMA, SOURCE_SCHEMA, SemanticProfile
        rows = data['rows']
        if (len(rows) > action.payload['limit'] or data['complete'] != (data['next_cursor'] is None)
                or not rows and not data['complete'] or len({row['proposal_ref']['object_id'] for row in rows}) != len(rows)):
            raise ValueError('generated proposal page association mismatch')
        profile = SemanticProfile()
        for row in rows:
            proposal, origin = row['proposal_ref'], row['origin_ref']
            target(proposal, 'Artifact'); target(origin, 'Artifact')
            profile.verify_pins(proposal); profile.verify_pins(origin)
            if (proposal['schema_id'] != HANDLING_SCHEMA or origin['schema_id'] != SOURCE_SCHEMA
                    or proposal['canonical_version'] != 1 or origin['canonical_version'] != 1
                    or re.fullmatch('artifact-[a-f0-9]{48}', proposal['canonical_id']) is None
                    or origin['canonical_id'] != 'procedure-origin-' + proposal['canonical_id'].removeprefix('artifact-')
                    or origin['dataset_epoch'] != proposal['dataset_epoch']
                    or row['initial_release_candidate'] and proposal['dataset_epoch'] != result['store']['dataset_epoch']):
                raise ValueError('generated proposal reference association mismatch')
    elif op=='case.handling.inspect':
        case,request=data['case'],data['source_request']
        if case['id']!=action.resource.id or case['service_request_id']!=request['id'] or request['case_id']!=case['id']:raise ValueError('guarded handling target mismatch')
        target(data['case_ref'],'Case',case['id']);target(data['source_request_ref'],'Request',request['id'])
        if data['case_ref']['canonical_version']!=case['version'] or data['source_request_ref']['canonical_version']!=request['version']:raise ValueError('guarded handling version mismatch')
        target(data['policy_ref'],'Artifact');target(data['selected_plan_ref'],'CasePlan',case['current_plan_revision_id'])
        if data['lane']=='guarded_v2' and (data['policy'] is None or data['policy_ref'] is None):raise ValueError('missing guarded policy')
        if data['lane']=='legacy_v1' and (data['policy'] is not None or data['policy_ref'] is not None):raise ValueError('invented legacy policy')
    elif op=='case.execution-map.list':
        target(data['plan_ref'],'CasePlan')
        if data['plan_ref']!=action.payload['plan_ref'] or len(data['map_refs'])>action.payload['limit'] or data['complete']!=(data['next_cursor'] is None):raise ValueError('execution map list association')
        from .execution_map_profile import ExecutionMapProfile,MAP_SCHEMA
        if len({r['canonical_id'] for r in data['map_refs']})!=len(data['map_refs']):raise ValueError('duplicate execution map')
        for value in data['map_refs']:
            target(value,'Artifact');ExecutionMapProfile().verify_pins(value)
            if value['schema_id']!=MAP_SCHEMA:raise ValueError('execution map list role')
    elif op in ('case.object.read','case.execution-map.inspect'):
        value,doc=data['map_ref' if op=='case.execution-map.inspect' else 'object_ref'],data['document'];target(value)
        if value!=action.payload['map_ref' if op=='case.execution-map.inspect' else 'ref'] or content_digest(doc)!=value['sha256'] or len(canonical(doc).encode())!=value['byte_length']:raise ValueError('guarded document bytes mismatch')
        if (doc['id']!=value['object_id'] or doc['type']!=value['object_type'] or doc['recordSchema']!=value['schema_id']
                or doc['profile']!=value['profile_id'] or doc['binding']['store_id']!=value['store_id'] or doc['binding']['dataset_epoch']!=value['dataset_epoch']
                or doc['binding']['canonical_id']!=value['canonical_id'] or doc['binding']['canonical_version']!=value['canonical_version']):raise ValueError('guarded document binding mismatch')
        from .semantic_profile import SemanticProfile
        from .execution_map_profile import EXECUTION_PROFILE_ID,ExecutionMapProfile,MAP_SCHEMA
        (ExecutionMapProfile() if value['profile_id']==EXECUTION_PROFILE_ID else SemanticProfile()).verify_pins(value)
        if value['schema_id']==MAP_SCHEMA:
            record=doc['record'];ExecutionMapProfile().validate(record,MAP_SCHEMA)
            if len({item['node_id'] for item in record['nodes']})!=len(record['nodes']):raise ValueError('duplicate execution map node')
            if value['object_type']!=ZN+'Artifact' or doc['recordSchema']!=MAP_SCHEMA or record['case_ref']['canonical_id']!=action.resource.id or record['map_id']!=value['canonical_id']:raise ValueError('execution map association')
            target(record['case_ref'],'Case',action.resource.id);target(record['plan_ref'],'CasePlan');target(record['content_ref'],'Artifact');target(record['manifest_ref'],'Artifact');target(record['runtime_graph_ref'],'Artifact')
            for item in record['source_refs']:target(item,'Artifact')
            if op=='case.execution-map.inspect' and (data['unmapped_node_ids']!=sorted(set(data['unmapped_node_ids'])) or set(data['unmapped_node_ids']) & {n['node_id'] for n in record['nodes']}):raise ValueError('execution map unmapped nodes')
    elif op=='case.plan.inspect':
        native=data['native_revision']
        if native['id']!=action.payload['plan_id'] or native['case_id']!=action.resource.id or data['legacy_projection_only']!=(data['plan_ref'] is None):raise ValueError('guarded plan observation mismatch')
        target(data['plan_ref'],'CasePlan',native['id'])
        if data['plan_ref'] is not None and data['plan_ref']['canonical_version']!=native['revision_number']:raise ValueError('guarded plan revision mismatch')
    elif op=='case.release.inspect':
        release=data['release'];handoff=data['delivery']
        if release['release_id']!=action.payload['release_id'] or release['case_id']!=action.resource.id or release['event_id']!=handoff['event_id'] or release['plan_id']!=handoff['revision_id']:raise ValueError('guarded release observation mismatch')
        _release_references(release,result['store']['store_id'])
    else:
        if data['intent']['intent_id']!=action.payload['intent_id'] or data['intent']['case_id']!=action.resource.id:raise ValueError('guarded intent observation mismatch')
        if data['pending_advance'] is not None:
            pending=GuardedCommand.parse(canonical(data['pending_advance']['command']).encode())
            if pending.operation!='case.plan.replacement.advance' or pending.resource.id!=action.resource.id or pending.payload['intent_id']!=data['intent']['intent_id'] or pending.expected_store['store_id']!=result['store']['store_id']:raise ValueError('guarded pending intent mismatch')
    return result
