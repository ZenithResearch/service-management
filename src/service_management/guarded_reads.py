"""Explicit Case-scoped guarded reads, separate from legacy inspect authority."""
from . import guarded_storage as gs
from .errors import ServiceError
from .delivery import public_handoff
from .guarded_service import GuardedService
from .semantic_profile import ZN
from .proposal_reads import OPERATION as LIST_PROPOSALS, list_proposals
from .case_matrix_evidence import LOOKUP as MATRIX_LOOKUP, lookup_delivery

OPERATIONS=frozenset({'case.execution-map.list','case.execution-map.inspect','case.handling.inspect','case.object.read','case.plan.inspect','case.release.inspect','case.replacement.inspect',LIST_PROPOSALS,MATRIX_LOOKUP})


def execute(service,tx,query,metadata,now,*,verified=None,cursor_key=None):
    repository=service.semantic_repository
    if repository is None:raise ServiceError('unsupported_capability')
    c=tx._connection;case=tx.get_case(query.resource.id)
    if case is None:raise ServiceError('not_found')
    request=tx.get_request(case.service_request_id)
    if request is None:raise ServiceError('storage_unavailable')
    case_ref=repository.validate_projection(c,'Case',case.as_dict());request_ref=repository.validate_projection(c,'Request',request.as_dict())
    binding={key:getattr(metadata,key) for key in ('store_id','dataset_epoch','activation_id')}
    op,p=query.operation,query.payload
    if op == MATRIX_LOOKUP:
        if verified is None or verified.call.mode != 'verified_call' or gs.lane(c,case.id) != 'guarded_v2' or case.state == 'closed':
            raise ServiceError('forbidden')
        policy = gs.policy_ref(c,case.id)
        policy_data = repository.read_policy(c,policy)
        GuardedService._entity(policy_data,verified.call.subject)
        return lookup_delivery(repository,tx,(case,request,policy,policy_data,case_ref,request_ref),
                               store=binding,payload=p,now_ms=int(now*1000))
    if op=='case.handling.inspect':
        guarded=gs.lane(c,case.id)=='guarded_v2';policy=gs.policy_ref(c,case.id) if guarded else None
        summary=None
        if policy is not None:
            value=repository.read_policy(c,policy)
            summary={key:value[key] for key in ('policy_id','revision','max_decision_seconds','release_review_requirements','closure_review_requirements')}
        selected=None;legacy=False;selected_release=None
        if case.current_plan_revision_id is not None:
            native=tx.get_revision(case.current_plan_revision_id)
            if native is None:raise ServiceError('storage_unavailable')
            ref=repository._current(c,ZN+'CasePlan',native['id'])
            if ref is None:legacy=True
            else:selected=repository.validate_plan_projection(c,native)
            if gs.exists(c,'owner_guarded_releases'):
                row=c.execute('SELECT id FROM owner_guarded_releases WHERE case_id=? AND plan_id=?',(case.id,native['id'])).fetchone()
                if row:selected_release=row[0]
        latest=None;active=None
        if gs.exists(c,'owner_replacement_intents'):
            row=c.execute('SELECT id FROM owner_replacement_intents WHERE case_id=? ORDER BY rowid DESC LIMIT 1',(case.id,)).fetchone();latest=row[0] if row else None
            row=c.execute("SELECT id FROM owner_replacement_intents WHERE case_id=? AND state NOT IN ('released','expired','invalidated','needs_disposition') LIMIT 1",(case.id,)).fetchone();active=row[0] if row else None
        return {'case_id':case.id,'owner_observation':binding,'case':case.as_dict(),'source_request':{'id':request.id,'version':request.version,'case_id':request.case_id},'case_ref':case_ref,'source_request_ref':request_ref,'lane':'guarded_v2' if guarded else 'legacy_v1',
            'policy_ref':policy,'policy':summary,'selected_plan_ref':selected,'legacy_plan':legacy,'selected_release_id':selected_release,
            'active_replacement_intent_id':active,'latest_replacement_intent_id':latest}
    if op=='case.execution-map.list':
        from .execution_maps import list_maps
        return list_maps(repository,c,query,metadata,now,verified,cursor_key)
    if op == LIST_PROPOSALS:
        if not gs.exists(c, 'owner_case_artifacts'):
            raise ServiceError('unsupported_capability')
        policy = gs.policy_ref(c, case.id) if gs.lane(c, case.id) == 'guarded_v2' else None
        initial = bool(policy and case.state == 'open')
        if initial:
            try:
                gs.no_initial_history(c, case)
            except ServiceError as exc:
                if exc.code != 'release_exists':
                    raise
                initial = False
        return list_proposals(repository, c, query, observation=binding, case=case, case_ref=case_ref,
                              request_ref=request_ref, policy=policy, initial_release=initial,
                              verified=verified, key=cursor_key, now=now)
    if op=='case.execution-map.inspect':
        value=p['map_ref']
        row=c.execute('SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?',(value['object_id'],value['object_revision'])).fetchone()
        if row is None or row[0]!=case.id:raise ServiceError('not_found')
        from .execution_maps import validate_map
        from .execution_map_profile import MAP_SCHEMA
        document=repository.read_ref(c,value,expected_type='Artifact')
        if document['recordSchema']!=MAP_SCHEMA:raise ServiceError('not_found')
        unmapped=validate_map(repository._repository_for(value),c,document['record'],case_id=case.id)
        return {'case_id':case.id,'owner_observation':binding,'map_ref':value,'document':document,'unmapped_node_ids':unmapped}
    if op=='case.object.read':
        value=p['ref'];kind=value['object_type']
        # A Case permission does not grant source Request history/details or the
        # deployment policy's unrelated native-subject membership map.
        if kind==ZN+'Request':raise ServiceError('not_found')
        if kind==ZN+'Case':
            if value['canonical_id']!=case.id:raise ServiceError('not_found')
        elif kind==ZN+'CasePlan':
            native=tx.get_revision(value['canonical_id'])
            if native is None or native['case_id']!=case.id:raise ServiceError('not_found')
            if repository.validate_plan_projection(c,native)!=value:raise ServiceError('not_found')
        elif kind==ZN+'Artifact':
            row=c.execute('SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?',(value['object_id'],value['object_revision'])).fetchone() if gs.exists(c,'owner_case_artifacts') else None
            direct=row is not None and row[0]==case.id
            related=c.execute('SELECT 1 FROM owner_case_evidence WHERE case_id=? AND object_id=? AND object_revision=?',(case.id,value['object_id'],value['object_revision'])).fetchone() if gs.exists(c,'owner_case_evidence') else None
            if not direct and related is None:raise ServiceError('not_found')
        else:raise ServiceError('not_found')
        document=repository.read_ref(c,value,expected_type=kind)
        return {'case_id':case.id,'owner_observation':binding,'object_ref':value,'document':document}
    if op=='case.plan.inspect':
        native=tx.get_revision(p['plan_id'])
        if native is None or native['case_id']!=case.id:raise ServiceError('not_found')
        current=repository._current(c,ZN+'CasePlan',native['id'])
        plan=None if current is None else repository.validate_plan_projection(c,native)
        return {'case_id':case.id,'owner_observation':binding,'native_revision':native,'plan_ref':plan,'legacy_projection_only':plan is None}
    table='owner_guarded_releases' if op=='case.release.inspect' else 'owner_replacement_intents'
    if not gs.exists(c,table):raise ServiceError('not_found')
    value=gs.read_record(c,table,p['release_id'] if op=='case.release.inspect' else p['intent_id'])
    if value is None or value['case_id']!=case.id:raise ServiceError('not_found')
    if op=='case.release.inspect':
        handoff=tx.get_handoff(value['event_id'])
        if handoff is None or gs.digest(handoff['command'])!=value['handoff_command_digest']:raise ServiceError('storage_unavailable')
        return {'case_id':case.id,'owner_observation':binding,'release':value,'delivery':public_handoff(handoff),'retirement_verified':gs.retired(c,value['event_id']) is not None}
    def phase(command,receipt,kind):
        if command is None:return None
        state='acknowledged' if receipt is not None else 'uncertain' if value['uncertain'] else 'pending'
        result={'command_id':command['request_id'],'command_digest':gs.digest(command),'state':state}
        if kind=='retirement':result['disposition']=None if receipt is None else receipt['result']['disposition']
        else:result['expected_run_version']=command['payload']['expected_run_version']
        return result
    proof=value['settlement_receipt']
    settlement=None if proof is None else {key:proof['data'][key] for key in ('complete','settled','attempt_count','effect_count','cursor','high_watermark')}
    pending=None
    if value.get('pending_advance') is not None:
        from .guarded_contracts import GuardedCommand
        from .contracts import canonical
        saved=value['pending_advance']
        command={'schema':'service.command.v2','request_id':saved['request_id'],'operation':'case.plan.replacement.advance',
            'expected_store':value['expected_store'],'resource':{'kind':'Case','id':case.id},'expected_version':value['case_version'],
            'payload':{'intent_id':value['intent_id'],'intent_version':saved['original_version']}}
        if GuardedCommand.parse(canonical(command).encode()).digest!=saved['digest']:raise ServiceError('storage_unavailable')
        pending={'native_subject':saved['subject'],'command':command}
    return {'case_id':case.id,'owner_observation':binding,'intent':GuardedService._public_intent(value),'pending_advance':pending,
        'cancellation':phase(value['cancellation_command'],value['cancellation_receipt'],'cancellation'),
        'retirement':phase(value['retirement_command'],value['retirement_receipt'],'retirement'),
        'settlement':settlement,'provider_evidence':'retained_observation'}
