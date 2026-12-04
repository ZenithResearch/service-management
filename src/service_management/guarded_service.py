"""Guarded business decisions; provider effects remain behind durable outboxes."""
from dataclasses import replace
from datetime import UTC, datetime
import json
import uuid

from . import guarded_storage as gs
from . import case_matrix_evidence as matrix_evidence
from . import matrix_sender_binding as matrix
from . import recipient_directory_admission as directories
from .contracts import canonical
from .errors import ServiceError
from .procedure_origin import (GENERATED_PROPOSAL, ORIGIN_SCHEMA, assert_proposal_binding,
                               assert_runtime_support, is_owner_origin, verify_publication)
from .zenith_projection import ZN
from .guarded_contracts import GuardedCommand, ref_shape, timestamp
from .runtime_port import (RuntimeCallError, content_digest, expected_run_id, matches,
                           published_inputs, query_data, runtime_owner_binding)


def iso(now):return datetime.fromtimestamp(now,UTC).isoformat(timespec='microseconds').replace('+00:00','Z')
def ref(value):return value.as_dict() if hasattr(value,'as_dict') else json.loads(canonical(value))
def material(value):return value.as_dict()


class GuardedService:
    def __init__(self,service):self.s=service

    def _authority(self,tx,command,evidence):
        actor,now=self.s._verify(command,evidence)
        metadata=self.s.storage.identity.guard(tx._connection,required=True)
        self.s.require_guarded_store(metadata)
        if command.expected_store!={"store_id":metadata.store_id,"dataset_epoch":metadata.dataset_epoch}:
            raise ServiceError("store_identity_mismatch")
        prior=self.s._prior(tx,command,actor)
        return actor,now,prior

    def _context(self,tx,command,*,request_version=None,allow_legacy=False,allow_closed=False):
        case=tx.get_case(command.resource.id)
        self.s._version(case,command.expected_version)
        if case.state=='closed' and not allow_closed:raise ServiceError('invalid_transition')
        request=tx.get_request(case.service_request_id)
        version=request_version if request_version is not None else command.payload.get('request_version')
        if request is None or (version is not None and request.version!=version):raise ServiceError('version_conflict')
        policy=(gs.deployment_policy_ref(tx._connection) if allow_legacy and gs.lane(tx._connection,case.id)=='legacy_v1' else gs.policy_ref(tx._connection,case.id))
        if 'policy_ref' in command.payload and command.payload['policy_ref']!=policy:raise ServiceError('policy_changed')
        repository=self.s.semantic_repository
        if repository is None:raise ServiceError('unsupported_capability')
        case_ref=ref(repository.validate_projection(tx._connection,'Case',case.as_dict()))
        request_ref=ref(repository.validate_projection(tx._connection,'Request',request.as_dict()))
        policy_data=repository.read_policy(tx._connection,policy)
        return case,request,policy,policy_data,case_ref,request_ref

    @staticmethod
    def _entity(policy,subject):
        entity=policy['decision_subjects'].get(subject)
        if not isinstance(entity,dict) or set(entity)!={'iri','type'} or entity['type'] not in ('zn:Entity','zn:Person','zn:Agent'):
            raise ServiceError('wrong_reviewer')
        return entity

    @staticmethod
    def _window(policy,until,now):
        expires=timestamp(until)
        maximum=policy['max_decision_seconds']
        if type(maximum) is not int or not 1<=maximum<=7200 or not now<expires<=now+maximum:
            raise ServiceError('approval_expired')
        return expires

    def _prepared_plan(self,tx,command,context,now):
        case,request,policy,*_=context
        self._access(tx,context,command.payload['proposal_ref'])
        for review in command.payload['review_refs']:self._access(tx,context,review)
        document=self.s.semantic_repository.read_ref(tx._connection,command.payload['proposal_ref'],expected_type='Artifact')
        self._access_tree(tx,context,document['record'])
        return self.s.semantic_repository.prepare_proposal(tx._connection,command.payload['proposal_ref'],
            case_record=case.as_dict(),request_record=request.as_dict(),review_refs=command.payload['review_refs'],policy_ref=policy,now=now)

    def _binding(self):
        value=getattr(self.s.runtime,"expected_store",None)
        if value is None:raise ServiceError("unsupported_capability")
        try:return runtime_owner_binding(value)
        except ValueError:raise ServiceError("runtime_contract") from None

    def _runtime_plan(self,command,prepared):
        data=material(prepared);binding=self._binding()
        if getattr(self.s.runtime,'supports_guarded_dispatch',False) is not True:raise ServiceError('unsupported_capability')
        if data['runtime_store']!=binding or command.payload['runtime_store']!=binding:
            raise ServiceError('runtime_contract')
        if data['pin'] is None or data['manifest_ref'] is None:raise ServiceError('unsupported_capability')
        required=('consume_handoff','cancel_run','retire_handoff','effect_settlement','handoff_inspect','describe_store')
        if any(not callable(getattr(self.s.runtime,name,None)) for name in required):raise ServiceError('unsupported_capability')
        try:
            info=self.s.runtime.describe_store(request_id='preflight-'+command.digest[:48])
        except RuntimeCallError as error:
            raise ServiceError('runtime_unavailable' if error.retryable or error.uncertain else 'runtime_rejected') from None
        if any(info[k]!=binding[k] for k in binding):raise ServiceError('runtime_contract')
        if not {'handoff.consume','run.cancel','handoff.retire','run.effect-settlement','handoff.inspect'}<=set(info['capabilities']):raise ServiceError('unsupported_capability')
        types=published_inputs(self.s.runtime,data['pin'])
        targets={item['target_input'] for item in command.payload.get('carry_forward',[])}
        if (targets & set(data['inputs']) or set(data['inputs']) | targets != set(types)
                or any(not matches(types[key],value) for key,value in data['inputs'].items())):
            raise ServiceError('invalid_plan_inputs')
        return data,binding,types

    def _decision(self,tx,command,actor,now,context,prepared,*,kind,release_id=None,intent_id=None):
        case,request,policy,policy_data,*_=context
        entity=self._entity(policy_data,actor.subject)
        self._window(policy_data,command.payload['valid_until'],now)
        value=material(prepared)
        content={'decision_id':command.payload['decision_id'],'kind':kind,'case_ref':value['case_ref'],
                 'request_ref':value['request_ref'],'proposal_ref':value.get('proposal_ref'),
                 'review_refs':command.payload['review_refs'],'policy_ref':policy,'scope_hash':value['scope_hash'],
                 'reason':command.payload.get('reason',command.payload.get('resolution')),
                 'resolution':command.payload.get('resolution'),'release_id':release_id,'replacement_intent_id':intent_id,
                 'decided_at':iso(now),'valid_until':command.payload['valid_until'],'native_subject':actor.subject,
                 'decision_entity_iri':entity['iri'],'native_command_digest':command.digest,'authority_mode':actor.mode}
        decision_ref=ref(self.s.semantic_repository.publish_decision(tx._connection,content))
        gs.artifact_scope(tx._connection,decision_ref,case.id)
        gs.decision(tx._connection,{'schema':'service.decision-record.v2','decision_id':content['decision_id'],
                    'case_id':case.id,'artifact_ref':decision_ref,'content':content})
        return decision_ref,entity

    def _audit(self,tx,command,actor,now,before,after):
        event_id=str(uuid.uuid4())
        tx.append_event({'schema':'service.audit.v2','event_id':event_id,'request_id':command.request_id,
                         'actor':actor.subject,'authority_mode':actor.mode,'operation':command.operation,
                         'resource':{'kind':'Case','id':after.id},'occurred_at':iso(now),
                         'previous_version':before.version,'version':after.version,'before':before.as_dict(),'after':after.as_dict()})
        return [event_id]

    def _result(self,tx,command,actor,now,context,after,*,entity=None,review_ref=None,decision_ref=None,plan_ref=None,release=None,intent=None,supersession=None,artifact_ref=None,admission_observation=None):
        before,request,*_=context
        case_ref=ref(self.s.semantic_repository.publish_record(tx._connection,'Case',after.as_dict(),observed_at=iso(now))) if after!=before else context[4]
        supersession_ref=None if supersession is None else ref(self.s.semantic_repository.publish_supersession(tx._connection,*supersession,case_record=after.as_dict(),observed_at=iso(now)))
        if supersession_ref is not None:gs.artifact_scope(tx._connection,supersession_ref,after.id)
        metadata=self.s.storage.identity.guard(tx._connection,required=True)
        result={'schema':'service.result.v2','store':{key:getattr(metadata,key) for key in ('store_id','dataset_epoch','activation_id')},'request_id':command.request_id,'operation':command.operation,
                'authority':{'subject':actor.subject,'mode':actor.mode,'entity_iri':entity['iri'] if entity else None},
                'source_request':{'id':request.id,'version':request.version,'case_id':request.case_id},'case':after.as_dict(),'case_ref':case_ref,'source_request_ref':context[5],
                'artifact_ref':artifact_ref,'admission_observation':admission_observation,'review_ref':review_ref,'decision_ref':decision_ref,'plan_ref':plan_ref,'supersession_ref':supersession_ref,'release':release,
                'replacement_intent':self._public_intent(intent) if intent else None,
                'audit_event_ids':self._audit(tx,command,actor,now,before,after)}
        tx.save_result(actor.subject,command.request_id,command.digest,result)
        return result

    @staticmethod
    def _public_intent(value):
        if value is None:return None
        return {key:value[key] for key in ('intent_id','case_id','version','state','old_release_id','old_plan_id',
            'old_run_id','disposition','release_id','plan_id','proposal_ref','decision_ref','valid_until','last_error','uncertain')}

    def _release(self,tx,command,actor,now,context,prepared,binding,*,initial,previous=None,decision_ref=None,entity=None,carry=(),supplements=(),business_subject=None,business_mode=None,carried_inputs=None):
        case,request,*_=context;p=command.payload;data=material(prepared)
        if initial:gs.no_initial_history(tx._connection,case)
        else:
            if previous is None or case.current_plan_revision_id!=previous['plan_id']:raise ServiceError('version_conflict')
        if decision_ref is None:
            decision_ref,entity=self._decision(tx,command,actor,now,context,prepared,kind='initial_release' if initial else 'replacement',release_id=p['release_id'],intent_id=p.get('intent_id'))
        execution_inputs={**data['inputs'],**(carried_inputs or {})}
        ordinal=1 if initial else previous['ordinal']+1
        previous_ref=previous.get('plan_ref') if previous else None
        revision={'schema':'service.case-plan-revision.v1','id':p['plan_id'],'case_id':case.id,
                  'revision_number':ordinal,'reason':p['reason'],'author':business_subject or actor.subject,'authority_mode':business_mode or actor.mode,
                  'created_at':iso(now),'command_id':command.request_id,'case_version_before':case.version,
                  'prior_revision_id':previous['plan_id'] if previous else None,'prior_pin':previous['pin'] if previous else None,
                  'new_pin':data['pin'],'superseded_run_id':previous.get('run_id') if previous else None,
                  'inputs':execution_inputs,'carry_forward':list(carry)}
        plan_ref=ref(self.s.semantic_repository.publish_plan(tx._connection,prepared,plan_id=p['plan_id'],
                    revision_number=ordinal,created_at=iso(now),created_by=entity['iri'],decision_ref=decision_ref,
                    previous_plan_ref=previous_ref,derivation='revision' if previous_ref is not None else None,native_revision=revision,supplemental_source_refs=supplements))
        metadata=self.s.storage.identity.guard(tx._connection,required=True)
        event_id='handoff-'+content_digest({'store_id':metadata.store_id,'dataset_epoch':metadata.dataset_epoch,'case_id':case.id,'plan_id':p['plan_id']})[:56]
        # Keep the frozen v1 event shape/source; the guarded event identity is
        # namespaced by the persistent Service store and dataset epoch.
        event={'schema':'service.runtime-handoff.v1','event_id':event_id,'source':'service-management',
               'request_id':request.id,'case_id':case.id,'plan_revision_id':p['plan_id'],'pin':data['pin'],
               'inputs':execution_inputs,'idempotency_key':event_id}
        envelope={'schema':'owner.runtime-command.v1','request_id':'handoff-'+event_id,'operation':'handoff.consume',
                  'expected_store':{key:binding[key] for key in ('store_id','dataset_epoch')},'payload':event}
        handoff={'event_id':event_id,'case_id':case.id,'revision_id':revision['id'],'state':'pending','version':1,
                 'attempts':0,'last_error':None,'uncertain':False,'run_id':None,'command':envelope,'receipt':None}
        record={'schema':'service.release.v2','release_id':p['release_id'],'case_id':case.id,'ordinal':ordinal,
                'plan_id':p['plan_id'],'plan_ref':plan_ref,'proposal_ref':p['proposal_ref'],'policy_ref':context[2],
                'decision_ref':decision_ref,'event_id':event_id,'handoff_command_digest':gs.digest(envelope),
                'runtime_store':binding,'pin':data['pin'],'request_version':request.version,'case_version_before':case.version,
                'created_at':iso(now),'subject':business_subject or actor.subject,'committed_by_native':actor.subject,'entity_iri':entity['iri'],'previous_release_id':previous['release_id'] if previous else None,
                'run_id':None}
        document=self.s.semantic_repository.read_ref(tx._connection,plan_ref)
        for iri in document['record']['sourceEvidence']:
            evidence_ref=self.s.semantic_repository._by_iri(tx._connection,iri,ZN+'Artifact').as_dict()
            tx._connection.execute('INSERT OR IGNORE INTO owner_case_evidence VALUES(?,?,?)',(case.id,evidence_ref['object_id'],evidence_ref['object_revision']))
        tx.insert_revision(revision);tx.insert_handoff(handoff);gs.release(tx._connection,record,initial=initial)
        after=replace(case,state='planned',plan_scope=data['scope_text'],current_plan_revision_id=p['plan_id'],version=case.version+1,updated_at=iso(now))
        tx.update_case(after,case.version)
        return after,record,plan_ref,decision_ref,entity

    def execute(self,raw,evidence=None):
        command=GuardedCommand.parse(raw)
        try:
            if command.operation=='case.execution-map.publish':return self._publish_execution_map(command,evidence)
            if command.operation == directories.OPERATION:
                return self._publish_recipient_directory(command, evidence)
            if command.operation in (matrix_evidence.DELIVERY, matrix_evidence.RESPONSE):
                return self._record_matrix_evidence(command, evidence)
            if command.operation == matrix.OPERATION:
                return self._record_matrix_sender_binding(command, evidence)
            if command.operation == GENERATED_PROPOSAL:
                return self._publish_generated_proposal(command, evidence)
            if command.operation in {'case.source.publish','case.plan.proposal.publish','case.plan.manifest.prepare','case.release.reconcile'}:
                return self._publish_or_reconcile(command,evidence)
            if command.operation.startswith('case.plan.replacement.'):
                return self._replacement(command,evidence)
            if command.operation=='case.plan.approve-and-release':
                def inspect(tx):
                    actor,now,prior=self._authority(tx,command,evidence)
                    if prior is not None:return prior,None,None,None
                    context=self._context(tx,command)
                    self._entity(context[3],actor.subject);self._window(context[3],command.payload['valid_until'],now)
                    gs.no_initial_history(tx._connection,context[0])
                    prepared=self._prepared_plan(tx,command,context,now)
                    return None,actor.subject,prepared,context
                prior,subject,prepared,context=self.s.storage.transact(inspect)
                if prior is not None:return prior
                data,binding,_=self._runtime_plan(command,prepared)
                def commit(tx):
                    actor,now,prior=self._authority(tx,command,evidence)
                    if prior is not None:return prior
                    if actor.subject!=subject:raise ServiceError('forbidden')
                    context=self._context(tx,command);again=self._prepared_plan(tx,command,context,now)
                    if material(again)!=data:raise ServiceError('semantic_mismatch')
                    if self._binding()!=binding:raise ServiceError('runtime_contract')
                    self.s._admit_replay(tx,command,actor)
                    after,release,plan_ref,decision_ref,entity=self._release(tx,command,actor,now,context,again,binding,initial=True)
                    return self._result(tx,command,actor,now,context,after,entity=entity,decision_ref=decision_ref,plan_ref=plan_ref,release=release)
                return self.s.storage.transact(commit)
            return self._local(command,evidence)
        except ServiceError as error:
            error.request_id=command.request_id;raise
        except ValueError as error:
            # Semantic modules expose stable codes, never filesystem details.
            code=getattr(error,'code',None)
            if code:
                public={'review_required':'review_required','review_rejected':'review_rejected','review_expired':'approval_expired','semantic_snapshot_stale':'version_conflict'}
                raise ServiceError(public.get(code,'semantic_mismatch')) from None
            raise

    def _local(self,command,evidence):
        if command.operation=='case.close':return self._close(command,evidence)
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            context=self._context(tx,command);case,request,policy,policy_data,*_=context;p=command.payload
            entity=self._entity(policy_data,actor.subject);self._window(policy_data,p['valid_until'],now)
            if command.operation!='case.review.record':raise ServiceError('invalid_command')
            binding=self.s.semantic_repository.review_binding(tx._connection,purpose=p['purpose'],case_record=case.as_dict(),request_record=request.as_dict(),
                proposal_ref=p['proposal_ref'],resolution=p['resolution'],policy_ref=policy,now=now)
            bound=material(binding)
            content={'review_id':p['review_id'],'requirement_id':p['requirement_id'],'case_ref':bound['case_ref'],
                     'request_ref':bound['request_ref'],'proposal_ref':p['proposal_ref'],'outcome':p['outcome'],
                     'reviewer_entity_iri':entity['iri'],'reviewer_entity_type':entity['type'],'native_subject':actor.subject,
                     'reviewed_at':iso(now),'valid_until':p['valid_until'],'scope_hash':bound['scope_hash'],
                     'evidence_refs':p['evidence_refs'],'native_command_digest':command.digest,'authority_mode':actor.mode}
            self.s._admit_replay(tx,command,actor)
            for item in p['evidence_refs']:self._access(tx,context,item)
            review_ref=ref(self.s.semantic_repository.publish_review(tx._connection,content,policy_ref=policy,binding=binding))
            gs.artifact_scope(tx._connection,review_ref,case.id)
            return self._result(tx,command,actor,now,context,case,entity=entity,review_ref=review_ref)
        return self.s.storage.transact(commit)

    def _settlement(self,release,handoff,request_id):
        if handoff is None or handoff['state']!='started' or not handoff.get('run_id'):
            raise ServiceError('handoff_unresolved')
        current=self._binding()
        original=release['runtime_store']
        if any(current[key]!=original[key] for key in ('store_id','dataset_epoch')):
            raise ServiceError('runtime_contract')
        run=query_data(self.s.runtime,'run.get',{'run_id':handoff['run_id']})
        if run.get('run_id')!=handoff['run_id'] or run.get('pin')!=release['pin'] or type(run.get('version')) is not int:
            raise ServiceError('runtime_contract')
        query={'schema':'owner.runtime-query.v1','request_id':'settlement-'+content_digest({'request':request_id,'release':release['release_id']})[:48],
               'operation':'run.effect-settlement','expected_store':{key:current[key] for key in ('store_id','dataset_epoch')},
               'payload':{'run_id':handoff['run_id'],'expected_run_version':run['version']}}
        try:response=self.s.runtime.effect_settlement(query)
        except RuntimeCallError as error:
            raise ServiceError('runtime_unavailable' if error.retryable or error.uncertain else 'runtime_rejected') from None
        data=response['data']
        if (data['run']['run_id']!=handoff['run_id'] or data['run']['pin']!=release['pin']
                or data['run']['version']!=run['version'] or any(data['store'][key]!=current[key] for key in current)
                or data['complete'] is not True or data['cursor']!=data['high_watermark']
                or data['attempt_count']!=len(data['attempts']) or data['effect_count']!=len(data['effects'])):
            raise ServiceError('runtime_contract')
        settled=(data['settled'] is True and not data['blockers'] and data['run']['state'] in ('succeeded','failed','cancelled')
                 and all(a['state']!='active' for a in data['attempts'])
                 and all(e['state'] in ('intent','succeeded','failed') for e in data['effects']))
        if data['settled'] and not settled:raise ServiceError('runtime_contract')
        return response,settled

    def _case_release_context(self,tx,case):
        rows=gs.releases(tx._connection,case.id)
        known={row['event_id'] for row in rows}
        events=list(tx._connection.execute('SELECT event_id FROM service_outbox WHERE case_id=?',(case.id,)))
        if any(row[0] not in known for row in events):
            # Legacy admission must receive an explicit exact owner association;
            # absence/old endpoint labels are never fabricated into that proof.
            raise ServiceError('legacy_release_unreconciled')
        return [(release,tx.get_handoff(release['event_id']),gs.retired(tx._connection,release['event_id'])) for release in rows]

    def _close(self,command,evidence):
        def inspect(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior,None,None,None,None
            context=self._context(tx,command);case,request,policy,policy_data,*_=context
            self._entity(policy_data,actor.subject);self._window(policy_data,command.payload['valid_until'],now)
            for item in command.payload['review_refs']:self._access(tx,context,item)
            prepared=self.s.semantic_repository.prepare_closure(tx._connection,case.as_dict(),request.as_dict(),command.payload['review_refs'],policy,
                resolution=command.payload['resolution'],now=now)
            return None,actor.subject,prepared,context,self._case_release_context(tx,case)
        prior,subject,prepared,context,releases=self.s.storage.transact(inspect)
        if prior is not None:return prior
        for release,handoff,retirement in releases:
            if retirement is None:
                _,settled=self._settlement(release,handoff,command.request_id)
                if not settled:raise ServiceError('replacement_blocked')
        expected=[(row['release_id'],None if handoff is None else handoff['version'],retirement) for row,handoff,retirement in releases]
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            if actor.subject!=subject:raise ServiceError('forbidden')
            context=self._context(tx,command);case,request,policy,*_=context
            current=self._case_release_context(tx,case)
            if [(row['release_id'],None if handoff is None else handoff['version'],retirement) for row,handoff,retirement in current]!=expected:
                raise ServiceError('version_conflict')
            again=self.s.semantic_repository.prepare_closure(tx._connection,case.as_dict(),request.as_dict(),command.payload['review_refs'],policy,
                resolution=command.payload['resolution'],now=now)
            if material(again)!=material(prepared):raise ServiceError('semantic_mismatch')
            self.s._admit_replay(tx,command,actor)
            decision_ref,entity=self._decision(tx,command,actor,now,context,again,kind='closure')
            pending=tx._connection.execute("SELECT id FROM owner_replacement_intents WHERE case_id=? AND state NOT IN ('released','expired','invalidated','needs_disposition')",(case.id,)).fetchall()
            for item in pending:
                value=gs.read_record(tx._connection,'owner_replacement_intents',item[0])
                gs.intent(tx._connection,{**value,'state':'invalidated','version':value['version']+1,'last_error':'case_closed',
                    'continuations':[*value['continuations'],{'kind':'case-closed','decision_ref':decision_ref,'native_subject':actor.subject,'recorded_at':iso(now)}]},expected_version=value['version'])
            # An unplanned obligation may be resolved manually. Its actual
            # decision/acceptance is retained; no CasePlan or process is invented.
            after=replace(case,state='closed',closure_resolution=command.payload['resolution'],version=case.version+1,updated_at=iso(now))
            tx.update_case(after,case.version)
            return self._result(tx,command,actor,now,context,after,entity=entity,decision_ref=decision_ref)
        return self.s.storage.transact(commit)

    def _selected_release(self,tx,command,context):
        case=context[0];p=command.payload
        prior=gs.read_record(tx._connection,'owner_guarded_releases',p['old_release_id'])
        if prior is None:raise ServiceError('legacy_release_unreconciled')
        if prior['case_id']!=case.id or prior['plan_id']!=p['old_plan_id'] or case.current_plan_revision_id!=prior['plan_id']:
            raise ServiceError('version_conflict')
        native=tx.get_revision(prior['plan_id'])
        if native is None:raise ServiceError('storage_unavailable')
        if prior.get('plan_ref') is not None:
            if ref(self.s.semantic_repository.validate_plan_projection(tx._connection,native))!=prior['plan_ref']:
                raise ServiceError('semantic_mismatch')
        handoff=tx.get_handoff(prior['event_id'])
        if handoff is None or gs.digest(handoff['command'])!=prior['handoff_command_digest']:
            raise ServiceError('storage_unavailable')
        if p['disposition']=='retire_unadmitted':
            if handoff['state']=='started' or handoff.get('run_id'):raise ServiceError('replacement_blocked')
        elif handoff['state']!='started' or handoff.get('run_id')!=p['old_run_id']:
            raise ServiceError('handoff_unresolved')
        return {**prior,'run_id':handoff.get('run_id')},handoff

    def _expire_prior_intents(self,tx,case_id,now):
        rows=tx._connection.execute("SELECT id FROM owner_replacement_intents WHERE case_id=? AND state NOT IN ('released','expired','invalidated','needs_disposition')",(case_id,)).fetchall()
        for row in rows:
            value=gs.read_record(tx._connection,'owner_replacement_intents',row[0])
            if timestamp(value['valid_until'])<=now:
                self._require_resolved_advance(value)
                gs.intent(tx._connection,{**value,'version':value['version']+1,'state':'expired','last_error':'approval_expired'},expected_version=value['version'])
            else:raise ServiceError('replacement_exists')

    def _replacement(self,command,evidence):
        if command.operation=='case.plan.replacement.prepare':return self._replacement_prepare(command,evidence)
        if command.operation=='case.plan.replacement.reauthorize':return self._replacement_reauthorize(command,evidence)
        if command.operation=='case.plan.replacement.abandon':return self._replacement_abandon(command,evidence)
        return self._replacement_advance(command,evidence)

    def _replacement_prepare(self,command,evidence):
        def inspect(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior,None,None,None,None
            context=self._context(tx,command);p=command.payload
            self._entity(context[3],actor.subject);self._window(context[3],p['valid_until'],now)
            old,handoff=self._selected_release(tx,command,context)
            prepared=self._prepared_plan(tx,command,context,now)
            history=self._case_release_context(tx,context[0])
            return None,actor.subject,prepared,old,(handoff['version'],history)
        prior,subject,prepared,old,handoff_state=self.s.storage.transact(inspect)
        if prior is not None:return prior
        handoff_version,history=handoff_state
        # Every earlier release remains part of this Case's effect boundary.
        # Checking only the currently selected run could hide a legacy orphan.
        for historical,delivery,retirement in history:
            if historical['release_id']!=old['release_id'] and retirement is None:
                _,settled=self._settlement(historical,delivery,command.request_id)
                if not settled:raise ServiceError('replacement_blocked')
        historical_versions=[(r['release_id'],None if h is None else h['version'],t) for r,h,t in history]
        data,binding,_=self._runtime_plan(command,prepared)
        if any(old['runtime_store'][key]!=binding[key] for key in ('store_id','dataset_epoch')):
            raise ServiceError('runtime_contract')
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            if actor.subject!=subject:raise ServiceError('forbidden')
            context=self._context(tx,command);p=command.payload
            current,handoff=self._selected_release(tx,command,context)
            if [(r['release_id'],None if h is None else h['version'],t) for r,h,t in self._case_release_context(tx,context[0])]!=historical_versions:raise ServiceError('version_conflict')
            if current!=old or handoff['version']!=handoff_version or self._binding()!=binding:raise ServiceError('version_conflict')
            again=self._prepared_plan(tx,command,context,now)
            if material(again)!=data:raise ServiceError('semantic_mismatch')
            self._expire_prior_intents(tx,context[0].id,now)
            self.s._admit_replay(tx,command,actor)
            decision_ref,entity=self._decision(tx,command,actor,now,context,again,kind='replacement',release_id=p['release_id'],intent_id=p['intent_id'])
            expected_store={key:binding[key] for key in ('store_id','dataset_epoch')}
            token=content_digest({'intent_id':p['intent_id'],'decision_id':p['decision_id']})[:48]
            cancellation=None
            if p['disposition']=='cancel_then_replace':
                cancellation={'schema':'owner.runtime-command.v1','request_id':'cancel-'+token,'operation':'run.cancel',
                    'expected_store':expected_store,'payload':{'run_id':p['old_run_id'],'expected_run_version':p['old_run_version'],'reason':p['reason']}}
            retirement=None
            if p['disposition']=='retire_unadmitted':
                event=handoff['command']['payload']
                retirement={'schema':'owner.runtime-command.v1','request_id':'retire-'+token,'operation':'handoff.retire',
                    'expected_store':expected_store,'payload':{'source':event['source'],'event_id':event['event_id'],'payload_digest':content_digest(event)}}
            value={'schema':'service.replacement-intent.v2','intent_id':p['intent_id'],'case_id':context[0].id,'version':1,'state':'prepared',
                'old_release_id':p['old_release_id'],'old_plan_id':p['old_plan_id'],'old_event_id':handoff['event_id'],
                'old_run_id':p['old_run_id'],'old_run_version':p['old_run_version'],'old_pin':old['pin'],'disposition':p['disposition'],
                'release_id':p['release_id'],'plan_id':p['plan_id'],'proposal_ref':p['proposal_ref'],'policy_ref':context[2],
                'review_refs':p['review_refs'],'decision_ref':decision_ref,'decision_id':p['decision_id'],'valid_until':p['valid_until'],
                'case_version':context[0].version,'request_version':context[1].version,'expected_store':command.expected_store,
                'runtime_store':binding,'business_subject':actor.subject,'business_mode':actor.mode,'entity':entity,
                'scope_hash':data['scope_hash'],'reason':p['reason'],'carry_forward':p['carry_forward'],
                'cancellation_command':cancellation,'retirement_command':retirement,'attempts':0,'last_error':None,'uncertain':False,
                'cancellation_receipt':None,'retirement_receipt':None,'settlement_receipt':None,'continuations':[]}
            gs.intent(tx._connection,value)
            return self._result(tx,command,actor,now,context,context[0],entity=entity,decision_ref=decision_ref,intent=value)
        return self.s.storage.transact(commit)

    def _intent_context(self,tx,command,now):
        p=command.payload
        value=gs.read_record(tx._connection,'owner_replacement_intents',p['intent_id'])
        if value is None or value['case_id']!=command.resource.id:raise ServiceError('not_found')
        indexed=tx._connection.execute('SELECT state,version FROM owner_replacement_intents WHERE id=?',(p['intent_id'],)).fetchone()
        if indexed is None or indexed!=(value['state'],value['version']):raise ServiceError('storage_unavailable')
        if value['version']!=p['intent_version']:raise ServiceError('version_conflict')
        context=self._context(tx,command,request_version=value['request_version'])
        if value['expected_store']!=command.expected_store:raise ServiceError('store_identity_mismatch')
        if value['case_version']!=context[0].version or value['policy_ref']!=context[2]:raise ServiceError('policy_changed')
        if context[0].current_plan_revision_id!=value['old_plan_id'] and value['state']!='released':raise ServiceError('version_conflict')
        return value,context

    def _intent_command(self,command,value):
        # Private projection of the retained conditional decision, not a second
        # caller approval or a replacement of the authenticated advance request.
        class IntentValues:
            request_id=command.request_id
            digest=command.digest
            payload={key:value[key] for key in ('intent_id','release_id','plan_id','proposal_ref','runtime_store','review_refs','policy_ref','reason','valid_until','decision_id','carry_forward')}
        return IntentValues()

    def _prepare_intent_plan(self,tx,command,value,context,now):
        self._access(tx,context,value['proposal_ref'])
        for review in value['review_refs']:self._access(tx,context,review)
        document=self.s.semantic_repository.read_ref(tx._connection,value['proposal_ref'],expected_type='Artifact')
        self._access_tree(tx,context,document['record'])
        proposal=self.s.semantic_repository.prepare_proposal(tx._connection,value['proposal_ref'],case_record=context[0].as_dict(),request_record=context[1].as_dict(),
            review_refs=value['review_refs'],policy_ref=value['policy_ref'],now=now)
        if material(proposal)['scope_hash']!=value['scope_hash']:raise ServiceError('semantic_mismatch')
        original=self._entity(context[3],value['business_subject'])
        if original!=value['entity']:raise ServiceError('wrong_reviewer')
        self._window_remaining(value['valid_until'],now)
        return proposal

    @staticmethod
    def _window_remaining(until,now):
        if timestamp(until)<=now:raise ServiceError('approval_expired')

    @staticmethod
    def _require_resolved_advance(value):
        if value.get('pending_advance') is not None or value['uncertain']:
            raise ServiceError('handoff_unresolved')

    def _require_replacement_disposition(self,tx,value,case,states):
        # A later replacement can select the same old Case plan. Its presence
        # still makes a decision about this historical intent stale.
        latest=tx._connection.execute(
            'SELECT id FROM owner_replacement_intents WHERE case_id=? ORDER BY rowid DESC LIMIT 1',
            (case.id,)).fetchone()
        if latest!=(value['intent_id'],) or case.current_plan_revision_id!=value['old_plan_id']:
            raise ServiceError('version_conflict')
        self._require_resolved_advance(value)
        if value['state'] not in states:
            raise ServiceError('invalid_transition')
        if value['cancellation_receipt'] is not None or value['retirement_receipt'] is not None:
            raise ServiceError('replacement_blocked')

    def _replacement_reauthorize(self,command,evidence):
        def inspect(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior,None,None,None
            value=gs.read_record(tx._connection,'owner_replacement_intents',command.payload['intent_id'])
            if value is None or value['case_id']!=command.resource.id:raise ServiceError('not_found')
            if value['version']!=command.payload['intent_version']:raise ServiceError('version_conflict')
            context=self._context(tx,command)
            self._require_replacement_disposition(tx,value,context[0],('expired','cancellation_conflict'))
            self._entity(context[3],actor.subject)
            self._window(context[3],command.payload['valid_until'],now)
            p={**command.payload,'proposal_ref':value['proposal_ref']}
            class Reauthorization:
                payload=p
            prepared=self._prepared_plan(tx,Reauthorization(),context,now)
            return None,actor.subject,value,prepared
        prior,subject,value,prepared=self.s.storage.transact(inspect)
        if prior is not None:return prior
        # The continuation records canonical readback; it never silently rebases
        # the expected version of the original cancellation command.
        # A continuation cannot silently adopt another endpoint/activation or
        # reinterpret the original proposal's Runtime manifest.
        if self._binding()!=value['runtime_store'] or material(prepared)['runtime_store']!=value['runtime_store']:raise ServiceError('runtime_contract')
        if value['old_run_id'] is None:
            if value['disposition']!='retire_unadmitted' or command.payload['old_run_version'] is not None:raise ServiceError('version_conflict')
            retirement=value['retirement_command']
            inspection={'schema':'owner.runtime-query.v1','request_id':'reauthorize-'+content_digest(command.as_dict())[:48],
                'operation':'handoff.inspect','expected_store':retirement['expected_store'],'payload':retirement['payload']}
            try:run=self.s.runtime.handoff_inspect(inspection)
            except RuntimeCallError:raise ServiceError('runtime_unavailable') from None
            if run['data']['disposition']!='not_admitted':raise ServiceError('replacement_blocked')
        else:
            run=query_data(self.s.runtime,'run.get',{'run_id':value['old_run_id']})
            if run.get('run_id')!=value['old_run_id'] or run.get('pin')!=value['old_pin'] or run.get('version')!=command.payload['old_run_version']:
                raise ServiceError('version_conflict')
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            current=gs.read_record(tx._connection,'owner_replacement_intents',value['intent_id'])
            if actor.subject!=subject or current!=value:raise ServiceError('version_conflict')
            context=self._context(tx,command)
            self._require_replacement_disposition(tx,value,context[0],('expired','cancellation_conflict'))
            p={**command.payload,'proposal_ref':value['proposal_ref'],'release_id':value['release_id'],'intent_id':value['intent_id']}
            class Reauthorization:
                payload=p
                request_id=command.request_id
                digest=command.digest
            again=self._prepared_plan(tx,Reauthorization(),context,now)
            if material(again)!=material(prepared):raise ServiceError('semantic_mismatch')
            if self._binding()!=value['runtime_store'] or material(again)['runtime_store']!=value['runtime_store']:raise ServiceError('runtime_contract')
            self.s._admit_replay(tx,command,actor)
            decision_ref,entity=self._decision(tx,Reauthorization(),actor,now,context,again,kind='replacement',release_id=value['release_id'],intent_id=value['intent_id'])
            token=content_digest({'intent_id':value['intent_id'],'decision_id':p['decision_id']})[:48]
            cancellation=None if value['disposition']!='cancel_then_replace' else {'schema':'owner.runtime-command.v1','request_id':'cancel-'+token,'operation':'run.cancel',
                'expected_store':{key:self._binding()[key] for key in ('store_id','dataset_epoch')},'payload':{'run_id':value['old_run_id'],'expected_run_version':p['old_run_version'],'reason':p['reason']}}
            retirement=None if value['disposition']!='retire_unadmitted' else {**value['retirement_command'],'request_id':'retire-'+token}
            updated={**value,'version':value['version']+1,'state':'prepared','policy_ref':context[2],'review_refs':p['review_refs'],
                'decision_id':p['decision_id'],'decision_ref':decision_ref,'valid_until':p['valid_until'],'reason':p['reason'],
                'business_subject':actor.subject,'business_mode':actor.mode,'entity':entity,'runtime_store':self._binding(),
                'old_run_version':p['old_run_version'],'case_version':context[0].version,'request_version':context[1].version,
                'expected_store':command.expected_store,'scope_hash':material(again)['scope_hash'],'cancellation_command':cancellation,
                'cancellation_receipt':None,'retirement_command':retirement,'retirement_receipt':None,'pending_advance':None,'last_error':None,'uncertain':False,
                'continuations':[*value['continuations'],{'prior_decision_ref':value['decision_ref'],'prior_cancellation_command':value['cancellation_command'],'prior_retirement_command':value['retirement_command'],'prior_retirement_receipt':value['retirement_receipt'],'prior_pending_advance':value.get('pending_advance'),'readback':run,'command_id':command.request_id}]}
            gs.intent(tx._connection,updated,expected_version=value['version'])
            return self._result(tx,command,actor,now,context,context[0],entity=entity,decision_ref=decision_ref,intent=updated)
        return self.s.storage.transact(commit)


    def _replacement_abandon(self,command,evidence):
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            value=gs.read_record(tx._connection,'owner_replacement_intents',command.payload['intent_id'])
            if value is None or value['case_id']!=command.resource.id:raise ServiceError('not_found')
            if value['version']!=command.payload['intent_version']:raise ServiceError('version_conflict')
            context=self._context(tx,command)
            case=context[0]
            self._require_replacement_disposition(tx,value,case,(
                'prepared','expired','cancellation_conflict','waiting_terminal','blocked_effects','blocked_carry'))
            entity=self._entity(context[3],actor.subject)
            self.s._admit_replay(tx,command,actor)
            updated={**value,'state':'invalidated','version':value['version']+1,'last_error':'replacement_abandoned',
                     'continuations':[*value['continuations'],{'kind':'abandon','native_subject':actor.subject,'entity_iri':entity['iri'],
                     'command_id':command.request_id,'command_digest':command.digest,'reason':command.payload['reason'],'recorded_at':iso(now)}]}
            gs.intent(tx._connection,updated,expected_version=value['version'])
            return self._result(tx,command,actor,now,context,case,entity=entity,intent=updated)
        return self.s.storage.transact(commit)

    def _carry(self,value,prepared,old,settlement,new_types):
        data=material(prepared);selected=value['carry_forward']
        if not selected:return []
        if settlement is None:raise ServiceError('invalid_carry_forward')
        proof=settlement['data'];attempts={a['attempt_id']:a for a in proof['attempts']}
        source=query_data(self.s.runtime,'version.get',{'process_version':old['pin']['process_version']})
        if source.get('pin')!=old['pin'] or content_digest(source.get('compiled'))!=old['pin']['compilation_hash']:
            raise ServiceError('runtime_contract')
        source_steps={step['step_id']:step for step in source['compiled']['steps']}
        result=[]
        for selection in selected:
            attempt=attempts.get(selection['attempt_id'])
            if (selection['run_id']!=value['old_run_id'] or attempt is None or attempt['state']!='succeeded'
                    or any(attempt[key]!=selection[key] for key in ('run_id','step_id','attempt_id','fence'))):
                raise ServiceError('invalid_carry_forward')
            output=query_data(self.s.runtime,'output.get',{key:selection[key] for key in ('run_id','step_id','attempt_id')})
            receipt=query_data(self.s.runtime,'receipt.get',{'receipt_id':selection['receipt_id']})
            if (output.get('pin')!=old['pin'] or any(output.get(key)!=selection[key] for key in ('run_id','step_id','attempt_id','fence','output_id','receipt_id'))
                    or output.get('output_digest')!=selection['expected_output_digest'] or content_digest(output.get('outputs'))!=selection['expected_output_digest']
                    or receipt.get('schema')!='runtime.receipt.v1' or receipt.get('outcome')!='succeeded'
                    or any(receipt.get(key)!=output.get(key) for key in ('receipt_id','pin','run_id','step_id','attempt_id','fence','actor_id','output_digest'))
                    or receipt.get('input_digest')!=output.get('inputs_digest')
                    or attempt.get('receipt')!={'receipt_id':selection['receipt_id'],'digest':content_digest(receipt)}):
                raise ServiceError('invalid_carry_forward')
            spec=source_steps.get(selection['step_id'])
            if spec is None or output.get('output_types')!=spec['outputs']:raise ServiceError('invalid_carry_forward')
            name,target=selection['output_name'],selection['target_input']
            if (name not in output['outputs'] or name not in spec['outputs'] or target not in new_types
                    or spec['outputs'][name]!=selection['output_type'] or new_types[target]!=selection['output_type']
                    or not matches(new_types[target],output['outputs'][name])
                    or target in data['inputs']):
                raise ServiceError('invalid_carry_forward')
            provenance={**selection,'actor_id':output['actor_id'],'source_pin':output['pin'],'committed_at_ms':output['committed_at_ms']}
            result.append({'selection':provenance,'output':output,'receipt':receipt,'runtime_store':self._binding()})
        return result

    def _replacement_advance(self,command,evidence):
        def begin(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return {'prior':prior}
            p=command.payload;value=gs.read_record(tx._connection,'owner_replacement_intents',p['intent_id'])
            if value is None or value['case_id']!=command.resource.id:raise ServiceError('not_found')
            pending=value.get('pending_advance')
            recovered=pending is not None
            if recovered:
                if (pending['subject']!=actor.subject or pending['request_id']!=command.request_id or pending['digest']!=command.digest
                        or p['intent_version']!=pending['original_version']):raise ServiceError('handoff_unresolved')
            elif value['version']!=p['intent_version']:raise ServiceError('version_conflict')
            context=self._context(tx,command,request_version=value['request_version'])
            if (value['expected_store']!=command.expected_store or value['case_version']!=context[0].version
                    or value['policy_ref']!=context[2] or context[0].current_plan_revision_id!=value['old_plan_id']):
                raise ServiceError('policy_changed')
            if value['state'] in gs.TERMINAL_INTENTS:raise ServiceError('invalid_transition')
            if value['state']=='cancellation_conflict':raise ServiceError('version_conflict')
            if timestamp(value['valid_until'])<=now:
                # Expired approval cannot cause new effects or erase the only
                # retained identity for an uncertain original advance.
                self._require_resolved_advance(value)
                self.s._admit_replay(tx,command,actor)
                updated={**value,'state':'expired','version':value['version']+1,'last_error':'approval_expired','pending_advance':None}
                gs.intent(tx._connection,updated,expected_version=value['version'])
                return {'prior':self._result(tx,command,actor,now,context,context[0],intent=updated)}
            prepared=self._prepare_intent_plan(tx,command,value,context,now)
            old=gs.read_record(tx._connection,'owner_guarded_releases',value['old_release_id'])
            if old is None or old['case_id']!=context[0].id or old['plan_id']!=value['old_plan_id']:raise ServiceError('storage_unavailable')
            native=tx.get_revision(old['plan_id'])
            if old.get('plan_ref') is not None and ref(self.s.semantic_repository.validate_plan_projection(tx._connection,native))!=old['plan_ref']:
                raise ServiceError('semantic_mismatch')
            handoff=tx.get_handoff(old['event_id'])
            if handoff is None or gs.digest(handoff['command'])!=old['handoff_command_digest']:raise ServiceError('storage_unavailable')
            if self._binding()!=value['runtime_store']:raise ServiceError('runtime_contract')
            if recovered:
                return {'value':value,'prepared':prepared,'old':old,'handoff':handoff,'subject':actor.subject,'recover':True,
                        'retired':gs.retired(tx._connection,old['event_id'])}
            self.s._admit_replay(tx,command,actor)
            state='retirement_pending' if value['disposition']=='retire_unadmitted' else 'cancellation_pending' if value['cancellation_command'] and value['cancellation_receipt'] is None else 'waiting_terminal'
            updated={**value,'state':state,'version':value['version']+1,'attempts':value['attempts']+1,
                'pending_advance':{'subject':actor.subject,'request_id':command.request_id,'digest':command.digest,
                                   'original_version':value['version'],'attempt':value['attempts']+1},'uncertain':True}
            gs.intent(tx._connection,updated,expected_version=value['version'])
            return {'value':updated,'prepared':prepared,'old':old,'handoff':handoff,'subject':actor.subject,'recover':False,
                    'retired':gs.retired(tx._connection,old['event_id'])}
        pending=self.s.storage.transact(begin)
        if 'prior' in pending:return pending['prior']
        value,prepared,old,handoff=pending['value'],pending['prepared'],pending['old'],pending['handoff']
        # The exact conditional scope is rechecked before every attempt. These
        # reads allocate no provider command or new release identity.
        proxy=self._intent_command(command,value)
        _,binding,new_types=self._runtime_plan(proxy,prepared)
        def before_dispatch():
            def check(tx):
                actor,now,prior=self._authority(tx,command,evidence)
                current=gs.read_record(tx._connection,'owner_replacement_intents',value['intent_id'])
                if prior is not None or actor.subject!=pending['subject'] or current!=value:raise ServiceError('version_conflict')
                context=self._context(tx,command,request_version=value['request_version'])
                if context[0].version!=value['case_version'] or context[0].current_plan_revision_id!=value['old_plan_id'] or context[2]!=value['policy_ref']:raise ServiceError('policy_changed')
                again=self._prepare_intent_plan(tx,command,value,context,now)
                if material(again)!=material(prepared) or self._binding()!=binding:raise ServiceError('semantic_mismatch')
                # Semantic checks and native verification may block. The final
                # fresh receiver check and business window gate occur after them.
                final_actor,final_now,_=self._authority(tx,command,evidence)
                if final_actor.subject!=pending['subject']:raise ServiceError('forbidden')
                self._window_remaining(value['valid_until'],final_now)
            self.s.storage.transact(check)
        outcome={'ready':False,'state':'waiting_terminal','error':None,'uncertain':False,
                 'cancellation':value['cancellation_receipt'],'retirement':value['retirement_receipt'],
                 'settlement':None,'carry':[]}
        if value['disposition']=='retire_unadmitted':
            try:
                if pending['retired'] is not None:
                    outcome.update(ready=True,state='retired',retirement=pending['retired'])
                else:
                    recover=pending['recover'] or value['retirement_receipt'] is not None or value['attempts']>1
                    action=self.s.runtime.resume_retire_handoff if recover else self.s.runtime.retire_handoff
                    if getattr(self.s.runtime,'supports_guarded_dispatch',False) is not True:raise ServiceError('unsupported_capability')
                    before_dispatch()
                    receipt=action(json.loads(canonical(value['retirement_command'])),before_dispatch=before_dispatch)
                    data=receipt['result']
                    if any(data[key]!=value['retirement_command']['payload'][key] for key in value['retirement_command']['payload']):raise ServiceError('runtime_contract')
                    if data['disposition']=='retired':outcome.update(ready=True,state='retired',retirement=receipt)
                    else:outcome.update(state='needs_disposition',retirement=receipt,error='handoff_admitted')
            except RuntimeCallError as error:
                outcome.update(state='retirement_uncertain' if error.uncertain or error.retryable else 'retirement_pending',error=error.code,uncertain=error.uncertain or error.retryable)
        else:
            if value['state']=='cancellation_conflict':
                outcome.update(state='cancellation_conflict',error='version_conflict')
            else:
                if value['cancellation_command'] is not None and outcome['cancellation'] is None:
                    try:
                        recover=pending['recover'] or value['attempts']>1
                        action=self.s.runtime.resume_cancel_run if recover else self.s.runtime.cancel_run
                        if getattr(self.s.runtime,'supports_guarded_dispatch',False) is not True:raise ServiceError('unsupported_capability')
                        before_dispatch()
                        outcome['cancellation']=action(json.loads(canonical(value['cancellation_command'])),before_dispatch=before_dispatch)
                    except RuntimeCallError as error:
                        outcome.update(state='cancellation_conflict' if error.code=='version_conflict' else 'cancellation_uncertain',
                            error=error.code,uncertain=error.uncertain or error.retryable)
                if outcome['state']!='cancellation_conflict':
                    try:
                        proof,settled=self._settlement(old,handoff,command.request_id)
                        outcome.update(settlement=proof,ready=settled,state='settled' if settled else 'blocked_effects' if proof['data']['run']['state'] in ('succeeded','failed','cancelled') else 'waiting_terminal')
                        if settled:outcome['carry']=self._carry(value,prepared,old,proof,new_types)
                    except ServiceError as error:
                        outcome.update(ready=False,carry=[],state='blocked_carry' if error.code=='invalid_carry_forward' else 'cancellation_uncertain' if outcome['cancellation'] is None and value['cancellation_command'] else 'waiting_terminal',error=error.code)
        def finish(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            current=gs.read_record(tx._connection,'owner_replacement_intents',value['intent_id'])
            if actor.subject!=pending['subject'] or current!=value:raise ServiceError('version_conflict')
            context=self._context(tx,command,request_version=value['request_version'])
            if context[0].version!=value['case_version'] or context[0].current_plan_revision_id!=value['old_plan_id'] or context[2]!=value['policy_ref']:
                raise ServiceError('policy_changed')
            again=self._prepare_intent_plan(tx,command,value,context,now)
            if material(again)!=material(prepared) or self._binding()!=binding:raise ServiceError('semantic_mismatch')
            if outcome['retirement'] is not None and outcome['retirement']['result']['disposition']=='retired':
                gs.retain_retirement(tx._connection,old['event_id'],outcome['retirement'])
                original=tx.get_handoff(old['event_id'])
                tx.update_handoff({**original,'state':'failed','version':original['version']+1,'uncertain':False,
                    'last_error':'handoff_retired','retirement_receipt':outcome['retirement']},original['version'])
            elif outcome['state']=='needs_disposition':
                data=outcome['retirement']['result'];original=tx.get_handoff(old['event_id'])
                if data['run_id']!=expected_run_id(original['command']['payload']) or data['pin']!=old['pin']:raise ServiceError('runtime_contract')
                tx.update_handoff({**original,'state':'started','version':original['version']+1,'uncertain':False,
                    'run_id':data['run_id'],'last_error':None,'owner_admission_observation':outcome['retirement']},original['version'])
            updated={**value,'version':value['version']+1,'state':outcome['state'],'pending_advance':None,
                'last_error':outcome['error'],'uncertain':outcome['uncertain'],'cancellation_receipt':outcome['cancellation'],
                'retirement_receipt':outcome['retirement'],'settlement_receipt':outcome['settlement']}
            if not outcome['ready']:
                gs.intent(tx._connection,updated,expected_version=value['version'])
                return self._result(tx,command,actor,now,context,context[0],intent=updated)
            supplements=[]
            from .semantic_profile import SOURCE_SCHEMA
            for carried in outcome['carry']:
                artifact_id='carry-'+content_digest({'intent_id':value['intent_id'],'selection':carried['selection']})[:48]
                source_refs=[old[key] for key in ('proposal_ref','decision_ref') if old.get(key) is not None]
                content={'source_id':artifact_id,'kind':'outcome','media_type':'application/json','body':carried,'source_refs':source_refs}
                carried_ref=ref(self.s.semantic_repository.publish_artifact(tx._connection,content,artifact_id=artifact_id,content_schema=SOURCE_SCHEMA,observed_at=iso(now)))
                gs.artifact_scope(tx._connection,carried_ref,context[0].id)
                supplements.append(carried_ref)
            previous={**old,'run_id':value['old_run_id']}
            after,release,plan_ref,decision_ref,entity=self._release(tx,proxy,actor,now,context,again,binding,initial=False,
                previous=previous,decision_ref=value['decision_ref'],entity=value['entity'],carry=[item['selection'] for item in outcome['carry']],
                supplements=supplements,business_subject=value['business_subject'],business_mode=value['business_mode'],
                carried_inputs={item['selection']['target_input']:item['output']['outputs'][item['selection']['output_name']] for item in outcome['carry']})
            updated={**updated,'state':'released','uncertain':False,'last_error':None,'committed_release_id':release['release_id']}
            gs.intent(tx._connection,updated,expected_version=value['version'])
            return self._result(tx,command,actor,now,context,after,entity=entity,decision_ref=decision_ref,plan_ref=plan_ref,release=release,intent=updated,
                supersession=(old['plan_ref'],plan_ref,decision_ref) if old.get('plan_ref') else None)
        return self.s.storage.transact(finish)

    def _access(self,tx,context,value):
        value=ref(value);case,request,policy,policy_data,*_=context
        allowed=[policy,*[r['role_source_ref'] for key in ('release_review_requirements','closure_review_requirements')
                          for r in policy_data[key] if r['role_source_ref'] is not None]]
        if value in allowed:return
        from .semantic_profile import ZN
        if value['object_type']==ZN+'Case' and value['canonical_id']==case.id:
            self.s.semantic_repository.read_ref(tx._connection,value,expected_type='Case');return
        if value['object_type']==ZN+'Request' and value['canonical_id']==request.id:
            self.s.semantic_repository.read_ref(tx._connection,value,expected_type='Request');return
        row=tx._connection.execute('SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?',(value['object_id'],value['object_revision'])).fetchone()
        if row is None or row[0]!=case.id:raise ServiceError('forbidden')
        return self.s.semantic_repository.read_ref(tx._connection,value,expected_type='Artifact')

    def _access_tree(self, tx, context, value, *, reject_procedure_origin=False):
        if isinstance(value, dict):
            if value.get('schema') == 'service.object-ref.v1':
                ref_shape(value)
                document = self._access(tx, context, value)
                if reject_procedure_origin and document is not None and is_owner_origin(document):
                    raise ServiceError('semantic_mismatch')
            else:
                for child in value.values():
                    self._access_tree(tx, context, child, reject_procedure_origin=reject_procedure_origin)
        elif isinstance(value, list):
            for child in value:
                self._access_tree(tx, context, child, reject_procedure_origin=reject_procedure_origin)

    @staticmethod
    def _artifact_id(case_id, subject, command):
        return 'artifact-' + content_digest({'case_id': case_id, 'subject': subject,
                                             'command_id': command.request_id})[:48]

    def _proposal_manifest(self, tx, context, content, origin, support):
        from .semantic_profile import HANDLING_SCHEMA, SOURCE_SCHEMA

        repository = self.s.semantic_repository
        repository.profile.validate(content, HANDLING_SCHEMA)
        if (content['case_ref'] != context[4] or content['request_ref'] != context[5]
                or len(content['source_refs']) >= 128 or content['runtime'] is None):
            raise ServiceError('semantic_mismatch')
        self._access_tree(tx, context, content, reject_procedure_origin=True)
        manifest_ref = content['runtime']['manifest_ref']
        manifest = repository.read_ref(tx._connection, manifest_ref, expected_type='Artifact')
        if manifest['recordSchema'] != SOURCE_SCHEMA or manifest['record']['kind'] != 'manifest':
            raise ServiceError('semantic_mismatch')
        body = manifest['record']['body']
        assert_proposal_binding(content, origin, body, self._binding())
        assert_runtime_support(content['handling_graph'], support, body['compiled'], origin['manifest_input'])
        return body

    def _publish_recipient_directory(self, command, evidence):
        def commit(tx):
            actor, now, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call':
                raise ServiceError('forbidden')
            if prior is not None:
                return prior
            context = self._context(tx, command)
            case, _, policy, policy_data, case_ref, request_ref = context
            entity = self._entity(policy_data, actor.subject)
            self.s._admit_replay(tx, command, actor)
            artifact = directories.publish_directory(
                self.s.semantic_repository, tx._connection, payload=command.payload, case_ref=case_ref,
                request_ref=request_ref, policy_ref=policy, actor_subject=actor.subject, actor_entity=entity,
                command_digest=command.digest, observed_at=iso(now),
            )
            return self._result(tx, command, actor, now, context, case, entity=entity, artifact_ref=artifact)

        return self.s.storage.transact(commit)

    def _record_matrix_evidence(self, command, evidence):
        payload = command.payload
        response = command.operation == matrix_evidence.RESPONSE
        repository = self.s.semantic_repository

        def inspect(tx):
            actor, _, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call':
                raise ServiceError('forbidden')
            if prior is not None:
                return prior, None, None, None
            context = self._context(tx, command)
            self._entity(context[3], actor.subject)
            if response:
                retained = matrix_evidence.load_delivery(repository, tx._connection, context[0].id, payload['delivery_ref'])
                ack = retained['observation']['ack']
                source = payload['source_event']
                if any(source[key] != ack[key] for key in ('homeserver_id', 'room_id')) or source['event_id'] == ack['event_id']:
                    raise ServiceError('forbidden')
                release_id = retained['release_id']
            else:
                retained = None
                release_id = payload['release_id']
            matrix_evidence.selected_release(tx, context, release_id)
            return None, actor.subject, context, retained

        prior, subject, context, retained = self.s.storage.transact(inspect)
        if prior is not None:
            return prior

        if response and not callable(getattr(self.s.matrix_event_reader, 'read_event', None)):
            raise ServiceError('unsupported_capability')
        selector = retained['observation']['ack'] if response else payload
        case_ref = context[4]
        observation = matrix_evidence.read_ack(self.s.frank_ack_reader, delivery_id=selector['delivery_id'],
                                               intent_sha256=selector['intent_sha256'], subject=subject, case_ref=case_ref)
        if response and observation != retained['observation']:
            raise ServiceError('runtime_contract')
        event = (matrix_evidence.read_event(self.s.matrix_event_reader, source_event=payload['source_event'],
                                            subject=subject, case_ref=case_ref) if response else None)

        def commit(tx):
            actor, now, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call' or actor.subject != subject:
                raise ServiceError('forbidden')
            if prior is not None:
                return prior
            current = self._context(tx, command)
            case, _, policy, policy_data, current_case_ref, request_ref = current
            entity = self._entity(policy_data, actor.subject)
            if (current_case_ref, request_ref) != context[4:]:
                raise ServiceError('version_conflict')
            metadata = self.s.storage.identity.guard(tx._connection, required=True)
            store = {key: getattr(metadata, key) for key in ('store_id', 'dataset_epoch', 'activation_id')}
            scope, ack = observation['intent']['owner_scope'], observation['ack']
            release_id = retained['release_id'] if response else payload['release_id']
            release = matrix_evidence.selected_release(tx, current, release_id)
            now_ms = int(now * 1000)
            matrix_evidence.check_owner_scope(repository, tx, current, store=store, release=release,
                                              observation=observation, now_ms=now_ms)
            source = payload['source_event'] if response else {key: ack[key] for key in matrix_evidence.SOURCE_EVENT_FIELDS}
            references = [scope['proposal_ref'], scope['route']['directory_ref'], scope['route']['sender_binding_ref']]
            body = {
                'schema': matrix_evidence.RESPONSE_SCHEMA if response else matrix_evidence.DELIVERY_SCHEMA,
                'case_ref': case_ref, 'request_ref': request_ref, 'policy_ref': policy, 'release_id': release_id,
                'plan_ref': scope['plan_ref'], 'source_event': source, 'owner_subject': actor.subject,
                'owner_entity': entity, 'native_command_digest': command.digest,
            }
            if response:
                if matrix_evidence.load_delivery(repository, tx._connection, case.id, payload['delivery_ref']) != retained:
                    raise ServiceError('version_conflict')
                body.update(delivery_ref=payload['delivery_ref'], event_observation=event,
                            result=matrix_evidence.check_response(repository, source=source, observation=observation,
                                                                  event_observation=event, now_ms=now_ms))
                references.append(payload['delivery_ref'])
            else:
                body['observation'] = observation
            self.s._admit_replay(tx, command, actor)
            artifact = matrix_evidence.publish_event(repository, tx._connection, source=source, case_id=case.id,
                                                     body=body, references=references, observed_at=iso(now))
            return self._result(tx, command, actor, now, current, case, entity=entity, artifact_ref=artifact)

        return self.s.storage.transact(commit)

    def _record_matrix_sender_binding(self, command, evidence):
        payload = command.payload

        def commit(tx):
            actor, now, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call':
                raise ServiceError('forbidden')
            if prior is not None:
                return prior
            context = self._context(tx, command, allow_closed=payload['action'] == 'revoke')
            case, _, policy, policy_data, case_ref, request_ref = context
            entity = self._entity(policy_data, actor.subject)
            self.s._admit_replay(tx, command, actor)
            artifact = matrix.record_binding(
                self.s.semantic_repository, tx._connection, payload=payload, case_ref=case_ref,
                request_ref=request_ref, policy_ref=policy, actor_subject=actor.subject,
                actor_entity=entity, command_digest=command.digest, observed_at=iso(now), now_ms=int(now * 1000),
            )
            return self._result(tx, command, actor, now, context, case, entity=entity, artifact_ref=artifact)

        return self.s.storage.transact(commit)

    def _publish_generated_proposal(self, command, evidence):
        from .semantic_profile import HANDLING_SCHEMA, SOURCE_SCHEMA

        payload = command.payload
        content, origin, support = payload['content'], payload['procedure_origin'], payload['runtime_support']

        def inspect(tx):
            actor, _, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call':
                raise ServiceError('forbidden')
            if prior is not None:
                return prior, None, None, None
            context = self._context(tx, command)
            entity = self._entity(context[3], actor.subject)
            body = self._proposal_manifest(tx, context, content, origin, support)
            return None, actor.subject, (context[2], entity, context[4], context[5]), body

        prior, subject, scope, body = self.s.storage.transact(inspect)
        if prior is not None:
            return prior
        publication = verify_publication(self.s.procedure_origin_reader, origin, body,
                                         subject=subject, case_ref=scope[2], command_digest=command.digest)

        def commit(tx):
            actor, now, prior = self._authority(tx, command, evidence)
            if actor.mode != 'verified_call' or actor.subject != subject:
                raise ServiceError('forbidden')
            if prior is not None:
                return prior
            context = self._context(tx, command)
            case, _, policy, policy_data, case_ref, request_ref = context
            entity = self._entity(policy_data, actor.subject)
            if policy != scope[0] or entity != scope[1]:
                raise ServiceError('policy_changed')
            if (case_ref, request_ref) != scope[2:]:
                raise ServiceError('version_conflict')
            if self._proposal_manifest(tx, context, content, origin, support) != body:
                raise ServiceError('semantic_mismatch')

            self.s._admit_replay(tx, command, actor)
            repository = self.s.semantic_repository
            artifact_id = self._artifact_id(case.id, actor.subject, command)
            origin_id = 'procedure-origin-' + artifact_id.removeprefix('artifact-')
            proof = {
                'schema': ORIGIN_SCHEMA, 'classification': 'generated', 'proposal_artifact_id': artifact_id,
                'case_ref': case_ref, 'request_ref': request_ref, 'policy_ref': policy,
                'subject_id': actor.subject, 'command_digest': command.digest,
                'handling_sha256': content_digest(content), 'procedure': origin, 'publication': publication,
                'runtime_support': support, 'runtime_support_sha256': content_digest(support),
            }
            origin_record = {'source_id': origin_id, 'kind': 'manifest', 'media_type': 'application/json',
                             'body': proof, 'source_refs': [content['runtime']['manifest_ref']]}
            observed_at = iso(now)
            origin_ref = ref(repository.publish_artifact(tx._connection, origin_record, artifact_id=origin_id,
                                                        content_schema=SOURCE_SCHEMA, observed_at=observed_at))
            gs.artifact_scope(tx._connection, origin_ref, case.id)
            admitted = {**content, 'source_refs': [*content['source_refs'], origin_ref]}
            artifact = ref(repository.publish_artifact(tx._connection, admitted, artifact_id=artifact_id,
                                                       content_schema=HANDLING_SCHEMA, observed_at=observed_at))
            gs.artifact_scope(tx._connection, artifact, case.id)
            return self._result(tx, command, actor, now, context, case, entity=entity, artifact_ref=artifact)

        return self.s.storage.transact(commit)

    def _publish_or_reconcile(self,command,evidence):
        if command.operation=='case.release.reconcile':return self._reconcile_legacy(command,evidence)
        prepared_manifest=None;manifest_binding=None;prepared_subject=None
        if command.operation=='case.plan.manifest.prepare':
            def inspect(tx):
                actor,now,prior=self._authority(tx,command,evidence)
                if prior is not None:return prior,None
                context=self._context(tx,command);self._entity(context[3],actor.subject)
                return None,actor.subject
            prior,prepared_subject=self.s.storage.transact(inspect)
            if prior is not None:return prior
            manifest_binding=self._binding()
            if command.payload['runtime_store']!=manifest_binding:raise ServiceError('runtime_contract')
            try:info=self.s.runtime.describe_store(request_id='manifest-'+content_digest(command.as_dict())[:48])
            except RuntimeCallError:raise ServiceError('runtime_unavailable') from None
            if any(info[key]!=manifest_binding[key] for key in manifest_binding):raise ServiceError('runtime_contract')
            native=query_data(self.s.runtime,'version.get',{'process_version':command.payload['pin']['process_version']})
            if native.get('pin')!=command.payload['pin'] or content_digest(native.get('compiled'))!=command.payload['pin']['compilation_hash']:
                raise ServiceError('runtime_contract')
            prepared_manifest={'runtime_store':manifest_binding,**native}
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            if prepared_subject is not None and actor.subject!=prepared_subject:raise ServiceError('forbidden')
            context=self._context(tx,command);case=context[0];entity=self._entity(context[3],actor.subject)
            p=command.payload;repository=self.s.semantic_repository
            from .semantic_profile import SOURCE_SCHEMA,HANDLING_SCHEMA
            artifact_id=self._artifact_id(case.id,actor.subject,command)
            if command.operation=='case.source.publish':
                content={'source_id':artifact_id,'kind':p['kind'],'media_type':'application/json','body':p['body'],'source_refs':[]}
                schema=SOURCE_SCHEMA
            elif command.operation=='case.plan.proposal.publish':
                content=p['content'];schema=HANDLING_SCHEMA
                if content.get('case_ref')!=context[4] or content.get('request_ref')!=context[5]:raise ServiceError('semantic_mismatch')
                self._access_tree(tx, context, content, reject_procedure_origin=True)
            else:
                if self._binding()!=manifest_binding:raise ServiceError('runtime_contract')
                content={'source_id':artifact_id,'kind':'manifest','media_type':'application/json','body':prepared_manifest,'source_refs':[]}
                schema=SOURCE_SCHEMA
            self.s._admit_replay(tx,command,actor)
            artifact=ref(repository.publish_artifact(tx._connection,content,artifact_id=artifact_id,content_schema=schema,observed_at=iso(now)))
            gs.artifact_scope(tx._connection,artifact,case.id)
            return self._result(tx,command,actor,now,context,case,entity=entity,artifact_ref=artifact)
        return self.s.storage.transact(commit)

    def _publish_execution_map(self,command,evidence):
        from .execution_maps import validate_content,validate_map
        from .execution_map_profile import EXECUTION_PROFILE_ID
        from .semantic_profile import SOURCE_SCHEMA
        content=validate_content(command.payload['content'])
        def inspect(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior,None
            context=self._context(tx,command,allow_closed=True);self._entity(context[3],actor.subject)
            if not gs.exists(tx._connection,'owner_execution_maps'):raise ServiceError('unsupported_capability')
            native=tx.get_revision(content['plan_ref']['canonical_id'])
            if native is None or native['case_id']!=context[0].id or self.s.semantic_repository.validate_plan_projection(tx._connection,native)!=content['plan_ref']:raise ServiceError('not_found')
            for value in [content['case_ref'],content['content_ref'],content['manifest_ref'],*content['source_refs']]:self._access(tx,context,value)
            return None,actor.subject
        prior,subject=self.s.storage.transact(inspect)
        if prior is not None:return prior
        binding=self._binding()
        if any(content['runtime_store'][k]!=binding[k] for k in ('store_id','dataset_epoch')):raise ServiceError('runtime_contract')
        query={'schema':'owner.runtime-query.v1','request_id':'map-'+command.digest[:48],'operation':'version.graph',
               'expected_store':{key:binding[key] for key in ('store_id','dataset_epoch')},'payload':{'pin':content['pin']}}
        try:observation=self.s.runtime.version_graph(query)
        except (RuntimeCallError,AttributeError):raise ServiceError('runtime_unavailable') from None
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            if actor.subject!=subject:raise ServiceError('forbidden')
            context=self._context(tx,command,allow_closed=True);entity=self._entity(context[3],actor.subject)
            if self._binding()!=binding or observation.get('request_id')!=query['request_id'] or observation.get('operation')!='version.graph' or observation['data']['store']!=binding:raise ServiceError('runtime_contract')
            native=tx.get_revision(content['plan_ref']['canonical_id'])
            if native is None or native['case_id']!=context[0].id or self.s.semantic_repository.validate_plan_projection(tx._connection,native)!=content['plan_ref']:raise ServiceError('not_found')
            for value in [content['case_ref'],content['content_ref'],content['manifest_ref'],*content['source_refs']]:self._access(tx,context,value)
            self.s._admit_replay(tx,command,actor)
            evidence_id='map-graph-'+command.digest[:48]
            source={'source_id':evidence_id,'kind':'manifest','media_type':'application/json','body':{'schema':'service.runtime-graph-observation.v1','observation':observation},'source_refs':[content['manifest_ref']]}
            graph_ref=self.s.semantic_repository.publish_artifact(tx._connection,source,artifact_id=evidence_id,content_schema=SOURCE_SCHEMA,observed_at=iso(now))
            gs.artifact_scope(tx._connection,graph_ref,context[0].id)
            repo=self.s.semantic_repository._repository_for({'profile_id':EXECUTION_PROFILE_ID})
            value={**content,'runtime_graph_ref':graph_ref};validate_map(repo,tx._connection,value,case_id=context[0].id)
            artifact=repo.publish_map(tx._connection,value,observed_at=iso(now));gs.artifact_scope(tx._connection,artifact,context[0].id)
            from .execution_maps import register_map
            register_map(tx._connection,context[0].id,value,artifact)
            return self._result(tx,command,actor,now,context,context[0],entity=entity,artifact_ref=artifact)
        return self.s.storage.transact(commit)

    def _reconcile_legacy(self,command,evidence):
        def inspect(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior,None,None
            context=self._context(tx,command,allow_legacy=True,allow_closed=True);self._entity(context[3],actor.subject)
            handoff=tx.get_handoff(command.payload['event_id'])
            if handoff is None or handoff['case_id']!=context[0].id:raise ServiceError('not_found')
            return None,actor.subject,handoff
        prior,subject,handoff=self.s.storage.transact(inspect)
        if prior is not None:return prior
        binding=self._binding()
        if command.payload['runtime_store']!=binding:raise ServiceError('runtime_contract')
        event=handoff['command']['payload']
        query={'schema':'owner.runtime-query.v1','operation':'handoff.inspect','request_id':'inspect-'+content_digest(command.as_dict())[:48],
               'expected_store':{key:binding[key] for key in ('store_id','dataset_epoch')},
               'payload':{'source':event['source'],'event_id':event['event_id'],'payload_digest':content_digest(event)}}
        try:observation=self.s.runtime.handoff_inspect(query)
        except RuntimeCallError as error:raise ServiceError('runtime_unavailable' if error.retryable else 'runtime_rejected') from None
        data=observation['data']
        if any(data[key]!=query['payload'][key] for key in query['payload']) or any(data['store'][key]!=binding[key] for key in binding):
            raise ServiceError('runtime_contract')
        def commit(tx):
            actor,now,prior=self._authority(tx,command,evidence)
            if prior is not None:return prior
            if actor.subject!=subject:raise ServiceError('forbidden')
            context=self._context(tx,command,allow_legacy=True,allow_closed=True);entity=self._entity(context[3],actor.subject)
            current=tx.get_handoff(handoff['event_id'])
            if current!=handoff or self._binding()!=binding:raise ServiceError('version_conflict')
            self.s._admit_replay(tx,command,actor)
            if data['disposition']!='admitted':
                # This fresh absence observation is deliberately not a retirement
                # or proof that an uncertain original mutation never committed.
                return self._result(tx,command,actor,now,context,context[0],entity=entity,admission_observation=observation)
            if data['run_id']!=expected_run_id(event) or data['pin']!=event['pin']:raise ServiceError('runtime_contract')
            revision=tx.get_revision(handoff['revision_id'])
            if revision is None or revision['case_id']!=context[0].id or revision['new_pin']!=event['pin'] or revision['inputs']!=event['inputs']:
                raise ServiceError('semantic_mismatch')
            existing=tx._connection.execute('SELECT id FROM owner_guarded_releases WHERE event_id=?',(event['event_id'],)).fetchone()
            original=tx.find_result(revision['author'],revision['command_id'])
            if existing is None and (original is None or original[1].get('plan_revision')!=revision):raise ServiceError('legacy_release_unreconciled')
            id=existing[0] if existing else 'legacy-'+content_digest({'store':command.expected_store['store_id'],'event_id':event['event_id']})[:48]
            record=gs.read_record(tx._connection,'owner_guarded_releases',id)
            if record is None:
                record={'schema':'service.release.v2','release_id':id,'case_id':context[0].id,'ordinal':revision['revision_number'],
                    'plan_id':revision['id'],'plan_ref':None,'proposal_ref':None,'policy_ref':None,'decision_ref':None,
                    'event_id':event['event_id'],'handoff_command_digest':content_digest(handoff['command']),'runtime_store':binding,'pin':event['pin'],
                    'request_version':None,'case_version_before':revision['case_version_before'],'created_at':revision['created_at'],
                    'subject':revision['author'],'entity_iri':None,'previous_release_id':None,'run_id':data['run_id'],
                    'basis':'legacy-admission-observation','native_revision_digest':content_digest(revision),
                    'original_result_digest':original[0],'admission_observation':observation}
                gs.release(tx._connection,record,initial=revision['revision_number']==1)
            elif record.get('native_revision_digest') not in (None,content_digest(revision)) or record['handoff_command_digest']!=content_digest(handoff['command']):
                raise ServiceError('semantic_mismatch')
            if any(record['runtime_store'][key]!=binding[key] for key in ('store_id','dataset_epoch')):raise ServiceError('runtime_contract')
            if record.get('plan_ref') is not None and ref(self.s.semantic_repository.validate_plan_projection(tx._connection,revision))!=record['plan_ref']:raise ServiceError('semantic_mismatch')
            tx.update_handoff({**current,'state':'started','run_id':data['run_id'],'version':current['version']+1,'uncertain':False,
                'last_error':None,'owner_admission_observation':observation},current['version'])
            return self._result(tx,command,actor,now,context,context[0],entity=entity,release=record,admission_observation=observation)
        return self.s.storage.transact(commit)
