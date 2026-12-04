"""Separate closed guarded decisions; callers never select a Case policy lane."""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from urllib.parse import urlsplit

from .contracts import Resource, MAX_VERSION, canonical, identifier, load_json
from .errors import ServiceError
from . import case_matrix_evidence as matrix_evidence
from . import matrix_sender_binding as matrix
from . import recipient_directory_admission as directories
from .procedure_origin import GENERATED_PROPOSAL, validate_origin, validate_runtime_support
from .runtime_port import runtime_id, validate_type, json_value
from .store_identity import _uuid
from .zenith_projection import ZN

REF_FIELDS = frozenset(('schema','store_id','dataset_epoch','object_id','object_revision','sha256','byte_length','object_type','canonical_id','canonical_version','schema_id','schema_sha256','context_id','context_sha256','definition_set_digest','profile_id','profile_sha256'))
BASE_FIELDS = frozenset(('schema','request_id','operation','expected_store','resource','expected_version','payload'))
COMMON = frozenset(('decision_id','request_version','policy_ref','review_refs','reason','valid_until'))
PAYLOADS = {
    'case.execution-map.publish': frozenset(('request_version','content')),
    matrix.OPERATION: matrix.ISSUE_FIELDS | matrix.REVOKE_FIELDS,
    matrix_evidence.DELIVERY: matrix_evidence.DELIVERY_FIELDS,
    matrix_evidence.RESPONSE: matrix_evidence.RESPONSE_FIELDS,
    directories.OPERATION: frozenset(('request_version', 'policy_ref', 'previous_ref', 'content')),
    'case.source.publish': frozenset(('request_version','kind','body')),
    'case.plan.proposal.publish': frozenset(('request_version','content')),
    GENERATED_PROPOSAL: frozenset(('request_version', 'content', 'procedure_origin', 'runtime_support')),
    'case.plan.manifest.prepare': frozenset(('request_version','runtime_store','pin')),
    'case.release.reconcile': frozenset(('event_id','runtime_store')),
    'case.review.record': frozenset(('review_id','request_version','policy_ref','purpose','proposal_ref','resolution','requirement_id','outcome','evidence_refs','valid_until')),
    'case.plan.approve-and-release': COMMON | {'release_id','plan_id','proposal_ref','runtime_store','expected_previous_plan'},
    'case.plan.replacement.prepare': COMMON | {'intent_id','release_id','plan_id','proposal_ref','runtime_store','old_release_id','old_plan_id','disposition','old_run_id','old_run_version','carry_forward'},
    'case.plan.replacement.advance': frozenset(('intent_id','intent_version')),
    'case.plan.replacement.reauthorize': COMMON | {'intent_id','intent_version','old_run_version'},
    'case.plan.replacement.abandon': frozenset(('intent_id','intent_version','reason')),
    'case.close': frozenset(('decision_id','request_version','policy_ref','review_refs','resolution','valid_until')),
}
OPERATIONS = frozenset(PAYLOADS)
CARRY_FIELDS = frozenset(('run_id','step_id','attempt_id','fence','output_id','receipt_id','output_name','target_input','expected_output_digest','output_type'))


def invalid():
    raise ServiceError('invalid_command')


def positive(value):
    return type(value) is int and 1 <= value <= MAX_VERSION


def iri(value):
    try:
        return (isinstance(value,str) and 1 <= len(value) <= 4096 and bool(urlsplit(value).scheme)
                and not any(c.isspace() or ord(c)<32 for c in value))
    except ValueError:return False


def ref_shape(value):
    """Shape only. The semantic repository verifies bytes, definitions and targets."""
    import re
    if (not isinstance(value,dict) or set(value)!=REF_FIELDS or value['schema']!='service.object-ref.v1'
            or any(not _uuid(value[k]) for k in ('store_id','dataset_epoch'))
            or any(not iri(value[k]) for k in ('object_id','object_type','schema_id','context_id','profile_id'))
            or any(not positive(value[k]) for k in ('object_revision','canonical_version','byte_length'))
            or value['object_type'] not in {ZN+kind for kind in ('Request','Case','CasePlan','Artifact')}
            or not identifier(value['canonical_id'])
            or any(not isinstance(value[k],str) or re.fullmatch('[a-f0-9]{64}',value[k]) is None
                   for k in ('sha256','schema_sha256','context_sha256','definition_set_digest','profile_sha256'))):
        invalid()
    return value


def refs(value):
    if not isinstance(value,list) or len(value)>16:invalid()
    seen=set()
    for ref in value:
        ref_shape(ref)
        key=(ref['object_id'],ref['object_revision'])
        if key in seen:invalid()
        seen.add(key)


def timestamp(value):
    try:
        result=datetime.fromisoformat(value.replace('Z','+00:00'))
        if result.utcoffset() is None:invalid()
        return result.timestamp()
    except (ValueError,TypeError,AttributeError,OverflowError):invalid()


def text(value,limit):
    return isinstance(value,str) and bool(value.strip()) and len(value)<=limit and '\0' not in value


@dataclass(frozen=True)
class GuardedCommand:
    request_id: str
    operation: str
    resource: Resource
    expected_version: int
    store_json: str
    payload_json: str
    wire_schema='service.command.v2'

    @property
    def expected_store(self):return json.loads(self.store_json)
    @property
    def payload(self):return json.loads(self.payload_json)
    def as_dict(self):
        return {'schema':self.wire_schema,'request_id':self.request_id,'operation':self.operation,
                'expected_store':self.expected_store,'resource':self.resource.as_dict(),
                'expected_version':self.expected_version,'payload':self.payload}
    @property
    def digest(self):
        return hashlib.sha256((self.wire_schema+'\0'+canonical(self.as_dict())).encode()).hexdigest()

    @classmethod
    def parse(cls,raw):
        value=load_json(raw)
        if (set(value)!=BASE_FIELDS or value['schema']!=cls.wire_schema or not identifier(value['request_id'])
                or not isinstance(value['operation'],str) or value['operation'] not in OPERATIONS
                or not positive(value['expected_version'])):invalid()
        store,resource,p=value['expected_store'],value['resource'],value['payload']
        if (not isinstance(store,dict) or set(store)!={'store_id','dataset_epoch'} or any(not _uuid(store[k]) for k in store)
                or not isinstance(resource,dict) or set(resource)!={'kind','id'} or resource['kind']!='Case' or not identifier(resource['id'])
                or not isinstance(p,dict)
                or value['operation'] != matrix.OPERATION and set(p)!=PAYLOADS[value['operation']]):invalid()
        json_value(p)
        for key in ('decision_id','release_id','plan_id','intent_id','old_release_id','old_plan_id','review_id','requirement_id','event_id'):
            if key in p and not identifier(p[key]):invalid()
        for key in ('request_version','intent_version'):
            if key in p and not positive(p[key]):invalid()
        if 'runtime_store' in p:
            target=p['runtime_store']
            if not isinstance(target,dict) or set(target)!={'store_id','dataset_epoch','activation_id'} or any(not _uuid(target[k]) for k in target):invalid()
        if 'policy_ref' in p:ref_shape(p['policy_ref'])
        if 'proposal_ref' in p and p['proposal_ref'] is not None:ref_shape(p['proposal_ref'])
        for key in ('review_refs','evidence_refs'):
            if key in p:refs(p[key])
        if 'reason' in p and not text(p['reason'],4096):invalid()
        if 'valid_until' in p:timestamp(p['valid_until'])
        if value['operation'] == matrix.OPERATION:
            matrix.validate_payload(p)
        elif value['operation'] in (matrix_evidence.DELIVERY, matrix_evidence.RESPONSE):
            matrix_evidence.validate_payload(value['operation'], p)
        elif value['operation'] == directories.OPERATION:
            if not isinstance(p['content'], dict) or not identifier(p['content'].get('directory_id')):invalid()
            if p['previous_ref'] is not None:ref_shape(p['previous_ref'])
        elif value['operation']=='case.source.publish':
            if p['kind'] not in ('original','sop','knowledge-base'):invalid()
        elif value['operation']=='case.execution-map.publish':
            from .execution_maps import validate_content
            try:validate_content(p['content'])
            except ValueError:invalid()
        elif value['operation'] in ('case.plan.proposal.publish', GENERATED_PROPOSAL):
            if not isinstance(p['content'],dict):invalid()
            if value['operation'] == GENERATED_PROPOSAL:
                validate_origin(p['procedure_origin'])
                validate_runtime_support(p['runtime_support'])
        elif value['operation']=='case.plan.manifest.prepare':
            from .runtime_port import pin
            pin(p['pin'])
        elif value['operation']=='case.plan.approve-and-release':
            if p['proposal_ref'] is None or p['expected_previous_plan'] is not None:invalid()
        elif value['operation']=='case.plan.replacement.prepare':
            if p['proposal_ref'] is None or p['disposition'] not in ('after_terminal','cancel_then_replace','retire_unadmitted'):invalid()
            if p['disposition']=='retire_unadmitted':
                if p['old_run_id'] is not None or p['old_run_version'] is not None:invalid()
            elif not runtime_id(p['old_run_id']) or not positive(p['old_run_version']):invalid()
            selections=p['carry_forward']
            if not isinstance(selections,list) or len(selections)>128:invalid()
            targets=set()
            for item in selections:
                import re
                if (not isinstance(item,dict) or set(item)!=CARRY_FIELDS or not positive(item['fence'])
                        or any(not runtime_id(item[k]) for k in CARRY_FIELDS-{'fence','expected_output_digest','output_type'})
                        or not isinstance(item['expected_output_digest'],str) or re.fullmatch('[a-f0-9]{64}',item['expected_output_digest']) is None
                        or item['target_input'] in targets or item['run_id']!=p['old_run_id']):invalid()
                try:validate_type(item['output_type'])
                except ServiceError:invalid()
                targets.add(item['target_input'])
            if p['disposition']=='retire_unadmitted' and selections:invalid()
        elif value['operation']=='case.plan.replacement.reauthorize':
            if p['old_run_version'] is not None and not positive(p['old_run_version']):invalid()
        elif value['operation']=='case.review.record':
            if p['purpose'] not in ('plan','closure') or p['outcome'] not in ('accepted','rejected'):invalid()
            if p['purpose']=='plan':
                if p['proposal_ref'] is None or p['resolution'] is not None:invalid()
            elif p['proposal_ref'] is not None or not text(p['resolution'],8192):invalid()
        elif value['operation']=='case.close':
            if not text(p['resolution'],8192):invalid()
        return cls(value['request_id'],value['operation'],Resource(**resource),value['expected_version'],canonical(store),canonical(p))


def parse_command(value):
    """Decode exact retained v1 or v2 bytes without changing either digest."""
    raw=canonical(value).encode() if isinstance(value,dict) else value
    data=load_json(raw)
    if data.get('schema')=='service.command.v2':return GuardedCommand.parse(raw)
    from .contracts import Command
    return Command.parse(raw)
