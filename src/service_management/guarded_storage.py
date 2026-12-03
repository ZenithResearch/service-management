"""Receiver-owned policy lanes and durable release/continuation records.

All functions operate inside the caller's Service transaction. None commits,
opens another database, grants native authority, or performs a provider effect.
"""
import hashlib
import json
import uuid
from .contracts import canonical, identifier
from .errors import ServiceError
from .store_identity import _uuid

GUARDED_SCHEMA_VERSION = 5
TERMINAL_INTENTS = frozenset(('released','expired','invalidated','needs_disposition'))


def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

def exists(c,name):return c.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",(name,)).fetchone() is not None


def install(c):
    if exists(c,'owner_case_lanes'):return
    statements=[
        "CREATE TABLE owner_guarded_config(singleton INTEGER PRIMARY KEY CHECK(singleton=1),new_case_lane TEXT NOT NULL CHECK(new_case_lane IN ('legacy_v1','guarded_v2')),policy_ref_json TEXT NOT NULL,activation_id TEXT NOT NULL)",
        "CREATE TABLE owner_case_lanes(case_id TEXT PRIMARY KEY REFERENCES cases(id),lane TEXT NOT NULL CHECK(lane IN ('legacy_v1','guarded_v2')),policy_ref_json TEXT NOT NULL,activation_id TEXT NOT NULL)",
        "CREATE TABLE owner_policy_activations(id TEXT PRIMARY KEY,body TEXT NOT NULL,body_hash TEXT NOT NULL)",
        "CREATE TABLE owner_case_evidence(case_id TEXT NOT NULL REFERENCES cases(id),object_id TEXT NOT NULL,object_revision INTEGER NOT NULL,PRIMARY KEY(case_id,object_id,object_revision))",
        "CREATE TABLE owner_case_artifacts(object_id TEXT NOT NULL,object_revision INTEGER NOT NULL,case_id TEXT NOT NULL REFERENCES cases(id),PRIMARY KEY(object_id,object_revision))",
        "CREATE TABLE owner_guarded_decisions(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),body TEXT NOT NULL,body_hash TEXT NOT NULL)",
        "CREATE TABLE owner_guarded_releases(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),ordinal INTEGER NOT NULL CHECK(ordinal>0),plan_id TEXT NOT NULL,event_id TEXT NOT NULL UNIQUE,body TEXT NOT NULL,body_hash TEXT NOT NULL,UNIQUE(case_id,ordinal))",
        "CREATE TABLE owner_initial_release(case_id TEXT PRIMARY KEY REFERENCES cases(id),release_id TEXT NOT NULL UNIQUE REFERENCES owner_guarded_releases(id))",
        "CREATE TABLE owner_replacement_intents(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),state TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),body TEXT NOT NULL,body_hash TEXT NOT NULL)",
        "CREATE UNIQUE INDEX owner_live_replacement ON owner_replacement_intents(case_id) WHERE state NOT IN ('released','expired','invalidated','needs_disposition')",
        "CREATE TABLE owner_grandfathered_outbox(event_id TEXT PRIMARY KEY,command_digest TEXT NOT NULL,activation_id TEXT NOT NULL)",
        "CREATE TABLE owner_retired_handoffs(event_id TEXT PRIMARY KEY,body TEXT NOT NULL,body_hash TEXT NOT NULL)",
        "CREATE TRIGGER owner_lane_no_downgrade BEFORE UPDATE ON owner_case_lanes WHEN OLD.lane='guarded_v2' AND NEW.lane!='guarded_v2' BEGIN SELECT RAISE(ABORT,'policy_downgrade'); END",
        "CREATE TRIGGER owner_config_no_downgrade BEFORE UPDATE ON owner_guarded_config WHEN OLD.new_case_lane='guarded_v2' AND NEW.new_case_lane!='guarded_v2' BEGIN SELECT RAISE(ABORT,'policy_downgrade'); END",
        "CREATE TRIGGER owner_config_no_delete BEFORE DELETE ON owner_guarded_config BEGIN SELECT RAISE(ABORT,'immutable_record'); END",
        "CREATE TRIGGER owner_lane_no_delete BEFORE DELETE ON owner_case_lanes BEGIN SELECT RAISE(ABORT,'immutable_record'); END",
    ]
    for table in ('owner_policy_activations','owner_case_evidence','owner_case_artifacts','owner_guarded_decisions','owner_guarded_releases','owner_initial_release','owner_grandfathered_outbox','owner_retired_handoffs','command_results'):
        for operation in ('UPDATE','DELETE'):
            statements.append(f"CREATE TRIGGER owner_immutable_{table}_{operation.lower()} BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
    for statement in statements:c.execute(statement)


def lane(c,case_id):
    if not exists(c,'owner_case_lanes'):return 'legacy_v1'
    row=c.execute('SELECT lane FROM owner_case_lanes WHERE case_id=?',(case_id,)).fetchone()
    return row[0] if row else 'legacy_v1'


def assign_new_case(c,case_id):
    if exists(c,'owner_guarded_config'):
        row=c.execute('SELECT new_case_lane,policy_ref_json,activation_id FROM owner_guarded_config WHERE singleton=1').fetchone()
        if row:
            admitted=read_record(c,'owner_policy_activations',row[2])
            if admitted is None or admitted['new_case_lane']!=row[0] or canonical(admitted['policy_ref'])!=row[1]:raise ServiceError('storage_unavailable')
        c.execute('INSERT INTO owner_case_lanes SELECT ?,new_case_lane,policy_ref_json,activation_id FROM owner_guarded_config WHERE singleton=1',(case_id,))


def require_legacy(c,case_id,operation):
    if operation in {'case.plan','case.plan.approve','case.plan.revise','case.close'} and lane(c,case_id)=='guarded_v2':
        raise ServiceError('guarded_policy_required')


def policy_ref(c,case_id):
    if lane(c,case_id)!='guarded_v2':raise ServiceError('guarded_policy_required')
    row=c.execute('SELECT policy_ref_json,activation_id FROM owner_case_lanes WHERE case_id=?',(case_id,)).fetchone()
    try:
        value=json.loads(row[0]);admitted=read_record(c,'owner_policy_activations',row[1])
        if admitted is None or admitted['policy_ref']!=value or (admitted['new_case_lane']!='guarded_v2' and not any(r['case_id']==case_id for r in admitted['cases'])):raise ServiceError('storage_unavailable')
        return value
    except (ValueError,TypeError,IndexError):raise ServiceError('storage_unavailable') from None



def deployment_policy_ref(c):
    if not exists(c,'owner_guarded_config'):raise ServiceError('guarded_policy_required')
    row=c.execute('SELECT policy_ref_json,activation_id FROM owner_guarded_config WHERE singleton=1').fetchone()
    if row is None:raise ServiceError('guarded_policy_required')
    try:
        value=json.loads(row[0]);admitted=read_record(c,'owner_policy_activations',row[1])
        if admitted is None or admitted['policy_ref']!=value:raise ValueError()
        return value
    except (ValueError,TypeError):raise ServiceError('storage_unavailable') from None


def promotable(c,case_id):
    # Frozen legacy envelopes have no receiving dataset condition. Do not
    # convert an unresolved target into a guarded permission or strand the Case.
    for event_id,raw in c.execute('SELECT event_id,data_json FROM service_outbox WHERE case_id=?',(case_id,)):
        row=json.loads(raw)
        if row['command'].get('schema')=='owner.runtime-command.v1':continue
        if row['command'].get('schema')!='runtime.command.v1':raise ServiceError('storage_unavailable')
        known=c.execute('SELECT id FROM owner_guarded_releases WHERE event_id=? AND case_id=?',(event_id,case_id)).fetchone() if exists(c,'owner_guarded_releases') else None
        if known is None or row['state']!='started' or not row.get('run_id'):raise ServiceError('legacy_release_unreconciled')
        record=read_record(c,'owner_guarded_releases',known[0])
        if record['handoff_command_digest']!=digest(row['command']) or record.get('run_id')!=row['run_id']:raise ServiceError('storage_unavailable')

def read_record(c,table,id):
    if table not in ('owner_guarded_decisions','owner_guarded_releases','owner_replacement_intents','owner_policy_activations'):raise ValueError('unsupported owner record')
    row=c.execute(f'SELECT body,body_hash FROM {table} WHERE id=?',(id,)).fetchone()
    if row is None:return None
    try:
        value=json.loads(row[0])
        if not isinstance(value,dict) or digest(value)!=row[1]:raise ValueError()
        fields={'owner_guarded_decisions':'decision_id','owner_guarded_releases':'release_id','owner_replacement_intents':'intent_id','owner_policy_activations':'activation_id'}
        if value.get(fields[table])!=id:raise ValueError()
        if table=='owner_guarded_releases':
            indexed=c.execute('SELECT case_id,ordinal,plan_id,event_id FROM owner_guarded_releases WHERE id=?',(id,)).fetchone()
            if indexed!=tuple(value[k] for k in ('case_id','ordinal','plan_id','event_id')):raise ValueError()
        elif table=='owner_replacement_intents':
            indexed=c.execute('SELECT case_id,state,version FROM owner_replacement_intents WHERE id=?',(id,)).fetchone()
            if indexed!=tuple(value[k] for k in ('case_id','state','version')):raise ValueError()
        elif table=='owner_guarded_decisions':
            indexed=c.execute('SELECT case_id FROM owner_guarded_decisions WHERE id=?',(id,)).fetchone()
            if indexed!=(value['case_id'],):raise ValueError()
        return value
    except (ValueError,TypeError,KeyError):raise ServiceError('storage_unavailable') from None


def decision(c,value):
    c.execute('INSERT INTO owner_guarded_decisions VALUES(?,?,?,?)',(value['decision_id'],value['case_id'],canonical(value),digest(value)))


def release(c,value,*,initial):
    c.execute('INSERT INTO owner_guarded_releases VALUES(?,?,?,?,?,?,?)',(value['release_id'],value['case_id'],value['ordinal'],value['plan_id'],value['event_id'],canonical(value),digest(value)))
    if initial:c.execute('INSERT INTO owner_initial_release VALUES(?,?)',(value['case_id'],value['release_id']))


def releases(c,case_id):
    if not exists(c,'owner_guarded_releases'):return []
    return [read_record(c,'owner_guarded_releases',row[0]) for row in c.execute('SELECT id FROM owner_guarded_releases WHERE case_id=? ORDER BY ordinal',(case_id,))]


def no_initial_history(c,case):
    # Clearing a selected pointer cannot erase a durable approval/delivery slot.
    if (case.current_plan_revision_id is not None
            or c.execute('SELECT 1 FROM case_plan_revisions WHERE case_id=? LIMIT 1',(case.id,)).fetchone()
            or c.execute('SELECT 1 FROM service_outbox WHERE case_id=? LIMIT 1',(case.id,)).fetchone()
            or c.execute('SELECT 1 FROM owner_guarded_releases WHERE case_id=? LIMIT 1',(case.id,)).fetchone()
            or c.execute('SELECT 1 FROM owner_initial_release WHERE case_id=?',(case.id,)).fetchone()):
        raise ServiceError('release_exists')


def intent(c,value,*,expected_version=None):
    if expected_version is None:
        c.execute('INSERT INTO owner_replacement_intents VALUES(?,?,?,?,?,?)',(value['intent_id'],value['case_id'],value['state'],value['version'],canonical(value),digest(value)))
    else:
        if value['version']!=expected_version+1:raise ValueError('intent updates advance exactly once')
        changed=c.execute('UPDATE owner_replacement_intents SET state=?,version=?,body=?,body_hash=? WHERE id=? AND version=?',(value['state'],value['version'],canonical(value),digest(value),value['intent_id'],expected_version)).rowcount
        if changed!=1:raise ServiceError('version_conflict')


def retired(c,event_id):
    if not exists(c,'owner_retired_handoffs'):return None
    row=c.execute('SELECT body,body_hash FROM owner_retired_handoffs WHERE event_id=?',(event_id,)).fetchone()
    if row is None:return None
    try:
        value=json.loads(row[0])
        if type(value) is not dict or digest(value)!=row[1] or value['result']['event_id']!=event_id or value['result']['disposition']!='retired':raise ValueError()
        return value
    except (ValueError,TypeError,KeyError):raise ServiceError('storage_unavailable') from None


def retain_retirement(c,event_id,receipt):
    prior=retired(c,event_id)
    if prior is not None:
        if prior.get('result')!=receipt.get('result'):raise ServiceError('idempotency_conflict')
        return
    c.execute('INSERT INTO owner_retired_handoffs VALUES(?,?,?)',(event_id,canonical(receipt),digest(receipt)))


def allow_delivery(c,row):
    if retired(c,row['event_id']) is not None:raise ServiceError('handoff_retired')
    if lane(c,row['case_id'])!='guarded_v2':return
    command_hash=digest(row['command'])
    prior=c.execute('SELECT command_digest FROM owner_grandfathered_outbox WHERE event_id=?',(row['event_id'],)).fetchone()
    if prior is not None and prior[0]==command_hash and row['command'].get('schema')!='owner.runtime-command.v1':
        promotable(c,row['case_id'])
        if row['state']=='started':return
        raise ServiceError('legacy_release_unreconciled')
    release_row=c.execute('SELECT id FROM owner_guarded_releases WHERE event_id=? AND case_id=? AND plan_id=?',(row['event_id'],row['case_id'],row['revision_id'])).fetchone()
    if release_row:
        approved=read_record(c,'owner_guarded_releases',release_row[0])
        if approved['handoff_command_digest']==command_hash:return
    raise ServiceError('guarded_policy_required')


def checkpoint(c):
    """Only explicit owner activation scans this source, never read/navigation."""
    tables=('service_requests','cases','case_plan_revisions','service_outbox','command_results')
    source={table:[list(row) for row in c.execute('SELECT * FROM '+table+' ORDER BY rowid')] for table in tables}
    if exists(c,'owner_case_lanes'):
        source['owner_case_lanes']=[list(row) for row in c.execute('SELECT * FROM owner_case_lanes ORDER BY case_id')]
        source['owner_guarded_config']=[list(row) for row in c.execute('SELECT * FROM owner_guarded_config')]
    return digest(source)


def _outbox_inventory(c,case_ids):
    if not case_ids:return []
    return [{'event_id':row[0],'command_digest':digest(json.loads(row[1]))} for row in c.execute("SELECT event_id,json_extract(data_json,'$.command') FROM service_outbox WHERE case_id IN ("+','.join('?' for _ in case_ids)+") ORDER BY event_id",tuple(case_ids))]


def _validate_activation(manifest):
    from .guarded_contracts import ref_shape
    import re
    fields={'schema','activation_id','store_id','dataset_epoch','policy_ref','new_case_lane','cases','retained_outboxes','source_checkpoint','audit_high_watermark'}
    if (type(manifest) is not dict or set(manifest)!=fields or manifest['schema']!='service.policy-activation.v1'
            or any(not _uuid(manifest[k]) for k in ('activation_id','store_id','dataset_epoch'))
            or manifest['new_case_lane'] not in ('legacy_v1','guarded_v2') or type(manifest['cases']) is not list
            or type(manifest['retained_outboxes']) is not list or len(manifest['cases'])>10000
            or type(manifest['source_checkpoint']) is not str or re.fullmatch('[a-f0-9]{64}',manifest['source_checkpoint']) is None
            or type(manifest['audit_high_watermark']) is not int or manifest['audit_high_watermark']<0):raise ServiceError('invalid_command')
    ref_shape(manifest['policy_ref'])
    ids=[]
    for row in manifest['cases']:
        if (type(row) is not dict or set(row)!={'case_id','case_version','request_id','request_version','previous_lane'}
                or any(not identifier(row[k]) for k in ('case_id','request_id'))
                or any(type(row[k]) is not int or row[k]<1 for k in ('case_version','request_version'))
                or row['previous_lane'] not in ('legacy_v1','guarded_v2')):raise ServiceError('invalid_command')
        ids.append(row['case_id'])
    if ids!=sorted(set(ids)):raise ServiceError('invalid_command')
    events=[]
    for row in manifest['retained_outboxes']:
        if (type(row) is not dict or set(row)!={'event_id','command_digest'} or not identifier(row['event_id'])
                or type(row['command_digest']) is not str or re.fullmatch('[a-f0-9]{64}',row['command_digest']) is None):raise ServiceError('invalid_command')
        events.append(row['event_id'])
    if events!=sorted(set(events)):raise ServiceError('invalid_command')


def _require_handlers(service):
    # Activation is a deployment boundary. Never enable a policy lane when its
    # complete mutation/closure handlers and semantic validators are absent.
    if service.semantic_repository is None or not callable(getattr(service,'execute_v2',None)):
        raise ServiceError('unsupported_capability')
    from .guarded_service import GuardedService
    if any(not callable(getattr(GuardedService,name,None)) for name in ('_close','_replacement_prepare','_replacement_advance','_replacement_reauthorize','_replacement_abandon')):
        raise ServiceError('unsupported_capability')


def activation_plan(service,policy,case_ids,*,new_case_lane='guarded_v2'):
    """Trusted owner setup. Publication/activation is never a public command."""
    if new_case_lane not in {'legacy_v1','guarded_v2'}:raise ValueError('invalid deployment lane')
    _require_handlers(service)
    if type(case_ids) not in (list,tuple) or len(case_ids)>10000 or any(not identifier(id) for id in case_ids):raise ServiceError('invalid_command')
    def prepare(tx):
        c=tx._connection
        metadata=service.storage.identity.guard(c,required=True)
        service.semantic_repository.read_policy(c,policy)
        rows=[]
        for id in sorted(set(case_ids)):
            case=tx.get_case(id)
            if case is None:raise ServiceError('not_found')
            request=tx.get_request(case.service_request_id)
            promotable(c,case.id)
            service.semantic_repository.validate_projection(c,'Case',case.as_dict())
            service.semantic_repository.validate_projection(c,'Request',request.as_dict())
            rows.append({'case_id':id,'case_version':case.version,'request_id':request.id,'request_version':request.version,'previous_lane':lane(c,id)})
        outboxes=_outbox_inventory(c,[row['case_id'] for row in rows])
        return {'schema':'service.policy-activation.v1','activation_id':str(uuid.uuid4()),'store_id':metadata.store_id,'dataset_epoch':metadata.dataset_epoch,'policy_ref':policy,'new_case_lane':new_case_lane,'cases':rows,'retained_outboxes':outboxes,'source_checkpoint':checkpoint(c),'audit_high_watermark':c.execute('SELECT coalesce(max(sequence),0) FROM audit_events').fetchone()[0]}
    return service.storage.transact(prepare)


def activation_apply(service,manifest):
    _require_handlers(service)
    _validate_activation(manifest)
    def apply(tx):
        c=tx._connection;metadata=service.storage.identity.guard(c,required=True)
        if (set(manifest)!={'schema','activation_id','store_id','dataset_epoch','policy_ref','new_case_lane','cases','retained_outboxes','source_checkpoint','audit_high_watermark'}
                or manifest['schema']!='service.policy-activation.v1'
                or manifest['store_id']!=metadata.store_id or manifest['dataset_epoch']!=metadata.dataset_epoch):raise ServiceError('invalid_command')
        if exists(c,'owner_policy_activations'):
            prior=read_record(c,'owner_policy_activations',manifest['activation_id'])
            if prior is not None:
                if prior!=manifest:raise ServiceError('idempotency_conflict')
                return prior
        if checkpoint(c)!=manifest['source_checkpoint']:raise ServiceError('version_conflict')
        if _outbox_inventory(c,[row['case_id'] for row in manifest['cases']])!=manifest['retained_outboxes']:raise ServiceError('invalid_command')
        service.semantic_repository.read_policy(c,manifest['policy_ref'])
        install(c)
        current=c.execute('SELECT new_case_lane FROM owner_guarded_config WHERE singleton=1').fetchone()
        if current and current[0]=='guarded_v2' and manifest['new_case_lane']!='guarded_v2':raise ServiceError('policy_downgrade')
        for row in manifest['cases']:
            case=tx.get_case(row['case_id']);request=tx.get_request(row['request_id'])
            if case is None or request is None or case.service_request_id!=request.id or case.version!=row['case_version'] or request.version!=row['request_version'] or lane(c,case.id)!=row['previous_lane']:raise ServiceError('version_conflict')
            promotable(c,case.id)
            service.semantic_repository.validate_projection(c,'Case',case.as_dict())
            service.semantic_repository.validate_projection(c,'Request',request.as_dict())
            c.execute('INSERT INTO owner_case_lanes VALUES(?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET lane=excluded.lane,policy_ref_json=excluded.policy_ref_json,activation_id=excluded.activation_id',(case.id,'guarded_v2',canonical(manifest['policy_ref']),manifest['activation_id']))
        for row in manifest['retained_outboxes']:
            c.execute('INSERT OR IGNORE INTO owner_grandfathered_outbox VALUES(?,?,?)',(row['event_id'],row['command_digest'],manifest['activation_id']))
        c.execute('INSERT INTO owner_guarded_config VALUES(1,?,?,?) ON CONFLICT(singleton) DO UPDATE SET new_case_lane=excluded.new_case_lane,policy_ref_json=excluded.policy_ref_json,activation_id=excluded.activation_id',(manifest['new_case_lane'],canonical(manifest['policy_ref']),manifest['activation_id']))
        c.execute('INSERT INTO owner_policy_activations VALUES(?,?,?)',(manifest['activation_id'],canonical(manifest),digest(manifest)))
        c.execute('PRAGMA user_version=5')
        for row in manifest['cases']:
            # Audit changes bump the registered namespace visibility counters.
            # No aggregate version or original command/result bytes are changed.
            case=tx.get_case(row['case_id'])
            tx.append_event({'schema':'service.policy-audit.v1','event_id':str(uuid.uuid4()),'request_id':manifest['activation_id'],'actor':'owner-policy-activation','authority_mode':'owner-offline','operation':'case.policy.activate','resource':{'kind':'Case','id':case.id},'occurred_at':__import__('datetime').datetime.fromtimestamp(service.clock(),__import__('datetime').UTC).isoformat(),'previous_version':case.version,'version':case.version,'before':case.as_dict(),'after':case.as_dict(),'activation_id':manifest['activation_id']})
        return manifest
    return service.storage.transact(apply)


def artifact_scope(c,value,case_id):
    prior=c.execute('SELECT case_id FROM owner_case_artifacts WHERE object_id=? AND object_revision=?',(value['object_id'],value['object_revision'])).fetchone()
    if prior is not None:
        if prior[0]!=case_id:raise ServiceError('forbidden')
        return
    c.execute('INSERT INTO owner_case_artifacts VALUES(?,?,?)',(value['object_id'],value['object_revision'],case_id))
