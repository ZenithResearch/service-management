"""Explicit retained association; mechanical observations never accept a review."""
from .semantic_profile import ZN,HANDLING_SCHEMA,SOURCE_SCHEMA,bounded_copy,fail,digest
from .contracts import canonical
from .execution_map_profile import MAP_SCHEMA,ExecutionMapProfile


def projected_graph(compiled):
    return {'schema':'runtime.execution-graph.v1','nodes':[{'step_id':s['step_id'],'depends_on':s['depends_on']} for s in sorted(compiled['steps'],key=lambda s:s['step_id'])],
            'roots':compiled['roots'],'topological_order':compiled['topological_order']}


def validate_map(repo,c,value,*,case_id=None):
    repo.profile.validate(value,MAP_SCHEMA)
    plan=repo.read_ref(c,value['plan_ref'],expected_type=ZN+'CasePlan')
    case=repo.read_ref(c,value['case_ref'],expected_type=ZN+'Case')
    proposal=repo.read_ref(c,value['content_ref'],expected_type=ZN+'Artifact')
    content=plan['record']['content']['value']
    if (case_id is not None and case['binding']['canonical_id']!=case_id or plan['case']!=case['id']
        or content['case_ref']!=value['case_ref'] or proposal['recordSchema']!=HANDLING_SCHEMA or proposal['record']!=content
        or value['content_ref']['object_id'] not in plan['sourceEvidence']):fail('invalid_execution_map')
    decision=repo.read_ref(c,plan['binding']['validation_context']['decision_ref'],expected_type=ZN+'Artifact')
    if decision['record']['proposal_ref']!=value['content_ref']:fail('invalid_execution_map')
    runtime=content['runtime']
    if runtime is None or value['runtime_store']!=runtime['runtime_store'] or value['pin']!=runtime['pin'] or value['manifest_ref']!=runtime['manifest_ref'] or value['source_refs']!=content['source_refs']:fail('invalid_execution_map')
    manifest=repo.read_ref(c,value['manifest_ref'],expected_type=ZN+'Artifact')
    native=manifest['record']['body']
    if manifest['recordSchema']!=SOURCE_SCHEMA or manifest['record']['kind']!='manifest' or native['runtime_store']!=value['runtime_store'] or native['pin']!=value['pin'] or digest(canonical(native['compiled']).encode())!=value['pin']['compilation_hash']:fail('invalid_execution_map')
    graph_artifact=repo.read_ref(c,value['runtime_graph_ref'],expected_type=ZN+'Artifact')
    body=graph_artifact['record']['body']
    if graph_artifact['recordSchema']!=SOURCE_SCHEMA or graph_artifact['record']['kind']!='manifest' or graph_artifact['record']['source_refs']!=[value['manifest_ref']] or body.get('schema')!='service.runtime-graph-observation.v1':fail('invalid_execution_map')
    observation=body['observation']
    from .execution_map_dependency import require_execution_map_sdk
    owner=require_execution_map_sdk()
    try:
        owner.validate_owner_wire(observation,'query_result')
        owner.validate_observation(observation,{'operation':'version.graph','payload':{'pin':value['pin']}})
    except Exception:fail('invalid_execution_map')
    if observation['operation']!='version.graph' or any(observation['data']['store'][k]!=value['runtime_store'][k] for k in ('store_id','dataset_epoch')) or observation['data']['graph']!=projected_graph(native['compiled']) or observation['data']['source_revision']!=native['source_revision']:fail('invalid_execution_map')
    graph=content['handling_graph']
    if graph is None:fail('invalid_execution_map')
    node_ids={n['id'] for n in graph['nodes']};step_ids={s['step_id'] for s in native['compiled']['steps']};seen=set()
    for mapping in value['nodes']:
        if mapping['node_id'] not in node_ids or mapping['node_id'] in seen or not set(mapping['step_ids'])<=step_ids:fail('invalid_execution_map')
        seen.add(mapping['node_id'])
    return sorted(node_ids-seen)


def validate_content(value):
    schema=bounded_copy(ExecutionMapProfile().schemas[MAP_SCHEMA]);schema['properties'].pop('runtime_graph_ref');schema['required'].remove('runtime_graph_ref')
    from jsonschema import Draft202012Validator
    profile=ExecutionMapProfile()
    try:Draft202012Validator(schema,registry=profile.registry).validate(value)
    except Exception:fail('invalid_execution_map')
    return bounded_copy(value)


def install_map_schema(c):
    """Explicit semantic-setup hook only; normal reads/publication never create schema."""
    if not c.in_transaction:fail('semantic_transaction_required')
    c.execute('CREATE TABLE IF NOT EXISTS owner_execution_map_collections(case_id TEXT NOT NULL REFERENCES cases(id),plan_id TEXT NOT NULL REFERENCES case_plan_revisions(id),plan_ref_json TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(case_id,plan_id))')
    c.execute('CREATE TABLE IF NOT EXISTS owner_execution_maps(case_id TEXT NOT NULL,plan_id TEXT NOT NULL,map_id TEXT NOT NULL,ordinal INTEGER NOT NULL CHECK(ordinal>0),ref_json TEXT NOT NULL,PRIMARY KEY(case_id,plan_id,map_id),UNIQUE(case_id,plan_id,ordinal),FOREIGN KEY(case_id,plan_id) REFERENCES owner_execution_map_collections(case_id,plan_id))')
    for op in ('UPDATE','DELETE'):c.execute('CREATE TRIGGER IF NOT EXISTS execution_map_immutable_'+op.lower()+' BEFORE '+op+" ON owner_execution_maps BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
    c.execute("CREATE TRIGGER IF NOT EXISTS execution_collection_identity BEFORE UPDATE ON owner_execution_map_collections WHEN NEW.case_id!=OLD.case_id OR NEW.plan_id!=OLD.plan_id OR NEW.plan_ref_json!=OLD.plan_ref_json OR NEW.revision!=OLD.revision+1 BEGIN SELECT RAISE(ABORT,'immutable_record'); END")
    c.execute("CREATE TRIGGER IF NOT EXISTS execution_collection_no_delete BEFORE DELETE ON owner_execution_map_collections BEGIN SELECT RAISE(ABORT,'immutable_record'); END")


def register_map(c,case_id,value,reference):
    from .errors import ServiceError
    import sqlite3
    if c.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='owner_execution_maps'").fetchone() is None:raise ServiceError('unsupported_capability')
    plan_id=value['plan_ref']['canonical_id'];encoded=canonical(value['plan_ref'])
    c.execute('INSERT OR IGNORE INTO owner_execution_map_collections VALUES(?,?,?,0)',(case_id,plan_id,encoded))
    row=c.execute('SELECT plan_ref_json,revision FROM owner_execution_map_collections WHERE case_id=? AND plan_id=?',(case_id,plan_id)).fetchone()
    if row[0]!=encoded:fail('invalid_execution_map')
    try:c.execute('INSERT INTO owner_execution_maps VALUES(?,?,?,?,?)',(case_id,plan_id,value['map_id'],row[1]+1,canonical(reference)))
    except sqlite3.IntegrityError:raise ServiceError('idempotency_conflict') from None
    c.execute('UPDATE owner_execution_map_collections SET revision=revision+1 WHERE case_id=? AND plan_id=?',(case_id,plan_id))


def list_maps(repo,c,query,metadata,now,verified,key):
    import base64,hashlib,hmac,json,math
    from .errors import ServiceError
    if c.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='owner_execution_maps'").fetchone() is None:raise ServiceError('unsupported_capability')
    p=query.payload;case_id=query.resource.id;plan=p['plan_ref'];scope=verified.scope
    document=repo.read_ref(c,plan,expected_type=ZN+'CasePlan')
    case=repo.read_ref(c,document['record']['content']['value']['case_ref'],expected_type=ZN+'Case')
    if case['binding']['canonical_id']!=case_id:raise ServiceError('not_found')
    pair={k:getattr(metadata,k) for k in ('store_id','dataset_epoch')}
    binding={**pair,'case_id':case_id,'plan_ref':plan,'subject':verified.call.subject,'authority_epoch':scope.authority_epoch,'namespace_ids':sorted(scope.namespace_ids),'store_wide':scope.store_wide,'operations':sorted(scope.operations),'limit':p['limit'],'order':'ordinal_asc'}
    row=c.execute('SELECT plan_ref_json,revision FROM owner_execution_map_collections WHERE case_id=? AND plan_id=?',(case_id,plan['canonical_id'])).fetchone()
    if row and row[0]!=canonical(plan):raise ServiceError('not_found')
    revision=hmac.new(key,canonical([binding,0 if row is None else row[1]]).encode(),hashlib.sha256).hexdigest();last=0
    if p['cursor'] is not None:
        try:
            a,b=p['cursor'].split('.');raw=base64.urlsafe_b64decode(a+'='*(-len(a)%4))
            if not hmac.compare_digest(hmac.new(key,raw,hashlib.sha256).hexdigest(),b):raise ValueError()
            value=json.loads(raw)
            if set(value)!={'binding','revision','last','expires'} or value['binding']!=binding or type(value['expires']) not in (int,float) or not math.isfinite(value['expires']) or value['expires']<=now or type(value['last']) is not int or value['last']<0:raise ValueError()
            if value['revision']!=revision:raise ServiceError('cursor_stale')
            last=value['last']
        except ServiceError:raise
        except (ValueError,TypeError,KeyError):raise ServiceError('invalid_cursor') from None
    rows=c.execute('SELECT ordinal,ref_json,map_id FROM owner_execution_maps WHERE case_id=? AND plan_id=? AND ordinal>? ORDER BY ordinal LIMIT ?',(case_id,plan['canonical_id'],last,p['limit']+1)).fetchall()
    refs=[]
    for ordinal,raw,map_id in rows[:p['limit']]:
        reference=json.loads(raw);doc=repo.read_ref(c,reference,expected_type=ZN+'Artifact')
        if doc['recordSchema']!=MAP_SCHEMA or doc['record']['plan_ref']!=plan or reference['canonical_id']!=map_id:fail('semantic_projection_mismatch')
        refs.append(reference)
    cursor=None
    if len(rows)>p['limit']:
        raw=canonical({'binding':binding,'revision':revision,'last':rows[p['limit']-1][0],'expires':now+900}).encode()
        cursor=base64.urlsafe_b64encode(raw).decode().rstrip('=')+'.'+hmac.new(key,raw,hashlib.sha256).hexdigest()
    return {'case_id':case_id,'owner_observation':{k:getattr(metadata,k) for k in ('store_id','dataset_epoch','activation_id')},'plan_ref':plan,'map_refs':refs,'next_cursor':cursor,'visibility_revision':revision,'coverage':'case_plan','complete':cursor is None}
