"""Explicit owner semantic setup; never called by GET or public command ingress.

A reviewed private plan binds source bytes, logical identity, profile, target
object directory and a durable SQLite backup. Immutable files are published
before transactional references. Failed attempts may leave unreachable CAS
files, but never committed references to missing content. Exact same-plan retry
recovers the recorded result without rewriting semantic identity or old results.
"""
from dataclasses import asdict
from datetime import UTC,datetime
import json
import os
from pathlib import Path
import sqlite3
import uuid
from .contracts import canonical,identifier
from .errors import ServiceError
from .store_identity import _private_read,_atomic,_sha,_snapshot,_uuid,StoreMetadata,metadata_from

MAX_PLAN=4*1024*1024


def _plan(path):
    from .semantic_profile import decode_document
    v=decode_document(_private_read(path,limit=MAX_PLAN))
    fields={'schema','plan_id','database','metadata','source_sha256','source_schema','backup','backup_sha256','semantic_root','profile_sha256','policy_content','prepared_at'}
    if v.get('schema')=='service.semantic-setup-plan.v2':fields.add('execution_profile_sha256')
    if (set(v)!=fields or v['schema'] not in ('service.semantic-setup-plan.v1','service.semantic-setup-plan.v2') or not _uuid(v['plan_id'])
            or v['source_schema'] not in (4,5) or type(v['semantic_root']) is not str):raise ServiceError('invalid_identity_plan')
    StoreMetadata.parse(v['metadata'])
    return v


def setup_plan(storage,semantic_root,plan_file,policy_content,*,clock,execution_maps=False):
    if type(execution_maps) is not bool:raise ServiceError('invalid_identity_plan')
    if execution_maps:
        from .execution_map_dependency import require_execution_map_sdk
        require_execution_map_sdk()
    from .semantic_profile import SemanticProfile,POLICY_SCHEMA,bounded_copy
    profile=SemanticProfile();policy_content=bounded_copy(policy_content);profile.validate(policy_content,POLICY_SCHEMA)
    root=Path(semantic_root);path=Path(plan_file)
    if not root.is_absolute() or root.resolve()!=root or not path.is_absolute() or path.parent.resolve()!=path.parent or path.exists():raise ServiceError('invalid_identity_plan')
    def prepare(tx):
        c=tx._connection;metadata=storage.identity.guard(c,required=True)
        version=c.execute('PRAGMA user_version').fetchone()[0]
        if version not in (4,5):raise ServiceError('unsupported_store_schema')
        return metadata,version,_snapshot(c)
    metadata,version,fingerprint=storage.transact(prepare)
    backup=path.with_name(path.name+'.backup.sqlite')
    fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    # Backup is read-only wrt canonical business data, then recheck that its
    # snapshot is exactly the one reviewed. A concurrent writer invalidates it.
    source=storage._connect();target=sqlite3.connect(backup)
    try:source.backup(target)
    finally:source.close();target.close()
    probe=sqlite3.connect(backup)
    try:
        if metadata_from(probe)!=metadata or probe.execute('PRAGMA user_version').fetchone()[0]!=version or _snapshot(probe)!=fingerprint:raise ServiceError('identity_source_changed')
    finally:probe.close()
    v={'schema':'service.semantic-setup-plan.v1','plan_id':str(uuid.uuid4()),'database':str(storage.database),
       'metadata':asdict(metadata),'source_sha256':fingerprint,'source_schema':version,'backup':str(backup),'backup_sha256':_sha(_private_read(backup)),
       'semantic_root':str(root),'profile_sha256':profile.profile_hash,'policy_content':policy_content,
       'prepared_at':datetime.fromtimestamp(clock(),UTC).isoformat()}
    if execution_maps:
        from .execution_map_profile import ExecutionMapProfile
        v.update(schema='service.semantic-setup-plan.v2',execution_profile_sha256=ExecutionMapProfile().profile_hash)
    _atomic(path,v);return v


def setup_apply(storage,plan_file,*,clock):
    from .semantic_profile import SemanticProfile,POLICY_SCHEMA
    from .semantic_repository import SemanticRepository,install_semantic_schema
    from .guarded_storage import exists,digest
    path=Path(plan_file);v=_plan(path)
    profile=SemanticProfile()
    profile.validate(v['policy_content'],POLICY_SCHEMA)
    if v['schema']=='service.semantic-setup-plan.v2':
        from .execution_map_dependency import require_execution_map_sdk
        require_execution_map_sdk()
        from .execution_map_profile import ExecutionMapProfile
        if v['execution_profile_sha256']!=ExecutionMapProfile().profile_hash:raise ServiceError('invalid_identity_plan')
    if v['profile_sha256']!=profile.profile_hash or v['database']!=str(storage.database):raise ServiceError('invalid_identity_plan')
    backup=path.with_name(path.name+'.backup.sqlite')
    if str(backup)!=v['backup'] or _sha(_private_read(backup))!=v['backup_sha256']:raise ServiceError('identity_backup_changed')
    repository=SemanticRepository(v['semantic_root'],StoreMetadata.parse(v['metadata']))
    def apply(tx):
        c=tx._connection;metadata=storage.identity.guard(c,required=True)
        if asdict(metadata)!=v['metadata']:raise ServiceError('store_identity_mismatch')
        if exists(c,'owner_semantic_setup_results'):
            prior=c.execute('SELECT plan_digest,result_json FROM owner_semantic_setup_results WHERE plan_id=?',(v['plan_id'],)).fetchone()
            if prior:
                if prior[0]!=digest(v):raise ServiceError('idempotency_conflict')
                return json.loads(prior[1])
        if c.execute('PRAGMA user_version').fetchone()[0]!=v['source_schema'] or _snapshot(c)!=v['source_sha256']:raise ServiceError('identity_source_changed')
        from .queries_v2 import install_directory
        install_directory(c)
        repository.initialize_root();install_semantic_schema(c)
        if v['schema']=='service.semantic-setup-plan.v2':
            from .execution_maps import install_map_schema
            install_map_schema(c)
        now=datetime.fromtimestamp(clock(),UTC).isoformat()
        # Existing identifiers, versions, times, IRIs and native bytes are
        # adopted explicitly, never renumbered or replaced with migration time.
        for (raw,) in c.execute('SELECT data_json FROM service_requests ORDER BY id').fetchall():
            repository.publish_record(c,'Request',json.loads(raw),observed_at=now,basis='legacy-adoption')
        for (raw,) in c.execute('SELECT data_json FROM cases ORDER BY id').fetchall():
            repository.publish_record(c,'Case',json.loads(raw),observed_at=now,basis='legacy-adoption')
        policy=repository.publish_artifact(c,v['policy_content'],artifact_id=v['policy_content']['policy_id'],content_schema=POLICY_SCHEMA,observed_at=now)
        repository.validate_pending(c)
        c.execute('CREATE TABLE IF NOT EXISTS owner_semantic_setup_results(plan_id TEXT PRIMARY KEY,plan_digest TEXT NOT NULL,result_json TEXT NOT NULL)')
        result={'schema':'service.semantic-setup-result.v1','plan_id':v['plan_id'],'store_id':metadata.store_id,'dataset_epoch':metadata.dataset_epoch,
                'semantic_root':v['semantic_root'],'policy_ref':policy,'schema_version':5}
        if v['schema']=='service.semantic-setup-plan.v2':result.update(schema='service.semantic-setup-result.v2',execution_profile_sha256=v['execution_profile_sha256'])
        c.execute('INSERT INTO owner_semantic_setup_results VALUES(?,?,?)',(v['plan_id'],digest(v),canonical(result)))
        for op in ('UPDATE','DELETE'):
            c.execute('CREATE TRIGGER IF NOT EXISTS semantic_setup_immutable_'+op.lower()+' BEFORE '+op+' ON owner_semantic_setup_results BEGIN SELECT RAISE(ABORT,\'immutable_record\'); END')
        c.execute('PRAGMA user_version=5')
        return result
    result=storage.transact(apply)
    return result


def main():
    """Owner-only CLI; this intentionally exposes no network admin endpoint."""
    import argparse
    import time
    from .sqlite_store import SQLiteUnitOfWork
    from .semantic_repository import SemanticRepository
    from .semantic_profile import decode_document
    from .application import Service
    from .guarded_storage import activation_plan,activation_apply
    parser=argparse.ArgumentParser(description='Explicit offline semantic setup and guarded policy activation; no native grants or execution.')
    parser.add_argument('--database',required=True)
    parser.add_argument('--objects',required=True)
    commands=parser.add_subparsers(dest='operation',required=True)
    setup=commands.add_parser('setup-plan');setup.add_argument('--plan',required=True);setup.add_argument('--policy',required=True);setup.add_argument('--execution-maps',action='store_true')
    apply=commands.add_parser('setup-apply');apply.add_argument('--plan',required=True)
    recover=commands.add_parser('setup-recover');recover.add_argument('--plan',required=True)
    policy=commands.add_parser('policy-plan');policy.add_argument('--plan',required=True);policy.add_argument('--policy-ref',required=True);policy.add_argument('--case',action='append',default=[]);policy.add_argument('--new-case-lane',choices=('legacy_v1','guarded_v2'),default='guarded_v2')
    admission=commands.add_parser('policy-apply');admission.add_argument('--plan',required=True)
    args=parser.parse_args()
    try:
        storage=SQLiteUnitOfWork(args.database,identity_mode='required')
        if args.operation=='setup-plan':
            value=setup_plan(storage,args.objects,args.plan,decode_document(_private_read(Path(args.policy),limit=MAX_PLAN)),clock=time.time,execution_maps=args.execution_maps)
        elif args.operation in ('setup-apply','setup-recover'):
            if _plan(Path(args.plan))['semantic_root']!=args.objects:raise ServiceError('invalid_identity_plan')
            value=setup_apply(storage,args.plan,clock=time.time)
        else:
            repository=SemanticRepository(args.objects,storage.identity.read());service=Service(storage,semantic_repository=repository)
            if args.operation=='policy-plan':
                value=activation_plan(service,decode_document(_private_read(Path(args.policy_ref),limit=MAX_PLAN)),args.case,new_case_lane=args.new_case_lane)
                if Path(args.plan).exists():raise ServiceError('identity_plan_exists')
                _atomic(Path(args.plan),value)
            else:value=activation_apply(service,decode_document(_private_read(Path(args.plan),limit=MAX_PLAN)))
        print(canonical(value))
    except (ServiceError,ValueError,OSError,TypeError,KeyError) as error:
        parser.exit(1,'Owner operation rejected: '+(error.code if isinstance(error,ServiceError) else 'invalid_owner_artifact')+'\n')


if __name__=='__main__':main()
