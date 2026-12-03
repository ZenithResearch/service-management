"""Owner-local proof of a completed transition; never applies or recovers it."""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import os
from pathlib import Path
import sqlite3

from .contracts import canonical, load_json
from .errors import ServiceError
from .store_identity import (ACTIVATION_FIELDS, StoreMetadata, _private_info,
                             _private_json, _private_read, _sha, _snapshot, _uuid,
                             metadata_from)

PLAN_FIELDS = {'schema', 'plan_id', 'operation', 'database', 'device', 'inode',
               'source_sha256', 'backup', 'backup_sha256', 'before', 'metadata',
               'prior_activation'}
JOURNAL_FIELDS = {'schema', 'plan_id', 'plan_file', 'state', 'device', 'inode'}


def _fail(code):
    raise ServiceError(code)


def _hash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _facts(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _read_lock(owner):
    """Share an existing owner lock. Inspection must not create the lock file."""
    try:
        fd = os.open(owner.lock_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        _fail('identity_recovery_required')
    try:
        original = os.fstat(fd)
        if _facts(_private_info(owner.lock_file)) != _facts(original):
            _fail('unsafe_store_identity')
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            _fail('identity_inspection_unavailable')
        yield
        if _facts(_private_info(owner.lock_file)) != _facts(original):
            _fail('unsafe_store_identity')
    finally:
        os.close(fd)


def _quiescent_files(database):
    """Immutable SQLite cannot see WAL; reject uncheckpointed/unsafe sidecars."""
    for suffix in ('-wal', '-journal'):
        path = database.with_name(database.name + suffix)
        if path.exists() or path.is_symlink():
            if _private_info(path).st_size:
                _fail('identity_inspection_unavailable')


def _immutable_connection(database):
    # mode=ro alone can create/update WAL shared memory. immutable prevents it;
    # callers admit only an already checkpointed file and recheck afterwards.
    return sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True, isolation_level=None)


def _check_backup(backup, original_info, expected_sha256):
    """Keep the exact checkpointed backup bound across all inspection reads."""
    _quiescent_files(backup)
    if _facts(_private_info(backup)) != _facts(original_info):
        _fail('identity_backup_changed')
    if _sha(_private_read(backup)) != expected_sha256:
        _fail('identity_backup_changed')
    if _facts(_private_info(backup)) != _facts(original_info):
        _fail('identity_backup_changed')
    _quiescent_files(backup)


def inspect_transition(owner, plan_file, *, expected_plan_id, expected_plan_sha256):
    if not _uuid(expected_plan_id) or not _hash(expected_plan_sha256):
        _fail('invalid_identity_plan')
    supplied = Path(plan_file)
    if not supplied.is_absolute() or supplied.parent.resolve() != supplied.parent:
        _fail('invalid_identity_plan')
    with _read_lock(owner):
        raw = _private_read(supplied, limit=262144)
        if _sha(raw) != expected_plan_sha256:
            _fail('invalid_identity_plan')
        # Decode the same bytes whose reviewed hash was just checked. A separate
        # path reread between hashing and parsing would admit caller mutation.
        plan = load_json(raw)
        if (not isinstance(plan, dict) or set(plan) != PLAN_FIELDS
                or plan['schema'] != 'owner.identity-transition-plan.v1'
                or plan['plan_id'] != expected_plan_id or plan['operation'] not in {'move', 'restore'}
                or plan['database'] != str(owner.database)
                or type(plan['device']) is not int or type(plan['inode']) is not int
                or not _hash(plan['source_sha256']) or not _hash(plan['backup_sha256'])):
            _fail('invalid_identity_plan')
        before, after = StoreMetadata.parse(plan['before']), StoreMetadata.parse(plan['metadata'])
        if (before.store_id != after.store_id or before.created_at != after.created_at
                or before.iri_namespace != after.iri_namespace or before.activation_id == after.activation_id
                or (plan['operation'] == 'move') != (before.dataset_epoch == after.dataset_epoch)):
            _fail('invalid_identity_plan')
        prior = plan['prior_activation']
        if (not isinstance(prior, dict) or set(prior) != ACTIVATION_FIELDS
                or prior['schema'] != 'owner.store-activation.v1' or prior['service'] != before.service
                or any(prior[k] != getattr(before, k) for k in ('store_id', 'dataset_epoch', 'activation_id'))
                or prior['metadata_sha256'] != _sha(canonical(asdict(before)).encode())
                or not isinstance(prior['database'], str) or not Path(prior['database']).is_absolute()
                or type(prior['device']) is not int or type(prior['inode']) is not int):
            _fail('invalid_identity_plan')
        if Path(prior['database']) != owner.database and Path(prior['database']).exists():
            _fail('store_identity_mismatch')
        info = _private_info(owner.database)
        if (info.st_dev, info.st_ino) != (plan['device'], plan['inode']):
            _fail('store_identity_mismatch')
        expected_journal = {'schema': 'owner.identity-journal.v1', 'plan_id': plan['plan_id'],
                            'plan_file': str(supplied), 'state': 'activated',
                            'device': info.st_dev, 'inode': info.st_ino}
        try:
            journal = _private_json(owner.journal_file)
        except FileNotFoundError:
            _fail('identity_recovery_required')
        if not isinstance(journal, dict) or set(journal) != JOURNAL_FIELDS:
            _fail('identity_recovery_required')
        if journal != expected_journal:
            _fail('identity_recovery_required')
        backup = supplied.with_name(supplied.name + '.backup.sqlite')
        source_info = _private_info(backup)
        if plan['backup'] != str(backup) or _sha(_private_read(backup)) != plan['backup_sha256']:
            _fail('identity_backup_changed')
        _quiescent_files(backup)
        c = _immutable_connection(backup)
        try:
            c.execute('BEGIN')
            if metadata_from(c) != before or _snapshot(c) != plan['source_sha256']:
                _fail('identity_backup_changed')
        finally:
            c.close()
        _check_backup(backup, source_info, plan['backup_sha256'])
        _quiescent_files(owner.database)
        c = _immutable_connection(owner.database)
        try:
            c.execute('BEGIN')
            current = owner.guard(c, required=True, expected_file=(info.st_dev, info.st_ino))
            if current != after:
                _fail('store_identity_mismatch')
            row = c.execute('SELECT metadata_json FROM owner_identity_history WHERE activation_id=?',
                            (before.activation_id,)).fetchone()
            if row is None or StoreMetadata.parse(load_json(row[0].encode())) != before:
                _fail('store_identity_mismatch')
            lineage_sha256 = _sha(canonical({'before': asdict(before), 'after': asdict(after)}).encode())
            # Recheck every externally retained binding before returning a proof.
            owner.guard(c, required=True, expected_file=(info.st_dev, info.st_ino))
            if _facts(_private_info(owner.database)) != _facts(info):
                _fail('store_identity_mismatch')
            journal_raw = _private_read(owner.journal_file, limit=262144)
            if load_json(journal_raw) != expected_journal:
                _fail('identity_recovery_required')
            if _sha(_private_read(supplied, limit=262144)) != expected_plan_sha256:
                _fail('invalid_identity_plan')
            _quiescent_files(owner.database)
            activation = owner._activation(after, info)
            activation_raw = _private_read(owner.activation_file, limit=262144)
            if load_json(activation_raw) != activation:
                _fail('store_identity_mismatch')
            _check_backup(backup, source_info, plan['backup_sha256'])
            _quiescent_files(owner.database)
            if _facts(_private_info(owner.database)) != _facts(info):
                _fail('store_identity_mismatch')
            return {'schema': 'owner.identity-transition-inspection.v1', 'plan_id': plan['plan_id'],
                    'plan_sha256': expected_plan_sha256, 'operation': plan['operation'], 'state': 'activated',
                    'before': asdict(before), 'after': asdict(after),
                    'journal_sha256': _sha(journal_raw),
                    'lineage_sha256': lineage_sha256, 'activation_sha256': _sha(activation_raw)}
        finally:
            c.close()
