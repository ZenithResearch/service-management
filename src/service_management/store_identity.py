"""Explicit owner identity migration; normal reads never initialize or adopt stores."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import fcntl
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import uuid

from .contracts import Resource, canonical, identifier, load_json
from .errors import ServiceError

SERVICE = "service-management"
IDENTITY_VERSION = 4
METADATA_FIELDS = {"schema", "service", "store_id", "dataset_epoch", "activation_id", "created_at", "iri_namespace"}
ACTIVATION_FIELDS = {"schema", "service", "store_id", "dataset_epoch", "activation_id", "database", "device", "inode", "metadata_sha256"}
PLAN_FIELDS = {"schema", "plan_id", "database", "source_sha256", "backup", "backup_sha256", "metadata", "aliases", "iri_assignments", "source_schema", "inventory"}


def _fail(code):
    raise ServiceError(code)


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def store_selector(value):
    keys = {"store_id", "dataset_epoch", "activation_id"}
    if type(value) is not dict or set(value) != keys or not all(_uuid(value[key]) for key in keys):
        _fail("invalid_store_identity")
    return dict(value)


def _iri(value):
    return isinstance(value, str) and len(value) <= 4096 and ":" in value and not any(c.isspace() or ord(c) < 32 for c in value)


def _private_info(path):
    try:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or Path(path).resolve() != Path(path)):
            _fail("unsafe_store_identity")
        return info
    except OSError:
        _fail("unsafe_store_identity")


def _private_read(path, *, limit=None):
    """Nonblocking no-follow descriptor read; reject path/descriptor handoff races."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or (limit and info.st_size > limit)):
            _fail("unsafe_store_identity")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            value = stream.read(limit + 1 if limit else -1)
        current = _private_info(Path(path))
        final = os.fstat(descriptor)
        facts=lambda value:(value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if facts(final)!=facts(info) or facts(current)!=facts(info):
            _fail("unsafe_store_identity")
        return value
    finally:
        os.close(descriptor)


def _private_json(path):
    try:
        return load_json(_private_read(Path(path), limit=262144))
    except FileNotFoundError:
        raise
    except ServiceError:
        raise
    except (OSError, ValueError, TypeError):
        _fail("unsafe_store_identity")


def _atomic(path, value):
    path = Path(path)
    if path.parent.resolve() != path.parent:
        _fail("unsafe_store_identity")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical(value).encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass(frozen=True)
class StoreMetadata:
    schema: str
    service: str
    store_id: str
    dataset_epoch: str
    activation_id: str
    created_at: str
    iri_namespace: str

    @classmethod
    def parse(cls, value):
        if (not isinstance(value, dict) or set(value) != METADATA_FIELDS
                or value["schema"] != "owner.store-metadata.v1" or value["service"] != SERVICE
                or not all(_uuid(value[k]) for k in ("store_id", "dataset_epoch", "activation_id"))
                or not _iri(value["iri_namespace"]) or not value["iri_namespace"].endswith((":", "/"))):
            _fail("invalid_store_identity")
        try:
            if datetime.fromisoformat(value["created_at"].replace("Z", "+00:00")).utcoffset() is None:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            _fail("invalid_store_identity")
        return cls(**value)

    @classmethod
    def new(cls):
        store_id = str(uuid.uuid4())
        return cls("owner.store-metadata.v1", SERVICE, store_id, str(uuid.uuid4()),
                   str(uuid.uuid4()), datetime.now(UTC).isoformat(), "urn:zenith:service-store:" + store_id + ":")


def metadata_from(connection):
    if not connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='owner_store_metadata'").fetchone():
        return None
    rows = connection.execute("SELECT singleton,metadata_json FROM owner_store_metadata").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        _fail("invalid_store_identity")
    return StoreMetadata.parse(load_json(rows[0][1].encode()))


def _snapshot(connection):
    """Only explicit migration uses a full business snapshot; admission is bounded."""
    objects = connection.execute("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND (name NOT LIKE 'owner_%' OR name IN ('owner_guarded_config','owner_case_lanes','owner_policy_activations','owner_case_artifacts','owner_case_evidence','owner_guarded_decisions','owner_guarded_releases','owner_initial_release','owner_replacement_intents','owner_grandfathered_outbox','owner_retired_handoffs')) ORDER BY type,name").fetchall()
    values = []
    for kind, name, sql in objects:
        if kind == "table":
            quoted = '"' + name.replace('"', '""') + '"'
            rows = connection.execute("SELECT * FROM " + quoted).fetchall()
            values.append([name, sorted([list(row) for row in rows], key=canonical)])
    return _sha(canonical({"objects": objects, "values": values}).encode())


def _validate_mappings(aliases, assignments):
    if (not isinstance(aliases, list) or not isinstance(assignments, list)
            or any(not _iri(a) for a in aliases) or len(set(aliases)) != len(aliases)
            or any(not isinstance(a, dict) or set(a) != {"kind", "id", "iri"}
                   or a["kind"] not in {"Case", "ServiceRequest"} or not identifier(a["id"]) or not _iri(a["iri"])
                   for a in assignments)):
        _fail("invalid_store_alias")
    if (len({(a["kind"], a["id"]) for a in assignments}) != len(assignments)
            or len({a["iri"] for a in assignments}) != len(assignments)):
        _fail("invalid_store_alias")


class StoreIdentity:
    def __init__(self, database):
        self.database = Path(database).parent.resolve() / Path(database).name
        if self.database.is_symlink():
            _fail("unsafe_store_identity")
        self.activation_file = self.database.with_name(self.database.name + ".activation.json")
        self.journal_file = self.database.with_name(self.database.name + ".identity-journal.json")
        self.lock_file = self.database.with_name(self.database.name + ".identity-lock")

    @contextmanager
    def _locked(self):
        descriptor = os.open(self.lock_file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            _private_info(self.lock_file)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def _connection(self, *, readonly=False):
        connection = sqlite3.connect(self.database.as_uri() + ("?mode=ro" if readonly else "?mode=rw"), uri=True, isolation_level=None)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def guard(self, connection, *, required=False, expected_file=None):
        metadata = metadata_from(connection)
        if metadata is None:
            if self.activation_file.exists() or self.journal_file.exists():
                _fail("store_identity_mismatch")
            if required:
                _fail("store_identity_migration_required")
            return None
        if self.journal_file.exists():
            journal = _private_json(self.journal_file)
            if journal.get("state") != "activated":
                _fail("store_activation_required")
        version=connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in {4,5}:
            _fail("unsupported_store_schema")
        if version==5:
            # A version integer alone cannot activate the consuming profile.
            # Compatible code requires the explicit completed semantic setup.
            required_tables={"semantic_objects","semantic_current","semantic_iris","semantic_definitions","semantic_definition_sets","owner_semantic_setup_results"}
            present={row[0] for row in connection.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('semantic_objects','semantic_current','semantic_iris','semantic_definitions','semantic_definition_sets','owner_semantic_setup_results')")}
            if present!=required_tables or connection.execute("SELECT 1 FROM owner_semantic_setup_results LIMIT 1").fetchone() is None:
                _fail("unsupported_store_schema")
        info = _private_info(self.database)
        if expected_file is not None and (info.st_dev, info.st_ino) != expected_file:
            _fail("store_identity_mismatch")
        try:
            activation = _private_json(self.activation_file)
        except FileNotFoundError:
            _fail("store_activation_required")
        expected = self._activation(metadata, info)
        if not isinstance(activation, dict) or set(activation) != ACTIVATION_FIELDS or activation != expected:
            _fail("store_identity_mismatch")
        return metadata

    def _activation(self, metadata, info):
        return {"schema": "owner.store-activation.v1", "service": SERVICE,
                "store_id": metadata.store_id, "dataset_epoch": metadata.dataset_epoch,
                "activation_id": metadata.activation_id, "database": str(self.database),
                "device": info.st_dev, "inode": info.st_ino,
                "metadata_sha256": _sha(canonical(asdict(metadata)).encode())}

    def read(self):
        info = _private_info(self.database)
        connection = self._connection(readonly=True)
        try:
            connection.execute("BEGIN")
            return self.guard(connection, required=True, expected_file=(info.st_dev, info.st_ino))
        finally:
            connection.close()

    def describe(self, raw):
        value = load_json(raw) if isinstance(raw, bytes) else raw
        if (not isinstance(value, dict) or set(value) != {"schema", "request_id", "operation", "expected_store"}
                or value["schema"] != "owner.store-query.v1" or value["operation"] != "store.describe"
                or not identifier(value["request_id"])):
            _fail("invalid_command")
        metadata = self.read()
        expected = value["expected_store"]
        if expected is not None and expected != {"store_id": metadata.store_id, "dataset_epoch": metadata.dataset_epoch}:
            _fail("store_identity_mismatch")
        return {"schema": "owner.store-info.v1", "request_id": value["request_id"], "service": SERVICE,
                "store_id": metadata.store_id, "dataset_epoch": metadata.dataset_epoch,
                "activation_id": metadata.activation_id,
                "capabilities": ["owner.store-query.v1", "identity.plan", "identity.apply", "identity.recover"]}

    def plan(self, plan_file, *, aliases=(), iri_assignments=()):
        """Private owner operation, never accepted from an unverified HTTP caller."""
        plan_file = Path(plan_file).parent.resolve() / Path(plan_file).name
        if plan_file.exists():
            _fail("identity_plan_exists")
        plan_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if plan_file.parent.resolve() != plan_file.parent or plan_file.parent.stat().st_mode & 0o077:
            _fail("unsafe_store_identity")
        metadata = StoreMetadata.new()
        aliases, iri_assignments = list(aliases), list(iri_assignments)
        _validate_mappings(aliases, iri_assignments)
        _private_info(self.database)
        backup = plan_file.with_name(plan_file.name + ".backup.sqlite")
        descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        connection = self._connection(readonly=True)
        try:
            connection.execute("BEGIN")
            if metadata_from(connection) is not None:
                _fail("store_already_identified")
            if connection.execute("PRAGMA user_version").fetchone()[0] != 3:
                _fail("unsupported_store_schema")
            fingerprint = _snapshot(connection)
            inventory={"counts":{table:connection.execute("SELECT count(*) FROM "+table).fetchone()[0] for table in ("service_requests","cases","command_results","audit_events")},
                       "audit_high_watermark":connection.execute("SELECT coalesce(max(sequence),0) FROM audit_events").fetchone()[0],
                       "pending_handoffs":[dict(zip(("event_id","case_id","revision_id","state","version"),row)) for row in connection.execute("SELECT event_id,case_id,revision_id,state,version FROM service_outbox WHERE state!='started' ORDER BY event_id")]}
            for assignment in iri_assignments:
                table = "cases" if assignment["kind"] == "Case" else "service_requests"
                if connection.execute("SELECT 1 FROM " + table + " WHERE id=?", (assignment["id"],)).fetchone() is None:
                    _fail("invalid_store_alias")
            target = sqlite3.connect(backup)
            try:
                connection.backup(target)
            finally:
                target.close()
        finally:
            connection.close()
        plan = {"schema": "owner.identity-plan.v1", "plan_id": str(uuid.uuid4()),
                "database": str(self.database), "source_sha256": fingerprint,
                "backup": str(backup), "backup_sha256": _sha(_private_read(backup)),
                "metadata": asdict(metadata), "aliases": aliases, "iri_assignments": iri_assignments,"source_schema":3,"inventory":inventory}
        _atomic(plan_file, plan)
        return plan

    def apply(self, plan_file, *, stop_after=None):
        with self._locked():
            return self._apply(plan_file, stop_after=stop_after)

    @staticmethod
    def _result(plan):
        metadata = StoreMetadata.parse(plan["metadata"])
        return {"schema": "owner.identity-activation-result.v1", "plan_id": plan["plan_id"],
                "store_id": metadata.store_id, "dataset_epoch": metadata.dataset_epoch,
                "activation_id": metadata.activation_id, "state": "activated"}

    def _apply(self, plan_file, *, stop_after=None):
        plan_file = Path(plan_file).parent.resolve() / Path(plan_file).name
        plan = _private_json(plan_file)
        if (not isinstance(plan, dict) or set(plan) != PLAN_FIELDS or plan["schema"] != "owner.identity-plan.v1"
                or plan["database"] != str(self.database) or not _uuid(plan["plan_id"])):
            _fail("invalid_identity_plan")
        if plan["source_schema"] != 3 or not isinstance(plan["inventory"],dict) or set(plan["inventory"])!={"counts","audit_high_watermark","pending_handoffs"}:
            _fail("invalid_identity_plan")
        metadata = StoreMetadata.parse(plan["metadata"])
        _validate_mappings(plan["aliases"], plan["iri_assignments"])
        backup = plan_file.with_name(plan_file.name + ".backup.sqlite")
        if plan["backup"] != str(backup) or _sha(_private_read(backup)) != plan["backup_sha256"]:
            _fail("identity_backup_changed")
        info = _private_info(self.database)
        journal = {"schema": "owner.identity-journal.v1", "plan_id": plan["plan_id"],
                   "plan_file": str(plan_file), "state": "prepared", "device": info.st_dev, "inode": info.st_ino}
        if self.journal_file.exists():
            prior = _private_json(self.journal_file)
            if (set(prior) != set(journal) or prior["schema"] != journal["schema"]
                    or prior["plan_id"] != plan["plan_id"] or prior["plan_file"] != str(plan_file)):
                _fail("identity_recovery_required")
            if (prior["device"], prior["inode"]) != (info.st_dev, info.st_ino):
                _fail("store_identity_mismatch")
            if prior["state"] == "activated":
                if self.read() != metadata:
                    _fail("store_identity_mismatch")
                return self._result(plan)
        connection = self._connection()
        try:
            connection.execute("BEGIN IMMEDIATE")
            current = metadata_from(connection)
            if _snapshot(connection) != plan["source_sha256"]:
                _fail("identity_source_changed")
            if current is not None and current != metadata:
                _fail("store_identity_mismatch")
            # Reject stale review before publishing a marker that fences normal
            # traffic. BEGIN IMMEDIATE serializes the final source check and DDL.
            _atomic(self.journal_file, journal)
            if stop_after == "prepared":
                return journal
            if current is None:
                connection.execute("CREATE TABLE owner_store_metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1),metadata_json TEXT NOT NULL)")
                connection.execute("CREATE TABLE owner_store_aliases(alias TEXT PRIMARY KEY,store_id TEXT NOT NULL)")
                connection.execute("CREATE TABLE owner_iri_assignments(kind TEXT NOT NULL,id TEXT NOT NULL,iri TEXT NOT NULL UNIQUE,PRIMARY KEY(kind,id))")
                connection.execute("INSERT INTO owner_store_metadata VALUES(1,?)", (canonical(asdict(metadata)),))
                for alias in plan["aliases"]:
                    connection.execute("INSERT INTO owner_store_aliases VALUES(?,?)", (alias, metadata.store_id))
                for a in plan["iri_assignments"]:
                    table = "cases" if a["kind"] == "Case" else "service_requests"
                    if connection.execute("SELECT 1 FROM " + table + " WHERE id=?", (a["id"],)).fetchone() is None:
                        _fail("invalid_store_alias")
                    connection.execute("INSERT INTO owner_iri_assignments VALUES(?,?,?)", (a["kind"], a["id"], a["iri"]))
                connection.execute("PRAGMA user_version=4")
            elif current != metadata:
                _fail("store_identity_mismatch")
            from .queries_v2 import install_directory
            install_directory(connection)
            current_info = _private_info(self.database)
            if (current_info.st_dev, current_info.st_ino) != (info.st_dev, info.st_ino):
                _fail("store_identity_mismatch")
            connection.commit()
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
        journal["state"] = "committed"
        _atomic(self.journal_file, journal)
        if stop_after == "committed":
            return journal
        _atomic(self.activation_file, self._activation(metadata, _private_info(self.database)))
        journal["state"] = "activated"
        _atomic(self.journal_file, journal)
        self.read()
        return self._result(plan)

    def transition_plan(self, operation, plan_file):
        """Offline owner move/restore, after affected writers are quiesced."""
        from dataclasses import replace
        if operation not in {"move", "restore"}: _fail("invalid_identity_plan")
        plan_file = Path(plan_file).parent.resolve()/Path(plan_file).name
        if plan_file.exists(): _fail("identity_plan_exists")
        info=_private_info(self.database)
        connection=self._connection(readonly=True)
        try:
            connection.execute("BEGIN")
            before=metadata_from(connection)
            if before is None: _fail("store_identity_migration_required")
            admitted=_private_json(self.activation_file)
            if (not isinstance(admitted,dict) or set(admitted)!=ACTIVATION_FIELDS
                    or any(admitted[k]!=getattr(before,k) for k in ("store_id","dataset_epoch","activation_id"))
                    or admitted["metadata_sha256"]!=_sha(canonical(asdict(before)).encode())):
                _fail("store_identity_mismatch")
            if Path(admitted["database"])!=self.database and Path(admitted["database"]).exists():
                _fail("store_identity_mismatch")
            after=replace(before,activation_id=str(uuid.uuid4()),dataset_epoch=str(uuid.uuid4()) if operation=="restore" else before.dataset_epoch)
            fingerprint=_snapshot(connection)
            backup=plan_file.with_name(plan_file.name+".backup.sqlite")
            fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            target=sqlite3.connect(backup)
            try: connection.backup(target)
            finally: target.close()
        finally: connection.close()
        plan={"schema":"owner.identity-transition-plan.v1","plan_id":str(uuid.uuid4()),"operation":operation,
              "database":str(self.database),"device":info.st_dev,"inode":info.st_ino,"source_sha256":fingerprint,
              "backup":str(backup),"backup_sha256":_sha(_private_read(backup)),"before":asdict(before),"metadata":asdict(after),"prior_activation":admitted}
        _atomic(plan_file,plan)
        return plan

    def transition_apply(self, plan_file, *, stop_after=None):
        with self._locked():
            return self._transition_apply(plan_file,stop_after=stop_after)

    def transition_inspect(self, plan_file, *, expected_plan_id, expected_plan_sha256):
        """Read-only completed-transition witness; never invokes apply/recover."""
        from .identity_transition_inspection import inspect_transition
        try:
            return inspect_transition(self, plan_file, expected_plan_id=expected_plan_id,
                                      expected_plan_sha256=expected_plan_sha256)
        except OSError:
            _fail('unsafe_store_identity')
        except sqlite3.DatabaseError:
            _fail('identity_inspection_unavailable')
        except (ValueError, TypeError, KeyError):
            _fail('invalid_identity_plan')

    def _transition_apply(self, plan_file, *, stop_after=None):
        plan_file=Path(plan_file).parent.resolve()/Path(plan_file).name
        plan=_private_json(plan_file)
        keys={"schema","plan_id","operation","database","device","inode","source_sha256","backup","backup_sha256","before","metadata","prior_activation"}
        if (not isinstance(plan,dict) or set(plan)!=keys or plan["schema"]!="owner.identity-transition-plan.v1"
                or plan["operation"] not in {"move","restore"} or plan["database"]!=str(self.database) or not _uuid(plan["plan_id"])):
            _fail("invalid_identity_plan")
        before,after=StoreMetadata.parse(plan["before"]),StoreMetadata.parse(plan["metadata"])
        if (before.store_id!=after.store_id or before.created_at!=after.created_at or before.iri_namespace!=after.iri_namespace
                or before.activation_id==after.activation_id
                or (plan["operation"]=="move" and before.dataset_epoch!=after.dataset_epoch)
                or (plan["operation"]=="restore" and before.dataset_epoch==after.dataset_epoch)):
            _fail("invalid_identity_plan")
        info=_private_info(self.database)
        if (info.st_dev,info.st_ino)!=(plan["device"],plan["inode"]): _fail("store_identity_mismatch")
        backup=plan_file.with_name(plan_file.name+".backup.sqlite")
        if plan["backup"]!=str(backup) or _sha(_private_read(backup))!=plan["backup_sha256"]: _fail("identity_backup_changed")
        journal={"schema":"owner.identity-journal.v1","plan_id":plan["plan_id"],"plan_file":str(plan_file),"state":"prepared","device":info.st_dev,"inode":info.st_ino}
        if self.journal_file.exists():
            prior=_private_json(self.journal_file)
            if prior.get("plan_id")==plan["plan_id"]:
                if prior.get("state")=="activated":
                    if self.read()!=after: _fail("store_identity_mismatch")
                    return self._result(plan)
            elif prior.get("state")!="activated": _fail("identity_recovery_required")
        c=self._connection()
        try:
            c.execute("BEGIN IMMEDIATE")
            current=metadata_from(c)
            if current not in (before,after) or _snapshot(c)!=plan["source_sha256"]: _fail("identity_source_changed")
            if current==before:
                if _private_json(self.activation_file)!=plan["prior_activation"]: _fail("store_identity_mismatch")
                if Path(plan["prior_activation"]["database"])!=self.database and Path(plan["prior_activation"]["database"]).exists(): _fail("store_identity_mismatch")
            _atomic(self.journal_file,journal)
            if stop_after=="prepared": return journal
            c.execute("CREATE TABLE IF NOT EXISTS owner_identity_history(activation_id TEXT PRIMARY KEY,metadata_json TEXT NOT NULL)")
            c.execute("INSERT OR IGNORE INTO owner_identity_history VALUES(?,?)",(before.activation_id,canonical(asdict(before))))
            c.execute("UPDATE owner_store_metadata SET metadata_json=? WHERE singleton=1",(canonical(asdict(after)),))
            c.commit()
        finally:
            if c.in_transaction:c.rollback()
            c.close()
        journal["state"]="committed";_atomic(self.journal_file,journal)
        if stop_after=="committed":return journal
        _atomic(self.activation_file,self._activation(after,_private_info(self.database)))
        journal["state"]="activated";_atomic(self.journal_file,journal)
        self.read()
        return self._result(plan)

    def fresh_descendant(self, destination):
        """Empty new writer with immutable source ancestry, never aggregate import."""
        connection=self._connection(readonly=True)
        try:
            connection.execute("BEGIN")
            metadata=self.guard(connection,required=True)
            ancestry={"schema":"owner.store-ancestry.v1","source_store_id":metadata.store_id,
                      "source_dataset_epoch":metadata.dataset_epoch,"source_snapshot_sha256":_snapshot(connection)}
        finally:connection.close()
        from .sqlite_store import SQLiteUnitOfWork
        child=SQLiteUnitOfWork.initialize(destination,ancestry=ancestry)
        return child.identity.describe({"schema":"owner.store-query.v1","request_id":"owner-descendant","operation":"store.describe","expected_store":None})

    def readonly_clone(self, destination):
        """Consistent inactive snapshot. Never publishes a copied activation."""
        meta=self.read()
        destination=Path(destination).parent.resolve()/Path(destination).name
        fd=os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        source=self._connection(readonly=True);target=sqlite3.connect(destination)
        try:source.backup(target)
        finally:source.close();target.close()
        os.chmod(destination,0o400)
        return {"schema":"owner.readonly-clone.v1","store_id":meta.store_id,"dataset_epoch":meta.dataset_epoch,"active":False}

    def recover(self):
        journal = _private_json(self.journal_file)
        if journal.get("schema") != "owner.identity-journal.v1":
            _fail("identity_recovery_required")
        plan=_private_json(Path(journal["plan_file"]))
        if plan.get("schema")=="owner.identity-transition-plan.v1":
            return self.transition_apply(journal["plan_file"])
        return self.apply(journal["plan_file"])


@dataclass(frozen=True)
class OwnerStoreQuery:
    request_id: str
    expected_store_json: str
    operation = "store.describe"
    resource = Resource("Store", "self")

    @property
    def expected_store(self):
        import json
        return json.loads(self.expected_store_json)

    def as_dict(self):
        return {"schema":"owner.store-query.v1","request_id":self.request_id,"operation":self.operation,"expected_store":self.expected_store}

    @property
    def digest(self):
        return _sha(("owner.store-query.v1\0"+canonical(self.as_dict())).encode())

    @classmethod
    def parse(cls, raw):
        value=load_json(raw)
        if set(value)!={"schema","request_id","operation","expected_store"} or value["schema"]!="owner.store-query.v1" or value["operation"]!="store.describe" or not identifier(value["request_id"]):
            _fail("invalid_command")
        expected=value["expected_store"]
        if expected is not None and (not isinstance(expected,dict) or set(expected)!={"store_id","dataset_epoch"} or not all(_uuid(expected[k]) for k in expected)):
            _fail("invalid_command")
        return cls(value["request_id"],canonical(expected))
