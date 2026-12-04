"""Scoped owner reads. Prefix registration is trusted setup, never caller input."""
from dataclasses import dataclass
from datetime import UTC, datetime
import base64
import hashlib
import hmac
import json
import math
import os

from .authority import VerifiedCall, authorize
from .contracts import Command, Resource, canonical, identifier, load_json
from .errors import ServiceError
from .store_identity import StoreMetadata, metadata_from, _uuid
from .proposal_reads import OPERATION as LIST_PROPOSALS
from .case_matrix_evidence import LOOKUP as MATRIX_LOOKUP, validate_lookup

GUARDED_READ_OPERATIONS=frozenset({"case.execution-map.list","case.execution-map.inspect","case.handling.inspect","case.object.read","case.plan.inspect","case.release.inspect","case.replacement.inspect",LIST_PROPOSALS,MATRIX_LOOKUP})
QUERY_RESOURCES = {"store.describe": "Store", "case.list": "CaseCollection", "case.inspect": "Case", "case.activity": "Case", "request.inspect": "ServiceRequest", "command.result.get": None}
QUERY_RESOURCES.update({op:"Case" for op in GUARDED_READ_OPERATIONS})
READ_OPERATIONS = frozenset(QUERY_RESOURCES)


@dataclass(frozen=True)
class QueryV2:
    request_id: str
    operation: str
    resource: Resource
    expected_store_json: str
    payload_json: str
    wire_schema = "service.query.v2"

    @property
    def payload(self): return json.loads(self.payload_json)
    @property
    def expected_store(self): return json.loads(self.expected_store_json)
    @property
    def digest(self): return hashlib.sha256((self.wire_schema + "\0" + canonical(self.as_dict())).encode()).hexdigest()
    def as_dict(self):
        return {"schema": self.wire_schema, "request_id": self.request_id, "operation": self.operation,
                "resource": self.resource.as_dict(), "expected_store": self.expected_store, "payload": self.payload}

    @classmethod
    def parse(cls, raw):
        v = load_json(raw)
        if (set(v) != {"schema", "request_id", "operation", "resource", "expected_store", "payload"}
                or v["schema"] != cls.wire_schema or not identifier(v["request_id"])
                or not isinstance(v["operation"], str) or v["operation"] not in QUERY_RESOURCES):
            raise ServiceError("invalid_command")
        op, r, p, expected = v["operation"], v["resource"], v["payload"], v["expected_store"]
        kind = QUERY_RESOURCES[op]
        if (not isinstance(r, dict) or set(r) != {"kind", "id"} or not identifier(r["id"]) or not isinstance(r["kind"],str)
                or (kind and r["kind"] != kind) or (op == "store.describe" and r["id"] != "self")
                or (op == "case.list" and r["id"] != "cases")
                or (op == "command.result.get" and r["kind"] not in {"Case", "ServiceRequest"})):
            raise ServiceError("invalid_command")
        if expected is None:
            if op != "store.describe": raise ServiceError("invalid_command")
        elif not isinstance(expected, dict) or set(expected) != {"store_id", "dataset_epoch"} or not all(_uuid(expected[k]) for k in expected):
            raise ServiceError("invalid_command")
        if not isinstance(p, dict): raise ServiceError("invalid_command")
        if op == "case.list":
            if (set(p) != {"limit", "cursor", "state"} or type(p["limit"]) is not int or not 1 <= p["limit"] <= 100
                    or (p["cursor"] is not None and (not isinstance(p["cursor"], str) or len(p["cursor"]) > 8192))
                    or p["state"] not in (None, "open", "planned", "closed")):
                raise ServiceError("invalid_command")
        elif op == "case.activity":
            if set(p) != {"limit", "after_sequence"} or type(p["limit"]) is not int or not 1 <= p["limit"] <= 100 or type(p["after_sequence"]) is not int or p["after_sequence"] < 0:
                raise ServiceError("invalid_command")
        elif op=="case.execution-map.list":
            from .guarded_contracts import ref_shape
            if set(p)!={"plan_ref","limit","cursor"} or type(p['limit']) is not int or not 1<=p['limit']<=100 or p['cursor'] is not None and (not isinstance(p['cursor'],str) or len(p['cursor'])>8192):raise ServiceError('invalid_command')
            ref_shape(p['plan_ref'])
        elif op == LIST_PROPOSALS:
            if (set(p) != {"limit", "cursor"} or type(p["limit"]) is not int or not 1 <= p["limit"] <= 100
                    or p["cursor"] is not None and (not isinstance(p["cursor"], str) or len(p["cursor"]) > 8192)):
                raise ServiceError("invalid_command")
        elif op == MATRIX_LOOKUP:
            validate_lookup(p)
        elif op in ("case.object.read","case.execution-map.inspect"):
            from .guarded_contracts import ref_shape
            key="map_ref" if op=="case.execution-map.inspect" else "ref"
            if set(p)!={key}:raise ServiceError("invalid_command")
            ref_shape(p[key])
        elif op in {"case.plan.inspect","case.release.inspect","case.replacement.inspect"}:
            key={"case.plan.inspect":"plan_id","case.release.inspect":"release_id","case.replacement.inspect":"intent_id"}[op]
            if set(p)!={key} or not identifier(p[key]):raise ServiceError("invalid_command")
        elif op == "command.result.get":
            if set(p) != {"command"}: raise ServiceError("invalid_command")
            from .guarded_contracts import parse_command
            command = parse_command(p["command"])
            if command.resource != Resource(**r): raise ServiceError("invalid_command")
        elif p != {}: raise ServiceError("invalid_command")
        return cls(v["request_id"], op, Resource(**r), canonical(expected), canonical(p))


@dataclass(frozen=True)
class ReadScope:
    authority_epoch: str
    namespace_ids: tuple[str, ...] = ()
    store_wide: bool = False
    operations: frozenset[str] = frozenset()
    recover_operations: frozenset[str] = frozenset()
    store_id: str | None = None
    dataset_epoch: str | None = None
    activation_id: str | None = None

    def __post_init__(self):
        from .contracts import OPERATIONS as LEGACY_OPERATIONS
        from .guarded_contracts import OPERATIONS as GUARDED_OPERATIONS
        OPERATIONS=frozenset(LEGACY_OPERATIONS) | GUARDED_OPERATIONS
        if (not identifier(self.authority_epoch) or type(self.namespace_ids) is not tuple
                or len(self.namespace_ids) > 64 or len(set(self.namespace_ids)) != len(self.namespace_ids)
                or any(not identifier(n) for n in self.namespace_ids) or type(self.store_wide) is not bool
                or (self.store_wide and self.namespace_ids) or type(self.operations) is not frozenset
                or not self.operations <= READ_OPERATIONS or type(self.recover_operations) is not frozenset
                or not self.recover_operations <= set(OPERATIONS)
                or ((self.store_id is None) != (self.dataset_epoch is None))
                or (self.store_id is not None and not (_uuid(self.store_id) and _uuid(self.dataset_epoch)))
                or (self.activation_id is not None and (self.store_id is None or not _uuid(self.activation_id)))):
            raise ValueError("invalid receiver-issued read scope")


@dataclass(frozen=True)
class VerifiedReadCall:
    call: VerifiedCall
    scope: ReadScope


class ScopedReadVerifier:
    """Receiver-owned resolver reloads revocation/visibility on EVERY invocation."""
    def __init__(self, native_verifier, scope_resolver):
        self.native_verifier, self.scope_resolver = native_verifier, scope_resolver

    def verify_read(self, query, evidence, now):
        try:
            call = self.native_verifier.verify(query, evidence, now)
            scope = self.scope_resolver(call, query, now)
            if not isinstance(scope, ReadScope): raise ServiceError("forbidden")
            return VerifiedReadCall(call, scope)
        except Exception:
            raise ServiceError("forbidden") from None


_NAMESPACE_IRI_DDL=(
    "CREATE TABLE owner_namespace_iris(namespace_id TEXT PRIMARY KEY REFERENCES owner_visibility_namespaces(namespace_id),request_iri_base TEXT NOT NULL,case_iri_base TEXT NOT NULL)",
    "CREATE TRIGGER owner_namespace_iris_update BEFORE UPDATE ON owner_namespace_iris BEGIN SELECT RAISE(ABORT,'immutable_record'); END",
    "CREATE TRIGGER owner_namespace_iris_delete BEFORE DELETE ON owner_namespace_iris BEGIN SELECT RAISE(ABORT,'immutable_record'); END",
)
_NAMESPACE_IRI_TRIGGERS = {
    'request_insert': ('AFTER INSERT ON service_requests', """
          INSERT INTO owner_iri_assignments SELECT 'ServiceRequest',NEW.id,coalesce((SELECT p.request_iri_base FROM owner_namespace_iris p JOIN owner_visibility_namespaces n USING(namespace_id) WHERE substr(NEW.id,1,length(n.prefix))=n.prefix),json_extract(metadata_json,'$.iri_namespace')||'requests:')||NEW.id FROM owner_store_metadata;
          INSERT INTO owner_request_visibility SELECT NEW.id,namespace_id FROM owner_visibility_namespaces WHERE substr(NEW.id,1,length(prefix))=prefix;
          UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_request_visibility WHERE request_id=NEW.id);
          UPDATE owner_read_state SET revision=revision+1;
        """),
    'case_insert': ('AFTER INSERT ON cases', """
          INSERT INTO owner_iri_assignments SELECT 'Case',NEW.id,coalesce((SELECT p.case_iri_base FROM owner_namespace_iris p JOIN owner_request_visibility v USING(namespace_id) WHERE v.request_id=NEW.service_request_id),json_extract(metadata_json,'$.iri_namespace')||'cases:')||NEW.id FROM owner_store_metadata;
          INSERT INTO owner_case_directory VALUES(NEW.id,NEW.service_request_id,json_extract(NEW.data_json,'$.created_at'),json_extract(NEW.data_json,'$.updated_at'),NEW.state,(SELECT namespace_id FROM owner_request_visibility WHERE request_id=NEW.service_request_id));
          UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_case_directory WHERE case_id=NEW.id);
          UPDATE owner_read_state SET revision=revision+1;
        """),
}


def _ensure_namespace_iris(c):
    # Explicit trusted registration upgrades old directory metadata atomically.
    # Query/read paths never invoke this setup action.
    if c.execute("SELECT 1 FROM sqlite_schema WHERE name='owner_namespace_iris'").fetchone():return
    for statement in _NAMESPACE_IRI_DDL:c.execute(statement)
    for name,(event,body) in _NAMESPACE_IRI_TRIGGERS.items():
        c.execute('DROP TRIGGER owner_'+name)
        c.execute('CREATE TRIGGER owner_'+name+' '+event+' BEGIN '+body+' END')


def _register_iri_policy(c,namespace_id,request_prefix,request_iri_base,case_iri_base):
    from .store_identity import _iri
    supplied=request_iri_base is not None
    if (supplied!=(case_iri_base is not None) or supplied and any(not _iri(base) or len(base)>3968 for base in (request_iri_base,case_iri_base))):
        raise ValueError('invalid trusted namespace IRI policy')
    existing=c.execute('SELECT request_iri_base,case_iri_base FROM owner_namespace_iris WHERE namespace_id=?',(namespace_id,)).fetchone()
    if existing:
        if supplied and existing!=(request_iri_base,case_iri_base):raise ServiceError('resource_conflict')
        return
    if supplied:
        # A late policy may preserve assigned historical aliases, but cannot
        # rename a post-cutover aggregate or create a second producer identity.
        for id,iri in c.execute("SELECT r.id,a.iri FROM service_requests r JOIN owner_iri_assignments a ON a.kind='ServiceRequest' AND a.id=r.id WHERE substr(r.id,1,?)=?",(len(request_prefix),request_prefix)):
            if iri!=request_iri_base+id:raise ServiceError('resource_conflict')
        for id,iri in c.execute("SELECT k.id,a.iri FROM cases k JOIN service_requests r ON r.id=k.service_request_id JOIN owner_iri_assignments a ON a.kind='Case' AND a.id=k.id WHERE substr(r.id,1,?)=?",(len(request_prefix),request_prefix)):
            if iri!=case_iri_base+id:raise ServiceError('resource_conflict')
    else:
        metadata=metadata_from(c)
        request_iri_base=metadata.iri_namespace+'requests:';case_iri_base=metadata.iri_namespace+'cases:'
    c.execute('INSERT INTO owner_namespace_iris VALUES(?,?,?)',(namespace_id,request_iri_base,case_iri_base))


def install_directory(connection):
    """Explicit setup scan. Values retain committed domain timestamps and IRIs."""
    if metadata_from(connection) is None: raise ServiceError("store_identity_migration_required")
    if connection.execute("SELECT 1 FROM sqlite_schema WHERE name='owner_case_directory'").fetchone(): return
    statements = [
        "CREATE TABLE owner_read_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL,cursor_key TEXT NOT NULL)",
        "CREATE TABLE owner_visibility_namespaces(namespace_id TEXT PRIMARY KEY,prefix TEXT NOT NULL UNIQUE,revision INTEGER NOT NULL)",
        "CREATE TABLE owner_request_visibility(request_id TEXT PRIMARY KEY REFERENCES service_requests(id),namespace_id TEXT NOT NULL REFERENCES owner_visibility_namespaces(namespace_id))",
        "CREATE TABLE owner_case_directory(case_id TEXT PRIMARY KEY REFERENCES cases(id),request_id TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,state TEXT NOT NULL,namespace_id TEXT)",
        "CREATE TABLE owner_case_activity(case_id TEXT NOT NULL REFERENCES cases(id),ordinal INTEGER NOT NULL CHECK(ordinal>0),global_sequence INTEGER NOT NULL UNIQUE REFERENCES audit_events(sequence),PRIMARY KEY(case_id,ordinal))",
        "INSERT INTO owner_case_activity SELECT resource_id,row_number() OVER(PARTITION BY resource_id ORDER BY sequence),sequence FROM audit_events WHERE resource_kind='Case'",
        "CREATE INDEX owner_case_page ON owner_case_directory(namespace_id,created_at DESC,case_id DESC)",
        "CREATE INDEX owner_case_admin_page ON owner_case_directory(created_at DESC,case_id DESC)",
        "INSERT INTO owner_case_directory SELECT id,service_request_id,json_extract(data_json,'$.created_at'),json_extract(data_json,'$.updated_at'),state,NULL FROM cases",
    ]
    for statement in statements: connection.execute(statement)
    for statement in _NAMESPACE_IRI_DDL:connection.execute(statement)
    connection.execute("INSERT INTO owner_read_state VALUES(1,0,?)", (os.urandom(32).hex(),))
    # Ownership assignment is an insert-time policy. Existing unknown rows never
    # acquire guessed IRIs; only the explicit private migration map assigns them.
    triggers = [
        ("case_activity_insert", "AFTER INSERT ON audit_events WHEN NEW.resource_kind='Case'", """
          INSERT INTO owner_case_activity SELECT NEW.resource_id,coalesce(max(ordinal),0)+1,NEW.sequence FROM owner_case_activity WHERE case_id=NEW.resource_id;
          UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_case_directory WHERE case_id=NEW.resource_id);
          UPDATE owner_read_state SET revision=revision+1;
        """),
        ("request_insert", *_NAMESPACE_IRI_TRIGGERS["request_insert"]),
        ("request_update", "AFTER UPDATE ON service_requests", """
          UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_request_visibility WHERE request_id=NEW.id);
          UPDATE owner_read_state SET revision=revision+1;
        """),
        ("case_insert", *_NAMESPACE_IRI_TRIGGERS["case_insert"]),
        ("case_update", "AFTER UPDATE ON cases", """
          UPDATE owner_case_directory SET updated_at=json_extract(NEW.data_json,'$.updated_at'),state=NEW.state WHERE case_id=NEW.id;
          UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_case_directory WHERE case_id=NEW.id);
          UPDATE owner_read_state SET revision=revision+1;
        """),
    ]
    for table in ("service_outbox", "case_plan_revisions"):
        for event in ("INSERT", "UPDATE"):
            triggers.append((table + event.lower(), f"AFTER {event} ON {table}", """
                UPDATE owner_visibility_namespaces SET revision=revision+1 WHERE namespace_id IN (SELECT namespace_id FROM owner_case_directory WHERE case_id=NEW.case_id);
                UPDATE owner_read_state SET revision=revision+1;
            """))
    for name, event, body in triggers:
        connection.execute("CREATE TRIGGER owner_" + name + " " + event + " BEGIN " + body + " END")


def register_namespace(storage, namespace_id, request_prefix, *, request_iri_base=None, case_iri_base=None):
    """Owner-local projection registration, not a grant or public query option."""
    if not identifier(namespace_id) or not isinstance(request_prefix, str) or not 1 <= len(request_prefix) <= 128 or not identifier(request_prefix):
        raise ValueError("invalid trusted namespace registration")
    def register(tx):
        c = tx._connection
        install_directory(c)
        _ensure_namespace_iris(c)
        prior = c.execute("SELECT prefix FROM owner_visibility_namespaces WHERE namespace_id=?", (namespace_id,)).fetchone()
        if prior:
            if prior[0] != request_prefix: raise ServiceError("resource_conflict")
            _register_iri_policy(c,namespace_id,request_prefix,request_iri_base,case_iri_base)
            return
        for (prefix,) in c.execute("SELECT prefix FROM owner_visibility_namespaces"):
            if prefix.startswith(request_prefix) or request_prefix.startswith(prefix): raise ServiceError("resource_conflict")
        c.execute("INSERT INTO owner_visibility_namespaces VALUES(?,?,0)", (namespace_id, request_prefix))
        _register_iri_policy(c,namespace_id,request_prefix,request_iri_base,case_iri_base)
        c.execute("INSERT INTO owner_request_visibility SELECT r.id,? FROM service_requests r JOIN owner_iri_assignments a ON a.kind='ServiceRequest' AND a.id=r.id WHERE substr(r.id,1,?)=?", (namespace_id,len(request_prefix),request_prefix))
        c.execute("UPDATE owner_case_directory SET namespace_id=? WHERE request_id IN (SELECT request_id FROM owner_request_visibility WHERE namespace_id=?) AND case_id IN (SELECT id FROM owner_iri_assignments WHERE kind='Case')", (namespace_id,namespace_id))
    storage.transact(register)


class CaseReads:
    def __init__(self, service): self.service = service

    def execute(self, raw, evidence=None):
        query = QueryV2.parse(raw)
        def read(tx):
            verifier = self.service.read_verifier
            if verifier is None: raise ServiceError("forbidden")
            verified = verifier.verify_read(query, evidence, self.service.clock())
            now = self.service.clock()
            if not isinstance(verified, VerifiedReadCall) or not isinstance(verified.scope, ReadScope): raise ServiceError("forbidden")
            authorize(verified.call, query, now, allow_local_dev=self.service.allow_local_dev)
            if query.operation not in verified.scope.operations: raise ServiceError("forbidden")
            self.service._admit_replay(tx, query, verified.call)
            metadata = metadata_from(tx._connection)
            if metadata is None: raise ServiceError("store_identity_migration_required")
            identity = {"store_id": metadata.store_id,"dataset_epoch":metadata.dataset_epoch}
            scope=verified.scope
            if scope.store_id is None and verified.call.mode != "local_dev_untrusted": raise ServiceError("forbidden")
            if scope.store_id is not None and {"store_id":scope.store_id,"dataset_epoch":scope.dataset_epoch} != identity: raise ServiceError("forbidden")
            if scope.activation_id is not None and scope.activation_id != metadata.activation_id: raise ServiceError("forbidden")
            if query.expected_store is not None and query.expected_store != identity: raise ServiceError("store_identity_mismatch")
            data = self._query(tx, query, verified, metadata, now)
            # Re-resolve current receiver authority after any extension work, in
            # the same transaction; changed subject/visibility is never exposed.
            rechecked = verifier.verify_read(query, evidence, self.service.clock())
            if not isinstance(rechecked, VerifiedReadCall) or not isinstance(rechecked.scope, ReadScope): raise ServiceError("forbidden")
            authorize(rechecked.call, query, self.service.clock(), allow_local_dev=self.service.allow_local_dev)
            if rechecked.call.subject != verified.call.subject or rechecked.scope != verified.scope: raise ServiceError("forbidden")
            return {"schema":"service.query-result.v2","request_id":query.request_id,"operation":query.operation,
                    "store":identity,"observed_at":datetime.fromtimestamp(now,UTC).isoformat(),"data":data}
        try: return self.service.storage.transact(read)
        except ServiceError as error:
            error.request_id = query.request_id
            raise

    def _context(self,c,scope):
        if not c.execute("SELECT 1 FROM sqlite_schema WHERE name='owner_case_directory'").fetchone(): raise ServiceError("unsupported_capability")
        row = c.execute("SELECT revision,cursor_key FROM owner_read_state WHERE singleton=1").fetchone()
        if row is None: raise ServiceError("storage_unavailable")
        if scope.store_wide: versions = [["store",row[0]]]
        else:
            versions=[]
            for ns in sorted(scope.namespace_ids):
                record=c.execute("SELECT revision FROM owner_visibility_namespaces WHERE namespace_id=?",(ns,)).fetchone()
                if record is None: raise ServiceError("forbidden")
                versions.append([ns,record[0]])
        key=bytes.fromhex(row[1])
        revision=hmac.new(key,canonical([scope.authority_epoch,versions]).encode(),hashlib.sha256).hexdigest()
        return key,revision

    @staticmethod
    def _visible(c,kind,id,scope):
        if scope.store_wide: return
        table,column = ("owner_case_directory","case_id") if kind=="Case" else ("owner_request_visibility","request_id")
        row=c.execute("SELECT namespace_id FROM "+table+" WHERE "+column+"=?",(id,)).fetchone()
        if row is None or row[0] not in scope.namespace_ids: raise ServiceError("not_found")

    @staticmethod
    def _ref(c,kind,id):
        row=c.execute("SELECT iri FROM owner_iri_assignments WHERE kind=? AND id=?",(kind,id)).fetchone()
        return {"kind":kind,"id":id,"iri":row[0]} if row else None

    def _query(self,tx,q,v,meta,now):
        c,scope=tx._connection,v.scope
        if q.operation=="store.describe":
            return {"service":"service-management","store_id":meta.store_id,"dataset_epoch":meta.dataset_epoch,
                    "activation_id":meta.activation_id,"capabilities":["owner.store-query.v1","service.query.v2"]}
        key,revision=self._context(c,scope)
        if q.operation=="case.list": return self._list(tx,q,v,meta,now,key,revision)
        self._visible(c,q.resource.kind,q.resource.id,scope)
        if q.operation in GUARDED_READ_OPERATIONS:
            from .guarded_reads import execute
            return execute(self.service,tx,q,meta,now,verified=v,cursor_key=key)
        if q.operation=="command.result.get":
            from .guarded_contracts import parse_command
            command=parse_command(q.payload["command"])
            if command.operation not in scope.recover_operations: raise ServiceError("forbidden")
            prior=tx.find_result(v.call.subject,command.request_id)
            if prior is None: raise ServiceError("not_found")
            if prior[0]!=command.digest: raise ServiceError("idempotency_conflict")
            return {"result":prior[1],"command_digest":command.digest}
        if q.operation=="request.inspect":
            request=tx.get_request(q.resource.id)
            if request is None: raise ServiceError("not_found")
            return {"request":request.as_dict(),"request_ref":self._ref(c,"ServiceRequest",request.id)}
        case=tx.get_case(q.resource.id)
        if case is None: raise ServiceError("not_found")
        if q.operation=="case.activity":
            rows=list(c.execute("SELECT a.ordinal,e.event_json FROM owner_case_activity a JOIN audit_events e ON e.sequence=a.global_sequence WHERE a.case_id=? AND a.ordinal>? ORDER BY a.ordinal LIMIT ?",(case.id,q.payload["after_sequence"],q.payload["limit"]+1)))
            events=[]
            for sequence,raw in rows[:q.payload["limit"]]:
                event=json.loads(raw)
                events.append({"sequence":sequence,**{k:event[k] for k in ("event_id","operation","occurred_at","previous_version","version")}})
            return {"events":events,"next_sequence":events[-1]["sequence"] if events else q.payload["after_sequence"],"complete":len(rows)<=q.payload["limit"]}
        return {"case":case.as_dict(),"case_ref":self._ref(c,"Case",case.id),
                "source_request_ref":self._ref(c,"ServiceRequest",case.service_request_id),
                "redaction":{"source_details_omitted":"request.inspect" not in scope.operations,"historical_reference_unknown":self._ref(c,"Case",case.id) is None}}

    def _list(self,tx,q,v,meta,now,key,revision):
        c,p,scope=tx._connection,q.payload,v.scope
        binding={"store_id":meta.store_id,"dataset_epoch":meta.dataset_epoch,"subject":v.call.subject,
                 "authority_epoch":scope.authority_epoch,"namespaces":sorted(scope.namespace_ids),"store_wide":scope.store_wide,
                 "state":p["state"],"limit":p["limit"],"order":"created_at_desc_id_desc"}
        last=None
        if p["cursor"] is not None:
            try:
                a,b=p["cursor"].split(".")
                body=base64.urlsafe_b64decode(a+"="*(-len(a)%4))
                signature=hmac.new(key,body,hashlib.sha256).hexdigest()
                if not hmac.compare_digest(signature,b): raise ValueError()
                token=json.loads(body)
                if set(token)!={"binding","revision","last","expires"} or token["binding"]!=binding or type(token["expires"]) not in {int,float} or not math.isfinite(token["expires"]) or token["expires"]<=now: raise ValueError()
                if token["revision"]!=revision: raise ServiceError("cursor_stale")
                last=token["last"]
                if not isinstance(last,list) or len(last)!=2 or not all(isinstance(x,str) for x in last): raise ValueError()
            except ServiceError: raise
            except (ValueError,TypeError,KeyError): raise ServiceError("invalid_cursor") from None
        where,params=[],[]
        if not scope.store_wide:
            if not scope.namespace_ids: return {"rows":[],"next_cursor":None,"visibility_revision":revision,"coverage":"authorized_scope","complete":True}
            where.append("d.namespace_id IN ("+",".join("?" for _ in scope.namespace_ids)+")");params.extend(scope.namespace_ids)
        if p["state"] is not None: where.append("d.state=?");params.append(p["state"])
        if last: where.append("(d.created_at < ? OR (d.created_at = ? AND d.case_id < ?))");params.extend([last[0],last[0],last[1]])
        sql="SELECT d.case_id,d.created_at FROM owner_case_directory d"+(" WHERE "+" AND ".join(where) if where else "")+" ORDER BY d.created_at DESC,d.case_id DESC LIMIT ?"
        records=list(c.execute(sql,(*params,p["limit"]+1)));rows=[]
        for id,created_at in records[:p["limit"]]:
            case=tx.get_case(id)
            if case is None or case.created_at!=created_at: raise ServiceError("storage_unavailable")
            row={k:getattr(case,k) for k in ("id","service_request_id","obligation","state","version","created_at","updated_at","current_plan_revision_id")}
            row.update(case_ref=self._ref(c,"Case",case.id),source_request_ref=self._ref(c,"ServiceRequest",case.service_request_id))
            rows.append(row)
        cursor=None
        if len(records)>p["limit"]:
            body=canonical({"binding":binding,"revision":revision,"last":[records[p["limit"]-1][1],records[p["limit"]-1][0]],"expires":now+900}).encode()
            cursor=base64.urlsafe_b64encode(body).decode().rstrip("=")+"."+hmac.new(key,body,hashlib.sha256).hexdigest()
        return {"rows":rows,"next_cursor":cursor,"visibility_revision":revision,"coverage":"authorized_scope","complete":cursor is None}
