"""Current owner admission of one independently reviewed Frank Matrix intent."""

from hashlib import sha256
from hmac import compare_digest
import os
from socketserver import BaseRequestHandler, UnixStreamServer
import stat
from threading import Thread
from time import monotonic, time

from . import guarded_storage as gs
from .case_matrix_evidence import check_dispatch_scope, selected_release, validate_dispatch_intent
from .contracts import canonical, identifier, load_json
from .errors import ServiceError
from .guarded_service import GuardedService
from .owner_matrix_evidence import _hex, _path, _private_directory, _socket_identity
from .store_identity import _private_read, store_selector


REQUEST = "service.case-matrix-dispatch-admission.read.v1"
RESULT = "service.case-matrix-dispatch-admission.result.v1"
MAX_REQUEST = 4096
MAX_REVIEW = 262144


class CaseMatrixAdmission:
    def __init__(self, file, digest, service, expected_store, *, clock=time):
        if not _hex(digest):
            raise PermissionError("Exact Matrix dispatch review digest is required")
        self.file, self.digest, self.service = _path(file), digest, service
        self.store, self.clock = store_selector(expected_store), clock
        self.config = self._read_config()
        config = self.config
        fields = {"schema", "review_id", "subject", "expires_at_ms", "socket", "capability_file",
                  "capability_sha256", "mode", "intent", "intent_sha256"}
        if (config.keys() != fields or config["schema"] != "service.case-matrix-dispatch-review.v1"
                or not identifier(config["review_id"]) or not identifier(config["subject"])
                or config["mode"] not in ("plaintext", "megolm") or not _hex(config["capability_sha256"])
                or not _hex(config["intent_sha256"]) or service.semantic_repository is None):
            raise PermissionError("Invalid Matrix dispatch review")
        intent = config["intent"]
        validate_dispatch_intent(intent, delivery_id=intent["delivery_id"], intent_sha256=config["intent_sha256"])
        if intent["owner_scope"]["service_store"] != self.store:
            raise PermissionError("Matrix dispatch belongs to a different Service activation")
        self.socket_path, self.capability_path = _path(config["socket"]), _path(config["capability_file"])
        if (self.socket_path.parent != self.capability_path.parent or self.socket_path == self.capability_path
                or len(os.fsencode(self.socket_path)) > 100):
            raise PermissionError("Invalid private Matrix dispatch socket")
        self._capability()

    def _read_config(self):
        _private_directory(self.file.parent)
        data = _private_read(self.file, limit=MAX_REVIEW)
        if sha256(data).hexdigest() != self.digest:
            raise PermissionError("Matrix dispatch review changed")
        config = load_json(data, maximum=MAX_REVIEW)
        if type(config.get("expires_at_ms")) is not int or self.clock()*1000 >= config["expires_at_ms"]:
            raise PermissionError("Matrix dispatch review expired")
        return config

    def _capability(self):
        _private_directory(self.capability_path.parent)
        info = self.capability_path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("Unsafe Matrix dispatch capability")
        raw = _private_read(self.capability_path, limit=64)
        if len(raw) != 64 or sha256(raw).hexdigest() != self.config["capability_sha256"]:
            raise PermissionError("Matrix dispatch capability changed")
        value = raw.decode("ascii")
        if not _hex(value):
            raise PermissionError("Invalid Matrix dispatch capability")
        return value

    def _current_owner(self, tx):
        conn = tx._connection
        repository, config = self.service.semantic_repository, self.config
        scope = config["intent"]["owner_scope"]
        metadata = self.service.storage.identity.guard(conn, required=True)
        active = {key: getattr(metadata, key) for key in self.store}
        if active != self.store:
            raise PermissionError("Matrix dispatch Store activation changed")
        case = tx.get_case(scope["case_ref"]["canonical_id"])
        if case is None or case.state != "planned" or gs.lane(conn, case.id) != "guarded_v2":
            raise PermissionError("Matrix dispatch requires its released guarded Case")
        request = tx.get_request(case.service_request_id)
        if request is None:
            raise PermissionError("Matrix dispatch Request scope is unavailable")
        case_ref = repository.validate_projection(conn,"Case",case.as_dict())
        request_ref = repository.validate_projection(conn,"Request",request.as_dict())
        policy = gs.policy_ref(conn,case.id)
        policy_data = repository.read_policy(conn,policy)
        GuardedService._entity(policy_data,config["subject"])
        context = (case,request,policy,policy_data,case_ref,request_ref)
        release = selected_release(tx,context,scope["release_id"])
        if gs.retired(conn,release["event_id"]) is not None or conn.execute(
            "SELECT 1 FROM owner_replacement_intents WHERE case_id=? AND state NOT IN ('released','expired','invalidated','abandoned') LIMIT 1",
            (case.id,),
        ).fetchone() is not None:
            raise PermissionError("Matrix dispatch awaits resolution of a replacement")
        check_dispatch_scope(repository,tx,context,store=active,release=release,scope=scope,now_ms=int(self.clock()*1000))

    def read(self, request):
        config = self._read_config()
        capability = self._capability()
        if (request.keys() != {"schema","review_id","capability","transaction_id","intent_sha256"}
                or request["schema"] != REQUEST or request["review_id"] != config["review_id"]
                or not _hex(request["capability"]) or not compare_digest(request["capability"],capability)):
            raise PermissionError("Matrix dispatch review denied")
        selected = (config["intent"]["delivery_id"],config["intent_sha256"])
        if (request["transaction_id"],request["intent_sha256"]) != selected:
            raise PermissionError("Matrix dispatch transaction or intent changed")
        self.service.storage.transact(self._current_owner)
        if self._read_config() != config or not compare_digest(self._capability(),capability):
            raise PermissionError("Matrix dispatch review changed")
        return {"schema":RESULT,"review_id":config["review_id"],"intent":config["intent"],
                "intent_sha256":config["intent_sha256"],"mode":config["mode"]}


class CaseMatrixAdmissionSocket:
    def __init__(self, admission):
        self.admission = admission
        self.server = self.thread = self.identity = None

    def start(self):
        endpoint = self.admission.socket_path
        _private_directory(endpoint.parent)

        admission = self.admission

        class Handler(BaseRequestHandler):
            def handle(self):
                connection, deadline = self.request, monotonic()+6
                try:
                    raw = bytearray()
                    while True:
                        connection.settimeout(max(0.01,deadline-monotonic()))
                        block = connection.recv(min(4096,MAX_REQUEST+1-len(raw)))
                        if not block:
                            break
                        raw.extend(block)
                        if len(raw)>MAX_REQUEST or monotonic()>=deadline:
                            raise ValueError("Matrix dispatch request exceeds bound")
                    result = admission.read(load_json(bytes(raw)))
                except (ServiceError,OSError,ValueError,TypeError,KeyError):
                    result = {"schema":RESULT,"error":"forbidden"}
                try:
                    connection.settimeout(max(0.01,deadline-monotonic()))
                    connection.sendall(canonical(result).encode("utf-8"))
                except OSError:
                    pass

        self.server = UnixStreamServer(os.fspath(endpoint),Handler)
        try:
            created = endpoint.lstat()
            if not stat.S_ISSOCK(created.st_mode) or created.st_uid != os.getuid():
                raise PermissionError("Invalid Matrix dispatch listener identity")
            self.identity = (created.st_dev,created.st_ino)
            endpoint.chmod(0o600)
            if _socket_identity(endpoint) != self.identity:
                raise PermissionError("Matrix dispatch listener changed")
            self.thread = Thread(target=self.server.serve_forever,name="case-matrix-dispatch-admission",daemon=True)
            self.thread.start()
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.server is None:
            return
        if self.thread is not None and self.thread.is_alive():
            self.server.shutdown()
            self.thread.join()
        self.server.server_close()
        endpoint = self.admission.socket_path
        try:
            info = endpoint.lstat()
            if (stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
                    and self.identity == (info.st_dev,info.st_ino)):
                endpoint.unlink()
        except FileNotFoundError:
            pass
        self.server = self.thread = self.identity = None
