"""Owner-reviewed adapter to Hub's private original Matrix event socket."""

from hashlib import sha256
import os
from pathlib import Path
import re
import socket
import stat
import time

from .contracts import canonical, identifier, load_json
from .case_matrix_evidence import RESPONSE_TYPE
from .guarded_contracts import ref_shape, iri
from .semantic_profile import CASE_SCHEMA, ZN
from .store_identity import _private_read, store_selector

REQUEST = "zenith.hub-case-matrix-event-read.v1"
RESULT = "zenith.hub-case-matrix-event-result.v1"
MAX_RESPONSE = 65536


def _hex(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _path(value):
    if type(value) is not str or "\x00" in value:
        raise PermissionError("Invalid owner Matrix path")
    path = Path(value)
    if not path.is_absolute() or path.as_posix() != value or path.parent.resolve() != path.parent:
        raise PermissionError("Unsafe owner Matrix path")
    return path


def _private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("Matrix socket directory must be owner-private")


def _socket_identity(path):
    _private_directory(path.parent)
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise PermissionError("Unsafe owner Matrix socket")
    return info.st_dev, info.st_ino


def load_matrix_evidence_readers(file, digest, *, expected_store, timeout=8, clock=time.time):
    if not _hex(digest) or not 0 < timeout <= 10:
        raise PermissionError("Exact owner Matrix selection is required")
    path = _path(file)
    _private_directory(path.parent)

    def current():
        data = _private_read(path, limit=65536)
        if sha256(data).hexdigest() != digest:
            raise PermissionError("Owner Matrix evidence review changed")
        value = load_json(data)
        if type(value.get("expires_at_ms")) is not int or clock()*1000 >= value["expires_at_ms"]:
            raise PermissionError("Owner Matrix evidence review expired")
        return value

    config = current()
    fields = {"schema", "store", "subject", "case_ref", "expires_at_ms", "homeserver_id", "room_id",
              "socket", "capability_file", "capability_sha256", "frank_journal"}
    if (config.keys() != fields or config["schema"] != "service.case-matrix-evidence-readers.v1"
            or not identifier(config["subject"]) or store_selector(config["store"]) != store_selector(expected_store)
            or not iri(config["homeserver_id"]) or not _matrix_token(config["room_id"], "!")
            or not _hex(config["capability_sha256"])):
        raise PermissionError("Invalid owner Matrix evidence scope")
    case_ref = ref_shape(config["case_ref"])
    if (case_ref["object_type"] != ZN+"Case" or case_ref["schema_id"] != CASE_SCHEMA
            or any(case_ref[key] != config["store"][key] for key in ("store_id", "dataset_epoch"))):
        raise PermissionError("Invalid owner Matrix Case reference")
    socket_path, capability_path = _path(config["socket"]), _path(config["capability_file"])
    if socket_path.parent != capability_path.parent or socket_path == capability_path or len(os.fsencode(socket_path)) > 100:
        raise PermissionError("Invalid owner Matrix socket selection")

    def capability():
        _private_directory(capability_path.parent)
        info = capability_path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("Unsafe Matrix evidence capability")
        raw = _private_read(capability_path, limit=64)
        if len(raw) != 64 or sha256(raw).hexdigest() != config["capability_sha256"]:
            raise PermissionError("Matrix evidence capability changed")
        value = raw.decode("ascii")
        if not _hex(value):
            raise PermissionError("Invalid Matrix evidence capability")
        return value

    capability()
    from frank_executor.case_matrix_evidence import FrankCaseAckReader, CaseMatrixEventReader

    def authorize(*, subject, case_ref):
        return subject == config["subject"] and case_ref == config["case_ref"] and current() == config

    def read_authenticated_event(*, source_event, subject, case_ref):
        if (not authorize(subject=subject, case_ref=case_ref) or source_event["homeserver_id"] != config["homeserver_id"]
                or source_event["room_id"] != config["room_id"] or not _matrix_token(source_event["event_id"], "$")):
            raise PermissionError("Matrix event is outside the exact owner scope")
        identity = _socket_identity(socket_path)
        request = {"schema": REQUEST, "capability": capability(), "subject": subject,
                   "case_ref": case_ref, "source_event": source_event}
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(os.fspath(socket_path))
            if _socket_identity(socket_path) != identity:
                raise PermissionError("Matrix owner socket changed")
            connection.sendall(canonical(request).encode())
            connection.shutdown(socket.SHUT_WR)
            buffer = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Matrix evidence read timed out")
                connection.settimeout(remaining)
                data = connection.recv(min(8192, MAX_RESPONSE + 1 - len(buffer)))
                if not data:
                    break
                buffer.extend(data)
                if len(buffer) > MAX_RESPONSE:
                    raise ValueError("Matrix evidence exceeds its response bound")
        if _socket_identity(socket_path) != identity or not authorize(subject=subject, case_ref=case_ref):
            raise PermissionError("Matrix owner socket or review changed")
        if capability() != request["capability"]:
            raise PermissionError("Matrix evidence capability changed")
        result = load_json(bytes(buffer))
        if type(result) is not dict or result.get("schema") != RESULT:
            raise ValueError("Invalid Matrix owner evidence response")
        if set(result) == {"schema", "error"}:
            if result["error"] == "forbidden":
                raise PermissionError("Matrix owner denied the exact evidence read")
            raise OSError("Matrix owner evidence is unavailable")
        if set(result) != {"schema", "observation"}:
            raise ValueError("Invalid Matrix owner evidence response")
        observation = result["observation"]
        event = observation.get("event") if isinstance(observation, dict) else None
        content = event.get("content") if isinstance(event, dict) else None
        response = content.get(RESPONSE_TYPE) if isinstance(content, dict) else None
        if not isinstance(response, dict) or response.get("case_id") != case_ref["canonical_id"]:
            raise PermissionError("Matrix response belongs outside the exact Case scope")
        return observation

    return (FrankCaseAckReader(_path(config["frank_journal"]), authorize=authorize),
            CaseMatrixEventReader(authorize=authorize, read_authenticated_event=read_authenticated_event))


def _matrix_token(value, prefix):
    return (type(value) is str and 1 < len(value) <= 512 and value.startswith(prefix)
            and not re.search(r"[\s\x00-\x1f\x7f]", value))
