import hashlib
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from service_management.contracts import canonical, load_json
from service_management.case_matrix_evidence import RESPONSE_TYPE
from service_management.owner_matrix_evidence import load_matrix_evidence_readers
from service_management.semantic_profile import CASE_SCHEMA, ZN


STORE = {"store_id": "11111111-1111-4111-8111-111111111111", "dataset_epoch": "22222222-2222-4222-8222-222222222222",
         "activation_id": "33333333-3333-4333-8333-333333333333"}
CASE = {"schema": "service.object-ref.v1", "store_id": STORE["store_id"], "dataset_epoch": STORE["dataset_epoch"],
        "object_id": "urn:fixture:case", "object_revision": 1, "sha256": "1"*64, "byte_length": 10,
        "object_type": ZN+"Case", "canonical_id": "fixture-case", "canonical_version": 1, "schema_id": CASE_SCHEMA,
        "schema_sha256": "2"*64, "context_id": "urn:fixture:context", "context_sha256": "3"*64,
        "definition_set_digest": "4"*64, "profile_id": "urn:fixture:profile", "profile_sha256": "5"*64}
SOURCE = {"homeserver_id": "urn:fixture:home", "room_id": "!fixture:example.test", "event_id": "$original"}


class FixtureAckReader:
    def __init__(self, journal, *, authorize):
        self.journal, self.authorize = journal, authorize


class FixtureEventReader:
    def __init__(self, *, authorize, read_authenticated_event):
        self.read_event = read_authenticated_event


class OwnerMatrixEvidenceTests(unittest.TestCase):
    def test_private_reader_accepts_only_exact_native_scope_and_uses_one_bounded_unix_exchange(self):
        with TemporaryDirectory(prefix="d1-") as raw_root:
            root = Path(raw_root).resolve()
            endpoint, capability = root/"m.sock", root/"cap"
            capability_secret = "c"*64
            capability.write_text(capability_secret)
            capability.chmod(0o600)
            config = {"schema": "service.case-matrix-evidence-readers.v1", "store": STORE, "subject": "fixture-owner",
                      "case_ref": CASE, "expires_at_ms": 2000, "homeserver_id": SOURCE["homeserver_id"], "room_id": SOURCE["room_id"],
                      "socket": str(endpoint), "capability_file": str(capability),
                      "capability_sha256": hashlib.sha256(capability_secret.encode()).hexdigest(),
                      "frank_journal": str(root/"journal.db")}
            selection = root/"review.json"
            content = canonical(config).encode()
            selection.write_bytes(content)
            selection.chmod(0o600)
            digest = hashlib.sha256(content).hexdigest()
            frank = SimpleNamespace(FrankCaseAckReader=FixtureAckReader, CaseMatrixEventReader=FixtureEventReader)
            with patch.dict("sys.modules", {"frank_executor.case_matrix_evidence": frank}):
                ack, reader = load_matrix_evidence_readers(str(selection),digest,expected_store=STORE,clock=lambda: 1)
            self.assertEqual(ack.journal,root/"journal.db")
            self.assertTrue(ack.authorize(subject="fixture-owner",case_ref=CASE))
            self.assertFalse(ack.authorize(subject="other",case_ref=CASE))
            with self.assertRaises(PermissionError):
                reader.read_event(subject="fixture-owner",case_ref=CASE,source_event=SOURCE|{"room_id":"!else:example.test"})
            with self.assertRaises(FileNotFoundError):
                reader.read_event(subject="fixture-owner",case_ref=CASE,source_event=SOURCE)

            captures = []
            message = {"homeserver_id": SOURCE["homeserver_id"], "room_id": SOURCE["room_id"],
                       "event": {"event_id": "$original", "content": {RESPONSE_TYPE: {"case_id": CASE["canonical_id"]}}}}
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
                server.bind(os.fspath(endpoint))
                endpoint.chmod(0o600)
                server.listen(1)
                server.settimeout(3)

                def serve():
                    foreign = message | {"event": message["event"] | {"content": {RESPONSE_TYPE: {"case_id": "other-case"}}}}
                    for observation in (message, foreign):
                        with server.accept()[0] as connection:
                            with connection.makefile("rb") as stream:
                                captures.append(load_json(stream.read(32768)))
                            result = {"schema": "zenith.hub-case-matrix-event-result.v1", "observation": observation}
                            connection.sendall(canonical(result).encode())

                thread = Thread(target=serve)
                thread.start()
                self.assertEqual(reader.read_event(subject="fixture-owner",case_ref=CASE,source_event=SOURCE),message)
                with self.assertRaises(PermissionError):
                    reader.read_event(subject="fixture-owner",case_ref=CASE,source_event=SOURCE)
                thread.join(3)
                self.assertFalse(thread.is_alive())
            self.assertEqual(captures,[{"schema": "zenith.hub-case-matrix-event-read.v1", "capability": capability_secret,
                                       "subject": "fixture-owner", "case_ref": CASE, "source_event": SOURCE}]*2)
            selection.write_bytes(content+b"\n")
            with self.assertRaises(PermissionError):
                ack.authorize(subject="fixture-owner",case_ref=CASE)
