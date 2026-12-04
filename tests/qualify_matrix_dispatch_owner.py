"""Disposable real Service owner process for the same-host dispatch qualification."""

from hashlib import sha256
from pathlib import Path
import sys
from time import time

from service_management.contracts import canonical
from service_management.matrix_dispatch_admission import CaseMatrixAdmission, CaseMatrixAdmissionSocket
from service_management.runtime_port import content_digest
from test_case_matrix_evidence import CaseMatrixEvidenceTests
import test_guarded_service as guarded
import test_matrix_sender_binding as matrix


def write(path, raw):
    path.write_text(raw,encoding="utf-8")
    path.chmod(0o600)


def run(root, endpoint, user, device):
    guarded.NOW = int(time())-2
    matrix.AT = int(guarded.NOW*1000)
    matrix.HOMESERVER = "urn:zenith:hub:homeserver:"+sha256(endpoint.encode()).hexdigest()
    test = CaseMatrixEvidenceTests()
    test.setUp()
    service = test.owner.service
    intent = test.intent
    intent["account"] = {"integration_id":"fixture-matrix","homeserver":endpoint,"homeserver_id":matrix.HOMESERVER,
                         "account_id":user,"device_id":device}
    intent_sha256 = content_digest(intent)
    capability = root/"service.cap"
    secret = "e"*64
    write(capability,secret)
    socket = root/"svc.sock"
    store = intent["owner_scope"]["service_store"]
    review = {"schema":"service.case-matrix-dispatch-review.v1","review_id":"fixture-review","subject":"operator",
              "expires_at_ms":matrix.AT+60_000,"socket":str(socket),"capability_file":str(capability),
              "capability_sha256":sha256(secret.encode()).hexdigest(),"mode":"megolm","intent":intent,"intent_sha256":intent_sha256}
    raw = canonical(review)
    selected = root/"service.json"
    write(selected,raw)
    write(root/"intent.json",canonical({"review_id":review["review_id"],"transaction_id":intent["delivery_id"],
          "intent_sha256":intent_sha256,"expires_at_ms":review["expires_at_ms"],"admission":{
          "socket":str(socket),"capability_file":str(capability),"capability_sha256":review["capability_sha256"]}}))
    owner = CaseMatrixAdmissionSocket(CaseMatrixAdmission(str(selected),sha256(raw.encode()).hexdigest(),service,store))
    try:
        owner.start()
        print("ready",flush=True)
        for command in sys.stdin:
            if command.strip() == "revoke":
                test.owner.execute(matrix.OPERATION,{"action":"revoke","request_version":4,"previous_ref":test.binding,
                                   "policy_ref":test.owner.policy,"reason":"Fixture withdrew dispatch"})
                print("revoked",flush=True)
            else:
                break
    finally:
        owner.close()
        test.doCleanups()


if __name__ == "__main__":
    run(Path(sys.argv[1]),*sys.argv[2:])
