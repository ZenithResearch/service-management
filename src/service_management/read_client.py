"""Owner-supported v2 client: closed shape plus request/reference association.

The owner remains authoritative for IRI assignment. These checks bind target
roles and IDs; immutable JSON-LD revision validation is a separate repository port.
"""
from jsonschema import Draft202012Validator, FormatChecker
from .contracts import Command, canonical
from .queries_v2 import QueryV2
from .read_contract import query_result_v2_schema, owner_info_schema
from .store_identity import OwnerStoreQuery


def _reference(value,kind,identifier):
    if value is not None and (value["kind"]!=kind or value["id"]!=identifier):
        raise ValueError("owner relationship target mismatch")


def _case(row):
    _reference(row["case_ref"],"Case",row["id"])
    _reference(row["source_request_ref"],"ServiceRequest",row["service_request_id"])


class ReadClient:
    def __init__(self, transport):
        self.transport=transport

    def query(self,value,evidence=None):
        action=QueryV2.parse(canonical(value).encode())
        result=self.transport("/v2/queries",canonical(action.as_dict()).encode(),evidence)
        Draft202012Validator(query_result_v2_schema(),format_checker=FormatChecker()).validate(result)
        if result["request_id"]!=action.request_id or result["operation"]!=action.operation or (action.expected_store is not None and result["store"]!=action.expected_store):
            raise ValueError("owner read response binding mismatch")
        data=result["data"]
        from .guarded_reads import OPERATIONS as GUARDED_READS
        if action.operation in GUARDED_READS:
            from .guarded_client import validate_guarded_read
            validate_guarded_read(action,result)
        elif action.operation=="store.describe":
            if data["service"]!="service-management" or any(data[k]!=result["store"][k] for k in ("store_id","dataset_epoch")):
                raise ValueError("owner descriptor identity mismatch")
        elif action.operation=="case.inspect":
            case=data["case"]
            if case["id"]!=action.resource.id:raise ValueError("owner returned a different Case")
            _case({**case,"case_ref":data["case_ref"],"source_request_ref":data["source_request_ref"]})
            if data["redaction"]["historical_reference_unknown"]!=(data["case_ref"] is None):
                raise ValueError("owner historical reference metadata mismatch")
        elif action.operation=="request.inspect":
            request=data["request"]
            if request["id"]!=action.resource.id:raise ValueError("owner returned a different Request")
            _reference(data["request_ref"],"ServiceRequest",request["id"])
        elif action.operation=="case.list":
            rows=data["rows"]
            keys=[(row["created_at"],row["id"]) for row in rows]
            if (len(rows)>action.payload["limit"] or len({row["id"] for row in rows})!=len(rows)
                    or keys!=sorted(keys,reverse=True) or data["complete"]!=(data["next_cursor"] is None)
                    or (not rows and data["next_cursor"] is not None)):
                raise ValueError("owner page coverage or order mismatch")
            for row in rows:
                _case(row)
                if action.payload["state"] is not None and row["state"]!=action.payload["state"]:
                    raise ValueError("owner page does not match state filter")
        elif action.operation=="case.activity":
            sequences=[event["sequence"] for event in data["events"]]
            if (len(sequences)>action.payload["limit"] or sequences!=sorted(set(sequences))
                    or any(sequence<=action.payload["after_sequence"] for sequence in sequences)
                    or data["next_sequence"]!=(sequences[-1] if sequences else action.payload["after_sequence"])):
                raise ValueError("owner activity coverage or order mismatch")
        elif action.operation=="command.result.get":
            from .guarded_contracts import parse_command,GuardedCommand
            original=parse_command(action.payload["command"])
            retained=data["result"]
            if (data["command_digest"]!=original.digest or retained["request_id"]!=original.request_id
                    or retained["operation"]!=original.operation):
                raise ValueError("owner recovered a different command result")
            if isinstance(original,GuardedCommand):
                from .guarded_client import validate_result
                validate_result(original,retained)
            target=retained["case"] if original.resource.kind=="Case" else retained["service_request"]
            if target is None or target["id"]!=original.resource.id:
                raise ValueError("owner recovered a different command target")
        return result

    def describe(self,value,evidence=None):
        action=OwnerStoreQuery.parse(canonical(value).encode())
        result=self.transport("/v1/store/queries",canonical(action.as_dict()).encode(),evidence)
        Draft202012Validator(owner_info_schema(),format_checker=FormatChecker()).validate(result)
        if (result["service"]!="service-management" or result["request_id"]!=action.request_id
                or (action.expected_store is not None and {k:result[k] for k in action.expected_store}!=action.expected_store)):
            raise ValueError("owner identity response binding mismatch")
        return result
