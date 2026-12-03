"""Adapter for the public process_runtime_client distribution only."""

from functools import lru_cache
from importlib.resources import files
import json

from .contracts import canonical
from .runtime_port import RuntimeCallError, runtime_owner_binding, expected_run_id


@lru_cache(maxsize=1)
def _query_validator():
    # The public SDK exports exact_retry for commands; queries use its packaged
    # versioned schema with the same strict JSON integer semantics.
    from jsonschema import Draft202012Validator, validators

    schema = json.loads(
        files("process_runtime_client").joinpath("runtime-v1.schema.json").read_text()
    )
    strict = validators.extend(
        Draft202012Validator,
        type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
            "integer", lambda checker, value: type(value) is int
        ),
    )
    return strict({**schema, "$ref": "#/$defs/query"})


class SDKRuntimeAdapter:
    supports_guarded_dispatch = True
    def __init__(self, client, *, cancelled=None, expected_store=None):
        from process_runtime_client import RuntimeClient, LocalDevAuthority

        if not isinstance(client, RuntimeClient):
            raise TypeError("expected the public wire-only RuntimeClient")
        self._client, self.cancelled = client, cancelled
        self._owner_binding = runtime_owner_binding(expected_store) if expected_store is not None else None
        self._owner_client = None
        self.authority_mode = (
            "local_dev_untrusted"
            if isinstance(client.authority, LocalDevAuthority)
            else "adapter_supplied"
            if client.authority
            else "default_deny"
        )

    @classmethod
    def connect(
        cls,
        endpoint,
        *,
        authority=None,
        timeout=10,
        environment="production",
        local_dev_untrusted=False,
        cancelled=None,
        expected_store=None,
    ):
        from process_runtime_client import LocalDevAuthority, RuntimeClient

        if environment not in {"production", "development", "test"}:
            raise ValueError("unknown environment")
        if environment == "production" and isinstance(authority, LocalDevAuthority):
            raise ValueError("local_dev_untrusted is prohibited in production")
        if local_dev_untrusted:
            if environment == "production" or authority is not None:
                raise ValueError(
                    "local_dev_untrusted is prohibited in production and cannot replace an authority adapter"
                )
            class ResumableLocalDevAuthority(LocalDevAuthority):
                def resume(self, request):
                    """Refresh development evidence for an exact retained intent."""
                    return self(request)

            authority = ResumableLocalDevAuthority(environment=environment)
        # Missing authority remains the SDK's explicit unauthenticated denial.
        return cls(
            RuntimeClient(endpoint, authority=authority, timeout=timeout),
            cancelled=cancelled,
            expected_store=expected_store,
        )

    def _call(self, envelope, *, command, resume=False):
        if self.cancelled is not None and self.cancelled():
            raise RuntimeCallError("runtime_unavailable", retryable=True)
        from process_runtime_client import RuntimeClientError, exact_retry

        try:
            request = json.loads(canonical(envelope))
            if command:
                request = exact_retry(request)
            elif not _query_validator().is_valid(request):
                raise RuntimeClientError("incompatible_version")
            authority = self._client.authority
            if authority is None:
                raise RuntimeClientError("unauthenticated")
            # Acquisition may block or mutate its input. Retain the validated
            # request separately and never reuse the provider's mutable copy.
            if resume:
                recover = getattr(authority, "resume", None)
                if not callable(recover):
                    raise RuntimeCallError("unknown_outcome", retryable=True, uncertain=True)
                evidence = recover(json.loads(canonical(request)))
            else:
                evidence = authority(json.loads(canonical(request)))
            if type(evidence) is not bytes:
                raise RuntimeClientError("unauthenticated")
            if self.cancelled is not None and self.cancelled():
                raise RuntimeCallError("runtime_unavailable", retryable=True)
            action = self._client.execute if command else self._client.query
            return json.loads(canonical(action(request, evidence=evidence)))
        except RuntimeClientError as error:
            # Conservatively preserve uncertainty if an older SDK could not
            # distinguish request validation from post-commit response mismatch.
            uncertain = error.uncertain or (
                command and error.code == "incompatible_version"
            )
            raise RuntimeCallError(
                error.code, retryable=error.retryable, uncertain=uncertain
            ) from None
        except (ValueError, TypeError, UnicodeError):
            raise RuntimeCallError("incompatible_version", uncertain=command) from None

    def command(self, envelope):
        return self._call(envelope, command=True)

    def resume_command(self, envelope):
        """Explicitly recover an uncertain retained command; never issue anew."""
        return self._call(envelope, command=True, resume=True)

    def query(self, envelope):
        return self._call(envelope, command=False)

    def new_command(self, operation, *, request_id, expected_version, payload):
        from process_runtime_client import command_envelope, RuntimeClientError

        try:
            return command_envelope(
                operation,
                request_id=request_id,
                expected_version=expected_version,
                payload=json.loads(canonical(payload)),
            )
        except RuntimeClientError as error:
            raise RuntimeCallError(
                error.code, retryable=False, uncertain=False
            ) from None

    @property
    def expected_store(self):
        return None if self._owner_binding is None else dict(self._owner_binding)

    def _owner_sdk(self):
        if self._owner_client is None:
            try:
                from process_runtime_client import OwnerRuntimeClient
            except ImportError:
                raise RuntimeCallError("unsupported_contract") from None
            self._owner_client = OwnerRuntimeClient(self._client.endpoint, authority=self._client.authority, timeout=self._client.timeout)
            self._owner_client.opener = self._client.opener
        return self._owner_client

    def _owner_call(self, envelope, *, operation, method, query=False, resume=False, describe=False, before_dispatch=None):
        if self.cancelled is not None and self.cancelled():
            raise RuntimeCallError("runtime_unavailable", retryable=True)
        from process_runtime_client import RuntimeClientError
        try:
            from process_runtime_client.owner import validate_owner_wire
        except ImportError:
            raise RuntimeCallError("unsupported_contract") from None
        dispatched = False
        command = not (query or describe)
        try:
            request = json.loads(canonical(envelope))
            validate_owner_wire(request, "store_query" if describe else "query" if query else "command")
            if request["operation"] != operation:
                raise RuntimeClientError("incompatible_version")
            binding = self._owner_binding
            if not describe and binding is None:
                raise RuntimeCallError("identity_required")
            if binding is not None and request["expected_store"] != {k:binding[k] for k in ("store_id", "dataset_epoch")}:
                raise RuntimeCallError("identity_mismatch")
            authority = self._client.authority
            if authority is None:
                raise RuntimeClientError("unauthenticated")
            acquire = getattr(authority, "resume", None) if resume else authority
            if not callable(acquire):
                raise RuntimeCallError("unknown_outcome", retryable=True, uncertain=True)
            owner = self._owner_sdk()
            action = getattr(owner, method, None)
            if not callable(action):
                raise RuntimeCallError("unsupported_contract")
            if not describe:
                info = self.describe_store(request_id=request["request_id"])
                if operation not in info["capabilities"]:
                    raise RuntimeCallError("unsupported_contract")
            # Only the explicit authority adapter may produce native evidence.
            # It sees a private copy; the retained request bytes stay unchanged.
            evidence = acquire(json.loads(canonical(request)))
            if type(evidence) is not bytes:
                raise RuntimeClientError("unauthenticated")
            if self.cancelled is not None and self.cancelled():
                raise RuntimeCallError("runtime_unavailable", retryable=True)
            if before_dispatch is not None:
                if not callable(before_dispatch):raise RuntimeCallError("incompatible_version")
                before_dispatch()
            if self.cancelled is not None and self.cancelled():
                raise RuntimeCallError("runtime_unavailable",retryable=True)
            dispatched = True
            if describe:
                result = owner.describe_store(request_id=request["request_id"], expected_store=request["expected_store"], evidence=evidence)
                observed = result
            else:
                result = action(request, evidence=evidence)
                observed = result["data" if query else "result"]["store"]
            if binding is not None and any(observed[k] != binding[k] for k in binding):
                raise RuntimeCallError("identity_mismatch", uncertain=command)
            if operation == "run.effect-settlement":
                data = result["data"]
                if (data["run"]["run_id"] != request["payload"]["run_id"]
                        or data["run"]["version"] != request["payload"]["expected_run_version"]
                        or data["complete"] is not True or data["cursor"] != data["high_watermark"]
                        or data["attempt_count"] != len(data["attempts"]) or data["effect_count"] != len(data["effects"])):
                    raise RuntimeClientError("incompatible_version")
                if data["settled"] and (data["blockers"] or data["run"]["state"] not in ("succeeded", "failed", "cancelled")
                        or any(a["state"] == "active" for a in data["attempts"])
                        or any(e["state"] not in ("intent", "succeeded", "failed") for e in data["effects"])):
                    raise RuntimeClientError("incompatible_version")
            elif operation in ('version.graph','run.observation'):
                from process_runtime_client.owner import validate_observation
                validate_observation(result,request)
            elif operation == "run.cancel":
                data = result["result"]
                if data["run_id"] != request["payload"]["run_id"] or data["run_version"] != request["payload"]["expected_run_version"] + 1:
                    raise RuntimeClientError("incompatible_version")
            elif operation == "handoff.consume":
                data = result["result"]
                if data["run_id"] != expected_run_id(request["payload"]) or data["pin"] != request["payload"]["pin"] or data["source_event_id"] != request["payload"]["event_id"]:
                    raise RuntimeClientError("incompatible_version")
            elif operation in ("handoff.retire", "handoff.inspect"):
                data = result["data"] if query else result["result"]
                if any(data[k] != request["payload"][k] for k in request["payload"]) or (data["disposition"] == "admitted" and data["run_id"] != expected_run_id(request["payload"])):
                    raise RuntimeClientError("incompatible_version")
            return json.loads(canonical(result))
        except RuntimeClientError as error:
            raise RuntimeCallError(error.code, retryable=error.retryable,
                uncertain=error.uncertain or (command and dispatched and error.code == "incompatible_version")) from None
        except (ValueError, TypeError, KeyError, UnicodeError):
            raise RuntimeCallError("incompatible_version", uncertain=command and dispatched) from None

    def describe_store(self, *, request_id, expected_store=None):
        if self._owner_binding is not None:
            pinned = {k:self._owner_binding[k] for k in ("store_id", "dataset_epoch")}
            if expected_store is not None and expected_store != pinned:
                raise RuntimeCallError("identity_mismatch")
            expected_store = pinned
        return self._owner_call({"schema":"owner.store-query.v1", "request_id":request_id,
            "operation":"store.describe", "expected_store":expected_store}, operation="store.describe", method="describe_store", describe=True)

    def consume_handoff(self, envelope):
        return self._owner_call(envelope, operation="handoff.consume", method="consume_handoff")

    def resume_consume_handoff(self, envelope):
        return self._owner_call(envelope, operation="handoff.consume", method="consume_handoff", resume=True)

    def cancel_run(self, envelope, *, before_dispatch=None):
        return self._owner_call(envelope, operation="run.cancel", method="cancel_run", before_dispatch=before_dispatch)

    def resume_cancel_run(self, envelope, *, before_dispatch=None):
        return self._owner_call(envelope, operation="run.cancel", method="cancel_run", resume=True, before_dispatch=before_dispatch)

    def retire_handoff(self, envelope, *, before_dispatch=None):
        return self._owner_call(envelope, operation="handoff.retire", method="retire_handoff", before_dispatch=before_dispatch)

    def resume_retire_handoff(self, envelope, *, before_dispatch=None):
        return self._owner_call(envelope, operation="handoff.retire", method="retire_handoff", resume=True, before_dispatch=before_dispatch)

    def effect_settlement(self, envelope):
        return self._owner_call(envelope, operation="run.effect-settlement", method="effect_settlement", query=True)

    def handoff_inspect(self, envelope):
        return self._owner_call(envelope, operation="handoff.inspect", method="inspect_handoff", query=True)

    def version_graph(self, envelope):
        return self._owner_call(envelope,operation='version.graph',method='version_graph',query=True)

    def run_observation(self, envelope):
        return self._owner_call(envelope,operation='run.observation',method='run_observation',query=True)
