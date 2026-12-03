"""Offline optional capability check; never requires a running Runtime service."""
import hashlib
from importlib import import_module
from importlib.resources import files

from .errors import ServiceError

# Portable schema from the admitted owner SDK. This is a contract pin, not a
# substitute for verifying the installation's exact wheel/build receipt.
OWNER_GRAPH_SCHEMA_SHA256 = '57f1afd8d3fa4a1f8b37ec916ce31e6e606d921cb95e13600aeab462c6cfa376'


def require_execution_map_sdk():
    """Fail before optional setup writes if retained maps cannot be validated."""
    try:
        owner = import_module('process_runtime_client.owner')
        schema = files('process_runtime_client').joinpath('owner-runtime-v1.schema.json').read_bytes()
        if (hashlib.sha256(schema).hexdigest() != OWNER_GRAPH_SCHEMA_SHA256
                or not callable(getattr(owner, 'validate_owner_wire', None))
                or not callable(getattr(owner, 'validate_observation', None))
                or not callable(getattr(getattr(owner, 'OwnerRuntimeClient', None), 'version_graph', None))):
            raise ValueError('incompatible portable owner SDK')
    except (ImportError, OSError, AttributeError, TypeError, ValueError):
        raise ServiceError('execution_map_sdk_required') from None
    return owner
