"""Portable wire copies must not register repeated embedded schema resources.

The immutable semantic definitions retain their IDs. Only self-contained wire
copies are flattened; a future reference-bearing definition needs an explicit
resource bundling strategy rather than silently changing its resolution base.
"""
from copy import deepcopy

_MAPS = {'properties', 'patternProperties', '$defs', 'dependentSchemas'}
_ARRAYS = {'allOf', 'anyOf', 'oneOf', 'prefixItems'}
_SINGLE = {'additionalProperties', 'unevaluatedProperties', 'propertyNames',
           'contains', 'not', 'if', 'then', 'else', 'items', 'unevaluatedItems',
           'contentSchema'}


def portable_schema(value):
    """Copy a reference-free schema, preserving only its outer resource ID.

Walk schema positions, not JSON literals inside const/enum/examples/default.
Reject references/anchors before flattening so a later definition change cannot
quietly alter reference semantics. Existing v1 exports are never passed here.
"""
    value = deepcopy(value)

    def visit(schema, *, root=False):
        if isinstance(schema, bool):
            return
        if not isinstance(schema, dict):
            raise ValueError('invalid portable schema')
        if {'$ref', '$dynamicRef', '$anchor', '$dynamicAnchor'} & schema.keys():
            raise ValueError('portable schema requires explicit reference bundling')
        if not root:
            schema.pop('$id', None)
        for keyword in _MAPS & schema.keys():
            for child in schema[keyword].values():
                visit(child)
        for keyword in _ARRAYS & schema.keys():
            for child in schema[keyword]:
                visit(child)
        for keyword in _SINGLE & schema.keys():
            visit(schema[keyword])

    visit(value, root=True)
    return value
