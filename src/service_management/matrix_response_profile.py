"""Additive, packaged Matrix response schemas outside the semantic object profile."""
from functools import lru_cache
from importlib.resources import files

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

from .semantic_profile import decode_document, digest, fail
from .zenith_projection import FORMAT_CHECKER


# These canonical producer bytes qualify only for Matrix response results.
_ANIMA_RESPONSES = {
    "urn:zenith:frank:anima:narrative-development:response:v1": (
        "anima-narrative-response.v1.schema.json",
        "be0cb49361aca4e17d5af687a993ceb606a5b13ac1a436bfcf21610a3fbdc751",
    ),
    "urn:zenith:frank:anima:qa:response:v1": (
        "anima-qa-response.v1.schema.json",
        "c759fd1e5114c11b73cd737c056e40878bc08bb81b86662dee5d5c58ebb0697b",
    ),
}


@lru_cache(maxsize=len(_ANIMA_RESPONSES))
def _validator(schema_id):
    filename, expected = _ANIMA_RESPONSES[schema_id]
    try:
        raw = files("service_management").joinpath("ontology", filename).read_bytes()
        if digest(raw) != expected:
            fail("unsupported_semantic_schema")
        doc = decode_document(raw)
        if doc.get("$id") != schema_id:
            fail("unsupported_semantic_schema")
        Draft202012Validator.check_schema(doc)
    except (OSError, SchemaError):
        fail("unsupported_semantic_schema")
    return Draft202012Validator(doc, format_checker=FORMAT_CHECKER)


def supports_matrix_response_schema(profile, pin):
    schema_id, expected = pin["id"], pin["sha256"]
    if schema_id in profile.schema_hashes:
        return profile.schema_hashes[schema_id] == expected
    entry = _ANIMA_RESPONSES.get(schema_id)
    if entry is None or entry[1] != expected:
        return False
    _validator(schema_id)
    return True


def validate_matrix_response(profile, pin, value):
    if not supports_matrix_response_schema(profile, pin):
        fail("unsupported_semantic_schema")
    schema_id = pin["id"]
    if schema_id in profile.schema_hashes:
        return profile.validate(value, schema_id)
    try:
        _validator(schema_id).validate(value)
    except ValidationError:
        fail("invalid_semantic_content")
    return value
