"""Complete handling content and SOP-owned recipients; never infer a graph from text."""
from .contracts import canonical
from .matrix_response_profile import supports_matrix_response_schema
from .semantic_profile import (SemanticError, SemanticProfile, HANDLING_SCHEMA, DIRECTORY_SCHEMA,
                               SOURCE_SCHEMA, ZN, digest, bounded_copy, fail)


def _unique_refs(refs):
    keys = [(r["store_id"], r["dataset_epoch"], r["object_id"], r["object_revision"]) for r in refs]
    if len(keys) != len(set(keys)): fail("invalid_semantic_content")


def validate_directory(value, resolve, profile=None):
    profile = profile or SemanticProfile()
    profile.validate(value, DIRECTORY_SCHEMA)
    for key, identifier in (("entities", "iri"), ("roles", "role_id"), ("routes", "route_id")):
        if len({entry[identifier] for entry in value[key]}) != len(value[key]): fail("invalid_recipient_directory")
    for ref in value["source_refs"]: resolve(ref, expected_type=ZN + "Artifact")
    entities = {e["iri"]: e for e in value["entities"]}
    roles = {r["role_id"]: r for r in value["roles"]}
    for role in roles.values():
        if len({e["iri"] for e in role["entities"]}) != len(role["entities"]): fail("invalid_recipient_directory")
        if any(entities.get(e["iri"]) != e for e in role["entities"]): fail("invalid_recipient_directory")
    for route in value["routes"]:
        if route["recipient"] is None and route["role_id"] is None: fail("invalid_recipient_directory")
        if route["recipient"] is not None and entities.get(route["recipient"]["iri"]) != route["recipient"]: fail("invalid_recipient_directory")
        if route["role_id"] is not None and route["role_id"] not in roles: fail("invalid_recipient_directory")
        if route["recipient"] is not None and route["role_id"] is not None and route["recipient"] not in roles[route["role_id"]]["entities"]: fail("invalid_recipient_directory")
        destination = route["destination"]
        if (route["transport"] == "matrix" and (not destination.startswith("!") or ":" not in destination or any(c.isspace() for c in destination))
                or route["transport"] == "local-subagent" and ("/" in destination or "\\" in destination or any(c.isspace() for c in destination))):
            fail("invalid_recipient_directory")
        pin = route["response_schema"]
        if route["transport"] == "matrix":
            supported = supports_matrix_response_schema(profile, pin)
        else:
            supported = profile.schema_hashes.get(pin["id"]) == pin["sha256"]
        if not supported: fail("unsupported_semantic_schema")
    return bounded_copy(value)


def _directory(ref, resolve, profile):
    doc = resolve(ref, expected_type=ZN + "Artifact")
    if doc["recordSchema"] != DIRECTORY_SCHEMA: fail("invalid_recipient_directory")
    return validate_directory(doc["record"], resolve, profile)


def validate_requirements(requirements, resolve, profile=None):
    profile = profile or SemanticProfile()
    if len({r["requirement_id"] for r in requirements}) != len(requirements): fail("invalid_review_requirement")
    for requirement in requirements:
        if len({e["iri"] for e in requirement["reviewer_entities"]}) != len(requirement["reviewer_entities"]): fail("invalid_review_requirement")
        if len(set(requirement["node_ids"])) != len(requirement["node_ids"]): fail("invalid_review_requirement")
        pin = requirement["evidence_schema"]
        if profile.schema_hashes.get(pin["id"]) != pin["sha256"]: fail("unsupported_semantic_schema")
        if requirement["role_source_ref"] is not None:
            directory = _directory(requirement["role_source_ref"], resolve, profile)
            if any(e not in directory["entities"] for e in requirement["reviewer_entities"]): fail("invalid_review_requirement")
    return bounded_copy(requirements)


def validate_handling_content(value, resolve, profile=None):
    """Validate complete retained content and actual reference targets together."""
    profile = profile or SemanticProfile()
    value = bounded_copy(value)
    profile.validate(value, HANDLING_SCHEMA)
    case = resolve(value["case_ref"], expected_type=ZN + "Case")
    request = resolve(value["request_ref"], expected_type=ZN + "Request")
    if (case["record"]["service_request_id"] != request["record"]["id"]
            or case["record"]["obligation"] != value["obligation"]): fail("semantic_projection_mismatch")
    _unique_refs(value["source_refs"])
    for ref in value["source_refs"]: resolve(ref, expected_type=ZN + "Artifact")
    validate_requirements(value["review_requirements"], resolve, profile)
    runtime = value["runtime"]
    if runtime is not None:
        manifest = resolve(runtime["manifest_ref"], expected_type=ZN + "Artifact")
        if manifest["recordSchema"] != SOURCE_SCHEMA or manifest["record"]["kind"] != "manifest": fail("invalid_execution_manifest")
        body = manifest["record"]["body"]
        pin = runtime["pin"]
        expected = {"process_id": pin["process_id"], "process_version": pin["process_version"], "compilation_hash": pin["compilation_hash"]}
        if (not isinstance(body, dict) or body.get("runtime_store") != runtime["runtime_store"] or body.get("pin") != expected): fail("invalid_execution_manifest")
    graph = value["handling_graph"]
    if graph is None:
        if any(r["node_ids"] for r in value["review_requirements"]): fail("invalid_handling_graph")
        return value
    nodes = {n["id"]: n for n in graph["nodes"]}
    requirements = {r["requirement_id"]: r for r in value["review_requirements"]}
    if len(nodes) != len(graph["nodes"]) or len({e["id"] for e in graph["edges"]}) != len(graph["edges"]): fail("invalid_handling_graph")
    for requirement in requirements.values():
        if any(node_id not in nodes for node_id in requirement["node_ids"]): fail("invalid_handling_graph")
    pending = {node_id: 0 for node_id in nodes}
    children = {}
    for edge in graph["edges"]:
        if edge["from"] not in nodes or edge["to"] not in nodes: fail("invalid_handling_graph")
        if edge["kind"] == "depends_on":
            pending[edge["from"]] += 1
            children.setdefault(edge["to"], []).append(edge["from"])
    queue = [key for key, count in pending.items() if count == 0]
    for key in queue:
        for child in children.get(key, []):
            pending[child] -= 1
            if pending[child] == 0: queue.append(child)
    if len(queue) != len(nodes): fail("invalid_handling_graph")
    for node in nodes.values():
        if any(req not in requirements for req in node["review_requirement_ids"]): fail("invalid_handling_graph")
        if node["kind"] == "review" and not node["review_requirement_ids"]: fail("invalid_handling_graph")
        for ref in node["content_refs"]: resolve(ref, expected_type=ZN + "Artifact")
        responsibility = node["responsibility"]
        if responsibility is None: continue
        if responsibility["entity"] is None and responsibility["role_id"] is None: fail("invalid_recipient_directory")
        directory = _directory(responsibility["source_ref"], resolve, profile)
        if responsibility["entity"] is not None and responsibility["entity"] not in directory["entities"]: fail("invalid_recipient_directory")
        role = next((r for r in directory["roles"] if r["role_id"] == responsibility["role_id"]), None)
        if responsibility["role_id"] is not None and (role is None or responsibility["entity"] is not None and responsibility["entity"] not in role["entities"]): fail("invalid_recipient_directory")
        route = responsibility["route"]
        if route is not None:
            source = _directory(route["source_ref"], resolve, profile)
            actual = next((r for r in source["routes"] if r["route_id"] == route["route_id"]), None)
            if (actual is None or actual["transport"] != route["transport"]
                    or actual["recipient"] is not None and actual["recipient"] != responsibility["entity"]
                    or actual["role_id"] is not None and (actual["role_id"] != responsibility["role_id"] or route["source_ref"] != responsibility["source_ref"])): fail("invalid_recipient_directory")
    return value


def retained_source_refs(content):
    """All declared artifact dependencies; never derives nodes or stronger provenance."""
    refs = list(content["source_refs"])
    if content["runtime"] is not None: refs.append(content["runtime"]["manifest_ref"])
    for requirement in content["review_requirements"]:
        if requirement["role_source_ref"] is not None: refs.append(requirement["role_source_ref"])
    if content["handling_graph"] is not None:
        for node in content["handling_graph"]["nodes"]:
            refs.extend(node["content_refs"])
            responsibility = node["responsibility"]
            if responsibility is not None:
                refs.append(responsibility["source_ref"])
                if responsibility["route"] is not None: refs.append(responsibility["route"]["source_ref"])
    unique = {canonical(ref): ref for ref in refs}
    return list(unique.values())
