"""Owner-local explicit metadata migration; never an HTTP administrative backdoor."""
import argparse
from .store_identity import StoreIdentity, _private_json
from .contracts import canonical
from .errors import ServiceError


def main():
    parser = argparse.ArgumentParser(description="Explicit owner dataset identity migration")
    parser.add_argument("--database", required=True)
    parser.add_argument("operation", choices=("plan", "apply", "recover", "inspect", "move-plan", "restore-plan", "clone", "initialize", "descendant", "transition-inspect"))
    parser.add_argument("--plan")
    parser.add_argument("--destination")
    parser.add_argument("--expected-plan-id")
    parser.add_argument("--expected-plan-sha256")
    parser.add_argument("--mapping", help="owner-private JSON containing exact aliases and iri_assignments")
    args = parser.parse_args()
    identity = StoreIdentity(args.database)
    try:
        if args.operation == "transition-inspect":
            if not args.plan or not args.expected_plan_id or not args.expected_plan_sha256:
                parser.error("transition-inspect requires --plan, --expected-plan-id and --expected-plan-sha256")
            value = identity.transition_inspect(args.plan, expected_plan_id=args.expected_plan_id,
                                              expected_plan_sha256=args.expected_plan_sha256)
        elif args.operation == "initialize":
            from .sqlite_store import SQLiteUnitOfWork
            storage=SQLiteUnitOfWork.initialize(args.database)
            value=storage.identity.describe({"schema":"owner.store-query.v1","request_id":"owner-initialize","operation":"store.describe","expected_store":None})
        elif args.operation in {"move-plan","restore-plan"}:
            if not args.plan: parser.error("transition requires --plan")
            value=identity.transition_plan(args.operation.split("-")[0],args.plan)
        elif args.operation == "descendant":
            if not args.destination:parser.error("descendant requires --destination")
            value=identity.fresh_descendant(args.destination)
        elif args.operation == "clone":
            if not args.destination:parser.error("clone requires --destination")
            value=identity.readonly_clone(args.destination)
        elif args.operation == "plan":
            if not args.plan: parser.error("plan requires --plan")
            mapping = _private_json(args.mapping) if args.mapping else {"aliases": [], "iri_assignments": []}
            if set(mapping) != {"aliases", "iri_assignments"}: parser.error("invalid mapping fields")
            value = identity.plan(args.plan, **mapping)
        elif args.operation == "apply":
            if not args.plan: parser.error("apply requires --plan")
            plan=_private_json(args.plan)
            value = identity.transition_apply(args.plan) if plan.get("schema")=="owner.identity-transition-plan.v1" else identity.apply(args.plan)
        elif args.operation == "recover":
            value = identity.recover()
        else:
            value = identity.describe({"schema": "owner.store-query.v1", "request_id": "owner-inspect", "operation": "store.describe", "expected_store": None})
        print(canonical(value))
    except ServiceError as error:
        print(canonical(error.envelope()))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
