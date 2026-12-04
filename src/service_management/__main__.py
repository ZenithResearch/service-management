import argparse
import json
import signal

from .composition import CompositionConfig, build_application
from .native_authority import FileReceiverPolicy, NativeSecSHelper, SecSServiceAuthorityVerifier
from .queries_v2 import ScopedReadVerifier
from .scoped_read_policy import FileScopedReadPolicy
from .http_api import make_server
from .errors import ServiceError
from .wallet_service_authority import CastaliaWalletReplacementAuthority, CastaliaWalletRuntimeAuthority


def main(*, frank_ack_reader=None, matrix_event_reader=None):
    """Start Service with optional trusted evidence readers from its owner composition."""
    parser = argparse.ArgumentParser(description="Canonical service command API; production authority defaults to deny.")
    parser.add_argument("--database", required=True)
    parser.add_argument("--identity-mode",choices=["legacy","required"],default="legacy",help="require previously admitted owner dataset identity")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--environment", choices=["production", "development", "test"], default="production")
    parser.add_argument("--local-dev-untrusted", action="store_true")
    parser.add_argument("--native-verifier", help="absolute operator-pinned verification-only helper path")
    parser.add_argument("--native-verifier-sha256", help="reviewed SHA-256 of helper bytes")
    parser.add_argument("--receiver-policy", help="absolute receiver-owned service.receiver-policy.v1 file")
    parser.add_argument("--read-scope-policy", help="absolute owner-private service.scoped-read-policy.v1 file")
    parser.add_argument("--semantic-root",help="already-enabled private authoritative semantic object root")
    parser.add_argument("--guarded-store",help="explicit JSON Service store_id/dataset_epoch/activation_id binding for guarded commands")
    parser.add_argument("--procedure-origin-config", help="absolute owner-private Procedure publication read selection")
    parser.add_argument("--procedure-origin-config-sha256", help="reviewed SHA-256 of Procedure publication read selection")
    parser.add_argument("--matrix-evidence-config", help="absolute owner-private Case Matrix evidence reader selection")
    parser.add_argument("--matrix-evidence-config-sha256", help="reviewed SHA-256 of Case Matrix evidence reader selection")
    parser.add_argument("--matrix-dispatch-review", help="absolute owner-private pre-send Matrix dispatch review")
    parser.add_argument("--matrix-dispatch-review-sha256", help="SHA-256 of the exact reviewed Matrix intent")
    parser.add_argument("--runtime-store",help="explicit JSON Runtime store_id/dataset_epoch/activation_id binding")
    parser.add_argument("--runtime-endpoint", help="explicit credential-free public runtime origin")
    parser.add_argument("--projection-database", help="separate disposable service progress store")
    parser.add_argument("--poll-runtime", action="store_true", help="start bounded durable outbox and projection workers")
    parser.add_argument("--rebuild-projection", action="store_true", help="explicitly rebuild derived progress from retained cursor zero")
    parser.add_argument("--poll-interval", type=float, default=1)
    parser.add_argument("--max-backoff", type=float, default=30)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--projection-pages", type=int, default=4)
    parser.add_argument("--runtime-timeout", type=float, default=5)
    parser.add_argument("--runtime-wallet-command", help="absolute operator-pinned Castalia Wallet command path")
    parser.add_argument("--runtime-wallet-command-sha256", help="reviewed SHA-256 of Wallet command bytes")
    parser.add_argument("--runtime-wallet-configuration", help="absolute owner-private application=runtime configuration")
    parser.add_argument("--runtime-wallet-configuration-sha256", help="reviewed SHA-256 of Runtime Wallet configuration")
    parser.add_argument("--replacement-wallet-command")
    parser.add_argument("--replacement-wallet-command-sha256")
    parser.add_argument("--replacement-wallet-configuration")
    parser.add_argument("--replacement-wallet-configuration-sha256")
    args = parser.parse_args()
    native = (args.native_verifier, args.native_verifier_sha256, args.receiver_policy)
    if any(native) and (not all(native) or args.local_dev_untrusted):
        parser.error("native verifier, digest and receiver policy must be supplied together without local development authority")
    if args.read_scope_policy and (not all(native) or args.identity_mode != "required"):
        parser.error("scoped reads require native receiver verification and required dataset identity")
    if args.guarded_store and not all(native):
        parser.error("guarded activation requires native receiver verification")
    matrix_evidence = (args.matrix_evidence_config, args.matrix_evidence_config_sha256)
    dispatch_review = (args.matrix_dispatch_review,args.matrix_dispatch_review_sha256)
    if any(dispatch_review) and (not all(dispatch_review) or not all(native) or not args.guarded_store
                                  or not args.semantic_root or args.identity_mode != "required"):
        parser.error("Matrix dispatch admission requires a pinned reviewed guarded Service owner")
    if any(matrix_evidence) and (not all(matrix_evidence) or not all(native) or not args.guarded_store
                                 or not args.semantic_root or args.identity_mode != "required"
                                 or frank_ack_reader is not None or matrix_event_reader is not None):
        parser.error("Case Matrix evidence selection requires a pinned guarded Service owner and one reader source")
    if frank_ack_reader is not None or matrix_event_reader is not None:
        if (not all(native) or not args.guarded_store or not args.semantic_root or args.identity_mode != "required"
                or not callable(getattr(frank_ack_reader, "read_ack", None))
                or matrix_event_reader is not None and not callable(getattr(matrix_event_reader, "read_event", None))):
            parser.error("Case Matrix evidence readers require a guarded semantic owner, a Frank ACK reader and native verification")
    procedure_origin = (args.procedure_origin_config, args.procedure_origin_config_sha256)
    if any(procedure_origin) and (not all(procedure_origin) or not args.guarded_store or not args.runtime_store):
        parser.error("Procedure publication reads require an exact guarded Service and Runtime selection")
    runtime_native = (args.runtime_wallet_command, args.runtime_wallet_command_sha256,
                      args.runtime_wallet_configuration, args.runtime_wallet_configuration_sha256)
    if any(runtime_native) and (not all(runtime_native) or not args.runtime_endpoint
                                or args.local_dev_untrusted):
        parser.error("runtime Wallet command, digests and configuration require a runtime endpoint and production authority")
    replacement_native=(args.replacement_wallet_command,args.replacement_wallet_command_sha256,
                        args.replacement_wallet_configuration,args.replacement_wallet_configuration_sha256)
    if any(replacement_native) and (not all(replacement_native) or not all(runtime_native) or not args.guarded_store or not args.runtime_store):
        parser.error("replacement continuation requires pinned Service worker and Runtime authority on the reviewed owners")
    inbound = read_verifier = None
    try:
        if all(native):
            policy = FileReceiverPolicy(args.receiver_policy)
            policy()
            inbound = SecSServiceAuthorityVerifier(NativeSecSHelper(args.native_verifier, args.native_verifier_sha256), policy)
            if args.read_scope_policy:
                read_policy = FileScopedReadPolicy(args.read_scope_policy)
                read_policy.load()
                read_verifier = ScopedReadVerifier(inbound, read_policy)
        runtime_authority = CastaliaWalletRuntimeAuthority(
            executable=args.runtime_wallet_command,
            executable_sha256=args.runtime_wallet_command_sha256,
            configuration=args.runtime_wallet_configuration,
            configuration_sha256=args.runtime_wallet_configuration_sha256,
            timeout=args.runtime_timeout,
        ) if all(runtime_native) else None
        runtime_store=json.loads(args.runtime_store) if args.runtime_store else None
        guarded_store=json.loads(args.guarded_store) if args.guarded_store else None
        if all(matrix_evidence):
            from .owner_matrix_evidence import load_matrix_evidence_readers
            frank_ack_reader, matrix_event_reader = load_matrix_evidence_readers(*matrix_evidence, expected_store=guarded_store)
        replacement_authority = CastaliaWalletReplacementAuthority(executable=replacement_native[0],executable_sha256=replacement_native[1],
            configuration=replacement_native[2],configuration_sha256=replacement_native[3],expected_store=guarded_store,
            timeout=args.runtime_timeout) if all(replacement_native) else None
        procedure_origin_reader = None
        if all(procedure_origin):
            from .owner_procedure_reader import load_procedure_origin_reader
            procedure_origin_reader = load_procedure_origin_reader(*procedure_origin, timeout=args.runtime_timeout)
        config = CompositionConfig(args.database,semantic_root=args.semantic_root,runtime_store=runtime_store, identity_mode=args.identity_mode, environment=args.environment, local_dev_untrusted=args.local_dev_untrusted,
            guarded_store=guarded_store, require_guarded_activation=all(native),
            poll_replacements=replacement_authority is not None,
            runtime_endpoint=args.runtime_endpoint, projection_database=args.projection_database, poll_runtime=args.poll_runtime,
            rebuild_projection=args.rebuild_projection, poll_interval=args.poll_interval, max_backoff=args.max_backoff,
            batch_size=args.batch_size, projection_pages=args.projection_pages, runtime_timeout=args.runtime_timeout)
        application = build_application(config, inbound_verifier=inbound, read_verifier=read_verifier,
                                        runtime_authority=runtime_authority, procedure_origin_reader=procedure_origin_reader,
                                        replacement_authority=replacement_authority, frank_ack_reader=frank_ack_reader,
                                        matrix_event_reader=matrix_event_reader)
        dispatch_admission = None
        if all(dispatch_review):
            from .matrix_dispatch_admission import CaseMatrixAdmission, CaseMatrixAdmissionSocket
            dispatch_admission = CaseMatrixAdmissionSocket(CaseMatrixAdmission(*dispatch_review,application.service,guarded_store))
    except (OSError, ValueError, TypeError, KeyError, ImportError, ServiceError):
        parser.error("invalid service-owned composition or authority configuration")
    server = make_server(application.ingress, port=args.port)
    server.timeout = .2
    server.daemon_threads = False  # Drain accepted HTTP requests on clean exit.
    def stop(signum, frame):
        application.stopped.set()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, stop)
    authority_mode = "local_dev_untrusted" if args.local_dev_untrusted else "native_receiver_unqualified" if all(native) else "default_deny"
    print(f"service-management on 127.0.0.1:{server.server_port}; authority={authority_mode}", flush=True)
    try:
        if dispatch_admission is not None:
            dispatch_admission.start()
        application.start()
        while not application.stopped.is_set():
            server.handle_request()
    finally:
        try:
            try:
                if dispatch_admission is not None:
                    dispatch_admission.close()
            finally:
                application.stop()
        finally:
            server.server_close()


if __name__ == "__main__":
    main()
