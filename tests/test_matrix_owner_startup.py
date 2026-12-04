import unittest
from unittest.mock import patch

from service_management.__main__ import main


class InjectedOwnerStartupTests(unittest.TestCase):
    def test_guarded_host_passes_exact_private_readers_to_composition(self):
        class AckReader:
            def read_ack(self, **scope):
                raise AssertionError("startup must not read a journal ACK")

        class MatrixReader:
            def read_event(self, **scope):
                raise AssertionError("startup must not read a Matrix event")

        ack, matrix = AckReader(), MatrixReader()
        arguments = ["service", "--database", "/fixture/service.sqlite", "--identity-mode", "required",
                     "--native-verifier", "/fixture/helper", "--native-verifier-sha256", "0"*64,
                     "--receiver-policy", "/fixture/native-policy.json", "--semantic-root", "/fixture/semantic",
                     "--guarded-store", '{"store_id":"11111111-1111-4111-8111-111111111111",'
                     '"dataset_epoch":"22222222-2222-4222-8222-222222222222",'
                     '"activation_id":"33333333-3333-4333-8333-333333333333"}']

        class StopBeforeServing(Exception):
            pass

        with (patch("sys.argv",arguments), patch("service_management.__main__.FileReceiverPolicy"),
              patch("service_management.__main__.NativeSecSHelper"),
              patch("service_management.__main__.SecSServiceAuthorityVerifier"),
              patch("service_management.__main__.build_application", side_effect=StopBeforeServing) as build):
            with self.assertRaises(StopBeforeServing):
                main(frank_ack_reader=ack,matrix_event_reader=matrix)
            self.assertIs(build.call_args.kwargs["frank_ack_reader"],ack)
            self.assertIs(build.call_args.kwargs["matrix_event_reader"],matrix)

    def test_unguarded_host_cannot_install_matrix_readers(self):
        with (patch("sys.argv",["service","--database","/fixture/service.sqlite"]),
              patch("service_management.__main__.build_application") as build,
              self.assertRaises(SystemExit)):
            main(matrix_event_reader=object())
        build.assert_not_called()
