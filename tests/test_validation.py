import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

from dns_client import new_query, validate_response
from dns_common import ProtocolError, public_key_pem
from dns_server import build_response


class ClientValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.trusted_key = cls.server_key.public_key()
        cls.other_public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()

    def setUp(self):
        self.query = new_query("WWW.Example.Com.", "a")
        self.response = build_response(
            self.query, {"www.example.com": "192.168.1.10"}, self.server_key, now=1000
        )

    def test_accepts_valid_record(self):
        self.assertEqual(self.query["name"], "www.example.com")
        self.assertEqual(validate_response(self.response, self.query, self.trusted_key, now=1001),
                         "192.168.1.10")

    def test_rejects_incorrect_signed_fields(self):
        for fields in ({"address": "192.168.1.99"}, {"ttl": 59}):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ProtocolError, "Signature verification failed"):
                    validate_response(self.response | fields, self.query, self.trusted_key, now=1001)

    def test_rejects_corrupt_or_missing_signatures(self):
        for signature in ("not base64", "AAAA", None):
            with self.subTest(signature=signature):
                with self.assertRaisesRegex(ProtocolError, "signature|Signature"):
                    validate_response(self.response | {"signature": signature}, self.query,
                                      self.trusted_key, now=1001)

    def test_rejects_response_key_outside_the_trust_anchor(self):
        other_pem = public_key_pem(self.other_public_key).decode("ascii")
        with self.assertRaisesRegex(ProtocolError, "trust anchor"):
            validate_response(self.response | {"public_key": other_pem}, self.query,
                              self.trusted_key, now=1001)

    def test_rejects_a_response_to_a_different_question_or_lookup(self):
        cases = {"name": "mail.example.com", "record_type": "AAAA",
                 "transaction_id": "f" * 32, "nonce": "f" * 32}
        for field, changed_value in cases.items():
            with self.subTest(field=field):
                with self.assertRaisesRegex(ProtocolError, field):
                    validate_response(self.response, self.query | {field: changed_value},
                                      self.trusted_key, now=1001)

    def test_rejects_outside_the_signed_validity_window(self):
        for now, message in ((999, "not yet valid"), (1060, "expired")):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ProtocolError, message):
                    validate_response(self.response, self.query, self.trusted_key, now=now)
