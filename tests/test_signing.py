import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from dns_common import canonical_record, load_public_key, verify_signature
from dns_server import build_response, initialize_key_pair, load_signing_key


class ServerSigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.query = {
            "type": "DNS_QUERY", "name": "www.example.com", "record_type": "A",
            "transaction_id": "1" * 32, "nonce": "2" * 32,
        }
        self.records = {"www.example.com": "192.168.1.10"}

    def test_signed_response_matches_the_requested_record(self):
        response = build_response(self.query, self.records, self.key, now=1000)
        self.assertEqual(response["status"], "SUCCESS")
        self.assertEqual(response["address"], "192.168.1.10")
        self.assertEqual(response["nonce"], self.query["nonce"])
        public_key = load_public_key(response["public_key"].encode("ascii"))
        verify_signature(public_key, response)
        reordered = dict(reversed(list(response.items())))
        self.assertEqual(canonical_record(response), canonical_record(reordered))

    def test_missing_name_and_unsupported_type_return_no_address(self):
        cases = [({"name": "missing.example.com"}, "NOT_FOUND"),
                 ({"record_type": "AAAA"}, "UNSUPPORTED_TYPE")]
        for fields, status in cases:
            with self.subTest(status=status):
                response = build_response(self.query | fields, self.records, self.key, now=1000)
                self.assertEqual(response["status"], status)
                self.assertNotIn("address", response)

    def test_initializing_again_preserves_the_server_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory) / "keys"
            path, fingerprint = initialize_key_pair(key_dir)
            original_public_key = path.read_bytes()
            self.assertEqual(initialize_key_pair(key_dir), (path, fingerprint))
            self.assertEqual(path.read_bytes(), original_public_key)
            self.assertEqual(load_signing_key(key_dir).public_key().public_numbers(),
                             load_public_key(original_public_key).public_numbers())
