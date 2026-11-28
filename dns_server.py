"""Serve signed records from a small local table."""

import argparse
import json
import logging
import os
import socketserver
import time
from ipaddress import IPv4Address
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from dns_common import (
    DEFAULT_PORT, HOST, QUESTION_FIELDS, ProtocolError, key_fingerprint,
    normalize_name, public_key_pem, receive_message, send_message, sign_record,
    validate_query,
)


RECORD_TTL = 60
LOG = logging.getLogger(__name__)


def load_signing_key(key_dir):
    private_path = key_dir / "server_private.pem"
    key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ProtocolError("Expected an RSA private key of at least 2048 bits.")
    return key


def initialize_key_pair(key_dir):
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_path = key_dir / "server_private.pem"
    public_path = key_dir / "server_public.pem"
    if private_path.exists():
        private_key = load_signing_key(key_dir)
    else:
        if public_path.exists():
            raise ProtocolError("Public key already exists. Restore the private key or use a new key directory.")
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as private_file:
            private_file.write(pem)
    public_key = private_key.public_key()
    pem = public_key_pem(public_key)
    if public_path.exists():
        if public_path.read_bytes() != pem:
            raise ProtocolError("The exported public key does not match the private key.")
    else:
        with public_path.open("xb") as public_file:
            public_file.write(pem)
    return public_path, key_fingerprint(public_key)


def load_records(path):
    table = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(table, dict) or not table:
        raise ProtocolError("Records must be a nonempty object mapping domain names to IPv4 addresses.")
    records = {}
    for name, address in table.items():
        normalized = normalize_name(name)
        if normalized in records:
            raise ProtocolError(f"Duplicate record for {normalized}.")
        if not isinstance(address, str):
            raise ProtocolError(f"Expected an IPv4 address for {normalized}.")
        records[normalized] = str(IPv4Address(address))
    return records


def build_response(query, records, signing_key, now):
    validate_query(query)
    response = {"type": "DNS_RESPONSE", **{field: query[field] for field in QUESTION_FIELDS}}
    if query["record_type"] != "A":
        return {**response, "status": "UNSUPPORTED_TYPE"}
    address = records.get(query["name"])
    if address is None:
        return {**response, "status": "NOT_FOUND"}

    public_key = signing_key.public_key()
    response.update(
        status="SUCCESS", address=address, ttl=RECORD_TTL,
        issued_at=now, expires_at=now + RECORD_TTL,
        key_id=key_fingerprint(public_key),
        public_key=public_key_pem(public_key).decode("ascii"),
    )
    response["signature"] = sign_record(signing_key, response)
    return response


class QueryHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            query = receive_message(self.request)
            response = build_response(query, self.server.records, self.server.signing_key, int(time.time()))
            LOG.info("Query %s: %s %s", query["transaction_id"], query["name"], query["record_type"])
        except ProtocolError as exc:
            LOG.warning("Rejected malformed query: %s", exc)
            response = {"type": "DNS_RESPONSE", "status": "BAD_QUERY"}
        except OSError as exc:
            LOG.warning("Could not read query: %s", exc)
            return
        try:
            send_message(self.request, response)
            LOG.info("Response %s: %s", response.get("transaction_id", "-"), response["status"])
        except OSError as exc:
            LOG.warning("Could not send response: %s", exc)


class DNSServer(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, port, records, signing_key):
        self.records = records
        self.signing_key = signing_key
        super().__init__((HOST, port), QueryHandler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--records", type=Path, default=Path(__file__).with_name("records.json"))
    parser.add_argument("--key-dir", type=Path, default=Path(".dns-keys"))
    parser.add_argument("--init-keys", action="store_true", help="generate or export keys and exit")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        if args.init_keys:
            public_path, fingerprint = initialize_key_pair(args.key_dir)
            print(f"Public key: {public_path}\nSHA-256 fingerprint: {fingerprint}")
            return 0
        records = load_records(args.records)
        signing_key = load_signing_key(args.key_dir)
        with DNSServer(args.port, records, signing_key) as server:
            LOG.info("Listening on %s:%s", *server.server_address)
            server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Server stopped.")
    except FileNotFoundError as exc:
        LOG.error("%s. If the signing key is missing, run with --init-keys first.", exc)
        return 1
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
        LOG.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
