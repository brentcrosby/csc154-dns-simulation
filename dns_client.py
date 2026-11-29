"""Request an IPv4 record and display it only after validation."""

import argparse
import secrets
import socket
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

from dns_common import (
    DEFAULT_PORT, HOST, MAX_VALIDITY_SECONDS, QUESTION_FIELDS, ProtocolError,
    key_fingerprint, load_public_key, normalize_name, receive_message, send_message,
    validate_query, verify_signature,
)


def new_query(name, record_type):
    query = {
        "type": "DNS_QUERY",
        "name": normalize_name(name),
        "record_type": record_type.upper(),
        "transaction_id": secrets.token_hex(16),
        "nonce": secrets.token_hex(16),
    }
    validate_query(query)
    return query


def check_response_key(response, trusted_key):
    fingerprint = key_fingerprint(trusted_key)
    pem = response.get("public_key")
    if not isinstance(pem, str) or not pem.isascii():
        raise ProtocolError("Missing or invalid server public key.")
    response_key = load_public_key(pem.encode("ascii"))
    if response.get("key_id") != fingerprint or key_fingerprint(response_key) != fingerprint:
        raise ProtocolError("The response key does not match the configured trust anchor.")


def check_validity_period(response, now):
    issued_at = response["issued_at"]
    expires_at = response["expires_at"]
    ttl = response["ttl"]
    if any(type(value) is not int for value in (issued_at, expires_at, ttl)):
        raise ProtocolError("Invalid signed timestamp or TTL.")
    if not 0 < ttl <= expires_at - issued_at <= MAX_VALIDITY_SECONDS:
        raise ProtocolError("Invalid signed validity period.")
    if now < issued_at:
        raise ProtocolError("The signature is not yet valid.")
    if now >= expires_at:
        raise ProtocolError("The signature has expired.")


def validate_response(response, query, trusted_key, now):
    if response.get("type") != "DNS_RESPONSE":
        raise ProtocolError("Expected a DNS_RESPONSE.")
    for field in QUESTION_FIELDS:
        if response.get(field) != query[field]:
            raise ProtocolError(f"The response does not match the query ({field}).")

    status = response.get("status")
    if status == "NOT_FOUND":
        raise ProtocolError("Server reports that the domain was not found (unsigned status).")
    if status == "UNSUPPORTED_TYPE":
        raise ProtocolError("Server reports that the record type is unsupported (unsigned status).")
    if status != "SUCCESS":
        raise ProtocolError("Server did not return a successful DNS answer.")
    if response["record_type"] != "A":
        raise ProtocolError("Expected an IPv4 A record.")

    check_response_key(response, trusted_key)
    verify_signature(trusted_key, response)
    check_validity_period(response, now)
    address = response["address"]
    if not isinstance(address, str):
        raise ProtocolError("The signed address is not a valid IPv4 address.")
    try:
        return str(IPv4Address(address))
    except ValueError as exc:
        raise ProtocolError("The signed address is not a valid IPv4 address.") from exc


def lookup(name, record_type, port, trusted_key):
    query = new_query(name, record_type)
    with socket.create_connection((HOST, port), timeout=3) as connection:
        send_message(connection, query)
        response = receive_message(connection)
    return query["name"], validate_response(response, query, trusted_key, int(time.time()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="domain name to look up")
    parser.add_argument("--record-type", default="A")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--trust-key", type=Path, default=Path(".dns-trust/server_public.pem"))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    try:
        trusted_key = load_public_key(args.trust_key.read_bytes())
        name, address = lookup(args.name, args.record_type, args.port, trusted_key)
    except (OSError, ProtocolError) as exc:
        print(f"Lookup failed: {exc}", file=sys.stderr)
        return 1
    print(f"Verified: {name} -> {address}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
