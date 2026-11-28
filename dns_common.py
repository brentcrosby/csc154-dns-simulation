"""Wire format and RSA signatures for the classroom DNS simulation."""

import base64
import binascii
import hashlib
import json
import re
import struct

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


HOST = "127.0.0.1"
DEFAULT_PORT = 8053
MAX_MESSAGE_BYTES = 8192
MAX_VALIDITY_SECONDS = 300
QUESTION_FIELDS = ("transaction_id", "name", "record_type", "nonce")
SIGNED_FIELDS = (
    "type", "status", *QUESTION_FIELDS, "address", "ttl", "key_id",
    "issued_at", "expires_at",
)
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
QUERY_TOKEN = re.compile(r"[0-9a-f]{32}")
RECORD_TYPE = re.compile(r"[A-Z][A-Z0-9]{0,15}")
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
)


class ProtocolError(ValueError):
    """The request or response violates the project protocol."""


def normalize_name(name):
    if not isinstance(name, str) or not name.isascii():
        raise ProtocolError("Domain must be written in ASCII.")
    name = name.lower().removesuffix(".")
    if len(name) > 253 or not all(DOMAIN_LABEL.fullmatch(label) for label in name.split(".")):
        raise ProtocolError("Invalid domain name.")
    return name


def validate_query(query):
    if query.get("type") != "DNS_QUERY":
        raise ProtocolError("Expected a DNS_QUERY.")
    name = query.get("name")
    if name != normalize_name(name):
        raise ProtocolError("Domain must be in canonical form.")
    record_type = query.get("record_type")
    if not isinstance(record_type, str) or not RECORD_TYPE.fullmatch(record_type):
        raise ProtocolError("Invalid record type.")
    for field in ("transaction_id", "nonce"):
        value = query.get(field)
        if not isinstance(value, str) or not QUERY_TOKEN.fullmatch(value):
            raise ProtocolError(f"Invalid {field}.")


def json_bytes(message):
    return json.dumps(message, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def send_message(sock, message):
    payload = json_bytes(message)
    if not 0 < len(payload) <= MAX_MESSAGE_BYTES:
        raise ProtocolError("Message is too large.")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def receive_message(sock):
    with sock.makefile("rb") as stream:
        header = stream.read(4)
        if len(header) != 4:
            raise ProtocolError("Incomplete message header.")
        (length,) = struct.unpack("!I", header)
        if not 0 < length <= MAX_MESSAGE_BYTES:
            raise ProtocolError("Invalid message length.")
        payload = stream.read(length)
        if len(payload) != length:
            raise ProtocolError("Incomplete message body.")
    try:
        message = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("Invalid JSON message.") from exc
    if not isinstance(message, dict):
        raise ProtocolError("Expected a JSON object.")
    return message


def public_key_pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_public_key(pem):
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise ProtocolError("Invalid public key PEM.") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ProtocolError("Expected an RSA public key of at least 2048 bits.")
    return key


def key_fingerprint(public_key):
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def canonical_record(response):
    try:
        signed_fields = {field: response[field] for field in SIGNED_FIELDS}
    except KeyError as exc:
        raise ProtocolError(f"Missing signed field: {exc.args[0]}.") from exc
    try:
        return json_bytes(signed_fields)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProtocolError("Invalid signed field value.") from exc


def sign_record(private_key, response):
    signature = private_key.sign(canonical_record(response), PSS, hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


def verify_signature(public_key, response):
    encoded = response.get("signature")
    if not isinstance(encoded, str) or not encoded.isascii():
        raise ProtocolError("Missing or invalid signature.")
    try:
        signature = base64.b64decode(encoded, validate=True)
        public_key.verify(signature, canonical_record(response), PSS, hashes.SHA256())
    except (binascii.Error, InvalidSignature) as exc:
        raise ProtocolError("Signature verification failed.") from exc
