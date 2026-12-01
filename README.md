# CSC 154 DNS Security Simulation

This Python project demonstrates how a client uses a trusted public key to authenticate an IPv4 record. It uses a small table in `records.json` and a custom JSON protocol on localhost. It does not contact public DNS servers or implement the DNSSEC wire format or chain of trust.

## 1. Set up the project

Clone this repository or extract the submission ZIP. Run the commands below from the folder containing `dns_server.py`. Use Python 3.10 or newer.

**macOS or Linux**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 2. Start the server

In the first terminal, run these commands and leave the server running.

```sh
python dns_server.py --init-keys
python dns_server.py
```

The setup command creates an RSA key pair in `.dns-keys/` and prints the SHA-256 fingerprint of the public key. The server keeps `server_private.pem` locally and reuses it on later runs. Generated keys are ignored by Git.

## 3. Run the client

Open a second terminal in the same folder and activate the virtual environment again. Give the client the public key exported in step 2 as its trust anchor.

```sh
python dns_client.py www.example.com --trust-key .dns-keys/server_public.pem
python dns_client.py mail.example.com --trust-key .dns-keys/server_public.pem
python dns_client.py missing.example.com --trust-key .dns-keys/server_public.pem
```

The first two commands print verified addresses (`192.168.1.10` and `192.168.1.20`). The last command reports the unknown name without printing an IP address. If port 8053 is busy, start the server with `--port 8054` and add `--port 8054` to the client commands too.

For a separate client trust directory and demo instructions, see [CLIENT.md](CLIENT.md).

## Run the tests

```sh
python -m unittest discover -s tests -v
```

The tests cover signed answers, changes to signed fields, invalid signatures, untrusted keys, mismatched requests, and expired responses.

## Message format

One request and one response travel over each TCP connection to `127.0.0.1`. Each message is a UTF-8 JSON object preceded by a four-byte unsigned length in network byte order. The length may be at most 8,192 bytes.

- **Query:** `type` is `DNS_QUERY`. `name` is lowercase without a final dot. `record_type` is uppercase. `transaction_id` and `nonce` are independent random 32-character hexadecimal strings from the client.
- **Success:** `type` is `DNS_RESPONSE` and `status` is `SUCCESS`. The response echoes `transaction_id`, `name`, `record_type`, and `nonce`. It adds `address`, `ttl` in seconds, `issued_at` and `expires_at` in Unix seconds, `key_id`, `public_key` in PEM form, and `signature` in Base64. `key_id` is the SHA-256 hex fingerprint of the DER encoded public key.
- **Errors:** A well-formed query can return `NOT_FOUND` or `UNSUPPORTED_TYPE`, with the echoed fields and no address. An invalid request can return only `type` and `BAD_QUERY` status. Error responses are unsigned and never authorize an address.

The signed bytes are the compact, sorted-key JSON encoding of `type`, `status`, `transaction_id`, `name`, `record_type`, `nonce`, `address`, `ttl`, `key_id`, `issued_at`, and `expires_at`. The server signs with 2,048-bit RSA using PSS with SHA-256, MGF1 with SHA-256, and a 32-byte salt. The PEM and signature fields are outside the canonical record. The client compares the transmitted key and signed `key_id` against its locally configured public key and verifies the signature with that trusted key. Successful records expire 60 seconds after issuance.
