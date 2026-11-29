# DNS client and demo

Use the same project folder as the server. If you just received the client ZIP, put `dns_client.py`, `CLIENT.md`, and `tests/test_validation.py` in the existing repository at those paths. Keep the server files and its tests in place.

## Run a lookup

Start the server using [README.md](README.md). In a second terminal, activate the same environment, then set up the trusted public key using the server's local key export.

```sh
source .venv/bin/activate
mkdir -p .dns-trust
cp .dns-keys/server_public.pem .dns-trust/server_public.pem
python dns_client.py www.example.com
python dns_client.py mail.example.com
```

In PowerShell, after activating the environment, use `New-Item -ItemType Directory -Force .dns-trust` and `Copy-Item .dns-keys/server_public.pem .dns-trust/server_public.pem` for the key setup. Use `--trust-key PATH` if you place the trusted public key elsewhere. Copy only `server_public.pem` from a trusted source. The private key stays with the server.

The first lookup prints `Verified: www.example.com -> 192.168.1.10`. Success requires the response to match the requested name, record type, transaction ID, and nonce. The client also checks the trusted key, signature, validity period, and IPv4 address. On failure, the client reports the reason and exits with status 1 without displaying an IP address.

## Test and record the demo

For a short demo, show the server log, run the two lookups above, then run an unknown-name lookup to show the client declining to display an address.

```sh
python dns_client.py missing.example.com
```

To show a security check, run the client validation tests. They use local response fixtures and an explicit test clock to verify that the client declines invalid signatures, mismatched requests, untrusted keys, and expired records.

```sh
python -m unittest discover -s tests -p 'test_validation.py' -v
```

Run all server and client tests together with `python -m unittest discover -s tests -v`. The project uses a local clock and a directly configured trust anchor. It does not encrypt records or validate a public DNSSEC chain of trust.
