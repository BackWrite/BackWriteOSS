# Gateway loopback bridge

`bw-connectivity` is the first phase-4 transport increment. `bw connect <alias>`
(also `backwrite connect <alias>`) exposes a gateway on **127.0.0.1 only** and
relays native bytes over certificate-verified **TLS 1.3**. It does not expose,
store, mint, or substitute upstream database passwords. Existing gateway
authentication, authorization, masking, and approval policy still apply.

Create `$BACKWRITE_HOME/connectivity.toml`, or pass `--registry <path>`:

```toml
[aliases.staging]
host = "gateway.example.com"
port = 6400
server_name = "gateway.example.com"
tls_mode = "postgres"
ca_file = "gateway-ca.pem"
# Optional mutual TLS; both must be configured together:
# client_cert = "client.pem"
# client_key = "client.key"

[aliases.valkey]
host = "10.20.30.40"
port = 6380
server_name = "valkey-gateway.example.com"
tls_mode = "direct"
ca_file = "gateway-ca.pem"
```

Certificate paths are relative to the registry file. Omit `ca_file` to use the
public WebPKI root set; a custom CA replaces that set. Hostname/expiry/chain
verification is always enabled. There is no insecure or plaintext fallback flag.
This uses the workspace's ring crypto provider; hybrid post-quantum key exchange
is not provided by this increment.

```sh
backwrite connect staging --port 15432
backwrite connect valkey --port 16379 --max-connections 16
backwrite --json connect staging --port 0
```

The JSON readiness event contains `alias`, `local_addr`, and `transport`; it
means the **local listener** is bound, not that the remote gateway is healthy.
Remote DNS resolution and TLS verification occur per accepted local connection.
Ctrl-C stops acceptance and closes every bridge-owned local and remote socket.

## Protocol contract

- `postgres`: the bridge sends PostgreSQL's SSLRequest, requires `S`, and
  negotiates verified TLS before forwarding any local bytes. Configure the
  database client with `sslmode=disable` **only for this local loopback hop**;
  the bridge always protects the remote hop with TLS 1.3.
- `direct`: the remote endpoint must accept TLS immediately (for example a
  Valkey TLS listener or ClickHouse HTTPS listener). Use plaintext native traffic
  only on the loopback hop. This is **not** MySQL CLIENT_SSL negotiation and
  must not be pointed at a raw MySQL/MariaDB listener.
- The bridge does not terminate native authentication. Use credentials already
  supported by the chosen gateway. It does not make currently unsupported token
  substitution or OIDC identity binding work.

## Bounds and egress

Defaults: 32 active connections, 10-second DNS/connect/TLS handshake deadline,
and a one-hour **hard connection lifetime**, not an idle timeout. Excess
connections close before any remote dial. These bounds have documented CLI
overrides, with maxima of 1024 connections, 60 seconds, and 24 hours.

Only registry-configured gateways are dialed. Every resolved IP is validated;
any prohibited answer rejects the whole resolution. The already-validated
addresses are dialed directly without resolving again. Loopback, unspecified,
multicast, link-local and known metadata addresses (including mapped IPv6)
are denied. `allow_loopback = true` permits an intentionally local gateway;
it never permits metadata/link-local endpoints. RFC1918 and ULA nodes are
permitted because VPC gateways are an intended use. This guard protects **this
bridge's gateway dials only**; it is not the phase-4.5 upstream-wide HTTP/gRPC/
DuckDB egress firewall.

Registry entries deliberately reject unknown fields, including passwords.
This registry is a transport alias map, not a credential vault or arbitrary
upstream routing policy. Protect production client keys with filesystem ACLs;
never use the test fixtures for deployments.

## Remaining phase-4 work

Virtual URI/token exports, authenticated alias routing, protocol-safe pooling,
replica health/lag routing, OIDC/PKCE and tenant isolation, vault credential
substitution, upstream-wide egress enforcement, per-IP/tunnel rate budgets, and
Tailscale/OpenZiti/Cloudflare/cloud-peering connectors remain separate work.
No phase-4 completion checkbox is closed by this transport increment.
