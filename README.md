# openshell-vault-bridge

An external [OpenShell](https://github.com/ai-openshell/openshell) credential
driver backed by HashiCorp Vault. It runs as its own process, serves the
OpenShell `CredentialDriver` gRPC contract over a Unix domain socket, and
resolves secrets **read-only** from Vault KV v2.

OpenShell needs no patch. The gateway already speaks the credential-driver
protocol to any process that will answer on a socket, so pointing
`credential_drivers` at this bridge is a configuration change, not a fork.

## What it does

- **Vault references.** A secret whose value starts with `vault://` is stored as a
  *reference* — where the value lives — and read live from Vault on every
  resolution. Rotate the value in Vault and the next resolution sees it; nothing
  in OpenShell has to be updated.
- **Dynamic injection.** Resolved values are handed to the sandbox through
  OpenShell's normal secret-injection path, so a workload never sees a Vault
  token.
- **Optional managed storage.** A value that is *not* a reference is an ordinary
  secret, envelope-encrypted at rest in the bridge's own SQLite database. This
  is off by default: a read-only Vault deployment has no business holding a
  second copy of a secret.
- **No writes to Vault.** The bridge never calls a Vault write endpoint. It logs
  in, renews its token, and reads.

## Reference format

```
vault://<mount>/data/<logical-path>#<key>
```

`vault://secret/data/tenant-a/db#password` reads the `password` field of
`tenant-a/db` from the `secret` KV v2 mount. The first `/data/` separates the
mount from the logical path, so a multi-segment mount is fine:
`vault://lob/teams/secret/data/a/b#token` has mount `lob/teams/secret`.

This is OpenShell's own reference scheme: the gateway treats a secret value as a
reference only when it carries this prefix, and that prefix match is what routes
the value to a credential driver. A different scheme would be stored verbatim and
never reach the bridge.

Segments may contain `[A-Za-z0-9_.-]`. `.` and `..` are rejected, as is anything
that would let a reference carry a query or fragment.

## Build

```shell
cargo build --release
```

The build needs no system `protoc`; the OpenShell protobuf contracts are vendored
under `proto/` and compiled with a vendored compiler.

## Wire it to a gateway

Give the gateway one external credential driver over a Unix domain socket. The
gateway can either spawn the bridge itself or connect to one already running;
both work, and the bridge accepts `--bind-socket <path>` for the first case.

```toml
[openshell.gateway]
credential_drivers = ["credential-bridge"]
default_credential_driver = "credential-bridge"

[openshell.credential_drivers.credential-bridge]
transport = "uds"
socket_path = "/run/openshell/credential-bridge.sock"
```

Then create a secret whose value is the reference:

```shell
export REF='vault://secret/data/tenant-a/db#password'
openshell secret create tenant-a-db --value-env "$REF"
```

The CLI stores the reference string. Every resolution goes to Vault.

### The storage caveat

The credential driver is the gateway's *only* credential store when one is
selected. That includes the values OpenShell mints itself — SSH host keys and
minted access tokens — not just the secrets you create. With
`allow_managed = false` those writes are refused; with it enabled they land in
the bridge's encrypted SQLite database instead of the gateway database. Decide
which you want before you switch a production gateway over, and back up the
database and the key-encryption key together.

## Configuration

`/etc/openshell-vault-bridge/config.yaml`, or wherever `--config` points. Field
names are snake_case; durations are integers in seconds. Unknown fields are
rejected rather than ignored.

```yaml
vault:
  address: https://vault.example.internal:8200
  # Enterprise gateways often serve Vault under an extra path prefix. Sent
  # before /v1/, so the read becomes <address>/<prefix>/v1/secret/data/<path>.
  api_path_prefix: lob
  namespace: ""
  auth:
    method: kubernetes          # or token_file
    mount: kubernetes
    role: openshell-gateway
    jwt_path: /var/run/secrets/kubernetes.io/serviceaccount/token
  tls:
    ca_file: /etc/openshell-tls/vault-ca/ca.crt
    insecure: false             # plaintext HTTP, loopback addresses only
  timeout: 5
  fail_fast: true
  retry:
    initial_interval: 1
    max_interval: 60
    multiplier: 2.0
    jitter: 0.2
  # Optional extra narrowing. Empty authorizes every reference: the authority is
  # the Vault policy bound to the gateway identity.
  allowed_prefixes:
    - mount: secret
      prefix: "tenant-a/"

server:
  socket_path: /run/openshell/credential-bridge.sock
  log_level: info

cache:
  ttl: 60        # 0 disables caching; every resolution reads Vault
  max_entries: 256

storage:
  backend: sqlite
  allow_managed: false
  sqlite:
    path: /data/credentials.db
  encryption:
    kek_file: /etc/openshell/kek
    kek_id: prod-2026
```

### Authentication

`method: kubernetes` logs in with the Pod's projected ServiceAccount token,
rereading it on every login so a rotation is picked up. `method: token_file`
reads a fixed token from `jwt_path` and renews it when Vault marks the lease
renewable. Either way the token is renewed at `ttl - ttl/3` and the bridge logs
in again on a 401. Failures back off exponentially with jitter, capped, inside a
300-second window.

### Environments

The config is one file per process, so environments are separate deployments:
one bridge per Vault, per namespace, or per `api_path_prefix`, each with its own
socket and its own `credential_drivers` entry. Nothing in the config selects an
environment at resolution time.

### Encryption

`kek_file` holds exactly 32 raw bytes. Generate it with:

```shell
openshell-vault-bridge generate-key --out /etc/openshell/kek
```

The command refuses to overwrite an existing file. A key file that is not
exactly 32 bytes fails closed rather than being trimmed or decoded.

`--init-storage` creates or verifies the schema and exits. It refuses a database
that already exists, so it is a first-run step, not a re-initialize: point it at
a fresh path the first time, then start the bridge normally.

`kek_id` names the key inside every envelope and in a storage verifier row. A
database written under one key identifier refuses to open under another, so a
key rotation cannot silently read old records. Back up the database and the key
together; losing either makes managed credentials unrecoverable.

### Verifying a stored reference

`resolve` reads one stored reference through the same path the gateway uses —
load the handle's record, then read the field live from Vault — without serving a
socket. It is the only way to see a value, because `openshell secret get` never
prints one and `RevealSecret` is off unless the gateway sets
`enable_secret_reveal`.

```shell
openshell-vault-bridge --config /etc/credential-bridge/conf resolve \
  --handle 'hcv:v1:6ad734583fe47a5055a757bd35bb6383.IpMtea1J...' \
  --workspace default \
  --provider-id c435f40e-4b68-4aa2-8e8b-83a7c3b96c2b \
  --provider workspace-secret-c435f40e-4b68-4aa2-8e8b-83a7c3b96c2b \
  --credential-key value \
  --reveal
```

The owner fields come from the gateway's own record of the secret, so a wrong
value fails closed instead of printing something. Drop `--reveal` to check the
record and its reference without contacting Vault.

## Security boundaries

- Vault reads go direct: no HTTP proxy, no redirects, TLS 1.2 minimum, platform
  trust roots plus your `ca_file`. Plaintext HTTP is rejected for anything but a
  loopback address.
- Errors are categories, not messages. A Vault response body, request path, or
  secret value never becomes an error string, so logs cannot leak through a
  failure.
- The socket is created `0660` and the bridge checks that an existing socket is
  a socket, is owned by its own user, and is live before it binds.
- A reference handle is an HMAC over the driver name, record type, record id,
  workspace, provider, key, object, and the reference's own mount, path, and
  key. A handle cannot be replayed against a different owner, and the comparison
  is constant-time.
- Managed payloads are sealed with a per-record data key wrapped by the key
  encryption key. Nine fields are authenticated as associated data, so a record
  cannot be moved between workspaces, providers, keys, or objects.
- The cache is bounded and opt-out. A denied or missing read purges the whole
  path, and a changed or deleted reference is forgotten, with a generation bump
  so an in-flight read cannot repopulate a stale snapshot.

## Layout

| Path | Purpose |
|------|---------|
| `src/lib.rs` | Module tree and the vendored protobuf contracts |
| `src/main.rs` | The CLI |
| `src/backend.rs` | Error categories and their gRPC mapping |
| `src/config.rs` | YAML config, defaults, and validation |
| `src/crypto.rs` | Envelope encryption and handle tags |
| `src/storage.rs` | Encrypted SQLite record store |
| `src/reference.rs` | `vault://` parsing and scope checks |
| `src/resolver.rs` | Bounded, per-path read cache |
| `src/vault.rs` | Vault auth lifecycle and KV reads |
| `src/driver.rs` | The `CredentialDriver` RPC implementation |
| `src/server.rs` | Socket setup, serving, and the startup probe |
| `proto/` | Vendored OpenShell protobuf contracts |

## Tests

```shell
cargo test
cargo clippy --all-targets
```

The tests cover reference parsing and scoping, envelope round-trips and owner
binding, storage compare-and-swap, capability negotiation, identity validation,
config validation, and Vault token classification. `tests/rpc.rs` drives the real
gRPC surface over a Unix socket: it stores a credential, replays the handle from
another workspace to prove the denial, resolves it, and deletes it twice.

`tests/live_vault.rs` is the one test that talks to a real Vault. It is
`#[ignore]`d because it needs one, and it writes the secret it reads:

```shell
BRIDGE_E2E_VAULT_ADDRESS=https://vault:8443 \
BRIDGE_E2E_VAULT_TOKEN=... \
BRIDGE_E2E_VAULT_PREFIX=lob \
BRIDGE_E2E_VAULT_CA=/etc/openshell-tls/vault-ca/ca.crt \
cargo test --test live_vault -- --ignored
```

`BRIDGE_E2E_VAULT_CA` is optional; without it the test accepts any certificate,
which suits a `kubectl port-forward` to a self-signed listener. It seeds the
secret, stores the reference, resolves it, rotates the value in Vault, and
resolves again — proving the read is live and that an enterprise `api_path_prefix`
is honoured.

## Limitations

- `ListCredentials` is unimplemented. OpenShell does not call it.
- SQLite only. There is no server-side store backend.
- No metrics listener and no diagnostics endpoint.
- One environment per process.

## License

Apache-2.0. The vendored protobuf contracts in `proto/` are from OpenShell and
carry their own license.