//! Live end-to-end check against a real Vault. Skipped unless the `BRIDGE_E2E_*`
//! variables name a reachable Vault.
//!
//! This is the only test that proves a `vault://` reference resolves through an
//! enterprise path prefix and that rotating the value in Vault is visible on the
//! next resolve. It writes the seed secret itself; the bridge never writes.
//!
//!     BRIDGE_E2E_VAULT_ADDRESS=https://vault:8443 \
//!     BRIDGE_E2E_VAULT_TOKEN=... BRIDGE_E2E_VAULT_CA=/path/ca.crt \
//!     cargo test --test live_vault -- --ignored --nocapture

use std::{path::PathBuf, sync::Arc, time::Duration};

use openshell_vault_bridge::{
    config::{AuthMethod, Config},
    crypto::Codec,
    driver::Service,
    generated::{
        credentials::v1::{
            ResolveCredentialRequest, ResolveCredentialsRequest, StoreCredentialRequest,
            credential_driver_server::CredentialDriver,
        },
        datamodel::v1::CredentialHandle,
    },
    resolver::Resolver,
    storage::Store,
    vault::Vault,
};

/// The reference under test: a tenant secret in the `secret` KV v2 mount.
const REFERENCE: &str = "vault://secret/data/tenant-a/db#password";
const HANDLE_PROVIDER: &str = "workspace-secret:tenant-a-db";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set to run the live test"))
}

struct Live {
    _directory: tempfile::TempDir,
    service: Arc<Service>,
}

impl Live {
    async fn start() -> Self {
        let directory = tempfile::TempDir::new().unwrap();
        let mut config = Config::default();
        config.vault.address = env("BRIDGE_E2E_VAULT_ADDRESS");
        if let Ok(ca) = std::env::var("BRIDGE_E2E_VAULT_CA") {
            config.vault.tls.ca_file = Some(PathBuf::from(ca));
        }
        if let Ok(prefix) = std::env::var("BRIDGE_E2E_VAULT_PREFIX") {
            config.vault.api_path_prefix = prefix;
        }
        // Plaintext HTTP is only accepted on loopback. A local port-forward to a
        // TLS listener needs `insecure`; a real deployment pins a `ca_file`.
        if std::env::var("BRIDGE_E2E_VAULT_INSECURE").is_ok() {
            config.vault.tls.insecure = true;
        }
        let token_path = directory.path().join("token");
        std::fs::write(&token_path, env("BRIDGE_E2E_VAULT_TOKEN")).unwrap();
        config.vault.auth.method = AuthMethod::TokenFile;
        config.vault.auth.jwt_path = token_path;
        config.vault.fail_fast = false;
        config.cache.ttl = Duration::ZERO;
        config.storage.allow_managed = true;
        config.storage.sqlite.path = directory.path().join("credentials.db");
        config.storage.encryption.kek_file = directory.path().join("kek");
        config.storage.encryption.kek_id = Some("e2e".into());

        let key = [7u8; 32];
        std::fs::write(&config.storage.encryption.kek_file, key).unwrap();
        let codec = Arc::new(Codec::new(key, config.storage.encryption.kek_id.clone()).unwrap());
        let store = Arc::new(
            Store::open(&config.storage.sqlite.path, &codec, true)
                .await
                .unwrap(),
        );
        let vault = Arc::new(Vault::new(&config).unwrap());
        let resolver = Arc::new(Resolver::new(vault.clone(), &config));
        let service = Arc::new(Service::new(
            resolver,
            store,
            codec,
            config.vault.allowed_prefixes.clone(),
            config.storage.allow_managed,
        ));
        Self {
            _directory: directory,
            service,
        }
    }

    async fn resolve(&self, handle: &str) -> String {
        let response = self
            .service
            .resolve_credentials(tonic::Request::new(ResolveCredentialsRequest {
                credentials: vec![ResolveCredentialRequest {
                    request_id: "1".into(),
                    provider: "vault".into(),
                    credential_key: "DB_PASSWORD".into(),
                    handle: Some(CredentialHandle {
                        driver: "credential-bridge".into(),
                        handle: handle.into(),
                        metadata: Default::default(),
                    }),
                    workspace: "default".into(),
                    provider_id: HANDLE_PROVIDER.into(),
                }],
            }))
            .await
            .expect("resolve the reference")
            .into_inner();
        response.credentials.into_iter().next().unwrap().value
    }
}

/// Write `value` to the KV v2 path the reference names. The bridge only reads.
async fn seed(value: &str) {
    let prefix = std::env::var("BRIDGE_E2E_VAULT_PREFIX").unwrap_or_default();
    let prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("/{prefix}")
    };
    // The prefix sits after /v1/, matching the bridge's own base URL.
    let url = format!(
        "{}/v1{prefix}/secret/data/tenant-a/db",
        env("BRIDGE_E2E_VAULT_ADDRESS").trim_end_matches('/')
    );
    let mut builder = reqwest::Client::builder();
    if std::env::var("BRIDGE_E2E_VAULT_INSECURE").is_ok() {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let client = builder.build().unwrap();
    let response = client
        .put(url)
        .bearer_auth(env("BRIDGE_E2E_VAULT_TOKEN"))
        .json(&serde_json::json!({ "data": { "password": value } }))
        .send()
        .await
        .expect("write the seed secret");
    assert!(
        response.status().is_success(),
        "seeding the Vault secret failed"
    );
}

/// A `vault://` secret resolves live from Vault, and rotating the value in Vault
/// is visible on the next resolve with nothing updated in OpenShell.
#[tokio::test]
#[ignore = "needs a live Vault; run with --ignored and the BRIDGE_E2E_* variables"]
async fn a_reference_resolves_live_and_sees_a_vault_rotation() {
    let live = Live::start().await;

    seed("first-value").await;
    let stored = live
        .service
        .store_credential(tonic::Request::new(StoreCredentialRequest {
            provider: "vault".into(),
            credential_key: "DB_PASSWORD".into(),
            value: REFERENCE.into(),
            existing_handle: None,
            workspace: "default".into(),
            provider_id: HANDLE_PROVIDER.into(),
            object_id: "tenant-a-db-value".into(),
        }))
        .await
        .expect("store the reference")
        .into_inner();
    let handle = stored.handle.expect("a handle").handle;
    assert!(handle.starts_with("hcv:v1:"), "unexpected handle {handle}");

    assert_eq!(live.resolve(&handle).await, "first-value");

    // Rotate behind the bridge's back. Caching is off, so the next resolve must
    // see the new value without the secret being recreated.
    seed("rotated-value").await;
    assert_eq!(live.resolve(&handle).await, "rotated-value");
}
