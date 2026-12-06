//! End-to-end RPC checks against a live bridge over its own socket.
//!
//! This is the contract a gateway actually speaks: it negotiates capabilities,
//! stores a secret, and reads it back. Vault is not involved, so the reference
//! path is exercised only far enough to prove it is stored as a reference.

use std::{sync::Arc, time::Duration};

use openshell_vault_bridge::{
    config::Config,
    crypto::Codec,
    driver::Service,
    generated::{
        credentials::v1::{
            DeleteCredentialRequest, GetCredentialDriverCapabilitiesRequest,
            ResolveCredentialRequest, ResolveCredentialsRequest, StoreCredentialRequest,
            credential_driver_client::CredentialDriverClient,
        },
        extension::v1::{PeerMetadata, ProtocolVersion},
    },
    resolver::Resolver,
    server,
    storage::Store,
    vault::Vault,
};
use tokio::net::UnixListener;

/// The gateway sends the same identity on store, resolve, and delete.
fn identity() -> (&'static str, &'static str, &'static str) {
    ("workspace-a", "provider-1", "gh")
}

/// A bridge on a private socket, with caching off and managed storage enabled.
struct Harness {
    socket: std::path::PathBuf,
    _directory: tempfile::TempDir,
    _process: tokio::task::JoinHandle<()>,
}

impl Harness {
    async fn start() -> Self {
        let directory = tempfile::TempDir::new().unwrap();
        let socket = directory.path().join("bridge.sock");
        let mut config = Config::default();
        config.vault.address = "https://127.0.0.1:9".into();
        config.vault.auth.role = "openshell-gateway".into();
        config.cache.ttl = Duration::ZERO;
        config.storage.allow_managed = true;
        config.storage.sqlite.path = directory.path().join("credentials.db");
        config.storage.encryption.kek_file = directory.path().join("kek");
        config.storage.encryption.kek_id = Some("test".into());

        let key = [9u8; 32];
        std::fs::write(&config.storage.encryption.kek_file, key).unwrap();

        let codec = Arc::new(Codec::new(key, config.storage.encryption.kek_id.clone()).unwrap());
        let store = Arc::new(
            Store::open(&config.storage.sqlite.path, &codec, true)
                .await
                .unwrap(),
        );
        let vault = Arc::new(Vault::new(&config).unwrap());
        let resolver = Arc::new(Resolver::new(vault.clone(), &config));
        let service = Service::new(
            resolver.clone(),
            store,
            codec,
            vec![],
            config.storage.allow_managed,
        );

        let listener = UnixListener::bind(&socket).unwrap();
        let stream = tokio_stream::wrappers::UnixListenerStream::new(listener);
        let process = tokio::spawn(async move {
            // The harness lives until the test ends, so nothing has to shut it down.
            let _ = server::serve(stream, service, std::future::pending()).await;
        });

        Self {
            socket,
            _directory: directory,
            _process: process,
        }
    }

    async fn client(&self) -> CredentialDriverClient<tonic::transport::Channel> {
        let channel = server::channel(&self.socket).await.unwrap();
        let mut client = CredentialDriverClient::new(channel);
        // A fresh connection per call keeps the test independent of pooling.
        let _ = &mut client;
        client
    }
}

#[tokio::test]
async fn a_managed_secret_round_trips_through_the_socket() {
    let harness = Harness::start().await;
    let mut client = harness.client().await;

    let capabilities = client
        .get_capabilities(GetCredentialDriverCapabilitiesRequest {
            gateway: Some(peer()),
        })
        .await
        .unwrap()
        .into_inner();
    let extension = capabilities
        .extension
        .expect("the bridge declared its extension");
    assert_eq!(extension.implementation_name, "openshell/credential-bridge");
    assert!(
        extension
            .supported_capabilities
            .contains(&"openshell.credentials.contract".to_string()),
        "the gateway contract was not advertised"
    );

    let (workspace, provider_id, provider) = identity();
    let stored = client
        .store_credential(StoreCredentialRequest {
            provider: provider.into(),
            credential_key: "GITHUB_TOKEN".into(),
            value: "s3cret".into(),
            existing_handle: None,
            workspace: workspace.into(),
            provider_id: provider_id.into(),
            object_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let handle = stored.handle.expect("a handle");
    assert!(
        handle.handle.starts_with("db:v1:"),
        "unexpected handle {handle:?}"
    );

    let request = |workspace: &str| ResolveCredentialsRequest {
        credentials: vec![ResolveCredentialRequest {
            request_id: "1".into(),
            provider: provider.into(),
            credential_key: "GITHUB_TOKEN".into(),
            handle: Some(handle.clone()),
            workspace: workspace.into(),
            provider_id: provider_id.into(),
        }],
    };

    // Another workspace cannot read the handle: the tag binds the owner.
    let denied = client.resolve_credentials(request("workspace-b")).await;
    assert_eq!(denied.unwrap_err().code(), tonic::Code::PermissionDenied);

    let resolved = client
        .resolve_credentials(request(workspace))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resolved.credentials.len(), 1);
    assert_eq!(resolved.credentials[0].value, "s3cret");

    // Deleting twice must not block sandbox teardown.
    for _ in 0..2 {
        client
            .delete_credential(DeleteCredentialRequest {
                provider: provider.into(),
                credential_key: "GITHUB_TOKEN".into(),
                handle: Some(handle.clone()),
                workspace: workspace.into(),
                provider_id: provider_id.into(),
            })
            .await
            .unwrap();
    }
}

fn peer() -> PeerMetadata {
    PeerMetadata {
        implementation_name: "openshell/gateway".into(),
        implementation_version: "1.0.0".into(),
        protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
        supported_capabilities: vec!["openshell.credentials.contract".into()],
        required_capabilities: vec!["openshell.credentials.contract".into()],
    }
}

/// A `vault://` value must be stored as a reference, not as an opaque value:
/// the gateway routes a value to a driver only when it carries OpenShell's own
/// reference scheme, so a different scheme never reaches this code as a
/// reference and the secret is stored verbatim.
#[tokio::test]
async fn a_vault_reference_round_trips_through_the_socket() {
    let harness = Harness::start().await;
    let mut client = harness.client().await;

    let stored = client
        .store_credential(StoreCredentialRequest {
            provider: "vault".into(),
            credential_key: "DB_PASSWORD".into(),
            value: "vault://secret/data/tenant-a/db#password".into(),
            existing_handle: None,
            workspace: "default".into(),
            provider_id: "workspace-secret:tenant-a-db".into(),
            object_id: "tenant-a-db-value".into(),
        })
        .await
        .expect("store a reference")
        .into_inner();

    assert!(
        stored
            .handle
            .as_ref()
            .is_some_and(|h| h.handle.starts_with("hcv:v1:")),
        "a reference must come back as a reference handle"
    );
}
