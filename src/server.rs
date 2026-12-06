//! Unix-socket gRPC server, bounded RPC deadlines, and the readiness probe.

use std::{path::Path, time::Duration};

use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

use crate::{
    driver::Service,
    generated::credentials::v1::{
        GetCredentialDriverCapabilitiesRequest, credential_driver_client::CredentialDriverClient,
        credential_driver_server::CredentialDriverServer,
    },
    generated::extension::v1::{PeerMetadata, ProtocolVersion},
};

/// Bound every RPC so a wedged backend cannot hold a gateway call open forever.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Connect to the bridge over its own socket, for the readiness probe.
#[cfg(unix)]
pub async fn channel(path: &Path) -> anyhow::Result<tonic::transport::Channel> {
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;
    use tower::service_fn;

    let path = path.to_path_buf();
    tonic::transport::Endpoint::from_static("http://[::]:1")
        .connect_with_connector(service_fn(move |_: tonic::transport::Uri| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(&path).await.map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "cannot connect to the credential socket",
                    )
                })?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|_| anyhow::anyhow!("cannot connect to the credential socket"))
}

/// Listen on a private socket, refusing symlinks, foreign-owned sockets, and
/// live listeners. The parent directory must be reserved for the gateway and
/// the bridge, and must not be world-accessible.
#[cfg(unix)]
pub async fn listen(path: &Path) -> anyhow::Result<UnixListenerStream> {
    use std::os::unix::fs::PermissionsExt;

    if !path.is_absolute() {
        anyhow::bail!("socket path must be absolute");
    }
    let directory = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("socket path has no parent directory"))?;
    tokio::fs::create_dir_all(directory)
        .await
        .map_err(|_| anyhow::anyhow!("cannot create the socket directory"))?;

    let metadata = tokio::fs::symlink_metadata(directory)
        .await
        .map_err(|_| anyhow::anyhow!("cannot inspect the socket directory"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o007 != 0
    {
        anyhow::bail!("the socket directory must be private to the gateway and the bridge");
    }

    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
                anyhow::bail!("refusing to replace an unsafe socket path");
            }
            // A live listener answers; a stale socket file does not.
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                anyhow::bail!("the credential socket is already active");
            }
            tokio::fs::remove_file(path)
                .await
                .map_err(|_| anyhow::anyhow!("cannot remove the stale socket"))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => anyhow::bail!("cannot inspect the socket path"),
    }

    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|_| anyhow::anyhow!("cannot listen on the credential socket"))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .await
        .map_err(|_| anyhow::anyhow!("cannot protect the credential socket"))?;
    Ok(UnixListenerStream::new(listener))
}

#[cfg(not(unix))]
pub async fn listen(_path: &Path) -> anyhow::Result<UnixListenerStream> {
    anyhow::bail!("this platform does not support Unix domain sockets")
}

/// Serve until the socket stream ends, then drain.
pub async fn serve(
    incoming: UnixListenerStream,
    service: Service,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    Server::builder()
        .add_service(CredentialDriverServer::with_interceptor(
            service,
            |mut request: tonic::Request<()>| {
                request.set_timeout(RPC_TIMEOUT);
                Ok(request)
            },
        ))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
        .map_err(|error| anyhow::anyhow!("credential server failed: {error}"))
}

/// Negotiate over the socket without authenticating to Vault or reading a
/// secret. Suitable as a startup probe.
#[cfg(unix)]
pub async fn probe(path: &Path) -> anyhow::Result<()> {
    let mut client = CredentialDriverClient::new(channel(path).await?);
    let response = tokio::time::timeout(
        RPC_TIMEOUT,
        client.get_capabilities(tonic::Request::new(
            GetCredentialDriverCapabilitiesRequest {
                gateway: Some(PeerMetadata {
                    protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                    implementation_name: "openshell-vault-bridge/probe".to_string(),
                    implementation_version: crate::driver::VERSION.to_string(),
                    supported_capabilities: vec![crate::driver::CONTRACT.to_string()],
                    required_capabilities: vec![crate::driver::CONTRACT.to_string()],
                }),
            },
        )),
    )
    .await
    .map_err(|_| anyhow::anyhow!("the credential socket probe timed out"))??;

    let extension = response
        .into_inner()
        .extension
        .ok_or_else(|| anyhow::anyhow!("the credential socket returned no protocol metadata"))?;
    if extension
        .protocol_version
        .map(|version| version.major != 1)
        .unwrap_or(true)
    {
        anyhow::bail!("credential socket protocol mismatch");
    }
    Ok(())
}
