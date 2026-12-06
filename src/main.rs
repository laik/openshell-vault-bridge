//! `openshell-vault-bridge` — an external OpenShell credential driver.

mod backend;
mod config;
mod crypto;
mod driver;
mod reference;
mod resolver;
mod server;
mod storage;
mod vault;

pub mod generated {
    pub mod credentials {
        pub mod v1 {
            tonic::include_proto!("openshell.credentials.v1");
        }
    }
    pub mod datamodel {
        pub mod v1 {
            tonic::include_proto!("openshell.datamodel.v1");
        }
    }
    pub mod extension {
        pub mod v1 {
            tonic::include_proto!("openshell.extension.v1");
        }
    }
}

use std::{path::PathBuf, sync::Arc};

use clap::{Parser, Subcommand};
use config::Config;

use crate::{crypto::Codec, driver::Service, resolver::Resolver, storage::Store, vault::Vault};

#[derive(Debug, Parser)]
#[command(name = driver::NAME, version = driver::VERSION, about = "OpenShell credential driver backed by Vault")]
struct Cli {
    /// Path to the YAML configuration.
    #[arg(
        long,
        global = true,
        default_value = "/etc/openshell-vault-bridge/config.yaml"
    )]
    config: PathBuf,
    /// Serve the credential socket here instead of the configured path. The
    /// gateway appends this flag when it spawns the driver itself.
    #[arg(long, global = true)]
    bind_socket: Option<PathBuf>,
    /// Negotiate over a running socket and exit. Startup probe.
    #[arg(long, conflicts_with_all = ["bind_socket"])]
    probe_socket: Option<PathBuf>,
    /// Create or verify the storage schema, then exit.
    #[arg(long)]
    init_storage: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a new 32-byte key-encryption key. Prints base64 on stdout and
    /// writes raw bytes only when `--out` names a file.
    GenerateKey {
        /// Write the raw 32 bytes here instead of printing base64.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if let Some(Command::GenerateKey { out }) = cli.command {
        return generate_key(out.as_deref());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("openshell_vault_bridge=info,warn")
            }),
        )
        .init();

    if let Some(path) = cli.probe_socket.as_deref() {
        return server::probe(path).await;
    }

    let config = Config::load(&cli.config)?;
    let socket = cli
        .bind_socket
        .as_deref()
        .unwrap_or(&config.server.socket_path);

    let codec = Arc::new(
        Codec::new(
            load_key(&config.storage.encryption.kek_file)?,
            config.storage.encryption.kek_id.clone(),
        )
        .map_err(|_| anyhow::anyhow!("invalid storage.encryption.kekFile"))?,
    );
    let store = Arc::new(
        Store::open(
            &config.storage.sqlite.path,
            &codec,
            cli.init_storage || !config.storage.sqlite.path.exists(),
        )
        .await?,
    );

    if cli.init_storage {
        tracing::info!(path = %config.storage.sqlite.path.display(), "credential storage initialized");
        return Ok(());
    }

    let vault = Arc::new(Vault::new(&config)?);
    if config.vault.fail_fast {
        vault
            .check()
            .await
            .map_err(|error| anyhow::anyhow!("vault authentication failed: {error}"))?;
    }

    let resolver = Arc::new(Resolver::new(vault.clone(), &config));
    let service = Service::new(
        resolver,
        store,
        codec,
        config.vault.allowed_prefixes.clone(),
        config.storage.allow_managed,
    );

    let incoming = server::listen(socket).await?;
    tracing::info!(
        socket = %socket.display(),
        address = %config.vault.address,
        caching = config.cache.ttl > std::time::Duration::ZERO,
        managed_storage = config.storage.allow_managed,
        "credential driver ready"
    );

    server::serve(incoming, service, shutdown()).await
}

#[allow(clippy::manual_async_fn)]
fn shutdown() -> impl std::future::Future<Output = ()> {
    async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("draining the credential socket");
    }
}

/// Read the raw 32-byte storage key. `Codec::load` rejects anything else, so a
/// stray newline fails closed instead of silently changing the key.
fn load_key(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
    let bytes = std::fs::read(path)
        .map_err(|_| anyhow::anyhow!("cannot read the storage.encryption.kekFile"))?;
    if bytes.len() != 32 {
        anyhow::bail!("the storage.encryption.kekFile must hold exactly 32 raw bytes");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn generate_key(out: Option<&std::path::Path>) -> anyhow::Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rand::RngCore;

    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    match out {
        // Refuse to overwrite an existing key: that would orphan every record.
        Some(path) => {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(path)
                .map_err(|_| anyhow::anyhow!("cannot create {}", path.display()))?;
            file.write_all(&key)
                .map_err(|_| anyhow::anyhow!("cannot write {}", path.display()))?;
        }
        None => println!("{}", STANDARD.encode(key)),
    }
    Ok(())
}
