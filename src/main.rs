//! The `openshell-vault-bridge` binary: a thin CLI over the library.

use std::{path::PathBuf, sync::Arc};

use clap::{Parser, Subcommand};
use openshell_vault_bridge::{
    config::Config,
    crypto::{Codec, Key, Kind, Owner},
    driver, driver::Service,
    reference, resolver::Resolver, server, storage::Store, vault::Vault,
};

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
    /// Read a stored reference through the same path the gateway uses: load the
    /// handle's record, then read the field live from Vault.
    Resolve {
        /// Credential handle of the form `hcv:v1:<id>.<tag>`.
        #[arg(long)]
        handle: String,
        /// Owner fields the handle tag authenticates. They must match the ones
        /// the gateway stored.
        #[arg(long, default_value = "default")]
        workspace: String,
        #[arg(long, default_value = "default")]
        provider_id: String,
        #[arg(long, default_value = "vault")]
        provider: String,
        #[arg(long, default_value = "value")]
        credential_key: String,
        /// Read the field from Vault. Without it, only the record is checked.
        #[arg(long)]
        reveal: bool,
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

    if let Some(Command::Resolve {
        handle,
        workspace,
        provider_id,
        provider,
        credential_key,
        reveal,
    }) = cli.command
    {
        return resolve(
            &resolver,
            &store,
            handle,
            Owner {
                workspace,
                provider_id,
                provider,
                credential_key,
                object_id: String::new(),
            },
            reveal,
        )
        .await;
    }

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

/// Read one stored reference the way the gateway reads it, without serving a
/// socket. The owner fields are compared with the record's, so a wrong owner
/// fails closed exactly as it would over the RPC surface.
async fn resolve(
    resolver: &Resolver,
    store: &Store,
    handle: String,
    owner: Owner,
    reveal: bool,
) -> anyhow::Result<()> {
    let (id, _tag) = handle
        .strip_prefix("hcv:v1:")
        .and_then(|rest| rest.split_once('.'))
        .ok_or_else(|| anyhow::anyhow!("expected an hcv:v1:<id>.<tag> handle"))?;
    let key = Key {
        kind: Kind::Reference,
        id: id.to_string(),
    };

    let record = store
        .get(&key)
        .await
        .map_err(|_| anyhow::anyhow!("no record for handle id {id}"))?;
    // The gateway stages a secret value under a fresh object id and never
    // repeats it on read, so only the four fields the handle tags are compared.
    let differs = [
        ("workspace", &record.owner.workspace, &owner.workspace),
        ("provider_id", &record.owner.provider_id, &owner.provider_id),
        ("provider", &record.owner.provider, &owner.provider),
        (
            "credential_key",
            &record.owner.credential_key,
            &owner.credential_key,
        ),
    ]
    .into_iter()
    .filter(|(_, stored, given)| stored != given)
    .collect::<Vec<_>>();
    if !differs.is_empty() {
        anyhow::bail!(
            "the record belongs to {}",
            differs
                .iter()
                .map(|(field, stored, _)| format!("{field}={stored}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }

    // A reference payload is not encrypted, only tagged: the tag binds the
    // owner and the mount/path/key so a stored reference cannot be repointed.
    let stored: serde_json::Value = serde_json::from_slice(&record.payload)?;
    let reference = reference::from_parts(
        stored["mount"].as_str().unwrap_or_default(),
        stored["path"].as_str().unwrap_or_default(),
        stored["key"].as_str().unwrap_or_default(),
    )?;
    println!("reference {}", reference.text());

    if reveal {
        let mut values = resolver
            .resolve(std::slice::from_ref(&reference))
            .await
            .map_err(|error| anyhow::anyhow!("vault read failed: {error}"))?;
        println!("value {}", values.remove(0));
    }
    Ok(())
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
