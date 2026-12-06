//! Deployment configuration. Contains no Vault credentials.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Deserializer};

/// A configuration duration in seconds. The bridge config carries no credentials,
/// so an integer stays readable instead of requiring a string parse.
fn seconds<'de, D>(input: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Duration::from_secs(u64::deserialize(input)?))
}

/// Accept a bare number or a quoted one. serde_yaml types `2` as an integer and
/// `2.0` as a float, so both have to be read as text.
fn number<'de, D>(input: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Any {
        Integer(i64),
        Float(f64),
        Text(String),
    }
    match Any::deserialize(input)? {
        Any::Integer(value) => Ok(value as f64),
        Any::Float(value) => Ok(value),
        Any::Text(text) => text.parse().map_err(serde::de::Error::custom),
    }
}

/// An empty key identifier means "no identifier": the bridge refuses to open a
/// database written under a named key without naming the same key.
fn optional_kek_id<'de, D>(input: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(input)?.filter(|value| !value.trim().is_empty()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Prefix {
    pub mount: String,
    /// Empty or `*` matches the whole mount; a trailing `/` matches a subtree.
    pub prefix: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Config {
    pub vault: Vault,
    pub server: Server,
    pub cache: Cache,
    pub storage: Storage,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Vault {
    pub address: String,
    pub namespace: String,
    /// Enterprise gateways often serve Vault under an extra path prefix, such
    /// as `/lob`. Sent before `/v1/`.
    pub api_path_prefix: String,
    pub allowed_prefixes: Vec<Prefix>,
    pub auth: Auth,
    pub tls: Tls,
    #[serde(deserialize_with = "seconds")]
    pub timeout: Duration,
    /// Fail startup when the first Vault login fails.
    pub fail_fast: bool,
    pub retry: Retry,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Auth {
    /// `kubernetes` reads a projected ServiceAccount JWT; `token_file` reads a
    /// fixed Vault token, which is renewed when Vault marks it renewable.
    pub method: AuthMethod,
    pub mount: String,
    pub role: String,
    pub jwt_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    #[default]
    Kubernetes,
    TokenFile,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Tls {
    /// PEM bundle appended to the platform trust store.
    pub ca_file: Option<PathBuf>,
    /// Allow plaintext HTTP. Restricted to loopback addresses.
    pub insecure: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Retry {
    #[serde(deserialize_with = "seconds")]
    pub initial_interval: Duration,
    #[serde(deserialize_with = "seconds")]
    pub max_interval: Duration,
    #[serde(deserialize_with = "number")]
    pub multiplier: f64,
    #[serde(deserialize_with = "number")]
    pub jitter: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Server {
    pub socket_path: PathBuf,
    pub log_level: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Cache {
    /// Zero disables caching, so every resolution reads Vault.
    #[serde(deserialize_with = "seconds")]
    pub ttl: Duration,
    pub max_entries: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Storage {
    pub backend: StorageBackend,
    /// Required for values that are not Vault references. Off by default: a
    /// read-only deployment has no business holding a second copy of a secret.
    pub allow_managed: bool,
    pub sqlite: Sqlite,
    pub encryption: Encryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackend {
    #[default]
    Sqlite,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Sqlite {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "snake_case")]
pub struct Encryption {
    pub kek_file: PathBuf,
    #[serde(default, deserialize_with = "optional_kek_id")]
    pub kek_id: Option<String>,
}

/// Backoff that works without being configured.
impl Default for Retry {
    fn default() -> Self {
        Self {
            initial_interval: Duration::from_secs(1),
            max_interval: Duration::from_secs(60),
            multiplier: 2.0,
            jitter: 0.2,
        }
    }
}

/// Deployment defaults. A section that names only some fields keeps these for
/// the rest; anything with no sensible default stays empty, so a missing required
/// field fails validation instead of silently choosing a target.
impl Default for Config {
    fn default() -> Self {
        Self {
            vault: Vault {
                address: "https://127.0.0.1:8200".into(),
                auth: Auth {
                    method: AuthMethod::Kubernetes,
                    mount: "kubernetes".into(),
                    jwt_path: Path::new("/var/run/secrets/kubernetes.io/serviceaccount/token")
                        .to_path_buf(),
                    role: String::new(),
                },
                timeout: Duration::from_secs(5),
                retry: Retry::default(),
                ..Default::default()
            },
            server: Server {
                socket_path: Path::new("/run/openshell/credential-bridge.sock").into(),
                log_level: "info".into(),
            },
            cache: Cache {
                ttl: Duration::from_secs(60),
                max_entries: 256,
            },
            storage: Storage {
                backend: StorageBackend::Sqlite,
                sqlite: Sqlite {
                    path: Path::new("/data/credentials.db").into(),
                },
                encryption: Encryption {
                    kek_file: Path::new("/etc/credentials/kek").into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
fn fixture() -> Config {
    Config::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config.yaml")).unwrap()
}

/// Fill every scalar the document left at zero with the deployment default. A
/// nested section is kept whole, so an absent `cache:` still gets its default TTL.
fn with_defaults(mut config: Config) -> Config {
    let defaults = Config::default();
    if config.vault.auth.jwt_path.as_os_str().is_empty() {
        config.vault.auth.jwt_path = defaults.vault.auth.jwt_path;
    }
    if config.vault.auth.mount.is_empty() {
        config.vault.auth.mount = defaults.vault.auth.mount;
    }
    if config.vault.address.is_empty() {
        config.vault.address = defaults.vault.address;
    }
    if config.vault.timeout.is_zero() {
        config.vault.timeout = defaults.vault.timeout;
    }
    if config.vault.retry.initial_interval.is_zero() {
        config.vault.retry.initial_interval = defaults.vault.retry.initial_interval;
    }
    if config.vault.retry.max_interval.is_zero() {
        config.vault.retry.max_interval = defaults.vault.retry.max_interval;
    }
    if config.vault.retry.multiplier == 0.0 {
        config.vault.retry.multiplier = defaults.vault.retry.multiplier;
    }
    // Jitter only damps the backoff, so an omitted `jitter: 0` is a real choice.
    if config.server.socket_path.as_os_str().is_empty() {
        config.server.socket_path = defaults.server.socket_path;
    }
    if config.server.log_level.is_empty() {
        config.server.log_level = defaults.server.log_level;
    }
    // Caching needs both a TTL and a bound; a `ttl:` with no `max_entries:` is
    // far more likely to be an omission than a request to cache nothing.
    if config.cache.ttl > Duration::ZERO && config.cache.max_entries == 0 {
        config.cache.max_entries = defaults.cache.max_entries;
    }
    if config.storage.sqlite.path.as_os_str().is_empty() {
        config.storage.sqlite.path = defaults.storage.sqlite.path;
    }
    if config.storage.encryption.kek_file.as_os_str().is_empty() {
        config.storage.encryption.kek_file = defaults.storage.encryption.kek_file;
    }
    config
}

impl Config {
    /// Read and validate exactly one YAML document. Parse errors are reported
    /// without echoing the document: YAML can carry accidental secrets.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|_| anyhow::anyhow!("cannot open configuration {}", path.display()))?;
        // A serde_yaml error can quote the offending value, which for this file
        // is deployment data, so report the location only.
        let config: Self = serde_yaml::from_str(&text)
            .map_err(|error| anyhow::anyhow!("invalid configuration at {:?}", error.location()))?;
        // serde_yaml's `default` gives a field a zero value, not the deployment
        // default, so an omitted scalar is filled in here.
        let config = with_defaults(config);
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.vault.address.trim().is_empty() {
            anyhow::bail!("vault.address is required");
        }
        let address = url::Url::parse(self.vault.address.trim())
            .map_err(|_| anyhow::anyhow!("vault.address must be an absolute http(s) URL"))?;
        let host = address
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| anyhow::anyhow!("vault.address must name a host"))?;
        if !matches!(address.scheme(), "https" | "http") {
            anyhow::bail!("vault.address must be an http(s) URL");
        }
        if address.scheme() == "http" && !self.vault.tls.insecure {
            anyhow::bail!("vault.address uses http but vault.tls.insecure is not set");
        }
        if self.vault.tls.insecure && !loopback(host) {
            anyhow::bail!("vault.tls.insecure is only allowed for a loopback vault.address");
        }
        if !self.vault.namespace.is_empty() && !safe_segment(&self.vault.namespace) {
            anyhow::bail!("vault.namespace contains unsupported characters");
        }
        if !self.vault.api_path_prefix.is_empty() {
            let prefix = self.vault.api_path_prefix.trim_matches('/');
            if prefix.split('/').any(|part| !safe_segment(part)) {
                anyhow::bail!("vault.api_path_prefix contains unsupported characters");
            }
        }
        if self.vault.auth.role.trim().is_empty()
            && self.vault.auth.method == AuthMethod::Kubernetes
        {
            anyhow::bail!("vault.auth.role is required for the kubernetes auth method");
        }
        if self.vault.retry.multiplier < 1.0 {
            anyhow::bail!("vault.retry.multiplier must be at least 1");
        }
        if !(0.0..1.0).contains(&self.vault.retry.jitter) {
            anyhow::bail!("vault.retry.jitter must be in [0, 1)");
        }
        if self.vault.retry.initial_interval.is_zero() || self.vault.retry.max_interval.is_zero() {
            anyhow::bail!("vault.retry intervals must be positive");
        }
        if self.cache.ttl > Duration::ZERO && self.cache.max_entries == 0 {
            anyhow::bail!("cache.max_entries must be positive when cache.ttl is positive");
        }
        if !self.server.socket_path.is_absolute() {
            anyhow::bail!("server.socketPath must be absolute");
        }
        for prefix in &self.vault.allowed_prefixes {
            if prefix.mount.is_empty() || !safe_segment(&prefix.mount) {
                anyhow::bail!("vault.allowedPrefixes entries need a valid mount");
            }
            // A trailing `/` names a subtree, so the empty last segment is fine.
            if !prefix.prefix.is_empty()
                && prefix.prefix != "*"
                && !prefix
                    .prefix
                    .trim_end_matches('/')
                    .split('/')
                    .all(safe_segment)
            {
                anyhow::bail!("vault.allowedPrefixes prefixes contain unsupported characters");
            }
        }
        Ok(())
    }
}

fn loopback(host: &str) -> bool {
    host == "localhost"
        || host == "::1"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_decode_from_yaml() {
        // A partially written section keeps the defaults for what it omits.
        let text = "vault:\n  timeout: 5\n  retry:\n    max_interval: 30\ncache:\n  ttl: 60\n";
        let config = with_defaults(serde_yaml::from_str(text).unwrap());
        assert_eq!(config.vault.timeout, Duration::from_secs(5));
        assert_eq!(config.vault.retry.max_interval, Duration::from_secs(30));
        assert_eq!(config.vault.retry.multiplier, 2.0);
        assert_eq!(config.vault.retry.initial_interval, Duration::from_secs(1));
        assert_eq!(config.cache.ttl, Duration::from_secs(60));
        assert_eq!(
            config.cache.max_entries, 256,
            "an unusable entry bound falls back"
        );
    }

    #[test]
    fn plaintext_http_stays_on_loopback() {
        let mut config = fixture();
        config.vault.address = "http://vault.internal:8200".into();
        assert!(config.validate().is_err());

        config.vault.address = "http://127.0.0.1:8200".into();
        assert!(config.validate().is_err(), "http needs vault.tls.insecure");

        config.vault.tls.insecure = true;
        assert!(config.validate().is_ok());

        config.vault.address = "https://vault.internal/lob".into();
        config.vault.tls.insecure = false;
        config.vault.api_path_prefix = "lob".into();
        assert!(config.validate().is_ok());

        config.vault.api_path_prefix = "lob/../v1".into();
        assert!(config.validate().is_err());
    }
}
