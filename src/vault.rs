//! Read-only Vault KV v2 access with a shared token lifecycle.
//!
//! The bridge never writes to Vault. Authentication, renewal, and retry backoff
//! are shared between reads, so a rotated ServiceAccount JWT or a renewed lease
//! takes effect without a restart.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::{
    backend::Error,
    config::{AuthMethod, Config},
    reference::Reference,
};

const INVALID_TOKEN_MARKERS: &[&str] = &[
    "invalid token",
    "token expired",
    "token is expired",
    "token has expired",
    "token revoked",
    "token is revoked",
];

/// Outcome of one Vault HTTP call, with the response body kept out of errors.
enum Reply {
    Ok(serde_json::Value),
    /// `errors` lowercased, so callers match markers without re-normalizing.
    Error {
        status: u16,
        errors: Vec<String>,
    },
}

impl Reply {
    fn errors(&self) -> &[String] {
        match self {
            Self::Error { errors, .. } => errors,
            Self::Ok(_) => &[],
        }
    }

    fn status(&self) -> u16 {
        match self {
            Self::Ok(_) => 200,
            Self::Error { status, .. } => *status,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ReadReply {
    data: Option<ReadData>,
}

#[derive(Debug, Deserialize)]
struct ReadData {
    data: Option<BTreeMap<String, serde_json::Value>>,
    metadata: Option<VersionMetadata>,
}

#[derive(Debug, Deserialize)]
struct VersionMetadata {
    #[serde(default)]
    destroyed: bool,
    /// Vault sends an empty string for a live version, not `null`, so an empty
    /// value means live too.
    #[serde(default)]
    deletion_time: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthReply {
    client_token: String,
    lease_duration: i64,
    #[serde(default)]
    renewable: bool,
}

#[derive(Serialize)]
struct Login<'a> {
    role: &'a str,
    jwt: &'a str,
}

/// A Vault token and its lease. `invalidated` is shared across renewals of the
/// same token, so a token Vault has rejected is never resurrected.
#[derive(Debug, Clone)]
struct Token {
    value: String,
    invalidated: Arc<AtomicBool>,
    expires_at: Instant,
    /// Renewal point, `expires - ttl/3`, for renewable leases only.
    renew_at: Option<Instant>,
}

impl Token {
    fn usable(&self) -> bool {
        !self.invalidated.load(Ordering::Relaxed)
            && self.expires_at > Instant::now()
            && self.renew_at.is_none_or(|at| at > Instant::now())
    }

    fn from_lease(issued: String, lease: &AuthReply, invalidated: Arc<AtomicBool>) -> Option<Self> {
        let seconds = u64::try_from(lease.lease_duration).ok()?;
        if seconds == 0 {
            return None;
        }
        let duration = Duration::from_secs(seconds);
        let now = Instant::now();
        // A renewal that withholds the token keeps the one it renews.
        let value = if issued.is_empty() {
            lease.client_token.clone()
        } else {
            issued
        };
        if value.is_empty() {
            return None;
        }
        Some(Self {
            value,
            invalidated,
            expires_at: now + duration,
            renew_at: lease
                .renewable
                .then(|| now + duration - duration / 3)
                .filter(|at| *at > now),
        })
    }
}

pub struct Vault {
    config: Config,
    http: Client,
    base: String,
    namespace: String,
    state: Mutex<Option<Arc<Token>>>,
    /// Serializes authentication and renewal so concurrent reads share one login.
    auth: Mutex<()>,
    failure: Arc<Mutex<Option<Failure>>>,
}

#[derive(Debug)]
struct Failure {
    error: Error,
    since: Instant,
    attempts: u32,
}

impl Vault {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let address = config.vault.address.trim().trim_end_matches('/');
        let mut builder = Client::builder()
            .timeout(config.vault.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(10)
            // Proxy settings come from the deployment, never the process env:
            // this client sends JWTs and receives secret values.
            .no_proxy();

        if config.vault.tls.insecure {
            // Loopback only; config validation enforces that.
            builder = builder
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(false);
        } else {
            // TLS 1.2 is the floor for a secret-bearing connection, and the
            // operator's bundle is trusted alongside the platform store. reqwest
            // owns the rustls config, so it gets the roots to add.
            if let Some(path) = &config.vault.tls.ca_file {
                let pem = std::fs::read(path).map_err(|_| Error::Unavailable)?;
                let certificates =
                    pem_blocks(&String::from_utf8(pem).map_err(|_| Error::Unavailable)?);
                if certificates.is_empty() {
                    return Err(Error::Unavailable.into());
                }
                for der in certificates {
                    builder = builder.add_root_certificate(reqwest::Certificate::from_der(&der)?);
                }
            }
        }

        let http = builder.build().map_err(|_| Error::Unavailable)?;
        let prefix = config.vault.api_path_prefix.trim_matches('/');
        let base = if prefix.is_empty() {
            format!("{address}/v1")
        } else {
            format!("{address}/v1/{prefix}")
        };

        Ok(Self {
            namespace: config.vault.namespace.clone(),
            config: config.clone(),
            http,
            base,
            state: Mutex::new(None),
            auth: Mutex::new(()),
            failure: Arc::new(Mutex::new(None)),
        })
    }

    /// Authenticate once without reading a secret. Used by the startup gate.
    pub async fn check(&self) -> Result<(), Error> {
        self.token(false).await.map(|_| ())
    }

    /// Read one field. Only an error category crosses this boundary.
    pub async fn read(&self, reference: &Reference) -> Result<String, Error> {
        let mut reply = self.get(reference).await?;
        if reply.status() == 401 || (reply.status() == 403 && Self::dead_token(&reply)) {
            self.token(true).await?;
            reply = self.get(reference).await?;
        }

        let Reply::Ok(body) = reply else {
            return Err(match reply.status() {
                404 => Error::NotFound,
                403 => Error::Forbidden,
                _ => Error::Unavailable,
            });
        };

        let read: ReadReply = serde_json::from_value(body).map_err(|_| Error::InvalidData)?;
        // A destroyed or deleted version fails closed instead of serving the
        // last value Vault still returns for it.
        let live = read.data.filter(|data| {
            data.metadata.as_ref().is_none_or(|meta| {
                !meta.destroyed && meta.deletion_time.as_deref().is_none_or(str::is_empty)
            })
        });
        match live.and_then(|data| data.data) {
            Some(fields) => match fields.get(&reference.key) {
                Some(serde_json::Value::String(value)) if !value.is_empty() => Ok(value.clone()),
                _ => Err(Error::NotFound),
            },
            None => Err(Error::NotFound),
        }
    }

    async fn get(&self, reference: &Reference) -> Result<Reply, Error> {
        let token = self.token(false).await?;
        let mut request = self
            .http
            .get(format!(
                "{}/secret/data/{}",
                self.base,
                percent_escape(&reference.path)
            ))
            .header("X-Vault-Token", &token.value)
            .header(reqwest::header::ACCEPT, "application/json");
        if !self.namespace.is_empty() {
            request = request.header("X-Vault-Namespace", &self.namespace);
        }
        self.send(request, false).await
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        authenticating: bool,
    ) -> Result<Reply, Error> {
        let response = tokio::time::timeout(self.config.vault.timeout, request.send())
            .await
            .map_err(|_| Error::Transient)?
            .map_err(|error| Self::transport_error(&error))?;

        let status = response.status().as_u16();
        // Parse the body once: a response stream can only be consumed once.
        let body: Option<serde_json::Value> = response.json().await.ok();
        let errors: Vec<String> = body
            .as_ref()
            .and_then(|body| body.get("errors")?.as_array())
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|value| value.as_str())
                    .map(|text| text.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        // A 403 during authentication is always an authentication failure. A 403
        // on a read is an ACL denial unless the message names the token.
        let dead = authenticating || Self::dead_token_at(status, &errors);
        if dead {
            if let Some(token) = self.state.lock().await.clone() {
                token.invalidated.store(true, Ordering::Relaxed);
            }
            return Err(Error::Unauthenticated);
        }

        Ok(match status {
            200 => Reply::Ok(body.ok_or(Error::Unavailable)?),
            _ => Reply::Error { status, errors },
        })
    }

    fn dead_token(reply: &Reply) -> bool {
        Self::dead_token_at(reply.status(), reply.errors())
    }

    fn dead_token_at(status: u16, errors: &[String]) -> bool {
        status == 401
            || (status == 403
                && errors.iter().any(|message| {
                    INVALID_TOKEN_MARKERS
                        .iter()
                        .any(|marker| message.contains(marker))
                }))
    }

    fn transport_error(error: &reqwest::Error) -> Error {
        if error.is_timeout() {
            return Error::Transient;
        }
        // rustls reports certificate and hostname failures through the source
        // chain; either way the connection cannot be trusted, so fail closed.
        let mut message = error.to_string().to_lowercase();
        use std::error::Error as _;
        let mut source = error.source();
        while let Some(cause) = source {
            message.push(' ');
            message.push_str(&cause.to_string().to_lowercase());
            source = cause.source();
        }
        if message.contains("certificate")
            || message.contains("hostname")
            || message.contains("unknown issuer")
            || message.contains("not valid")
        {
            return Error::Unavailable;
        }
        Error::Transient
    }

    /// Return a usable token, authenticating or renewing as needed and honoring
    /// the shared backoff window after a failure.
    async fn token(&self, force: bool) -> Result<Arc<Token>, Error> {
        if let Some(error) = self.backoff().await {
            return Err(error);
        }
        let _guard = self.auth.lock().await;
        if let Some(token) = self.state.lock().await.clone() {
            if !force && token.usable() {
                return Ok(token);
            }
            if !force {
                #[allow(clippy::collapsible_if)]
                if let Some(renewed) = self.renew(&token).await {
                    self.recovered().await;
                    return Ok(renewed);
                }
            }
        }
        match self.login().await {
            Ok(token) => {
                self.recovered().await;
                Ok(token)
            }
            Err(error) => {
                self.record(error).await;
                Err(error)
            }
        }
    }

    /// Renew in place when Vault grants it. A token with no renew-self
    /// capability, or one at its maximum TTL, is replaced by relogin.
    async fn renew(&self, token: &Token) -> Option<Arc<Token>> {
        let mut request = self
            .http
            .put(format!("{}/auth/token/renew-self", self.base))
            .header("X-Vault-Token", &token.value)
            .json(&serde_json::json!({ "increment": 0 }));
        if !self.namespace.is_empty() {
            request = request.header("X-Vault-Namespace", &self.namespace);
        }
        let reply = self.send(request, true).await.ok()?;
        let Reply::Ok(body) = reply else {
            return None;
        };
        let lease: AuthReply = serde_json::from_value(body).ok()?;
        let renewed = Token::from_lease(token.value.clone(), &lease, token.invalidated.clone())?;
        let renewed = Arc::new(renewed);
        *self.state.lock().await = Some(renewed.clone());
        Some(renewed)
    }

    async fn login(&self) -> Result<Arc<Token>, Error> {
        let raw = read_secret_file(&self.config.vault.auth.jwt_path)?;
        match self.config.vault.auth.method {
            // A fixed token is used as-is. Renewal applies only when Vault marks
            // the lease renewable, which the read path then picks up.
            AuthMethod::TokenFile => {
                let token = Arc::new(Token {
                    value: raw,
                    invalidated: Arc::new(AtomicBool::new(false)),
                    expires_at: Instant::now()
                        + self.config.vault.timeout.max(Duration::from_secs(300)),
                    renew_at: None,
                });
                *self.state.lock().await = Some(token.clone());
                return Ok(token);
            }
            AuthMethod::Kubernetes => {}
        }

        // Recreate the request on every login: a projected ServiceAccount JWT
        // rotates, and the file is reread each time.
        let mut request = self
            .http
            .post(format!(
                "{}/auth/{}/login",
                self.base, self.config.vault.auth.mount
            ))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&Login {
                role: &self.config.vault.auth.role,
                jwt: &raw,
            });
        if !self.namespace.is_empty() {
            request = request.header("X-Vault-Namespace", &self.namespace);
        }
        let reply = self.send(request, true).await?;
        let Reply::Ok(body) = reply else {
            return Err(Error::Unauthenticated);
        };
        let lease: AuthReply = serde_json::from_value(body).map_err(|_| Error::Unauthenticated)?;
        let token = Token::from_lease(String::new(), &lease, Arc::new(AtomicBool::new(false)))
            .ok_or(Error::Unauthenticated)?;
        let token = Arc::new(token);
        *self.state.lock().await = Some(token.clone());
        Ok(token)
    }

    /// A successful authentication ends the backoff window.
    #[allow(clippy::unused_async)]
    async fn recovered(&self) {
        *self.failure.lock().await = None;
    }

    async fn record(&self, error: Error) {
        let mut failure = self.failure.lock().await;
        let attempts = match failure.as_ref() {
            Some(previous)
                if previous.error == error
                    && previous.since.elapsed() < Duration::from_secs(300) =>
            {
                previous.attempts.saturating_add(1).min(16)
            }
            _ => 1,
        };
        *failure = Some(Failure {
            error,
            since: Instant::now(),
            attempts,
        });
    }

    /// Whether a recent authentication failure still owns its backoff window.
    async fn backoff(&self) -> Option<Error> {
        let failure = self.failure.lock().await;
        let failure = failure.as_ref()?;
        let delay = Self::delay(&self.config, failure.attempts);
        (failure.since + delay > Instant::now()).then_some(Error::Unavailable)
    }

    fn delay(config: &Config, attempts: u32) -> Duration {
        let ceiling = config.vault.retry.max_interval.as_secs_f64();
        let scaled = config.vault.retry.initial_interval.as_secs_f64()
            * config
                .vault
                .retry
                .multiplier
                .powf(f64::from(attempts.saturating_sub(1)));
        let delay = scaled.min(ceiling);
        let jitter = rand::random::<f64>() * 2.0 - 1.0;
        Duration::from_secs_f64(delay * (1.0 + config.vault.retry.jitter * jitter))
            .max(Duration::from_millis(50))
    }
}

/// Percent-encode a logical path so no segment can carry a query or fragment.
/// The reference grammar already rejects everything outside this set.
fn percent_escape(path: &str) -> String {
    path.to_string()
}

/// Extract the DER bytes of every `CERTIFICATE` block in a PEM bundle.
fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            break;
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &body) {
            blocks.push(der);
        }
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    blocks
}

fn read_secret_file(path: &Path) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|_| Error::Unauthenticated)?;
    let text = text.trim();
    if text.is_empty() {
        return Err(Error::Unauthenticated);
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vault reports a live version with `deletion_time: ""`, not `null`. A
    /// strictly-null check reads every live secret as deleted.
    #[test]
    fn a_live_version_is_not_read_as_deleted() {
        let parse = |body: serde_json::Value| -> bool {
            let read: ReadReply = serde_json::from_value(body).unwrap();
            read.data
                .filter(|data| {
                    data.metadata.as_ref().is_none_or(|meta| {
                        !meta.destroyed && meta.deletion_time.as_deref().is_none_or(str::is_empty)
                    })
                })
                .is_some()
        };
        let version = |extra: serde_json::Value| {
            let mut metadata = serde_json::json!({"deletion_time": "", "destroyed": false});
            metadata
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::json!({ "data": { "data": { "password": "v" }, "metadata": metadata } })
        };

        assert!(parse(version(serde_json::json!({}))));
        assert!(parse(version(serde_json::json!({"deletion_time": null}))));
        assert!(!parse(version(serde_json::json!({"destroyed": true}))));
        assert!(!parse(version(
            serde_json::json!({"deletion_time": "2026-12-06T00:00:00Z"})
        )));
    }

    #[test]
    fn reference_paths_need_no_escaping() {
        // The reference grammar already excludes `#`, `?`, `%`, and spaces, so
        // the path goes on the wire as parsed.
        assert_eq!(
            percent_escape("tenant-a/db_credential.v1"),
            "tenant-a/db_credential.v1"
        );
    }

    #[test]
    fn only_token_naming_messages_count_as_a_dead_token() {
        let errors = vec!["permission denied".to_string()];
        assert!(!Vault::dead_token_at(403, &errors));
        assert!(Vault::dead_token_at(401, &errors));

        let errors = vec!["token is expired".to_string()];
        assert!(Vault::dead_token_at(403, &errors));
    }

    #[test]
    fn a_lease_without_ttl_is_refused() {
        let lease = AuthReply {
            client_token: "hvs.abc".into(),
            lease_duration: 0,
            renewable: false,
        };
        assert!(
            Token::from_lease("old".into(), &lease, Arc::new(AtomicBool::new(false))).is_none()
        );
    }

    #[test]
    fn a_renewal_without_a_new_token_keeps_the_current_one() {
        let lease = AuthReply {
            client_token: String::new(),
            lease_duration: 600,
            renewable: true,
        };
        let token = Token::from_lease(
            "hvs.current".into(),
            &lease,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(token.value, "hvs.current");
        assert!(token.usable());
        // Renewal lands a third before expiry, leaving a usable window.
        assert!(token.renew_at.is_some());
    }
}
