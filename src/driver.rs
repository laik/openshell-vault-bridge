//! The OpenShell credential-driver RPC implementation.
//!
//! A value carrying OpenShell's `vault://` scheme is stored as a reference and
//! read live from
//! Vault on every resolution. Every other value is an ordinary managed secret,
//! encrypted at rest, and only stored at all when the operator enabled managed
//! storage.

use std::sync::Arc;

use tonic::Status;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;

use crate::{
    backend::Error,
    config::Prefix,
    crypto::{self, Codec, Condition, Key, Kind, Owner, Record},
    generated::credentials::v1::{
        DeleteCredentialRequest, DeleteCredentialResponse, GetCredentialDriverCapabilitiesRequest,
        GetCredentialDriverCapabilitiesResponse, ListCredentialsRequest, ListCredentialsResponse,
        ResolveCredentialsRequest, ResolveCredentialsResponse, ResolvedCredential,
        StoreCredentialRequest, StoreCredentialResponse,
        credential_driver_server::CredentialDriver,
    },
    generated::datamodel::v1::CredentialHandle,
    generated::extension::v1::{PeerMetadata, ProtocolVersion},
    reference::{self, Reference},
    resolver::Resolver,
    storage::{Store, StoreError},
};

/// The pinned contract capability both peers must advertise.
pub const CONTRACT: &str = "openshell.credentials.contract";
/// Driver name the gateway must list in `credential_drivers`.
pub const NAME: &str = "credential-bridge";
/// Reported for diagnostics only; negotiation uses the protocol major.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const REFERENCE_PREFIX: &str = "hcv:v1:";
const MANAGED_PREFIX: &str = "db:v1:";
const ID_HEX_LEN: usize = 32;
const TAG_LEN: usize = 32;
const TAG_B64_LEN: usize = 43;
const MAX_BATCH: usize = 256;
const MAX_IDENTITY_BYTES: usize = 512;
/// Attempts to allocate a fresh record identifier before giving up.
const ID_ATTEMPTS: usize = 16;
/// Attempts to delete a record whose version keeps moving.
const DELETE_ATTEMPTS: usize = 4;

pub struct Service {
    resolver: Arc<Resolver>,
    store: Arc<Store>,
    codec: Arc<Codec>,
    /// Empty authorizes every mount: the boundary is the Vault policy bound to
    /// the gateway identity, not a second list maintained here.
    allowed_prefixes: Vec<Prefix>,
    allow_managed: bool,
}

impl Service {
    pub fn new(
        resolver: Arc<Resolver>,
        store: Arc<Store>,
        codec: Arc<Codec>,
        allowed_prefixes: Vec<Prefix>,
        allow_managed: bool,
    ) -> Self {
        Self {
            resolver,
            store,
            codec,
            allowed_prefixes,
            allow_managed,
        }
    }
}

/// What a reference record holds. The tag binds these fields to the record, so
/// a stored reference cannot be repointed at another mount, path, or key.
#[derive(serde::Deserialize, serde::Serialize)]
struct Stored {
    version: u8,
    id: String,
    mount: String,
    path: String,
    key: String,
    tag: String,
}

#[tonic::async_trait]
impl CredentialDriver for Service {
    async fn get_capabilities(
        &self,
        request: tonic::Request<GetCredentialDriverCapabilitiesRequest>,
    ) -> Result<tonic::Response<GetCredentialDriverCapabilitiesResponse>, tonic::Status> {
        let gateway = request
            .get_ref()
            .gateway
            .as_ref()
            .ok_or_else(|| invalid("gateway protocol metadata is required"))?;
        let version = gateway
            .protocol_version
            .as_ref()
            .ok_or_else(|| invalid("gateway protocol metadata is required"))?;
        if version.major != 1 {
            return Err(tonic::Status::failed_precondition(
                "unsupported credential protocol major version",
            ));
        }
        for field in [
            &gateway.implementation_name,
            &gateway.implementation_version,
        ] {
            let trimmed = field.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || has_control(trimmed) {
                return Err(invalid("invalid gateway implementation metadata"));
            }
        }
        for capabilities in [
            &gateway.supported_capabilities,
            &gateway.required_capabilities,
        ] {
            if capabilities.len() > 128 {
                return Err(invalid("too many gateway capabilities"));
            }
            let mut seen: Vec<&str> = Vec::with_capacity(capabilities.len());
            for capability in capabilities {
                if !valid_capability(capability) || seen.contains(&capability.as_str()) {
                    return Err(invalid("invalid gateway capabilities"));
                }
                seen.push(capability.as_str());
            }
        }
        if !gateway.supported_capabilities.iter().any(|c| c == CONTRACT) {
            return Err(tonic::Status::failed_precondition(
                "gateway does not support the credential contract",
            ));
        }
        if gateway
            .required_capabilities
            .iter()
            .any(|capability| capability != CONTRACT)
        {
            return Err(tonic::Status::failed_precondition(
                "gateway requires an unsupported capability",
            ));
        }

        Ok(tonic::Response::new(
            GetCredentialDriverCapabilitiesResponse {
                driver_name: NAME.to_string(),
                driver_version: VERSION.to_string(),
                backend_kind: "composite".to_string(),
                supports_list: false,
                supports_expires_at: false,
                extension: Some(PeerMetadata {
                    protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                    implementation_name: format!("openshell/{NAME}"),
                    implementation_version: VERSION.to_string(),
                    supported_capabilities: vec![CONTRACT.to_string()],
                    required_capabilities: vec![CONTRACT.to_string()],
                }),
            },
        ))
    }

    async fn store_credential(
        &self,
        request: tonic::Request<StoreCredentialRequest>,
    ) -> Result<tonic::Response<StoreCredentialResponse>, tonic::Status> {
        let request = request.into_inner();
        let mut owner = Owner {
            workspace: request.workspace,
            provider_id: request.provider_id,
            provider: request.provider,
            credential_key: request.credential_key,
            object_id: String::new(),
        };
        validate_owner(&owner)?;
        owner.object_id = if request.object_id.is_empty() {
            owner.provider_id.clone()
        } else {
            request.object_id
        };
        if !valid_identity(&owner.object_id) {
            return Err(invalid("invalid object_id"));
        }

        // A reference stores where the value lives, not the value. The scheme
        // stays on: `parse` is what recognises it.
        let (kind, stored) = if request.value.starts_with(reference::SCHEME) {
            (Kind::Reference, Some(self.authorized(&request.value)?))
        } else if request.value.is_empty() {
            (Kind::Managed, None)
        } else if !self.allow_managed {
            return Err(tonic::Status::permission_denied(
                "managed credential storage is disabled",
            ));
        } else {
            (Kind::Managed, None)
        };

        let key = match request.existing_handle {
            Some(handle) => {
                let key = self.parse_handle(&handle, &owner)?;
                if key.kind != kind {
                    return Err(tonic::Status::failed_precondition(
                        "cannot change a credential handle's backend",
                    ));
                }
                let record = self.record(&key, &owner).await?;
                if record.owner.object_id != owner.object_id {
                    return Err(tonic::Status::permission_denied(
                        "credential object identity mismatch",
                    ));
                }
                // An old reference that has since moved out of scope may still be
                // replaced or deleted, so evict it even when the new value passes.
                if key.kind == Kind::Reference {
                    // A stale reference may still be replaced or deleted, so evict
                    // it even when the new value passes.
                    let previous = self.decode(&record).await.ok();
                    if let Some(reference) =
                        previous.and_then(|value| reference::parse(&value).ok())
                    {
                        self.resolver.forget(&reference).await;
                    }
                }
                self.write(
                    &key,
                    &owner,
                    &request.value,
                    stored.clone(),
                    Condition::AtVersion(record.resource_version),
                )
                .await?;
                key
            }
            None => {
                let mut allocated = None;
                for _ in 0..ID_ATTEMPTS {
                    let candidate = Key {
                        kind,
                        id: crypto::new_id(),
                    };
                    match self
                        .write(
                            &candidate,
                            &owner,
                            &request.value,
                            stored.clone(),
                            Condition::MustCreate,
                        )
                        .await
                    {
                        // Only a duplicate identifier retries; a real storage
                        // failure is reported as-is.
                        Err(Error::StorageUnavailable) => allocated = Some(candidate),
                        Err(error) => return Err(error.status()),
                        Ok(()) => {
                            allocated = Some(candidate);
                            break;
                        }
                    }
                }
                let Some(key) = allocated else {
                    return Err(tonic::Status::unavailable(
                        "could not allocate a credential handle",
                    ));
                };
                key
            }
        };

        Ok(tonic::Response::new(StoreCredentialResponse {
            handle: Some(self.handle(&key, &owner)),
        }))
    }

    async fn delete_credential(
        &self,
        request: tonic::Request<DeleteCredentialRequest>,
    ) -> Result<tonic::Response<DeleteCredentialResponse>, tonic::Status> {
        let request = request.into_inner();
        let owner = Owner {
            workspace: request.workspace,
            provider_id: request.provider_id,
            provider: request.provider,
            credential_key: request.credential_key,
            object_id: String::new(),
        };
        validate_owner(&owner)?;
        let key = self.parse_handle(
            request
                .handle
                .as_ref()
                .ok_or_else(|| invalid("invalid credential handle"))?,
            &owner,
        )?;

        for _ in 0..DELETE_ATTEMPTS {
            let record = match self.record(&key, &owner).await {
                Err(Error::StorageNotFound) => {
                    // Already gone. Deleting twice must never block teardown.
                    return Ok(tonic::Response::new(DeleteCredentialResponse {}));
                }
                Err(error) => return Err(error.status()),
                Ok(record) => record,
            };

            let mut reference = None;
            if key.kind == Kind::Reference {
                let value = self.decode(&record).await?;
                reference = Some(reference::parse(&value).map_err(|_| Error::InvalidData)?);
            }

            match self.store.delete(&key, record.resource_version).await {
                Err(StoreError::Conflict) | Err(StoreError::NotFound) => continue,
                Err(error) => return Err(Error::from(error).status()),
                Ok(()) => {}
            }
            if let Some(reference) = reference {
                self.resolver.forget(&reference).await;
            }
            return Ok(tonic::Response::new(DeleteCredentialResponse {}));
        }
        Err(tonic::Status::aborted("credential changed during deletion"))
    }

    async fn resolve_credentials(
        &self,
        request: tonic::Request<ResolveCredentialsRequest>,
    ) -> Result<tonic::Response<ResolveCredentialsResponse>, tonic::Status> {
        let request = request.into_inner();
        if request.credentials.len() > MAX_BATCH {
            return Err(tonic::Status::resource_exhausted(
                "credential batch exceeds 256 handles",
            ));
        }

        let mut keys = Vec::with_capacity(request.credentials.len());
        let mut owners = Vec::with_capacity(request.credentials.len());
        let mut seen: Vec<&str> = Vec::with_capacity(request.credentials.len());
        for credential in &request.credentials {
            let request_id = credential.request_id.trim();
            if request_id.is_empty()
                || request_id.len() > MAX_IDENTITY_BYTES
                || seen.contains(&request_id)
            {
                return Err(invalid("a unique nonempty request_id is required"));
            }
            seen.push(request_id);
            let owner = Owner {
                workspace: credential.workspace.clone(),
                provider_id: credential.provider_id.clone(),
                provider: credential.provider.clone(),
                credential_key: credential.credential_key.clone(),
                object_id: String::new(),
            };
            validate_owner(&owner)?;
            keys.push(
                self.parse_handle(
                    credential
                        .handle
                        .as_ref()
                        .ok_or_else(|| invalid("invalid credential handle"))?,
                    &owner,
                )?,
            );
            owners.push(owner);
        }

        let mut resolved = Vec::with_capacity(request.credentials.len());
        let mut references = Vec::new();
        let mut positions = Vec::new();
        for (index, credential) in request.credentials.iter().enumerate() {
            let record = self.record(&keys[index], &owners[index]).await?;
            let value = self.decode(&record).await?;
            if keys[index].kind == Kind::Reference {
                let reference = self.authorized(&value)?;
                references.push(reference);
                positions.push(index);
            }
            resolved.push(ResolvedCredential {
                request_id: credential.request_id.clone(),
                // Reference values are filled in after the batched Vault read.
                value: if keys[index].kind == Kind::Managed {
                    value
                } else {
                    String::new()
                },
                expiration_time: None,
            });
        }

        if !references.is_empty() {
            let values = self.resolver.resolve(&references).await?;
            for (position, value) in positions.into_iter().zip(values) {
                resolved[position].value = value;
            }
        }

        Ok(tonic::Response::new(ResolveCredentialsResponse {
            credentials: resolved,
        }))
    }

    async fn list_credentials(
        &self,
        _: tonic::Request<ListCredentialsRequest>,
    ) -> Result<tonic::Response<ListCredentialsResponse>, tonic::Status> {
        // The gateway discovers nothing through the driver.
        Err(tonic::Status::unimplemented(
            "credential discovery is not supported",
        ))
    }
}

impl Service {
    /// Load a record and bind it to the caller's owner. The protocol does not
    /// repeat `object_id` on read or delete, so the stored owner supplies it and
    /// the comparison then binds all five identity fields.
    async fn record(&self, key: &Key, expected: &Owner) -> Result<Record, Error> {
        let record = self.store.get(key).await?;
        let owner = Owner {
            object_id: record.owner.object_id.clone(),
            ..expected.clone()
        };
        if record.owner != owner {
            return Err(Error::Forbidden);
        }
        Ok(record)
    }

    /// Recover the value a record stands for: the decrypted managed secret, or
    /// the canonical reference text.
    async fn decode(&self, record: &Record) -> Result<String, Error> {
        if record.key.kind == Kind::Managed {
            return self
                .codec
                .open(&record.key, &record.owner, &record.payload)
                .map_err(Into::into);
        }

        let stored: Stored = serde_json::from_slice(&record.payload).map_err(|error| {
            self.log_invalid("stored reference is not JSON", &error.to_string())
        })?;
        if stored.version != 1 || stored.id != record.key.id {
            return Err(self.log_invalid(
                "stored reference version or id mismatch",
                &format!(
                    "version={} id_matches={}",
                    stored.version,
                    stored.id == record.key.id
                ),
            ));
        }
        let expected = self.reference_tag(&record.key, &record.owner, &stored);
        let actual = URL_SAFE_NO_PAD
            .decode(&stored.tag)
            .map_err(|error| self.log_invalid("stored tag is not base64", &error.to_string()))?;
        if actual.len() != TAG_LEN || !bool::from(actual.as_slice().ct_eq(expected.as_slice())) {
            return Err(self.log_invalid(
                "stored tag does not match",
                &format!(
                    "len={} matches={}",
                    actual.len(),
                    actual.as_slice() == expected.as_slice()
                ),
            ));
        }
        reference::from_parts(&stored.mount, &stored.path, &stored.key).map(|r| r.text())
    }

    async fn write(
        &self,
        key: &Key,
        owner: &Owner,
        value: &str,
        stored: Option<Reference>,
        condition: Condition,
    ) -> Result<(), Error> {
        let payload = match stored {
            Some(reference) => {
                let mut stored = Stored {
                    version: 1,
                    id: key.id.clone(),
                    mount: reference.mount,
                    path: reference.path,
                    key: reference.key,
                    tag: String::new(),
                };
                stored.tag = URL_SAFE_NO_PAD.encode(self.reference_tag(key, owner, &stored));
                serde_json::to_vec(&stored).map_err(|error| {
                    self.log_invalid("reference payload is not JSON", &error.to_string())
                })?
            }
            None => self.codec.seal(key, owner, value)?,
        };
        self.store
            .put(key, owner, &payload, &condition)
            .await
            .map_err(Into::into)
    }

    fn handle(&self, key: &Key, owner: &Owner) -> CredentialHandle {
        let prefix = match key.kind {
            Kind::Reference => REFERENCE_PREFIX,
            Kind::Managed => MANAGED_PREFIX,
        };
        CredentialHandle {
            driver: NAME.to_string(),
            handle: format!(
                "{prefix}{}.{}",
                key.id,
                URL_SAFE_NO_PAD.encode(self.handle_tag(key, owner))
            ),
            metadata: Default::default(),
        }
    }

    fn parse_handle(&self, handle: &CredentialHandle, owner: &Owner) -> Result<Key, Status> {
        validate_owner(owner)?;
        let invalid = || tonic::Status::invalid_argument("invalid credential handle");
        if handle.driver != NAME {
            return Err(invalid());
        }
        let (kind, rest) = if let Some(rest) = handle.handle.strip_prefix(REFERENCE_PREFIX) {
            (Kind::Reference, rest)
        } else if let Some(rest) = handle.handle.strip_prefix(MANAGED_PREFIX) {
            (Kind::Managed, rest)
        } else {
            return Err(invalid());
        };

        let (id, tag) = rest.split_once('.').ok_or_else(invalid)?;
        if id.len() != ID_HEX_LEN
            || tag.len() != TAG_B64_LEN
            || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        let key = Key {
            kind,
            id: id.to_string(),
        };
        let expected = self.handle_tag(&key, owner);
        let actual = URL_SAFE_NO_PAD
            .decode(tag)
            .ok()
            .filter(|bytes: &Vec<u8>| bytes.len() == TAG_LEN)
            .ok_or_else(invalid)?;
        if !bool::from(actual.as_slice().ct_eq(expected.as_slice())) {
            return Err(tonic::Status::permission_denied(
                "credential handle owner mismatch",
            ));
        }
        Ok(key)
    }

    /// Authenticate owner even after the record is gone, so an idempotent delete
    /// needs no tombstone and never grants success to a different owner.
    fn handle_tag(&self, key: &Key, owner: &Owner) -> Vec<u8> {
        self.codec.tag(
            "handle",
            &[
                NAME,
                key.kind.object_type(),
                &key.id,
                &owner.workspace,
                &owner.provider_id,
                &owner.provider,
                &owner.credential_key,
            ],
        )
    }

    fn reference_tag(&self, key: &Key, owner: &Owner, stored: &Stored) -> Vec<u8> {
        self.codec.tag(
            "reference-v1",
            &[
                key.kind.object_type(),
                &key.id,
                &owner.workspace,
                &owner.provider_id,
                &owner.provider,
                &owner.credential_key,
                &owner.object_id,
                &stored.mount,
                &stored.path,
                &stored.key,
            ],
        )
    }

    /// Log why a stored record was refused. The detail goes to the operator log
    /// only; the caller still sees the fixed category.
    fn log_invalid(&self, what: &str, detail: &str) -> Error {
        tracing::warn!(what, detail, "refusing a stored credential");
        Error::InvalidData
    }

    fn authorized(&self, value: &str) -> Result<Reference, tonic::Status> {
        let reference = reference::parse(value)?;
        if reference::authorized(&reference, &self.allowed_prefixes) {
            Ok(reference)
        } else {
            Err(tonic::Status::permission_denied(
                "Vault reference is outside the allowed prefixes",
            ))
        }
    }
}

fn invalid(message: &'static str) -> tonic::Status {
    tonic::Status::invalid_argument(message)
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTITY_BYTES
        && value.trim() == value
        && !has_control(value)
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn validate_owner(owner: &Owner) -> Result<(), tonic::Status> {
    for field in [
        &owner.workspace,
        &owner.provider_id,
        &owner.provider,
        &owner.credential_key,
    ] {
        if !valid_identity(field) {
            return Err(invalid(
                "workspace, provider_id, provider and credential_key are required",
            ));
        }
    }
    Ok(())
}

fn valid_capability(capability: &str) -> bool {
    if capability.len() > 128 || !capability.starts_with("openshell.") {
        return false;
    }
    let parts: Vec<&str> = capability.split('.').collect();
    parts.len() >= 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_follow_the_openshell_grammar() {
        assert!(valid_capability("openshell.credentials.contract"));
        assert!(valid_capability("openshell.compute.launch-authentication"));
        assert!(!valid_capability("credentials.contract"));
        assert!(!valid_capability("openshell..contract"));
        assert!(!valid_capability("openshell.Credentials.contract"));
        assert!(!valid_capability("openshell.credentials"));
    }

    #[test]
    fn identities_reject_blank_padded_and_control_characters() {
        assert!(valid_identity("provider-a"));
        assert!(!valid_identity(""));
        assert!(!valid_identity("  padded  "));
        assert!(!valid_identity("has\nnewline"));
        assert!(!valid_identity(&"x".repeat(MAX_IDENTITY_BYTES + 1)));
    }
}
