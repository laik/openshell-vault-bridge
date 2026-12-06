//! Envelope encryption for managed values and authenticated bridge metadata.
//!
//! A per-record data key wraps the value; the key-encryption key from disk wraps
//! the data key. The same key-encryption key derives a separate HMAC key for
//! handle and storage verifiers, so a handle cannot be replayed against another
//! owner.

use aes_gcm::{
    Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const VERSION: u8 = 1;
const ALGORITHM: &str = "AES-256-GCM";
const WRAP_PURPOSE: &str = "wrapped-dek";
const VALUE_PURPOSE: &str = "value";
const TAG_INFO: &[u8] = b"openshell-credential-bridge:metadata-key:v1";

/// Owner a record belongs to. Every field is authenticated, so a record cannot
/// be moved between providers, keys, workspaces, or objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub workspace: String,
    pub provider_id: String,
    pub provider: String,
    pub credential_key: String,
    pub object_id: String,
}

/// What a record is. Part of its primary key and of every tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Managed,
    Reference,
}

impl Kind {
    pub const MANAGED_TYPE: &'static str = "bridge.credential.gateway-encrypted";
    pub const REFERENCE_TYPE: &'static str = "bridge.credential.hcv-reference";

    pub fn object_type(self) -> &'static str {
        match self {
            Self::Managed => Self::MANAGED_TYPE,
            Self::Reference => Self::REFERENCE_TYPE,
        }
    }
}

/// Identifies one stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub kind: Kind,
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub key: Key,
    pub owner: Owner,
    pub payload: Vec<u8>,
    pub resource_version: u64,
}

/// Selects create-only or replace-at-version.
#[derive(Debug, Clone)]
pub enum Condition {
    MustCreate,
    AtVersion(u64),
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("invalid credential encryption key")]
    Key,
    #[error("could not encrypt credential")]
    Seal,
    #[error("could not decrypt credential")]
    Open,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u8,
    id: String,
    provider_name: String,
    credential_key: String,
    workspace: String,
    provider_id: String,
    object_id: String,
    algorithm: String,
    key_encryption_key_id: String,
    wrapped_dek: Sealed,
    value: Sealed,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    nonce: String,
    ciphertext: String,
}

pub struct Codec {
    kek: Aes256Gcm,
    key_id: String,
    tag_key: [u8; KEY_SIZE],
}

impl Codec {
    /// `key_id` is authenticated into every envelope and into the storage
    /// verifier. An empty identifier means the operator named none.
    pub fn new(key: [u8; KEY_SIZE], key_id: Option<String>) -> Result<Self, CodecError> {
        let kek = Aes256Gcm::new_from_slice(&key).map_err(|_| CodecError::Key)?;
        let tag_key = hkdf(&key, TAG_INFO);
        Ok(Self {
            kek,
            key_id: key_id.unwrap_or_default(),
            tag_key,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// HMAC over an unambiguously framed domain and fields.
    pub fn tag(&self, domain: &str, fields: &[&str]) -> Vec<u8> {
        // The tag key is a fixed 32 bytes, so construction cannot fail.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.tag_key)
            .expect("a 32-byte key is always valid for HMAC-SHA256");
        mac.update(&frame(domain, fields));
        mac.finalize().into_bytes().to_vec()
    }

    pub fn tag_hex(&self, domain: &str, fields: &[&str]) -> String {
        hex::encode(self.tag(domain, fields))
    }

    pub fn seal(&self, key: &Key, owner: &Owner, value: &str) -> Result<Vec<u8>, CodecError> {
        let mut dek = [0u8; KEY_SIZE];
        rand::rng().fill_bytes(&mut dek);
        let data_key = Aes256Gcm::new_from_slice(&dek).map_err(|_| CodecError::Seal)?;
        let sealed_value = seal(
            &data_key,
            value.as_bytes(),
            &self.aad(VALUE_PURPOSE, key, owner),
        )?;
        let wrapped = seal(&self.kek, &dek, &self.aad(WRAP_PURPOSE, key, owner))?;
        serde_json::to_vec(&Envelope {
            version: VERSION,
            id: key.id.clone(),
            provider_name: owner.provider.clone(),
            credential_key: owner.credential_key.clone(),
            workspace: owner.workspace.clone(),
            provider_id: owner.provider_id.clone(),
            object_id: owner.object_id.clone(),
            algorithm: ALGORITHM.to_string(),
            key_encryption_key_id: self.key_id.clone(),
            wrapped_dek: wrapped,
            value: sealed_value,
        })
        .map_err(|_| CodecError::Seal)
    }

    pub fn open(&self, key: &Key, owner: &Owner, payload: &[u8]) -> Result<String, CodecError> {
        let envelope: Envelope = serde_json::from_slice(payload).map_err(|_| CodecError::Open)?;
        if envelope.version != VERSION
            || envelope.algorithm != ALGORITHM
            || envelope.key_encryption_key_id != self.key_id
            || envelope.id != key.id
            || envelope.workspace != owner.workspace
            || envelope.provider_id != owner.provider_id
            || envelope.provider_name != owner.provider
            || envelope.credential_key != owner.credential_key
            || envelope.object_id != owner.object_id
        {
            return Err(CodecError::Open);
        }
        let mut dek = [0u8; KEY_SIZE];
        dek.copy_from_slice(
            &open(
                &self.kek,
                &envelope.wrapped_dek,
                &self.aad(WRAP_PURPOSE, key, owner),
            )
            .map_err(|_| CodecError::Open)?,
        );
        let data_key = Aes256Gcm::new_from_slice(&dek).map_err(|_| CodecError::Open)?;
        let plaintext = open(
            &data_key,
            &envelope.value,
            &self.aad(VALUE_PURPOSE, key, owner),
        )
        .map_err(|_| CodecError::Open)?;
        String::from_utf8(plaintext).map_err(|_| CodecError::Open)
    }

    fn aad(&self, purpose: &str, key: &Key, owner: &Owner) -> Vec<u8> {
        frame(
            "openshell-credential-bridge:envelope:v1",
            &[
                purpose,
                &self.key_id,
                key.kind.object_type(),
                &key.id,
                &owner.workspace,
                &owner.provider_id,
                &owner.provider,
                &owner.credential_key,
                &owner.object_id,
            ],
        )
    }
}

/// Length-frame every field so no boundary can be shifted by a crafted value.
fn frame(domain: &str, fields: &[&str]) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + domain.len() + 8 * fields.len());
    append(&mut data, domain);
    for field in fields {
        append(&mut data, field);
    }
    data
}

fn append(data: &mut Vec<u8>, field: &str) {
    data.extend_from_slice(&(field.len() as u64).to_be_bytes());
    data.extend_from_slice(field.as_bytes());
}

fn seal(cipher: &Aes256Gcm, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CodecError> {
    let mut nonce = [0u8; NONCE_SIZE];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CodecError::Seal)?;
    Ok(Sealed {
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

fn open(cipher: &Aes256Gcm, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, CodecError> {
    let nonce = URL_SAFE_NO_PAD
        .decode(&sealed.nonce)
        .ok()
        .filter(|nonce: &Vec<u8>| nonce.len() == NONCE_SIZE)
        .ok_or(CodecError::Open)?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&sealed.ciphertext)
        .map_err(|_| CodecError::Open)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| CodecError::Open)?;
    Ok(plaintext)
}

fn hkdf(key: &[u8], info: &[u8]) -> [u8; KEY_SIZE] {
    use hkdf::Hkdf;
    let extractor = Hkdf::<Sha256>::new(None, key);
    let mut out = [0u8; KEY_SIZE];
    extractor
        .expand(info, &mut out)
        .expect("32 bytes fit one HKDF block");
    out
}

/// Random 128-bit record identifier, hex encoded.
pub fn new_id() -> String {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    hex::encode(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key {
            kind: Kind::Managed,
            id: new_id(),
        }
    }

    fn owner() -> Owner {
        Owner {
            workspace: "ws".into(),
            provider_id: "prov-id".into(),
            provider: "gh".into(),
            credential_key: "GITHUB_ACCESS_TOKEN".into(),
            object_id: "obj-1".into(),
        }
    }

    fn codec() -> Codec {
        Codec::new([7u8; KEY_SIZE], Some("v1".into())).unwrap()
    }

    #[test]
    fn envelopes_round_trip() {
        let codec = codec();
        let key = key();
        let owner = owner();
        let payload = codec.seal(&key, &owner, "s3cret").unwrap();
        assert_eq!(codec.open(&key, &owner, &payload).unwrap(), "s3cret");
        assert!(
            !payload.windows(6).any(|window| window == b"s3cret"),
            "plaintext leaked into the envelope"
        );
    }

    #[test]
    fn a_record_cannot_be_rebound_to_another_owner() {
        let codec = codec();
        let key = key();
        let owner = owner();
        let payload = codec.seal(&key, &owner, "s3cret").unwrap();

        let mut other = owner.clone();
        other.credential_key = "OTHER".into();
        assert!(codec.open(&key, &other, &payload).is_err());

        other = owner.clone();
        other.object_id = "obj-2".into();
        assert!(codec.open(&key, &other, &payload).is_err());

        let mut other_key = key.clone();
        other_key.kind = Kind::Reference;
        assert!(codec.open(&other_key, &owner, &payload).is_err());
    }

    #[test]
    fn framing_prevents_field_boundary_shifting() {
        let codec = codec();
        let left = codec.tag("domain", &["ab", "c"]);
        let right = codec.tag("domain", &["a", "bc"]);
        assert_ne!(left, right);
    }

    #[test]
    fn only_a_32_byte_key_is_accepted() {
        // The type already fixes the length, so this documents where the real
        // check lives: the reader rejects a file that is not exactly 32 bytes.
        assert!(Codec::new([3u8; KEY_SIZE], None).is_ok());
        assert!(Codec::new([3u8; KEY_SIZE], Some("k1".into())).is_ok());
    }
}
