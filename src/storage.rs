//! Bridge-owned encrypted record storage.
//!
//! The bridge is the sole storage owner when the gateway selects it, so this
//! holds ordinary credential values too, not just references. Nothing here is
//! plaintext: payloads arrive already sealed by [`crate::crypto`].

use std::path::Path;

use crate::{
    backend::Error,
    crypto::{Codec, CodecError, Condition, Key, Owner, Record},
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database could not be opened, its schema is foreign, or a query failed.
    /// `cause` names the SQLite failure for the operator log and never crosses the
    /// gRPC boundary.
    #[error("credential storage unavailable: {cause}")]
    Unavailable { cause: String },
    #[error("credential object not found")]
    NotFound,
    #[error("credential object already exists")]
    AlreadyExists,
    #[error("credential object write conflict")]
    Conflict,
}

impl StoreError {
    fn unavailable(error: rusqlite::Error) -> Self {
        Self::Unavailable {
            cause: error.to_string(),
        }
    }
}

impl StoreError {
    /// Public message, independent of any database detail.
    pub fn message(&self) -> &'static str {
        match self {
            Self::Unavailable { .. } => "credential storage unavailable",
            Self::NotFound => "credential handle not found",
            Self::AlreadyExists => "credential handle already exists",
            Self::Conflict => "credential changed concurrently",
        }
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        // The operator sees the category; the reason goes to the log.
        tracing::debug!(%error, "credential storage failure");
        match error {
            StoreError::NotFound => Error::StorageNotFound,
            StoreError::Conflict => Error::Conflict,
            StoreError::Unavailable { .. } | StoreError::AlreadyExists => Error::StorageUnavailable,
        }
    }
}

impl From<CodecError> for Error {
    fn from(_: CodecError) -> Self {
        // Never name which check failed: the envelope binds nine fields.
        Error::InvalidData
    }
}

const SCHEMA_VERSION: i64 = 1;

const CREATE_OBJECTS: &str = "CREATE TABLE IF NOT EXISTS credential_objects (
        object_type TEXT NOT NULL,
        id TEXT NOT NULL,
        name TEXT NOT NULL,
        workspace TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        credential_key TEXT NOT NULL,
        object_id TEXT NOT NULL,
        payload BLOB NOT NULL,
        resource_version INTEGER NOT NULL DEFAULT 1
            CHECK (typeof(resource_version) = 'integer' AND resource_version > 0),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (object_type, id)
    )";

const CREATE_METADATA: &str = "CREATE TABLE IF NOT EXISTS bridge_metadata (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        schema_version INTEGER NOT NULL,
        key_verifier BLOB NOT NULL
    )";

pub struct Store {
    connection: tokio::sync::Mutex<rusqlite::Connection>,
}

impl Store {
    /// Open the database, creating its schema when it is new. `initialize` is the
    /// operator's explicit create, which refuses to run over an existing database.
    /// Either way a database written under a different key-encryption key is
    /// refused, so a key rotation cannot silently read the old records.
    pub async fn open(path: &Path, codec: &Codec, initialize: bool) -> Result<Self, StoreError> {
        let path = path.to_path_buf();
        // Stored as hex text: the verifier is a fingerprint, not a secret.
        let verifier = codec.tag_hex("storage-key-check", &[codec.key_id()]);
        let opened =
            tokio::task::spawn_blocking(move || Self::open_blocking(&path, &verifier, initialize))
                .await;
        match opened {
            Ok(result) => result,
            // A panicking worker is a bug, not a storage state.
            Err(error) => Err(StoreError::Unavailable {
                cause: error.to_string(),
            }),
        }
    }

    fn open_blocking(path: &Path, verifier: &str, initialize: bool) -> Result<Store, StoreError> {
        // Only an explicit create refuses an existing database. Opening one is the
        // normal start, and the verifier below is what rejects a foreign key.
        if initialize && path.exists() {
            return Err(StoreError::Unavailable {
                cause: "the database already exists".into(),
            });
        }
        let connection = rusqlite::Connection::open(path).map_err(StoreError::unavailable)?;
        // WAL keeps a reader from blocking the writer, which matters because
        // every resolution can read while a store writes.
        connection
            .query_row("PRAGMA journal_mode = WAL", [], |row| {
                row.get::<_, String>(0)
            })
            .map_err(StoreError::unavailable)?;
        connection
            .execute_batch(&format!("{CREATE_OBJECTS}; {CREATE_METADATA};"))
            .map_err(StoreError::unavailable)?;

        // A row that cannot be read is treated as absent, so a foreign database
        // fails the verifier comparison below rather than this query.
        let stored: Option<(i64, Vec<u8>)> = match connection.query_row(
            "SELECT schema_version, key_verifier FROM bridge_metadata WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ) {
            Ok(row) => Some(row),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(error) => return Err(StoreError::unavailable(error)),
        };
        match stored {
            Some((SCHEMA_VERSION, existing))
                if existing.len() == verifier.len()
                    && bool::from(subtle::ConstantTimeEq::ct_eq(
                        existing.as_slice(),
                        verifier.as_bytes(),
                    )) => {}
            Some(_) => {
                // Not a database failure: the key behind this file is not the
                // configured one, so its records must not be read.
                return Err(StoreError::Unavailable {
                    cause: "the stored key verifier does not match storage.encryption".into(),
                });
            }
            None => {
                connection
                    .execute(
                        "INSERT INTO bridge_metadata (singleton, schema_version, key_verifier)
                         VALUES (1, ?1, ?2)",
                        (SCHEMA_VERSION, verifier.as_bytes()),
                    )
                    .map_err(StoreError::unavailable)?;
            }
        }
        Ok(Self {
            connection: tokio::sync::Mutex::new(connection),
        })
    }

    pub async fn get(&self, key: &Key) -> Result<Record, StoreError> {
        let connection = self.connection.lock().await;
        connection
            .query_row(
                "SELECT workspace, provider_id, provider, credential_key, object_id, payload,
                        resource_version
                 FROM credential_objects WHERE object_type = ?1 AND id = ?2",
                (key.kind.object_type(), key.id.as_str()),
                |row| {
                    Ok(Record {
                        key: Key {
                            kind: key.kind,
                            id: key.id.clone(),
                        },
                        owner: Owner {
                            workspace: row.get(0)?,
                            provider_id: row.get(1)?,
                            provider: row.get(2)?,
                            credential_key: row.get(3)?,
                            object_id: row.get(4)?,
                        },
                        payload: row.get(5)?,
                        resource_version: row.get(6)?,
                    })
                },
            )
            .map_err(map_query)
    }

    /// Insert a new record, or replace one at `expected` under the same owner.
    pub async fn put(
        &self,
        key: &Key,
        owner: &Owner,
        payload: &[u8],
        condition: &Condition,
    ) -> Result<(), StoreError> {
        let connection = self.connection.lock().await;
        match condition {
            Condition::MustCreate => {
                connection
                    .execute(
                        "INSERT INTO credential_objects (object_type, id, name, workspace, provider_id,
                                provider, credential_key, object_id, payload, resource_version)
                         VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
                        rusqlite::params_from_iter(
                            params(key, owner)
                                .into_iter()
                                .chain([Box::new(payload.to_vec()) as Box<dyn rusqlite::ToSql>]),
                        ),
                    )
                    .map_err(|error| match error_code(&error) {
                        Some(rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY)
                        | Some(rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE) => StoreError::AlreadyExists,
                        _ => StoreError::Unavailable {
                            cause: "constraint violation".into(),
                        },
                    })?;
            }
            Condition::AtVersion(version) => {
                let changed = connection
                    .execute(
                        // ?8 is the expected version, ?9 the new payload.
                        "UPDATE credential_objects
                         SET payload = ?9, resource_version = resource_version + 1,
                             updated_at = CURRENT_TIMESTAMP
                         WHERE object_type = ?1 AND id = ?2 AND resource_version = ?8
                           AND workspace = ?3 AND provider_id = ?4 AND provider = ?5
                           AND credential_key = ?6 AND object_id = ?7",
                        rusqlite::params_from_iter(params(key, owner).into_iter().chain([
                            Box::new(*version as i64) as Box<dyn rusqlite::ToSql>,
                            Box::new(payload.to_vec()) as Box<dyn rusqlite::ToSql>,
                        ])),
                    )
                    .map_err(StoreError::unavailable)?;
                if changed != 1 {
                    return Err(StoreError::Conflict);
                }
            }
        }
        Ok(())
    }

    /// Delete at `expected`. A record that is already gone counts as deleted, so
    /// a repeated delete never blocks sandbox teardown.
    pub async fn delete(&self, key: &Key, expected: u64) -> Result<(), StoreError> {
        let connection = self.connection.lock().await;
        let changed = connection
            .execute(
                "DELETE FROM credential_objects WHERE object_type = ?1 AND id = ?2
                 AND resource_version = ?3",
                (key.kind.object_type(), key.id.as_str(), expected as i64),
            )
            .map_err(StoreError::unavailable)?;
        if changed == 1 {
            return Ok(());
        }
        let remaining: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM credential_objects WHERE object_type = ?1 AND id = ?2",
                (key.kind.object_type(), key.id.as_str()),
                |row| row.get(0),
            )
            .map_err(map_query)?;
        if remaining == 0 {
            return Ok(());
        }
        Err(StoreError::Conflict)
    }
}

/// The record identity and owner, which both writes bind as ?1..?7. The payload
/// and any expected version follow.
fn params(key: &Key, owner: &Owner) -> Vec<Box<dyn rusqlite::ToSql>> {
    vec![
        Box::new(key.kind.object_type()),
        Box::new(key.id.clone()),
        Box::new(owner.workspace.clone()),
        Box::new(owner.provider_id.clone()),
        Box::new(owner.provider.clone()),
        Box::new(owner.credential_key.clone()),
        Box::new(owner.object_id.clone()),
    ]
}

fn map_query(error: rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::QueryReturnedNoRows => StoreError::NotFound,
        other => StoreError::unavailable(other),
    }
}

/// The extended SQLite result code, which separates a primary-key violation from
/// any other constraint failure.
fn error_code(error: &rusqlite::Error) -> Option<i32> {
    error.sqlite_error().map(|error| error.extended_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Codec, Kind};

    fn owner() -> Owner {
        Owner {
            workspace: "ws".into(),
            provider_id: "prov".into(),
            provider: "gh".into(),
            credential_key: "TOKEN".into(),
            object_id: "obj".into(),
        }
    }

    fn key() -> Key {
        Key {
            kind: Kind::Reference,
            id: crate::crypto::new_id(),
        }
    }

    #[tokio::test]
    async fn writes_compare_and_swap_on_resource_version() {
        let path = std::env::temp_dir().join(format!("bridge-store-{}", crate::crypto::new_id()));
        let codec = Codec::new([1u8; 32], None).unwrap();
        let store = Store::open(&path, &codec, true).await.unwrap();
        let key = key();
        let owner = owner();

        store
            .put(&key, &owner, b"one", &Condition::MustCreate)
            .await
            .unwrap();
        assert!(matches!(
            store
                .put(&key, &owner, b"two", &Condition::MustCreate)
                .await,
            Err(StoreError::AlreadyExists)
        ));

        let record = store.get(&key).await.unwrap();
        assert_eq!(record.resource_version, 1);
        assert_eq!(record.payload, b"one");

        store
            .put(&key, &owner, b"two", &Condition::AtVersion(1))
            .await
            .unwrap();
        assert_eq!(store.get(&key).await.unwrap().resource_version, 2);

        // The version the writer read is now stale, so it conflicts instead of
        // overwriting the newer write.
        assert!(matches!(
            store
                .put(&key, &owner, b"stale", &Condition::AtVersion(1))
                .await,
            Err(StoreError::Conflict)
        ));
        assert_eq!(store.get(&key).await.unwrap().payload, b"two");

        // Deleting a record that is already gone succeeds.
        store.delete(&key, 2).await.unwrap();
        store.delete(&key, 2).await.unwrap();
        assert!(matches!(store.get(&key).await, Err(StoreError::NotFound)));

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_different_key_encryption_key_is_refused() {
        let path = std::env::temp_dir().join(format!("bridge-store-{}", crate::crypto::new_id()));
        let first = Codec::new([1u8; 32], None).unwrap();
        Store::open(&path, &first, true).await.unwrap();

        let other = Codec::new([2u8; 32], None).unwrap();
        assert!(matches!(
            Store::open(&path, &other, true).await,
            Err(StoreError::Unavailable { .. })
        ));
        // Opening the same database again with the same key succeeds.
        Store::open(&path, &first, false).await.unwrap();
        // And an explicit re-init refuses a database that already exists.
        assert!(matches!(
            Store::open(&path, &first, true).await,
            Err(StoreError::Unavailable { .. })
        ));
        std::fs::remove_file(&path).ok();
    }
}
