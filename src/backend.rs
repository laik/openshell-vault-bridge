//! Backend failure categories and their gRPC mapping.
//!
//! Only categories cross this boundary. A Vault response body, request path, or
//! secret value never becomes an error message.

use std::fmt;

/// Fixed, non-revealing message for a category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Vault policy denies the read.
    Forbidden,
    /// The reference, record, or field does not exist.
    NotFound,
    /// Vault authentication failed or the token is no longer valid.
    Unauthenticated,
    /// A retryable Vault or transport failure.
    Transient,
    /// Vault is unavailable, sealed, or the TLS verification failed.
    Unavailable,
    /// A stored value is not a nonempty string, or a reference is malformed.
    InvalidData,
    /// The managed-storage backend is unreachable.
    StorageUnavailable,
    /// The managed-storage record changed under us.
    Conflict,
    /// A managed record is missing.
    StorageNotFound,
    /// The caller canceled or the deadline passed.
    Canceled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl Error {
    /// Public message. Deliberately independent of any backend detail.
    pub fn message(self) -> &'static str {
        match self {
            Self::Forbidden => "vault permission denied",
            Self::NotFound => "credential not found",
            Self::Unauthenticated => "vault authentication failed",
            Self::Transient | Self::Unavailable => "vault unavailable",
            Self::InvalidData => "credential must be a nonempty string",
            Self::StorageUnavailable => "credential storage unavailable",
            Self::Conflict => "credential changed concurrently",
            Self::StorageNotFound => "credential handle not found",
            Self::Canceled => "credential request canceled",
        }
    }

    pub fn code(self) -> tonic::Code {
        match self {
            Self::Forbidden => tonic::Code::PermissionDenied,
            Self::NotFound | Self::StorageNotFound => tonic::Code::NotFound,
            Self::Unauthenticated => tonic::Code::Unauthenticated,
            Self::Transient | Self::Unavailable | Self::StorageUnavailable => {
                tonic::Code::Unavailable
            }
            Self::InvalidData => tonic::Code::FailedPrecondition,
            Self::Conflict => tonic::Code::Aborted,
            Self::Canceled => tonic::Code::Cancelled,
        }
    }

    pub fn status(self) -> tonic::Status {
        tonic::Status::new(self.code(), self.message())
    }
}

impl From<Error> for tonic::Status {
    fn from(error: Error) -> Self {
        error.status()
    }
}
