// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline update formats, shared by the SDK and the node worker.
pub mod delta;
pub mod rolling;
pub mod scan;
pub mod update;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid endpoint, access scope or range")]
    Invalid,
    #[error("transport failed")]
    Transport,
    #[error("HTTP {0}")]
    Status(u16),
    #[error("revision conflict, current revision {0}")]
    Conflict(u64),
    #[error("operation key already used")]
    OperationReused,
    #[error("namespace is public")]
    PublicNamespace,
    #[error("response exceeds limit")]
    Limit,
    #[error("verification failed")]
    Integrity,
    #[error("no matching signed release")]
    NoRelease,
    #[error("release withdrawn at sequence {0}")]
    Withdrawn(u64),
    #[error("release older than requested sequence")]
    Stale,
    #[error("cancelled")]
    Cancelled,
    #[error("local I/O: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
