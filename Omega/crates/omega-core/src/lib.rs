#![forbid(unsafe_code)]

//! Nucleo do motor de armazenamento Omega.

mod bloom;
mod chunking;
mod crypto;
mod erasure;
mod index;
mod packfile;
mod storage;
mod types;

pub use chunking::{Chunk, ChunkingConfig, split_content, stream_content};
pub use crypto::{
    AccountMasterKey, CryptoError, content_id, decrypt_chunk, encrypt_chunk, encrypted_content_id,
};
pub use erasure::{ErasureError, ShardSet};
pub use storage::{
    ChunkReference, GarbageCollectionBlock, IntegrityReport, Storage, StorageConfig, StorageError,
    VerifiedCasFileRange,
    VerifiedCasFileRange,
};
pub use types::{AccountId, BlockId};
