//! Reed-Solomon erasure coding for opaque encrypted Omega payloads.

use reed_solomon_erasure::galois_8::ReedSolomon;
use std::fmt;

const MAX_DATA_SHARDS: usize = 16;
const MAX_PARITY_SHARDS: usize = 8;
const MAX_SHARD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ErasureError {
    InvalidConfiguration(&'static str),
    InvalidShardSet(&'static str),
    Codec(String),
    Integrity,
}

impl fmt::Display for ErasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(value) | Self::InvalidShardSet(value) => f.write_str(value),
            Self::Codec(value) => write!(f, "Reed-Solomon codec: {value}"),
            Self::Integrity => f.write_str("payload reconstructed failed BLAKE3 integrity"),
        }
    }
}

impl std::error::Error for ErasureError {}

/// Encoded encrypted payload. Shard hashes allow corrupt shards to be treated as missing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShardSet {
    pub version: u8,
    pub original_len: u64,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub shard_size: usize,
    pub payload_hash: [u8; 32],
    pub shard_hashes: Vec<[u8; 32]>,
    pub shards: Vec<Vec<u8>>,
}

impl ShardSet {
    pub fn encode(
        payload: &[u8],
        data_shards: usize,
        parity_shards: usize,
    ) -> Result<Self, ErasureError> {
        validate_config(data_shards, parity_shards)?;
        if payload.is_empty() {
            return Err(ErasureError::InvalidConfiguration(
                "empty payloads are not encoded",
            ));
        }
        let shard_size = payload.len().div_ceil(data_shards);
        if shard_size > MAX_SHARD_BYTES {
            return Err(ErasureError::InvalidConfiguration(
                "shard exceeds configured memory limit",
            ));
        }
        let mut shards = vec![vec![0_u8; shard_size]; data_shards + parity_shards];
        for (index, byte) in payload.iter().enumerate() {
            shards[index / shard_size][index % shard_size] = *byte;
        }
        ReedSolomon::new(data_shards, parity_shards)
            .map_err(|error| ErasureError::Codec(error.to_string()))?
            .encode(&mut shards)
            .map_err(|error| ErasureError::Codec(error.to_string()))?;
        let shard_hashes = shards
            .iter()
            .map(|shard| *blake3::hash(shard).as_bytes())
            .collect();
        Ok(Self {
            version: 1,
            original_len: payload.len() as u64,
            data_shards,
            parity_shards,
            shard_size,
            payload_hash: *blake3::hash(payload).as_bytes(),
            shard_hashes,
            shards,
        })
    }

    /// Reconstructs a payload from any sufficient subset of shards. Corrupt shards are discarded.
    pub fn reconstruct(
        &self,
        supplied: Vec<Option<Vec<u8>>>,
    ) -> Result<Vec<u8>, ErasureError> {
        validate_config(self.data_shards, self.parity_shards)?;
        let total = self.data_shards + self.parity_shards;
        if self.version != 1
            || self.shard_size == 0
            || self.shard_size > MAX_SHARD_BYTES
            || self.shards.len() != total
            || self.shard_hashes.len() != total
            || supplied.len() != total
        {
            return Err(ErasureError::InvalidShardSet(
                "invalid shard set metadata",
            ));
        }
        let mut shards = supplied;
        for (index, shard) in shards.iter_mut().enumerate() {
            if let Some(bytes) = shard {
                if bytes.len() != self.shard_size
                    || blake3::hash(bytes).as_bytes() != &self.shard_hashes[index]
                {
                    *shard = None;
                }
            }
        }
        let present = shards.iter().filter(|shard| shard.is_some()).count();
        if present < self.data_shards {
            return Err(ErasureError::InvalidShardSet(
                "not enough valid shards to reconstruct",
            ));
        }
        ReedSolomon::new(self.data_shards, self.parity_shards)
            .map_err(|error| ErasureError::Codec(error.to_string()))?
            .reconstruct(&mut shards)
            .map_err(|error| ErasureError::Codec(error.to_string()))?;
        let mut payload = Vec::with_capacity(self.data_shards * self.shard_size);
        for shard in shards.iter().take(self.data_shards) {
            payload.extend_from_slice(shard.as_ref().ok_or(
                ErasureError::InvalidShardSet("missing data shard after reconstruction"),
            )?);
        }
        let original_len = usize::try_from(self.original_len).map_err(|_| {
            ErasureError::InvalidShardSet("original payload length overflows usize")
        })?;
        if original_len > payload.len() {
            return Err(ErasureError::InvalidShardSet(
                "original payload length exceeds shard capacity",
            ));
        }
        payload.truncate(original_len);
        if blake3::hash(&payload).as_bytes() != &self.payload_hash {
            return Err(ErasureError::Integrity);
        }
        Ok(payload)
    }

    /// Returns a copy with the selected shard omitted, useful for transport and repair.
    pub fn without_shard(
        &self,
        index: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, ErasureError> {
        if index >= self.shards.len() {
            return Err(ErasureError::InvalidShardSet("shard index out of range"));
        }
        Ok(self
            .shards
            .iter()
            .enumerate()
            .map(|(i, shard)| {
                if i == index {
                    None
                } else {
                    Some(shard.clone())
                }
            })
            .collect())
    }
}

fn validate_config(data: usize, parity: usize) -> Result<(), ErasureError> {
    if data == 0 || data > MAX_DATA_SHARDS {
        return Err(ErasureError::InvalidConfiguration(
            "data_shards must be 1..=16",
        ));
    }
    if parity == 0 || parity > MAX_PARITY_SHARDS || data + parity > 255 {
        return Err(ErasureError::InvalidConfiguration(
            "parity_shards must be 1..=8",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconstructs_after_losing_any_parity_count_shards() {
        let payload = (0..=255).cycle().take(128_003).collect::<Vec<u8>>();
        let set = ShardSet::encode(&payload, 6, 3).unwrap();
        let mut shards = set.shards.iter().cloned().map(Some).collect::<Vec<_>>();
        shards[0] = None;
        shards[3] = None;
        shards[8] = None;
        assert_eq!(set.reconstruct(shards).unwrap(), payload);
    }

    #[test]
    fn corrupt_shard_is_discarded_and_rebuilt() {
        let payload = b"encrypted payload that must remain opaque";
        let set = ShardSet::encode(payload, 3, 2).unwrap();
        let mut shards = set.shards.iter().cloned().map(Some).collect::<Vec<_>>();
        shards[1].as_mut().unwrap()[0] ^= 0x80;
        assert_eq!(set.reconstruct(shards).unwrap(), payload);
    }

    #[test]
    fn refuses_more_losses_than_parity_capacity() {
        let set = ShardSet::encode(b"payload", 2, 1).unwrap();
        let shards = vec![None, None, Some(set.shards[2].clone())];
        assert!(set.reconstruct(shards).is_err());
    }

    #[test]
    fn rejects_invalid_geometry_and_empty_payload() {
        assert!(ShardSet::encode(b"x", 0, 1).is_err());
        assert!(ShardSet::encode(b"", 2, 1).is_err());
    }
}
