use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const MAGIC: &[u8; 4] = b"OMBF";
const VERSION: u8 = 2;
const FIXED_HEADER_SIZE: usize = 65;
const CHECKSUM_SIZE: usize = 32;
const MAX_FILTER_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) struct BloomFilter {
    bits: Vec<u8>,
    bit_count: u64,
    hash_count: u32,
    item_count: u64,
    fingerprint: [u8; 32],
}

impl BloomFilter {
    pub(crate) fn from_keys(keys: &[Vec<u8>]) -> Self {
        let expected = keys.len().max(100) as u64;
        let bit_count = ((-(expected as f64) * 0.01_f64.ln()) / (2.0_f64.ln().powi(2)))
            .ceil()
            .max(1024.0) as u64;
        let hash_count = (((bit_count as f64 / expected as f64) * 2.0_f64.ln())
            .round()
            .max(1.0)) as u32;
        let mut filter = Self {
            bits: vec![0; bit_count.div_ceil(8) as usize],
            bit_count,
            hash_count,
            item_count: 0,
            fingerprint: [0; 32],
        };
        for key in keys {
            filter.insert(key);
        }
        filter
    }

    pub(crate) fn insert(&mut self, value: &[u8]) {
        let digest = blake3::hash(value);
        for (target, source) in self.fingerprint.iter_mut().zip(digest.as_bytes()) {
            *target ^= source;
        }
        for position in self.positions(value) {
            self.bits[(position / 8) as usize] |= 1_u8 << (position % 8);
        }
        self.item_count = self.item_count.saturating_add(1);
    }

    pub(crate) fn contains(&self, value: &[u8]) -> bool {
        self.positions(value)
            .into_iter()
            .all(|position| self.bits[(position / 8) as usize] & (1_u8 << (position % 8)) != 0)
    }

    pub(crate) fn load(
        path: &Path,
        expected_count: u64,
        expected_fingerprint: &[u8; 32],
    ) -> io::Result<Option<Self>> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if file.metadata()?.len()
            > MAX_FILTER_BYTES + FIXED_HEADER_SIZE as u64 + CHECKSUM_SIZE as u64
        {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.len() < FIXED_HEADER_SIZE + CHECKSUM_SIZE
            || &bytes[0..4] != MAGIC
            || bytes[4] != VERSION
        {
            return Ok(None);
        }

        let bit_count = u64::from_be_bytes(bytes[5..13].try_into().expect("fatia valida"));
        let hash_count = u32::from_be_bytes(bytes[13..17].try_into().expect("fatia valida"));
        let item_count = u64::from_be_bytes(bytes[17..25].try_into().expect("fatia valida"));
        let bits_len = u64::from_be_bytes(bytes[25..33].try_into().expect("fatia valida"));
        let expected_len = usize::try_from(bits_len)
            .ok()
            .and_then(|length| FIXED_HEADER_SIZE.checked_add(length))
            .and_then(|length| length.checked_add(CHECKSUM_SIZE));
        if bit_count < 1024
            || hash_count == 0
            || hash_count > 64
            || item_count != expected_count
            || bits_len > MAX_FILTER_BYTES
            || bits_len != bit_count.div_ceil(8)
            || expected_len != Some(bytes.len())
        {
            return Ok(None);
        }

        let mut fingerprint = [0_u8; 32];
        fingerprint.copy_from_slice(&bytes[33..65]);
        if &fingerprint != expected_fingerprint {
            return Ok(None);
        }

        let checksum_offset = bytes.len() - CHECKSUM_SIZE;
        if blake3::hash(&bytes[..checksum_offset]).as_bytes() != &bytes[checksum_offset..] {
            return Ok(None);
        }
        Ok(Some(Self {
            bits: bytes[FIXED_HEADER_SIZE..checksum_offset].to_vec(),
            bit_count,
            hash_count,
            item_count,
            fingerprint,
        }))
    }

    pub(crate) fn persist(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("caminho do Bloom Filter sem diretorio"))?;
        fs::create_dir_all(parent)?;
        let mut bytes = Vec::with_capacity(FIXED_HEADER_SIZE + self.bits.len() + CHECKSUM_SIZE);
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.bit_count.to_be_bytes());
        bytes.extend_from_slice(&self.hash_count.to_be_bytes());
        bytes.extend_from_slice(&self.item_count.to_be_bytes());
        bytes.extend_from_slice(&(self.bits.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&self.fingerprint);
        bytes.extend_from_slice(&self.bits);
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());

        let temporary_path = path.with_extension("bin.tmp");
        let mut file = File::create(&temporary_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(temporary_path, path)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fingerprint_for_keys(keys: &[Vec<u8>]) -> [u8; 32] {
        let mut fingerprint = [0_u8; 32];
        for key in keys {
            let digest = blake3::hash(key);
            for (target, source) in fingerprint.iter_mut().zip(digest.as_bytes()) {
                *target ^= source;
            }
        }
        fingerprint
    }

    fn positions(&self, value: &[u8]) -> Vec<u64> {
        let digest = blake3::hash(value);
        let bytes = digest.as_bytes();
        let first = u64::from_le_bytes(bytes[0..8].try_into().expect("fatia valida"));
        let second = u64::from_le_bytes(bytes[8..16].try_into().expect("fatia valida")) | 1;
        (0..self.hash_count)
            .map(|index| first.wrapping_add(u64::from(index).wrapping_mul(second)) % self.bit_count)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::BloomFilter;

    #[test]
    fn persiste_e_recupera_filtro() {
        let directory = tempdir().expect("diretorio temporario");
        let path = directory.path().join("bloom.bin");
        let keys = vec![b"alpha".to_vec(), b"beta".to_vec()];
        let filter = BloomFilter::from_keys(&keys);
        filter.persist(&path).expect("filtro persistido");
        let fingerprint = BloomFilter::fingerprint_for_keys(&keys);
        let loaded = BloomFilter::load(&path, 2, &fingerprint)
            .expect("leitura")
            .expect("filtro valido");
        assert!(loaded.contains(b"alpha"));
        assert!(loaded.contains(b"beta"));
    }

    #[test]
    fn rejeita_filtro_com_mesma_contagem_mas_chaves_diferentes() {
        let directory = tempdir().expect("diretorio temporario");
        let path = directory.path().join("bloom.bin");
        let keys = vec![b"alpha".to_vec(), b"beta".to_vec()];
        BloomFilter::from_keys(&keys)
            .persist(&path)
            .expect("filtro persistido");
        let divergent = vec![b"alpha".to_vec(), b"gamma".to_vec()];
        let fingerprint = BloomFilter::fingerprint_for_keys(&divergent);
        assert!(
            BloomFilter::load(&path, 2, &fingerprint)
                .expect("leitura")
                .is_none()
        );
    }

    #[test]
    fn descarta_filtro_corrompido_ou_desatualizado() {
        let directory = tempdir().expect("diretorio temporario");
        let path = directory.path().join("bloom.bin");
        let keys = vec![b"alpha".to_vec()];
        BloomFilter::from_keys(&keys)
            .persist(&path)
            .expect("filtro persistido");
        assert!(
            BloomFilter::load(&path, 2, &[0; 32])
                .expect("leitura")
                .is_none()
        );
        let mut bytes = std::fs::read(&path).expect("filtro lido");
        bytes[40] ^= 0x80;
        std::fs::write(&path, bytes).expect("filtro alterado");
        assert!(
            BloomFilter::load(&path, 1, &BloomFilter::fingerprint_for_keys(&keys))
                .expect("leitura")
                .is_none()
        );
    }
}
