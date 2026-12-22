use std::collections::{HashMap, HashSet};

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::BlockId;
use crate::storage::StorageError;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_blocks");
const CAS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_cas");
const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_meta");
const CAS_FINGERPRINT_KEY: &[u8] = b"cas_fingerprint_v1";
const INDEX_VALUE_SIZE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) struct IndexEntry {
    pub(crate) segment_id: u64,
    pub(crate) offset: u64,
    pub(crate) record_len: u64,
    pub(crate) payload_len: u64,
    pub(crate) checksum: [u8; 32],
}

pub(crate) type CasIndexEntry = (Vec<u8>, [u8; 16]);

pub(crate) struct PersistentIndex {
    database: Database,
}

impl PersistentIndex {
    pub(crate) fn open(path: &std::path::Path) -> Result<Self, StorageError> {
        let database =
            Database::create(path).map_err(|error| StorageError::Index(error.to_string()))?;
        let transaction = database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        {
            transaction
                .open_table(BLOCKS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            transaction
                .open_table(CAS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            transaction
                .open_table(META)
                .map_err(|error| StorageError::Index(error.to_string()))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let index = Self { database };
        index.initialize_cas_fingerprint()?;
        Ok(index)
    }

    pub(crate) fn insert(&self, key: &[u8], entry: IndexEntry) -> Result<(), StorageError> {
        let value = encode_entry(entry);
        let transaction = self
            .database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        {
            let mut table = transaction
                .open_table(BLOCKS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            if table
                .get(key)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .is_some()
            {
                return Err(StorageError::Index(
                    "identificador de bloco ja registrado".to_owned(),
                ));
            }
            table
                .insert(key, value.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))
    }

    pub(crate) fn insert_with_cas(
        &self,
        block_key: &[u8],
        cas_key: &[u8],
        entry: IndexEntry,
        block_id: BlockId,
    ) -> Result<(), StorageError> {
        let value = encode_entry(entry);
        let block_id_bytes = block_id.as_bytes();
        let transaction = self
            .database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        {
            let mut blocks = transaction
                .open_table(BLOCKS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let mut cas = transaction
                .open_table(CAS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let mut meta = transaction
                .open_table(META)
                .map_err(|error| StorageError::Index(error.to_string()))?;

            if blocks
                .get(block_key)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .is_some()
            {
                return Err(StorageError::Index(
                    "identificador de bloco ja registrado".to_owned(),
                ));
            }
            if cas
                .get(cas_key)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .is_some()
            {
                return Err(StorageError::Index("conteudo CAS ja registrado".to_owned()));
            }

            blocks
                .insert(block_key, value.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
            cas.insert(cas_key, block_id_bytes.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let current = meta
                .get(CAS_FINGERPRINT_KEY)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .ok_or_else(|| StorageError::Corrupt("fingerprint CAS ausente".to_owned()))?
                .value()
                .to_vec();
            let mut fingerprint: [u8; 32] = current
                .as_slice()
                .try_into()
                .map_err(|_| StorageError::Corrupt("fingerprint CAS invalido".to_owned()))?;
            let digest = blake3::hash(cas_key);
            for (target, source) in fingerprint.iter_mut().zip(digest.as_bytes()) {
                *target ^= source;
            }
            meta.insert(CAS_FINGERPRINT_KEY, fingerprint.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))
    }

    pub(crate) fn get(&self, key: &[u8]) -> Result<Option<IndexEntry>, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(BLOCKS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let value = table
            .get(key)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        value.map(|guard| decode_entry(guard.value())).transpose()
    }

    pub(crate) fn get_cas(&self, key: &[u8]) -> Result<Option<BlockId>, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(CAS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let value = table
            .get(key)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        value
            .map(|guard| {
                let bytes: [u8; 16] = guard
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Corrupt("identificador CAS invalido".to_owned()))?;
                Ok(BlockId::from_bytes(bytes))
            })
            .transpose()
    }

    pub(crate) fn cas_keys(&self) -> Result<Vec<Vec<u8>>, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(CAS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let mut keys = Vec::new();
        for item in table
            .iter()
            .map_err(|error| StorageError::Index(error.to_string()))?
        {
            let (key, _) = item.map_err(|error| StorageError::Index(error.to_string()))?;
            keys.push(key.value().to_vec());
        }
        Ok(keys)
    }

    pub(crate) fn block_entries(&self) -> Result<Vec<(Vec<u8>, IndexEntry)>, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(BLOCKS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let mut entries = Vec::new();
        for item in table
            .iter()
            .map_err(|error| StorageError::Index(error.to_string()))?
        {
            let (key, value) = item.map_err(|error| StorageError::Index(error.to_string()))?;
            entries.push((key.value().to_vec(), decode_entry(value.value())?));
        }
        Ok(entries)
    }

    pub(crate) fn cas_entries(&self) -> Result<Vec<CasIndexEntry>, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(CAS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let mut entries = Vec::new();
        for item in table
            .iter()
            .map_err(|error| StorageError::Index(error.to_string()))?
        {
            let (key, value) = item.map_err(|error| StorageError::Index(error.to_string()))?;
            let block_id = value
                .value()
                .try_into()
                .map_err(|_| StorageError::Corrupt("identificador CAS invalido".to_owned()))?;
            entries.push((key.value().to_vec(), block_id));
        }
        Ok(entries)
    }

    pub(crate) fn segment_ranges(&self) -> Result<HashMap<u64, Vec<(u64, u64)>>, StorageError> {
        let mut ranges: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (_, entry) in self.block_entries()? {
            ranges
                .entry(entry.segment_id)
                .or_default()
                .push((entry.offset, entry.record_len));
        }
        Ok(ranges)
    }

    pub(crate) fn segment_ids(&self) -> Result<HashSet<u64>, StorageError> {
        Ok(self
            .block_entries()?
            .into_iter()
            .map(|(_, entry)| entry.segment_id)
            .collect())
    }

    pub(crate) fn remove_segments(
        &self,
        segment_ids: &HashSet<u64>,
    ) -> Result<usize, StorageError> {
        if segment_ids.is_empty() {
            return Ok(0);
        }
        let transaction = self
            .database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let mut removed_blocks = HashSet::new();
        let removed_count;
        {
            let mut blocks = transaction
                .open_table(BLOCKS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let mut keys_to_remove = Vec::new();
            for item in blocks
                .iter()
                .map_err(|error| StorageError::Index(error.to_string()))?
            {
                let (key, value) = item.map_err(|error| StorageError::Index(error.to_string()))?;
                let entry = decode_entry(value.value())?;
                if segment_ids.contains(&entry.segment_id) {
                    let bytes = key.value();
                    if bytes.len() < 16 {
                        return Err(StorageError::Corrupt("chave de bloco invalida".to_owned()));
                    }
                    let block_id: [u8; 16] =
                        bytes[bytes.len() - 16..].try_into().map_err(|_| {
                            StorageError::Corrupt("identificador de bloco invalido".to_owned())
                        })?;
                    removed_blocks.insert(block_id);
                    keys_to_remove.push(bytes.to_vec());
                }
            }
            removed_count = keys_to_remove.len();
            for key in keys_to_remove {
                blocks
                    .remove(key.as_slice())
                    .map_err(|error| StorageError::Index(error.to_string()))?;
            }
        }
        {
            let mut cas = transaction
                .open_table(CAS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let mut keys_to_remove = Vec::new();
            for item in cas
                .iter()
                .map_err(|error| StorageError::Index(error.to_string()))?
            {
                let (key, value) = item.map_err(|error| StorageError::Index(error.to_string()))?;
                let block_id: [u8; 16] = value
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Corrupt("identificador CAS invalido".to_owned()))?;
                if removed_blocks.contains(&block_id) {
                    keys_to_remove.push(key.value().to_vec());
                }
            }
            for key in keys_to_remove {
                cas.remove(key.as_slice())
                    .map_err(|error| StorageError::Index(error.to_string()))?;
            }
            let mut fingerprint = [0_u8; 32];
            for item in cas
                .iter()
                .map_err(|error| StorageError::Index(error.to_string()))?
            {
                let (key, _) = item.map_err(|error| StorageError::Index(error.to_string()))?;
                let digest = blake3::hash(key.value());
                for (target, source) in fingerprint.iter_mut().zip(digest.as_bytes()) {
                    *target ^= source;
                }
            }
            let mut meta = transaction
                .open_table(META)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            meta.insert(CAS_FINGERPRINT_KEY, fingerprint.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        Ok(removed_count)
    }

    fn initialize_cas_fingerprint(&self) -> Result<(), StorageError> {
        {
            let transaction = self
                .database
                .begin_read()
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let meta = transaction
                .open_table(META)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            if meta
                .get(CAS_FINGERPRINT_KEY)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .is_some()
            {
                return Ok(());
            }
        }

        let mut fingerprint = [0_u8; 32];
        {
            let transaction = self
                .database
                .begin_read()
                .map_err(|error| StorageError::Index(error.to_string()))?;
            let cas = transaction
                .open_table(CAS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            for item in cas
                .iter()
                .map_err(|error| StorageError::Index(error.to_string()))?
            {
                let (key, _) = item.map_err(|error| StorageError::Index(error.to_string()))?;
                let digest = blake3::hash(key.value());
                for (target, source) in fingerprint.iter_mut().zip(digest.as_bytes()) {
                    *target ^= source;
                }
            }
        }

        let transaction = self
            .database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        {
            let mut meta = transaction
                .open_table(META)
                .map_err(|error| StorageError::Index(error.to_string()))?;
            if meta
                .get(CAS_FINGERPRINT_KEY)
                .map_err(|error| StorageError::Index(error.to_string()))?
                .is_none()
            {
                meta.insert(CAS_FINGERPRINT_KEY, fingerprint.as_slice())
                    .map_err(|error| StorageError::Index(error.to_string()))?;
            }
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))
    }

    pub(crate) fn cas_fingerprint(&self) -> Result<[u8; 32], StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let meta = transaction
            .open_table(META)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let value = meta
            .get(CAS_FINGERPRINT_KEY)
            .map_err(|error| StorageError::Index(error.to_string()))?
            .ok_or_else(|| StorageError::Corrupt("fingerprint CAS ausente".to_owned()))?;
        value
            .value()
            .try_into()
            .map_err(|_| StorageError::Corrupt("fingerprint CAS invalido".to_owned()))
    }

    pub(crate) fn cas_count(&self) -> Result<u64, StorageError> {
        let transaction = self
            .database
            .begin_read()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let table = transaction
            .open_table(CAS)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        table
            .len()
            .map_err(|error| StorageError::Index(error.to_string()))
    }
}

fn encode_entry(entry: IndexEntry) -> [u8; INDEX_VALUE_SIZE] {
    let mut value = [0_u8; INDEX_VALUE_SIZE];
    value[0..8].copy_from_slice(&entry.segment_id.to_be_bytes());
    value[8..16].copy_from_slice(&entry.offset.to_be_bytes());
    value[16..24].copy_from_slice(&entry.record_len.to_be_bytes());
    value[24..32].copy_from_slice(&entry.payload_len.to_be_bytes());
    value[32..64].copy_from_slice(&entry.checksum);
    value
}

fn decode_entry(value: &[u8]) -> Result<IndexEntry, StorageError> {
    if value.len() != INDEX_VALUE_SIZE {
        return Err(StorageError::Corrupt(
            "entrada do indice possui tamanho invalido".to_owned(),
        ));
    }
    let mut checksum = [0_u8; 32];
    checksum.copy_from_slice(&value[32..64]);
    Ok(IndexEntry {
        segment_id: u64::from_be_bytes(value[0..8].try_into().expect("fatia valida")),
        offset: u64::from_be_bytes(value[8..16].try_into().expect("fatia valida")),
        record_len: u64::from_be_bytes(value[16..24].try_into().expect("fatia valida")),
        payload_len: u64::from_be_bytes(value[24..32].try_into().expect("fatia valida")),
        checksum,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::{BLOCKS, CAS, Database, PersistentIndex};

    #[test]
    fn migra_indice_cas_legado_sem_fingerprint() {
        let directory = tempdir().expect("diretorio temporario");
        let path = directory.path().join("index.redb");
        let legacy_key = b"cas-legado";
        {
            let database = Database::create(&path).expect("indice legado criado");
            let transaction = database.begin_write().expect("transacao iniciada");
            {
                let mut cas = transaction.open_table(CAS).expect("tabela CAS");
                cas.insert(legacy_key.as_slice(), &[0x11_u8; 16][..])
                    .expect("chave CAS legada");
                transaction.open_table(BLOCKS).expect("tabela de blocos");
            }
            transaction.commit().expect("indice legado persistido");
        }

        let index = PersistentIndex::open(&path).expect("indice migrado");
        let expected = *blake3::hash(legacy_key).as_bytes();
        assert_eq!(index.cas_fingerprint().expect("fingerprint"), expected);
        assert_eq!(index.cas_count().expect("contagem CAS"), 1);
    }
}
