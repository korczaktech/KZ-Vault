use redb::{Database, ReadableTable, TableDefinition};

use crate::storage::StorageError;
use crate::BlockId;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_blocks");
const CAS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_cas");
const INDEX_VALUE_SIZE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) struct IndexEntry {
    pub(crate) segment_id: u64,
    pub(crate) offset: u64,
    pub(crate) record_len: u64,
    pub(crate) payload_len: u64,
    pub(crate) checksum: [u8; 32],
}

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
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        Ok(Self { database })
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
                return Err(StorageError::Index(
                    "conteudo CAS ja registrado".to_owned(),
                ));
            }

            blocks
                .insert(block_key, value.as_slice())
                .map_err(|error| StorageError::Index(error.to_string()))?;
            cas.insert(cas_key, block_id_bytes.as_slice())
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
