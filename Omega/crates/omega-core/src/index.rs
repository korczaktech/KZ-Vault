use redb::{Database, ReadableTable, TableDefinition};

use crate::storage::StorageError;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("omega_blocks");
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
        let database = Database::create(path)
            .map_err(|error| StorageError::Index(error.to_string()))?;
        let transaction = database
            .begin_write()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        {
            transaction
                .open_table(BLOCKS)
                .map_err(|error| StorageError::Index(error.to_string()))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::Index(error.to_string()))?;
        Ok(Self { database })
    }

    pub(crate) fn insert(
        &self,
        key: &[u8],
        entry: IndexEntry,
    ) -> Result<(), StorageError> {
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
