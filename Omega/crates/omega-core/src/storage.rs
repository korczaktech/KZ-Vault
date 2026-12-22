use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::index::{IndexEntry, PersistentIndex};
use crate::packfile::{RECORD_HEADER_SIZE, RECORD_MAGIC, RECORD_VERSION, SegmentManager};
use crate::{AccountId, BlockId};

/// Configuracao dos limites fisicos do armazenamento.
#[derive(Clone, Debug)]
pub struct StorageConfig {
    /// Tamanho maximo desejado para cada segmento, em bytes.
    pub max_segment_size: u64,
    /// Tamanho maximo aceito para um bloco, em bytes.
    pub max_block_size: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            max_segment_size: 64 * 1024 * 1024,
            max_block_size: 64 * 1024 * 1024,
        }
    }
}

/// Falhas possiveis nas operacoes do motor de armazenamento.
#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Index(String),
    InvalidConfiguration(&'static str),
    Corrupt(String),
    NotFound,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "erro de I/O: {error}"),
            Self::Index(error) => write!(formatter, "erro no indice persistente: {error}"),
            Self::InvalidConfiguration(error) => {
                write!(formatter, "configuracao invalida: {error}")
            }
            Self::Corrupt(error) => write!(formatter, "dados corrompidos: {error}"),
            Self::NotFound => formatter.write_str("bloco nao encontrado"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Armazenamento append-only com segmentos e indice redb persistente.
pub struct Storage {
    root: PathBuf,
    config: StorageConfig,
    index: PersistentIndex,
    segments: Mutex<SegmentManager>,
}

impl Storage {
    /// Abre ou cria um armazenamento no diretorio informado.
    ///
    /// # Errors
    ///
    /// Retorna erro se a configuracao for invalida, se o diretorio nao puder
    /// ser preparado ou se o indice persistente nao puder ser aberto.
    pub fn open(root: impl AsRef<Path>, config: StorageConfig) -> Result<Self, StorageError> {
        if config.max_segment_size == 0 {
            return Err(StorageError::InvalidConfiguration(
                "max_segment_size deve ser maior que zero",
            ));
        }
        if config.max_block_size == 0 {
            return Err(StorageError::InvalidConfiguration(
                "max_block_size deve ser maior que zero",
            ));
        }

        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let index = PersistentIndex::open(&root.join("index.redb"))?;
        let segments = SegmentManager::open(&root.join("packs"), config.max_segment_size)?;

        Ok(Self {
            root,
            config,
            index,
            segments: Mutex::new(segments),
        })
    }

    /// Persiste um novo bloco e retorna seu identificador.
    ///
    /// O registro e sincronizado no packfile antes do commit do indice.
    /// Blocos iguais ainda sao gravados separadamente; deduplicacao pertence
    /// a Fase 2.
    ///
    /// # Errors
    ///
    /// Retorna erro para limites invalidos, falhas de disco ou falhas no indice.
    pub fn put(&self, account: &AccountId, payload: &[u8]) -> Result<BlockId, StorageError> {
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| StorageError::InvalidConfiguration("bloco grande demais"))?;
        if payload_len > self.config.max_block_size {
            return Err(StorageError::InvalidConfiguration(
                "bloco excede max_block_size",
            ));
        }

        let block_id = BlockId::new();
        let checksum = *blake3::hash(payload).as_bytes();
        let account_bytes = account.as_bytes();
        let account_len = u16::try_from(account_bytes.len()).map_err(|_| {
            StorageError::InvalidConfiguration("identificador de conta grande demais")
        })?;
        let record_len = (RECORD_HEADER_SIZE as u64)
            .checked_add(u64::from(account_len))
            .and_then(|length| length.checked_add(payload_len))
            .ok_or(StorageError::InvalidConfiguration("registro grande demais"))?;

        let mut record = Vec::with_capacity(
            usize::try_from(record_len)
                .map_err(|_| StorageError::InvalidConfiguration("registro grande demais"))?,
        );
        record.extend_from_slice(RECORD_MAGIC);
        record.push(RECORD_VERSION);
        record.extend_from_slice(&[0_u8; 3]);
        record.extend_from_slice(&account_len.to_be_bytes());
        record.extend_from_slice(block_id.as_bytes());
        record.extend_from_slice(&payload_len.to_be_bytes());
        record.extend_from_slice(&checksum);
        record.extend_from_slice(account_bytes);
        record.extend_from_slice(payload);

        let key = make_index_key(account, block_id);
        let (segment_id, offset) = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .append(&record)?;

        self.index.insert(
            &key,
            IndexEntry {
                segment_id,
                offset,
                record_len,
                payload_len,
                checksum,
            },
        )?;

        Ok(block_id)
    }

    /// Le um bloco e valida cabecalho, conta, tamanho e checksum.
    ///
    /// # Errors
    ///
    /// Retorna `NotFound` se o bloco nao estiver no indice e erro de integridade
    /// se os bytes persistidos nao corresponderem aos metadados registrados.
    pub fn get(&self, account: &AccountId, block_id: BlockId) -> Result<Vec<u8>, StorageError> {
        let key = make_index_key(account, block_id);
        let entry = self.index.get(&key)?.ok_or(StorageError::NotFound)?;
        if entry.payload_len > self.config.max_block_size {
            return Err(StorageError::Corrupt(
                "tamanho registrado excede o limite configurado".to_owned(),
            ));
        }

        let path = self
            .root
            .join("packs")
            .join(format!("pack-{:016x}.pack", entry.segment_id));
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(entry.offset))?;

        let mut header = [0_u8; RECORD_HEADER_SIZE];
        file.read_exact(&mut header)?;
        if &header[0..4] != RECORD_MAGIC || header[4] != RECORD_VERSION {
            return Err(StorageError::Corrupt(
                "assinatura ou versao do registro invalida".to_owned(),
            ));
        }
        if header[5..8] != [0_u8; 3] {
            return Err(StorageError::Corrupt(
                "campos reservados do registro nao estao zerados".to_owned(),
            ));
        }

        let account_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let stored_block_id: [u8; 16] =
            header[10..26].try_into().expect("fatia de dezesseis bytes");
        let payload_len =
            u64::from_be_bytes(header[26..34].try_into().expect("fatia de oito bytes"));
        let mut checksum = [0_u8; 32];
        checksum.copy_from_slice(&header[34..66]);

        if stored_block_id != *block_id.as_bytes()
            || payload_len != entry.payload_len
            || checksum != entry.checksum
        {
            return Err(StorageError::Corrupt(
                "cabecalho diverge do indice persistente".to_owned(),
            ));
        }
        if account_len != account.as_bytes().len() {
            return Err(StorageError::Corrupt(
                "tamanho da conta diverge do indice".to_owned(),
            ));
        }

        let mut stored_account = vec![0_u8; account_len];
        file.read_exact(&mut stored_account)?;
        if stored_account != account.as_bytes() {
            return Err(StorageError::Corrupt(
                "registro pertence a outra conta".to_owned(),
            ));
        }

        let payload_size = usize::try_from(payload_len).map_err(|_| {
            StorageError::Corrupt("bloco grande demais para este processo".to_owned())
        })?;
        let mut payload = vec![0_u8; payload_size];
        file.read_exact(&mut payload)?;

        let actual_record_len = (RECORD_HEADER_SIZE as u64)
            + u64::try_from(account_len).expect("tamanho de conta representavel")
            + payload_len;
        if actual_record_len != entry.record_len {
            return Err(StorageError::Corrupt(
                "tamanho do registro diverge do indice".to_owned(),
            ));
        }
        if blake3::hash(&payload).as_bytes() != &checksum {
            return Err(StorageError::Corrupt(
                "checksum BLAKE3 do bloco nao confere".to_owned(),
            ));
        }

        Ok(payload)
    }

    /// Retorna a quantidade de segmentos de packfile existentes.
    ///
    /// # Errors
    ///
    /// Retorna erro se o diretorio de segmentos nao puder ser lido.
    pub fn segment_count(&self) -> Result<usize, StorageError> {
        self.segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .count()
            .map_err(StorageError::from)
    }
}

fn make_index_key(account: &AccountId, block_id: BlockId) -> Vec<u8> {
    let account_bytes = account.as_bytes();
    let mut key = Vec::with_capacity(2 + account_bytes.len() + 16);
    key.extend_from_slice(
        &u16::try_from(account_bytes.len())
            .expect("identificador validado na criacao")
            .to_be_bytes(),
    );
    key.extend_from_slice(account_bytes);
    key.extend_from_slice(block_id.as_bytes());
    key
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};

    use tempfile::tempdir;

    use super::{Storage, StorageConfig, StorageError};
    use crate::AccountId;

    fn account() -> AccountId {
        AccountId::new("conta-teste").expect("conta valida")
    }

    #[test]
    fn grava_e_le_bloco_com_integridade() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let payload = b"conteudo do bloco";

        let block_id = storage.put(&account(), payload).expect("bloco persistido");
        let recovered = storage.get(&account(), block_id).expect("bloco lido");

        assert_eq!(recovered, payload);
    }

    #[test]
    fn indice_e_packfile_sobrevivem_ao_reinicio() {
        let directory = tempdir().expect("diretorio temporario");
        let block_id = {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            storage
                .put(&account(), b"dado persistente")
                .expect("bloco persistido")
        };

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento reaberto");
        assert_eq!(
            reopened
                .get(&account(), block_id)
                .expect("bloco recuperado"),
            b"dado persistente"
        );
    }

    #[test]
    fn rotaciona_segmentos_ao_atingir_o_limite() {
        let directory = tempdir().expect("diretorio temporario");
        let config = StorageConfig {
            max_segment_size: 100,
            max_block_size: 1024,
        };
        let storage = Storage::open(directory.path(), config).expect("armazenamento aberto");

        storage
            .put(&account(), &[1_u8; 40])
            .expect("primeiro bloco");
        storage.put(&account(), &[2_u8; 40]).expect("segundo bloco");
        storage
            .put(&account(), &[3_u8; 40])
            .expect("terceiro bloco");

        assert_eq!(storage.segment_count().expect("segmentos listados"), 3);
    }

    #[test]
    fn isola_a_busca_por_conta() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let block_id = storage
            .put(&account(), b"segredo")
            .expect("bloco persistido");
        let outra_conta = AccountId::new("outra-conta").expect("conta valida");

        assert!(matches!(
            storage.get(&outra_conta, block_id),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn detecta_corrupcao_no_payload() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let block_id = storage
            .put(&account(), b"conteudo original")
            .expect("bloco persistido");
        let segment_path = fs::read_dir(directory.path().join("packs"))
            .expect("diretorio de packs")
            .next()
            .expect("segmento existente")
            .expect("entrada valida")
            .path();
        drop(storage);

        let mut file = OpenOptions::new()
            .write(true)
            .open(segment_path)
            .expect("packfile aberto");
        file.seek(SeekFrom::End(-1)).expect("fim do arquivo");
        file.write_all(&[0xff]).expect("payload alterado");
        file.sync_all().expect("alteracao sincronizada");

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento reaberto");
        assert!(matches!(
            reopened.get(&account(), block_id),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn rejeita_bloco_acima_do_limite() {
        let directory = tempdir().expect("diretorio temporario");
        let config = StorageConfig {
            max_segment_size: 128,
            max_block_size: 4,
        };
        let storage = Storage::open(directory.path(), config).expect("armazenamento aberto");

        assert!(matches!(
            storage.put(&account(), b"grande"),
            Err(StorageError::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn blocos_iguais_sao_gravados_separadamente_nesta_fase() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");

        let first = storage
            .put(&account(), b"mesmo conteudo")
            .expect("primeiro");
        let second = storage.put(&account(), b"mesmo conteudo").expect("segundo");

        assert_ne!(first, second);
        assert_eq!(
            storage.get(&account(), first).expect("primeiro lido"),
            b"mesmo conteudo"
        );
        assert_eq!(
            storage.get(&account(), second).expect("segundo lido"),
            b"mesmo conteudo"
        );
    }
}
