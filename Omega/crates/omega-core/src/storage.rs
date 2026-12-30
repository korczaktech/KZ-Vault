use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
#[cfg(test)]
use std::io::Cursor;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use crate::bloom::BloomFilter;
#[cfg(test)]
use crate::chunking::{ChunkingConfig, stream_content};
#[cfg(test)]
use crate::crypto::{AccountMasterKey, content_id, decrypt_chunk, encrypt_chunk};
use crate::crypto::{CryptoError, encrypted_content_id};
use crate::index::{IndexEntry, PersistentIndex};
use crate::packfile::{
    LEGACY_RECORD_HEADER_SIZE, LEGACY_RECORD_VERSION, RECORD_HEADER_SIZE, RECORD_MAGIC,
    RECORD_VERSION, SegmentManager,
};
use crate::{AccountId, BlockId};

/// Configuracao dos limites fisicos do armazenamento.
#[derive(Clone, Debug)]
pub struct StorageConfig {
    /// Tamanho maximo desejado para cada segmento, em bytes.
    pub max_segment_size: u64,
    /// Tamanho maximo aceito para o conteudo original de um chunk, em bytes.
    /// O formato cifrado pode acrescentar 49 bytes de cabecalho e tag AEAD.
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

/// Referencia fisica de um chunk dentro de um arquivo dividido.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkReference {
    pub offset: usize,
    pub length: usize,
    pub block_id: BlockId,
}

/// Falhas possiveis nas operacoes do motor de armazenamento.
#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Index(String),
    Crypto(CryptoError),
    InvalidConfiguration(&'static str),
    Corrupt(String),
    NotFound,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "erro de I/O: {error}"),
            Self::Index(error) => write!(formatter, "erro no indice persistente: {error}"),
            Self::Crypto(error) => write!(formatter, "erro criptografico: {error}"),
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
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for StorageError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// Bloco indexado considerado durante uma verificacao de coleta.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarbageCollectionBlock {
    pub account_id: String,
    pub cas_id: Option<String>,
    pub segment_id: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IntegrityReport {
    pub blocks_checked: usize,
    pub cas_entries_checked: usize,
    pub orphan_segments_removed: usize,
    pub orphan_tail_segments_recovered: usize,
}

/// Arquivo e intervalo fisico de um payload CAS previamente validado por checksum.
pub struct VerifiedCasFileRange {
    pub file: File,
    pub offset: u64,
    pub length: u64,
    pub total: u64,
}

/// Armazenamento append-only com indice redb, CAS por conta e Bloom Filter.
pub struct Storage {
    root: PathBuf,
    config: StorageConfig,
    index: PersistentIndex,
    segments: Mutex<SegmentManager>,
    bloom: Mutex<BloomFilter>,
    bloom_path: PathBuf,
    write_lock: Mutex<()>,
    gc_gate: RwLock<()>,
    #[cfg(test)]
    failpoint: AtomicUsize,
    recovered_orphan_segments: usize,
    recovered_tail_segments: usize,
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
        fs::create_dir_all(&root)?;
        recover_erasure_archives(&root)?;
        let index_path = root.join("index.redb");
        let rebuild_marker = root.join("index.rebuild");
        let mut index_needs_rebuild = !index_path.exists() || rebuild_marker.exists();
        if index_needs_rebuild && !rebuild_marker.exists() {
            persist_index_rebuild_marker(&root, &rebuild_marker)?;
        }
        if rebuild_marker.exists() && index_path.exists() {
            fs::remove_file(&index_path)?;
            File::open(&root)?.sync_all()?;
        }
        let index = match PersistentIndex::open(&index_path) {
            Ok(index) => index,
            Err(StorageError::Index(reason))
                if !index_needs_rebuild && is_recoverable_index_corruption(&reason) =>
            {
                let backup_path = root.join("index.redb.corrupt");
                if backup_path.exists() {
                    return Err(StorageError::Corrupt(
                        "indice redb corrompido e backup forense ja existe; intervencao manual necessaria"
                            .to_owned(),
                    ));
                }
                fs::rename(&index_path, &backup_path)?;
                File::open(&root)?.sync_all()?;
                persist_index_rebuild_marker(&root, &rebuild_marker)?;
                index_needs_rebuild = true;
                PersistentIndex::open(&index_path)?
            }
            Err(error) => return Err(error),
        };
        let bloom_path = root.join("bloom.bin");
        let segments = SegmentManager::open(&root.join("packs"), config.max_segment_size)?;
        if index_needs_rebuild {
            rebuild_index_from_packfiles(&root.join("packs"), &index, config.max_block_size)?;
            fs::remove_file(&rebuild_marker)?;
            File::open(&root)?.sync_all()?;
        }
        let recovered_orphan_segments = segments.remove_unreferenced(&index.segment_ids()?)?;
        cleanup_erasure_archives(&root, &index.segment_ids()?)?;
        let recovered_tail_segments = segments
            .recover_unindexed_tails(&index.segment_ranges()?)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    StorageError::Corrupt(error.to_string())
                } else {
                    StorageError::Io(error)
                }
            })?;
        clear_gc_tombstones(&root)?;
        let cas_count = index.cas_count()?;
        let cas_fingerprint = index.cas_fingerprint()?;
        let (bloom, rebuilt) = match BloomFilter::load(&bloom_path, cas_count, &cas_fingerprint)? {
            Some(filter) => (filter, false),
            None => (BloomFilter::from_keys(&index.cas_keys()?), true),
        };
        if rebuilt {
            bloom.persist(&bloom_path)?;
        }

        let storage = Self {
            root,
            config,
            index,
            segments: Mutex::new(segments),
            bloom: Mutex::new(bloom),
            bloom_path,
            write_lock: Mutex::new(()),
            gc_gate: RwLock::new(()),
            #[cfg(test)]
            failpoint: AtomicUsize::new(0),
            recovered_orphan_segments,
            recovered_tail_segments,
        };
        storage.verify_integrity()?;
        Ok(storage)
    }

    /// Persiste um bloco sem criptografia.
    ///
    /// Esta operacao de baixo nivel e mantida para dados internos. Conteudo
    /// de usuario deve usar put_encrypted_chunk.
    ///
    /// # Errors
    ///
    /// Retorna erro para limites invalidos, falhas de disco ou falhas no indice.
    #[cfg(test)]
    pub(crate) fn put(&self, account: &AccountId, payload: &[u8]) -> Result<BlockId, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;
        self.write_payload(account, payload, None, self.config.max_block_size)
    }

    /// Persiste um payload ja cifrado pelo cliente WASM, sem receber sua chave mestra.
    ///
    /// O identificador CAS e extraido do cabecalho versionado do formato Omega.
    /// A autenticidade AEAD e verificada pelo cliente ao decifrar; o motor mantem
    /// o payload opaco e o associa ao namespace da conta.
    ///
    /// # Errors
    ///
    /// Retorna erro para formato/versao invalidos, limites, disco ou indice.
    pub fn put_encrypted_payload(
        &self,
        account: &AccountId,
        encrypted_payload: &[u8],
    ) -> Result<BlockId, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;
        let identifier = encrypted_content_id(encrypted_payload)?;
        if let Some(block_id) = self.find_cas_block(account, &identifier)? {
            return Ok(block_id);
        }
        let cas_key = make_cas_key(account, &identifier);

        let encrypted_limit = self.config.max_block_size.checked_add(49).ok_or(
            StorageError::InvalidConfiguration("limite criptografico excedido"),
        )?;
        let block_id =
            self.write_payload(account, encrypted_payload, Some(&cas_key), encrypted_limit)?;
        self.bloom
            .lock()
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))?
            .insert(&cas_key);
        Ok(block_id)
    }

    /// Cifra e persiste um chunk, reutilizando o bloco CAS quando ele ja existe.
    ///
    /// A chave mestra e fornecida pelo cliente e nunca e persistida no disco.
    ///
    /// # Errors
    ///
    /// Retorna erro para chave, tamanho, integridade, disco ou indice invalidos.
    #[cfg(test)]
    pub(crate) fn put_encrypted_chunk(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        plaintext: &[u8],
    ) -> Result<BlockId, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;

        let payload_len = u64::try_from(plaintext.len())
            .map_err(|_| StorageError::InvalidConfiguration("chunk grande demais"))?;
        if payload_len > self.config.max_block_size {
            return Err(StorageError::InvalidConfiguration(
                "chunk excede max_block_size",
            ));
        }

        let identifier = content_id(account, master_key, plaintext);
        let cas_key = make_cas_key(account, &identifier);
        if let Some(block_id) = self.find_cas_block(account, &identifier)? {
            return Ok(block_id);
        }

        let encrypted = encrypt_chunk(account, master_key, plaintext)?;
        let encrypted_limit = self.config.max_block_size.checked_add(49).ok_or(
            StorageError::InvalidConfiguration("limite criptografico excedido"),
        )?;
        let block_id = self.write_payload(account, &encrypted, Some(&cas_key), encrypted_limit)?;
        self.bloom
            .lock()
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))?
            .insert(&cas_key);
        Ok(block_id)
    }

    /// Divide um arquivo usando FastCDC de streaming e persiste chunks ausentes.
    ///
    /// A identidade CAS faz com que edicoes locais reutilizem chunks inalterados.
    ///
    /// # Errors
    ///
    /// Retorna erro se os limites de chunking forem invalidos ou alguma gravacao falhar.
    #[cfg(test)]
    pub(crate) fn put_file(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        content: &[u8],
        chunking: ChunkingConfig,
    ) -> Result<Vec<ChunkReference>, StorageError> {
        self.put_reader(account, master_key, Cursor::new(content), chunking)
    }

    /// Processa um leitor em fluxo, mantendo em memoria somente o chunk atual.
    ///
    /// Cada chunk e cifrado, deduplicado e persistido antes da leitura do proximo.
    /// O retorno contem metadados, nao o conteudo integral do arquivo.
    ///
    /// # Errors
    ///
    /// Retorna erro para limites invalidos, falhas de leitura, criptografia ou disco.
    #[cfg(test)]
    pub(crate) fn put_reader<R: Read>(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        reader: R,
        chunking: ChunkingConfig,
    ) -> Result<Vec<ChunkReference>, StorageError> {
        let chunker =
            stream_content(reader, chunking).map_err(StorageError::InvalidConfiguration)?;
        let mut references = Vec::new();
        for result in chunker {
            let chunk =
                result.map_err(|error| StorageError::Io(io::Error::other(error.to_string())))?;
            let offset = usize::try_from(chunk.offset)
                .map_err(|_| StorageError::InvalidConfiguration("offset do chunk excede usize"))?;
            let length = chunk.length;
            let block_id = self.put_encrypted_chunk(account, master_key, &chunk.data)?;
            references.push(ChunkReference {
                offset,
                length,
                block_id,
            });
        }
        Ok(references)
    }

    /// Le e decifra um chunk previamente persistido.
    ///
    /// # Errors
    ///
    /// Retorna erro se o bloco nao existir ou se a autenticacao falhar.
    #[cfg(test)]
    pub(crate) fn get_encrypted_chunk(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        block_id: BlockId,
    ) -> Result<Vec<u8>, StorageError> {
        let encrypted = self.get(account, block_id)?;
        decrypt_chunk(account, master_key, &encrypted).map_err(StorageError::from)
    }

    /// Verifica a existencia exata de um chunk usando Bloom e o indice CAS.
    ///
    /// Um falso positivo do Bloom Filter nunca e tratado como existencia real.
    ///
    /// # Errors
    ///
    /// Retorna erro se o Bloom Filter ou o indice persistente falharem.
    #[cfg(test)]
    pub(crate) fn contains_chunk(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        plaintext: &[u8],
    ) -> Result<bool, StorageError> {
        let identifier = content_id(account, master_key, plaintext);
        self.contains_cas(account, &identifier)
    }

    /// Confirma a existencia de um identificador CAS derivado no cliente.
    ///
    /// A consulta positiva do Bloom e sempre confirmada no indice redb.
    pub fn contains_cas(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
    ) -> Result<bool, StorageError> {
        Ok(self.find_cas_block(account, identifier)?.is_some())
    }

    /// Recupera o payload cifrado a partir do identificador CAS da conta.
    ///
    /// # Errors
    ///
    /// Retorna NotFound quando o CAS nao existe no namespace da conta.
    pub fn get_by_cas(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
    ) -> Result<Vec<u8>, StorageError> {
        let block_id = self
            .find_cas_block(account, identifier)?
            .ok_or(StorageError::NotFound)?;
        self.get(account, block_id)
    }

    /// Encodes an account-scoped encrypted CAS payload into Reed-Solomon shards.
    pub fn encode_cas_erasure_shards(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
        data_shards: usize,
        parity_shards: usize,
    ) -> Result<crate::erasure::ShardSet, StorageError> {
        let payload = self.get_by_cas(account, identifier)?;
        crate::erasure::ShardSet::encode(&payload, data_shards, parity_shards)
            .map_err(|error| StorageError::Corrupt(format!("falha Reed-Solomon: {error}")))
    }

    /// Reconstructs encrypted CAS bytes from shards and verifies the account-scoped CAS identity.
    pub fn reconstruct_cas_erasure_shards(
        &self,
        identifier: &[u8; 32],
        shard_set: &crate::erasure::ShardSet,
        supplied: Vec<Option<Vec<u8>>>,
    ) -> Result<Vec<u8>, StorageError> {
        let payload = shard_set.reconstruct(supplied).map_err(|error| {
            StorageError::Corrupt(format!("falha na reconstrucao Reed-Solomon: {error}"))
        })?;
        let actual = encrypted_content_id(&payload).map_err(|error| {
            StorageError::Corrupt(format!("payload cifrado reconstruido invalido: {error}"))
        })?;
        if &actual != identifier {
            return Err(StorageError::Corrupt(
                "CAS reconstruido nao corresponde ao identificador solicitado".to_owned(),
            ));
        }
        Ok(payload)
    }

    /// Encodes every closed packfile into durable Reed-Solomon parity sidecars.
    /// The active segment is excluded; repeated calls skip already verified archives.
    pub fn process_closed_segments_erasure(&self) -> Result<usize, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;
        let closed = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .closed_segment_paths()?;
        drop(_write_guard);
        let mut processed = 0;
        for (segment_id, path) in closed {
            let bytes = fs::read(&path)?;
            if bytes.is_empty() {
                continue;
            }
            let shards = crate::erasure::ShardSet::encode(&bytes, 4, 2)
                .map_err(|error| StorageError::Corrupt(format!("falha Reed-Solomon: {error}")))?;
            if persist_erasure_archive(&self.root, segment_id, &shards)? {
                processed += 1;
            }
        }
        Ok(processed)
    }

    /// Returns the physical payload length for an account-scoped CAS identifier.
    pub fn get_by_cas_len(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
    ) -> Result<u64, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let block_id = self
            .find_cas_block(account, identifier)?
            .ok_or(StorageError::NotFound)?;
        let entry = self
            .index
            .get(&make_index_key(account, block_id))?
            .ok_or(StorageError::NotFound)?;
        Ok(entry.payload_len)
    }

    /// Reads a verified byte range from an encrypted CAS payload with bounded memory.
    /// The full payload is checksummed using a fixed-size buffer before the requested range is returned.
    /// Bounds are half-open: [start, end_exclusive).
    pub fn open_by_cas_range(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
        start: u64,
        end_exclusive: u64,
    ) -> Result<VerifiedCasFileRange, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let block_id = self
            .find_cas_block(account, identifier)?
            .ok_or(StorageError::NotFound)?;
        let entry = self
            .index
            .get(&make_index_key(account, block_id))?
            .ok_or(StorageError::NotFound)?;
        if entry.payload_len > self.config.max_block_size.saturating_add(49) {
            return Err(StorageError::Corrupt(
                "tamanho registrado excede o limite configurado".to_owned(),
            ));
        }
        if start >= end_exclusive || end_exclusive > entry.payload_len {
            return Err(StorageError::InvalidConfiguration(
                "intervalo de bytes fora dos limites do chunk",
            ));
        }
        let path = self
            .root
            .join("packs")
            .join(format!("pack-{:016x}.pack", entry.segment_id));
        let mut file = File::open(path)?;
        let segment_length = file.metadata()?.len();
        let record_end = entry
            .offset
            .checked_add(entry.record_len)
            .ok_or_else(|| StorageError::Corrupt("limites do registro excedidos".to_owned()))?;
        if entry.record_len < LEGACY_RECORD_HEADER_SIZE as u64 || record_end > segment_length {
            return Err(StorageError::Corrupt(
                "registro fora dos limites do segmento".to_owned(),
            ));
        }
        file.seek(SeekFrom::Start(entry.offset))?;
        let mut header = [0_u8; LEGACY_RECORD_HEADER_SIZE];
        file.read_exact(&mut header)?;
        if &header[0..4] != RECORD_MAGIC
            || !matches!(header[4], LEGACY_RECORD_VERSION | RECORD_VERSION)
        {
            return Err(StorageError::Corrupt(
                "assinatura ou versao do registro invalida".to_owned(),
            ));
        }
        let header_size = if header[4] == RECORD_VERSION {
            RECORD_HEADER_SIZE
        } else {
            LEGACY_RECORD_HEADER_SIZE
        };
        if entry.record_len < header_size as u64 {
            return Err(StorageError::Corrupt(
                "cabecalho truncado no registro indexado".to_owned(),
            ));
        }
        if header[4] == RECORD_VERSION {
            let mut stored_header_checksum = [0_u8; 32];
            file.read_exact(&mut stored_header_checksum)?;
            if blake3::hash(&header).as_bytes() != &stored_header_checksum {
                return Err(StorageError::Corrupt(
                    "checksum do cabecalho do registro nao confere".to_owned(),
                ));
            }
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
        let actual_record_len = (header_size as u64)
            .checked_add(account_len as u64)
            .and_then(|length| length.checked_add(payload_len))
            .ok_or_else(|| StorageError::Corrupt("tamanho do registro excedido".to_owned()))?;
        if actual_record_len != entry.record_len {
            return Err(StorageError::Corrupt(
                "tamanho do registro diverge do indice".to_owned(),
            ));
        }
        let mut stored_account = vec![0_u8; account_len];
        file.read_exact(&mut stored_account)?;
        if stored_account != account.as_bytes() {
            return Err(StorageError::Corrupt(
                "registro pertence a outra conta".to_owned(),
            ));
        }
        let payload_offset = entry
            .offset
            .checked_add(header_size as u64)
            .and_then(|value| value.checked_add(account_len as u64))
            .ok_or_else(|| StorageError::Corrupt("offset do payload excedido".to_owned()))?;
        let mut hasher = blake3::Hasher::new();
        let mut remaining = payload_len;
        let mut buffer = [0_u8; 64 * 1024];
        while remaining > 0 {
            let count =
                usize::try_from(remaining.min(buffer.len() as u64)).expect("buffer limitado");
            file.read_exact(&mut buffer[..count])?;
            hasher.update(&buffer[..count]);
            remaining -= count as u64;
        }
        if hasher.finalize().as_bytes() != &checksum {
            return Err(StorageError::Corrupt(
                "checksum BLAKE3 do bloco nao confere".to_owned(),
            ));
        }
        let range_offset = payload_offset
            .checked_add(start)
            .ok_or_else(|| StorageError::Corrupt("offset do intervalo excedido".to_owned()))?;
        file.seek(SeekFrom::Start(range_offset))?;
        Ok(VerifiedCasFileRange {
            file,
            offset: range_offset,
            length: end_exclusive - start,
            total: payload_len,
        })
    }

    /// Le um intervalo validado para consumidores que precisam de bytes em memoria.
    pub fn get_by_cas_range(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
        start: u64,
        end_exclusive: u64,
    ) -> Result<(Vec<u8>, u64), StorageError> {
        let mut range = self.open_by_cas_range(account, identifier, start, end_exclusive)?;
        let length = usize::try_from(range.length).map_err(|_| {
            StorageError::InvalidConfiguration("intervalo grande demais para este processo")
        })?;
        let mut payload = vec![0_u8; length];
        range.file.read_exact(&mut payload)?;
        Ok((payload, range.total))
    }

    /// Consulta somente a probabilidade de existencia de um identificador CAS.
    ///
    /// Um resultado positivo exige confirmacao posterior por contains_cas.
    pub fn might_contain_cas(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
    ) -> Result<bool, StorageError> {
        let key = make_cas_key(account, identifier);
        self.bloom
            .lock()
            .map(|filter| filter.contains(&key))
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))
    }

    fn find_cas_block(
        &self,
        account: &AccountId,
        identifier: &[u8; 32],
    ) -> Result<Option<BlockId>, StorageError> {
        if !self.might_contain_cas(account, identifier)? {
            return Ok(None);
        }
        self.index.get_cas(&make_cas_key(account, identifier))
    }

    /// Consulta somente a probabilidade de existencia no Bloom Filter.
    ///
    /// true significa possivel existencia; a confirmacao exige consultar o indice.
    #[cfg(test)]
    pub(crate) fn might_contain_chunk(
        &self,
        account: &AccountId,
        master_key: &AccountMasterKey,
        plaintext: &[u8],
    ) -> Result<bool, StorageError> {
        let identifier = content_id(account, master_key, plaintext);
        let key = make_cas_key(account, &identifier);
        self.bloom
            .lock()
            .map(|filter| filter.contains(&key))
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))
    }

    /// Persiste o Bloom Filter em arquivo atomico.
    ///
    /// # Errors
    ///
    /// Retorna erro se o filtro nao puder ser sincronizado no disco.
    pub fn flush(&self) -> Result<(), StorageError> {
        self.bloom
            .lock()
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))?
            .persist(&self.bloom_path)?;
        Ok(())
    }

    /// Valida os registros fisicos e o mapeamento CAS nos dois sentidos.
    pub fn verify_integrity(&self) -> Result<IntegrityReport, StorageError> {
        let entries = self.index.block_entries()?;
        let mut known_blocks = HashMap::new();
        let mut expected_cas = HashMap::new();
        let mut blocks_checked = 0;

        for (key, _) in &entries {
            let (account, block_id) = decode_block_key(key)?;
            known_blocks.insert(*block_id.as_bytes(), account);
        }

        for (key, _) in &entries {
            let (account, block_id) = decode_block_key(key)?;
            let payload = self.get(&account, block_id)?;
            if payload.first() == Some(&1) {
                let identifier = encrypted_content_id(&payload).map_err(|_| {
                    StorageError::Corrupt(
                        "payload marcado como cifrado possui formato ou identificador invalido"
                            .to_owned(),
                    )
                })?;
                let cas_key = make_cas_key(&account, &identifier);
                if expected_cas.insert(cas_key, *block_id.as_bytes()).is_some() {
                    return Err(StorageError::Corrupt(
                        "mais de um bloco indexado representa o mesmo CAS".to_owned(),
                    ));
                }
            }
            blocks_checked += 1;
        }

        let cas_entries = self.index.cas_entries()?;
        let mut observed_cas = HashMap::new();
        for (key, block_id) in &cas_entries {
            let (account, identifier) = decode_cas_key(key)?;
            let Some(block_account) = known_blocks.get(block_id) else {
                return Err(StorageError::Corrupt(
                    "entrada CAS referencia bloco inexistente".to_owned(),
                ));
            };
            if account.as_str() != block_account.as_str() {
                return Err(StorageError::Corrupt(
                    "entrada CAS atravessa namespace de conta".to_owned(),
                ));
            }
            let expected_block = expected_cas.get(key).ok_or_else(|| {
                StorageError::Corrupt("entrada CAS nao corresponde ao payload cifrado".to_owned())
            })?;
            if expected_block != block_id {
                return Err(StorageError::Corrupt(
                    "entrada CAS aponta para bloco diferente do CAS calculado".to_owned(),
                ));
            }
            observed_cas.insert(key.clone(), *block_id);
            let _ = identifier;
        }

        if observed_cas.len() != expected_cas.len()
            || expected_cas
                .iter()
                .any(|(key, block)| observed_cas.get(key) != Some(block))
        {
            return Err(StorageError::Corrupt(
                "mapeamento CAS ausente ou divergente em relacao aos blocos".to_owned(),
            ));
        }

        Ok(IntegrityReport {
            blocks_checked,
            cas_entries_checked: cas_entries.len(),
            orphan_segments_removed: self.recovered_orphan_segments,
            orphan_tail_segments_recovered: self.recovered_tail_segments,
        })
    }

    /// Fecha o segmento atual antes de iniciar um ciclo administrativo de GC.
    pub fn seal_active_segment(&self) -> Result<(), StorageError> {
        let _gc_guard = self
            .gc_gate
            .write()
            .map_err(|_| StorageError::Corrupt("trava exclusiva de GC envenenada".to_owned()))?;
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;
        self.segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .seal_active()?;
        Ok(())
    }

    /// Lista registros em segmentos fechados e antigos, para verificacao externa de referencias.
    pub fn garbage_collection_inventory(
        &self,
        minimum_age_seconds: u64,
    ) -> Result<Vec<GarbageCollectionBlock>, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let active = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .active_segment_id();
        let cas_by_block = self
            .index
            .cas_entries()?
            .into_iter()
            .map(|(key, block_id)| {
                let (_, cas_id) = decode_cas_key(&key)?;
                Ok((block_id, hex::encode(cas_id)))
            })
            .collect::<Result<HashMap<_, _>, StorageError>>()?;
        let now = std::time::SystemTime::now();
        let mut inventory = Vec::new();
        for (key, entry) in self.index.block_entries()? {
            if Some(entry.segment_id) == active {
                continue;
            }
            let path = self
                .root
                .join("packs")
                .join(format!("pack-{:016x}.pack", entry.segment_id));
            let metadata = fs::metadata(&path)?;
            let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
            let age = now.duration_since(modified).unwrap_or_default().as_secs();
            if age < minimum_age_seconds {
                continue;
            }
            let (account, block_id) = decode_block_key(&key)?;
            inventory.push(GarbageCollectionBlock {
                account_id: account.as_str().to_owned(),
                cas_id: cas_by_block.get(block_id.as_bytes()).cloned(),
                segment_id: entry.segment_id,
            });
        }
        Ok(inventory)
    }

    /// Remove segmentos somente depois que a verificacao externa confirmou todos os CAS como orfaos.
    pub fn collect_unreferenced_segments(
        &self,
        segment_ids: &HashSet<u64>,
        verified_orphans: &HashSet<(String, String)>,
    ) -> Result<usize, StorageError> {
        if segment_ids.is_empty() {
            return Ok(0);
        }
        let _gc_guard = self
            .gc_gate
            .write()
            .map_err(|_| StorageError::Corrupt("trava exclusiva de GC envenenada".to_owned()))?;
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Corrupt("trava de escrita envenenada".to_owned()))?;
        let active = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .active_segment_id();
        if active.is_some_and(|id| segment_ids.contains(&id)) {
            return Err(StorageError::Corrupt(
                "GC tentou remover segmento ativo".to_owned(),
            ));
        }
        let entries = self.index.block_entries()?;
        let cas_by_block = self
            .index
            .cas_entries()?
            .into_iter()
            .map(|(key, block_id)| {
                let (account, cas_id) = decode_cas_key(&key)?;
                Ok((block_id, (account.as_str().to_owned(), hex::encode(cas_id))))
            })
            .collect::<Result<HashMap<_, _>, StorageError>>()?;
        let mut found_segments = HashSet::new();
        for (key, entry) in &entries {
            if !segment_ids.contains(&entry.segment_id) {
                continue;
            }
            found_segments.insert(entry.segment_id);
            let (account, block_id) = decode_block_key(key)?;
            let Some((cas_account, cas_id)) = cas_by_block.get(block_id.as_bytes()) else {
                return Err(StorageError::Corrupt(
                    "GC recusou bloco sem identificador CAS".to_owned(),
                ));
            };
            if cas_account != account.as_str()
                || !verified_orphans.contains(&(account.as_str().to_owned(), cas_id.clone()))
            {
                return Err(StorageError::Corrupt(
                    "GC recusou segmento sem confirmacao de orfandade".to_owned(),
                ));
            }
        }
        if found_segments != segment_ids.clone() {
            return Err(StorageError::Corrupt(
                "GC recebeu segmento sem inventario completo".to_owned(),
            ));
        }
        let tombstone_dir = self.root.join("gc-tombstones");
        fs::create_dir_all(&tombstone_dir)?;
        File::open(&self.root)?.sync_all()?;
        for segment_id in segment_ids {
            let marker = tombstone_dir.join(format!("{segment_id:016x}.delete"));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker)
                .or_else(|error| {
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        OpenOptions::new().write(true).truncate(true).open(&marker)
                    } else {
                        Err(error)
                    }
                })?;
            file.write_all(b"omega-gc-delete-v1")?;
            file.sync_all()?;
        }
        File::open(&tombstone_dir)?.sync_all()?;
        File::open(&self.root)?.sync_all()?;
        self.trigger_gc_failpoint(1)?;

        let removed = self.index.remove_segments(segment_ids)?;
        self.trigger_gc_failpoint(2)?;
        let remaining_cas = self.index.cas_keys()?;
        let rebuilt = BloomFilter::from_keys(&remaining_cas);
        rebuilt.persist(&self.bloom_path)?;
        *self
            .bloom
            .lock()
            .map_err(|_| StorageError::Corrupt("Bloom Filter bloqueado".to_owned()))? = rebuilt;
        self.trigger_gc_failpoint(3)?;
        let packs = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?;
        packs.remove_unreferenced(&self.index.segment_ids()?)?;
        drop(packs);
        cleanup_erasure_archives(&self.root, &self.index.segment_ids()?)?;
        self.trigger_gc_failpoint(4)?;
        clear_gc_tombstones(&self.root)?;
        Ok(removed)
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

    fn write_payload(
        &self,
        account: &AccountId,
        payload: &[u8],
        cas_key: Option<&[u8]>,
        max_payload_size: u64,
    ) -> Result<BlockId, StorageError> {
        let payload_len = u64::try_from(payload.len())
            .map_err(|_| StorageError::InvalidConfiguration("bloco grande demais"))?;
        if payload_len > max_payload_size {
            return Err(StorageError::InvalidConfiguration(
                "bloco excede o limite de payload",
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
        let checksum_cabecalho = blake3::hash(&record);
        record.extend_from_slice(checksum_cabecalho.as_bytes());
        record.extend_from_slice(account_bytes);
        record.extend_from_slice(payload);

        let block_key = make_index_key(account, block_id);
        let (segment_id, offset) = self
            .segments
            .lock()
            .map_err(|_| StorageError::Corrupt("gerenciador de segmentos bloqueado".to_owned()))?
            .append(&record)?;

        let entry = IndexEntry {
            segment_id,
            offset,
            record_len,
            payload_len,
            checksum,
        };
        match cas_key {
            Some(key) => self
                .index
                .insert_with_cas(&block_key, key, entry, block_id)?,
            None => self.index.insert(&block_key, entry)?,
        }
        Ok(block_id)
    }

    pub fn get(&self, account: &AccountId, block_id: BlockId) -> Result<Vec<u8>, StorageError> {
        let _gc_guard = self
            .gc_gate
            .read()
            .map_err(|_| StorageError::Corrupt("trava de GC envenenada".to_owned()))?;
        let key = make_index_key(account, block_id);
        let entry = self.index.get(&key)?.ok_or(StorageError::NotFound)?;
        if entry.payload_len > self.config.max_block_size.saturating_add(49) {
            return Err(StorageError::Corrupt(
                "tamanho registrado excede o limite configurado".to_owned(),
            ));
        }

        let path = self
            .root
            .join("packs")
            .join(format!("pack-{:016x}.pack", entry.segment_id));
        let mut file = File::open(path)?;
        let segment_length = file.metadata()?.len();
        let record_end = entry
            .offset
            .checked_add(entry.record_len)
            .ok_or_else(|| StorageError::Corrupt("limites do registro excedidos".to_owned()))?;
        if entry.record_len < LEGACY_RECORD_HEADER_SIZE as u64 || record_end > segment_length {
            return Err(StorageError::Corrupt(
                "registro fora dos limites do segmento".to_owned(),
            ));
        }
        file.seek(SeekFrom::Start(entry.offset))?;

        let mut header = [0_u8; LEGACY_RECORD_HEADER_SIZE];
        file.read_exact(&mut header)?;
        if &header[0..4] != RECORD_MAGIC
            || !matches!(header[4], LEGACY_RECORD_VERSION | RECORD_VERSION)
        {
            return Err(StorageError::Corrupt(
                "assinatura ou versao do registro invalida".to_owned(),
            ));
        }
        let header_size = if header[4] == RECORD_VERSION {
            RECORD_HEADER_SIZE
        } else {
            LEGACY_RECORD_HEADER_SIZE
        };
        if entry.record_len < header_size as u64 {
            return Err(StorageError::Corrupt(
                "cabecalho truncado no registro indexado".to_owned(),
            ));
        }
        if header[4] == RECORD_VERSION {
            let mut checksum_cabecalho = [0_u8; 32];
            file.read_exact(&mut checksum_cabecalho)?;
            if blake3::hash(&header).as_bytes() != &checksum_cabecalho {
                return Err(StorageError::Corrupt(
                    "checksum do cabecalho do registro nao confere".to_owned(),
                ));
            }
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

        let actual_record_len = (header_size as u64)
            .checked_add(u64::try_from(account_len).expect("tamanho de conta representavel"))
            .and_then(|length| length.checked_add(payload_len))
            .ok_or_else(|| StorageError::Corrupt("tamanho do registro excedido".to_owned()))?;
        if actual_record_len != entry.record_len {
            return Err(StorageError::Corrupt(
                "tamanho do registro diverge do indice".to_owned(),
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

        if blake3::hash(&payload).as_bytes() != &checksum {
            return Err(StorageError::Corrupt(
                "checksum BLAKE3 do bloco nao confere".to_owned(),
            ));
        }

        Ok(payload)
    }
}

fn persist_index_rebuild_marker(root: &Path, marker_path: &Path) -> Result<(), StorageError> {
    let mut marker = File::create(marker_path)?;
    marker.write_all(b"omega-index-rebuild-v1")?;
    marker.sync_all()?;
    File::open(root)?.sync_all()?;
    Ok(())
}

fn is_recoverable_index_corruption(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    [
        "corrupt",
        "checksum",
        "invalid page",
        "invalid magic",
        "malformed database",
        "damaged database",
        "invalid data",
    ]
    .iter()
    .any(|marker| reason.contains(marker))
}

impl Storage {
    #[cfg(test)]
    pub(crate) fn set_gc_failpoint(&self, stage: usize) {
        self.failpoint.store(stage, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn set_remove_fail_after(&self, count: usize) {
        if let Ok(segments) = self.segments.lock() {
            segments.set_remove_fail_after(count);
        }
    }

    fn trigger_gc_failpoint(&self, stage: usize) -> Result<(), StorageError> {
        #[cfg(test)]
        if self
            .failpoint
            .compare_exchange(stage, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(StorageError::Io(io::Error::other(format!(
                "falha injetada no estagio {stage} do GC"
            ))));
        }
        let _ = stage;
        Ok(())
    }
}

fn clear_gc_tombstones(root: &Path) -> Result<(), StorageError> {
    let directory = root.join("gc-tombstones");
    if !directory.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    File::open(&directory)?.sync_all()?;
    Ok(())
}

fn rebuild_index_from_packfiles(
    directory: &Path,
    index: &PersistentIndex,
    max_block_size: u64,
) -> Result<usize, StorageError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let is_segment = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.strip_prefix("pack-")
                    .and_then(|value| value.strip_suffix(".pack"))
                    .is_some_and(|id| u64::from_str_radix(id, 16).is_ok())
            });
        if is_segment {
            paths.push(path);
        }
    }
    paths.sort();

    let mut recovered = 0;
    for path in paths {
        let segment_id = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("pack-"))
            .and_then(|value| value.strip_suffix(".pack"))
            .and_then(|id| u64::from_str_radix(id, 16).ok())
            .ok_or_else(|| StorageError::Corrupt("nome de segmento invalido".to_owned()))?;
        let tombstone = directory
            .parent()
            .unwrap_or(directory)
            .join("gc-tombstones")
            .join(format!("{segment_id:016x}.delete"));
        if tombstone.exists() {
            continue;
        }
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let segment_length = file.metadata()?.len();
        let mut offset = 0_u64;

        while offset < segment_length {
            let remaining = segment_length - offset;
            if remaining < LEGACY_RECORD_HEADER_SIZE as u64 {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }

            file.seek(SeekFrom::Start(offset))?;
            let mut header = [0_u8; LEGACY_RECORD_HEADER_SIZE];
            file.read_exact(&mut header)?;
            if &header[0..4] != RECORD_MAGIC
                || !matches!(header[4], LEGACY_RECORD_VERSION | RECORD_VERSION)
            {
                return Err(StorageError::Corrupt(
                    "assinatura ou versao invalida durante reconstrução do indice".to_owned(),
                ));
            }
            if header[5..8] != [0_u8; 3] {
                return Err(StorageError::Corrupt(
                    "campos reservados invalidos durante reconstrução do indice".to_owned(),
                ));
            }

            let header_size = if header[4] == RECORD_VERSION {
                RECORD_HEADER_SIZE
            } else {
                LEGACY_RECORD_HEADER_SIZE
            };
            if remaining < header_size as u64 {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }
            if header[4] == RECORD_VERSION {
                let mut checksum_cabecalho = [0_u8; 32];
                file.read_exact(&mut checksum_cabecalho)?;
                if blake3::hash(&header).as_bytes() != &checksum_cabecalho {
                    return Err(StorageError::Corrupt(
                        "checksum do cabecalho invalido durante reconstrução do indice".to_owned(),
                    ));
                }
            }

            let account_length = usize::from(u16::from_be_bytes([header[8], header[9]]));
            let block_bytes: [u8; 16] = header[10..26]
                .try_into()
                .map_err(|_| StorageError::Corrupt("BlockId invalido no packfile".to_owned()))?;
            let payload_length = u64::from_be_bytes(header[26..34].try_into().map_err(|_| {
                StorageError::Corrupt("comprimento invalido no packfile".to_owned())
            })?);
            let mut checksum = [0_u8; 32];
            checksum.copy_from_slice(&header[34..66]);

            if payload_length > max_block_size.saturating_add(49) {
                return Err(StorageError::Corrupt(
                    "payload excede o limite durante reconstrução do indice".to_owned(),
                ));
            }
            let record_length = (header_size as u64)
                .checked_add(u64::try_from(account_length).map_err(|_| {
                    StorageError::Corrupt("conta excede limite durante reconstrução".to_owned())
                })?)
                .and_then(|length| length.checked_add(payload_length))
                .ok_or_else(|| StorageError::Corrupt("registro excede limites".to_owned()))?;

            if record_length > remaining {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }

            let mut account_bytes = vec![0_u8; account_length];
            file.read_exact(&mut account_bytes)?;
            let account_text = std::str::from_utf8(&account_bytes)
                .map_err(|_| StorageError::Corrupt("conta invalida no packfile".to_owned()))?;
            let account = AccountId::new(account_text.to_owned())
                .map_err(|error| StorageError::Corrupt(error.to_owned()))?;
            let payload_size = usize::try_from(payload_length).map_err(|_| {
                StorageError::Corrupt("payload excede memoria disponivel".to_owned())
            })?;
            let mut payload = vec![0_u8; payload_size];
            file.read_exact(&mut payload)?;
            if blake3::hash(&payload).as_bytes() != &checksum {
                return Err(StorageError::Corrupt(
                    "checksum BLAKE3 invalido durante reconstrução do indice".to_owned(),
                ));
            }

            let block_id = BlockId::from_bytes(block_bytes);
            let entry = IndexEntry {
                segment_id,
                offset,
                record_len: record_length,
                payload_len: payload_length,
                checksum,
            };
            let block_key = make_index_key(&account, block_id);
            if payload.first() == Some(&1) {
                let identifier = encrypted_content_id(&payload).map_err(|_| {
                    StorageError::Corrupt(
                        "payload cifrado invalido durante reconstrução do indice".to_owned(),
                    )
                })?;
                let cas_key = make_cas_key(&account, &identifier);
                index.insert_with_cas(&block_key, &cas_key, entry, block_id)?;
            } else {
                index.insert(&block_key, entry)?;
            }

            offset = offset.checked_add(record_length).ok_or_else(|| {
                StorageError::Corrupt("offset excedido durante reconstrução do indice".to_owned())
            })?;
            recovered += 1;
        }
    }

    File::open(directory)?.sync_all()?;
    Ok(recovered)
}

impl Drop for Storage {
    fn drop(&mut self) {
        if let Ok(filter) = self.bloom.get_mut() {
            let _ = filter.persist(&self.bloom_path);
        }
    }
}

fn decode_block_key(key: &[u8]) -> Result<(AccountId, BlockId), StorageError> {
    if key.len() < 2 + 16 {
        return Err(StorageError::Corrupt("chave de bloco truncada".to_owned()));
    }
    let account_len = usize::from(u16::from_be_bytes([key[0], key[1]]));
    if key.len() != 2 + account_len + 16 {
        return Err(StorageError::Corrupt(
            "comprimento da chave de bloco invalido".to_owned(),
        ));
    }
    let account = std::str::from_utf8(&key[2..2 + account_len])
        .map_err(|_| StorageError::Corrupt("conta da chave de bloco invalida".to_owned()))?;
    let account = AccountId::new(account.to_owned())
        .map_err(|error| StorageError::Corrupt(error.to_owned()))?;
    let block_id = BlockId::from_bytes(
        key[2 + account_len..]
            .try_into()
            .map_err(|_| StorageError::Corrupt("BlockId invalido".to_owned()))?,
    );
    Ok((account, block_id))
}

fn decode_cas_key(key: &[u8]) -> Result<(AccountId, [u8; 32]), StorageError> {
    if key.len() < 2 + 32 {
        return Err(StorageError::Corrupt("chave CAS truncada".to_owned()));
    }
    let account_len = usize::from(u16::from_be_bytes([key[0], key[1]]));
    if key.len() != 2 + account_len + 32 {
        return Err(StorageError::Corrupt(
            "comprimento da chave CAS invalido".to_owned(),
        ));
    }
    let account = std::str::from_utf8(&key[2..2 + account_len])
        .map_err(|_| StorageError::Corrupt("conta da chave CAS invalida".to_owned()))?;
    let account = AccountId::new(account.to_owned())
        .map_err(|error| StorageError::Corrupt(error.to_owned()))?;
    let cas_id = key[2 + account_len..]
        .try_into()
        .map_err(|_| StorageError::Corrupt("identificador CAS invalido".to_owned()))?;
    Ok((account, cas_id))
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

fn make_cas_key(account: &AccountId, identifier: &[u8; 32]) -> Vec<u8> {
    let account_bytes = account.as_bytes();
    let mut key = Vec::with_capacity(2 + account_bytes.len() + identifier.len());
    key.extend_from_slice(
        &u16::try_from(account_bytes.len())
            .expect("identificador validado na criacao")
            .to_be_bytes(),
    );
    key.extend_from_slice(account_bytes);
    key.extend_from_slice(identifier);
    key
}

type ErasureArchiveData = (u64, crate::erasure::ShardSet, Vec<Option<Vec<u8>>>);

const ERASURE_MANIFEST_MAGIC: &[u8; 8] = b"OMEGARS1";

fn encode_erasure_manifest(segment_id: u64, shards: &crate::erasure::ShardSet) -> Vec<u8> {
    let mut manifest = Vec::with_capacity(67 + shards.shard_hashes.len() * 32);
    manifest.extend_from_slice(ERASURE_MANIFEST_MAGIC);
    manifest.extend_from_slice(&segment_id.to_be_bytes());
    manifest.extend_from_slice(&shards.original_len.to_be_bytes());
    manifest.push(shards.data_shards as u8);
    manifest.push(shards.parity_shards as u8);
    manifest.extend_from_slice(&(shards.shard_size as u64).to_be_bytes());
    manifest.extend_from_slice(&shards.payload_hash);
    manifest.push(shards.shard_hashes.len() as u8);
    for hash in &shards.shard_hashes {
        manifest.extend_from_slice(hash);
    }
    manifest
}

fn decode_erasure_manifest(bytes: &[u8]) -> Result<(u64, crate::erasure::ShardSet), StorageError> {
    const HEADER_SIZE: usize = 8 + 8 + 8 + 1 + 1 + 8 + 32 + 1;
    if bytes.len() < HEADER_SIZE || &bytes[..8] != ERASURE_MANIFEST_MAGIC {
        return Err(StorageError::Corrupt(
            "manifest Reed-Solomon invalido".to_owned(),
        ));
    }
    let mut cursor = 8;
    let segment_id = read_manifest_u64(bytes, &mut cursor)?;
    let original_len = read_manifest_u64(bytes, &mut cursor)?;
    let data_shards = usize::from(bytes[cursor]);
    cursor += 1;
    let parity_shards = usize::from(bytes[cursor]);
    cursor += 1;
    let shard_size = usize::try_from(read_manifest_u64(bytes, &mut cursor)?)
        .map_err(|_| StorageError::Corrupt("tamanho de shard excede usize".to_owned()))?;
    let mut payload_hash = [0_u8; 32];
    payload_hash.copy_from_slice(&bytes[cursor..cursor + 32]);
    cursor += 32;
    let shard_count = usize::from(bytes[cursor]);
    cursor += 1;
    if data_shards == 0
        || parity_shards == 0
        || data_shards + parity_shards != shard_count
        || shard_count > 24
        || bytes.len() != cursor + shard_count * 32
        || shard_size == 0
    {
        return Err(StorageError::Corrupt(
            "geometria do manifest Reed-Solomon invalida".to_owned(),
        ));
    }
    let mut shard_hashes = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;
        shard_hashes.push(hash);
    }
    let shards = crate::erasure::ShardSet {
        version: 1,
        original_len,
        data_shards,
        parity_shards,
        shard_size,
        payload_hash,
        shard_hashes,
        shards: vec![Vec::new(); shard_count],
    };
    Ok((segment_id, shards))
}

fn read_manifest_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, StorageError> {
    let end = cursor
        .checked_add(8)
        .ok_or_else(|| StorageError::Corrupt("offset do manifest excedido".to_owned()))?;
    let value = bytes
        .get(*cursor..end)
        .ok_or_else(|| StorageError::Corrupt("manifest Reed-Solomon truncado".to_owned()))?;
    *cursor = end;
    Ok(u64::from_be_bytes(
        value.try_into().expect("fatia de oito bytes validada"),
    ))
}

fn erasure_archive_path(root: &Path, segment_id: u64) -> PathBuf {
    root.join("erasure")
        .join(format!("segment-{segment_id:016x}"))
}

fn persist_erasure_archive(
    root: &Path,
    segment_id: u64,
    shards: &crate::erasure::ShardSet,
) -> Result<bool, StorageError> {
    let directory = erasure_archive_path(root, segment_id);
    fs::create_dir_all(&directory)?;
    let manifest = encode_erasure_manifest(segment_id, shards);
    let manifest_path = directory.join("manifest.bin");
    if fs::read(&manifest_path).is_ok_and(|existing| existing == manifest) {
        let mut valid = true;
        for (index, expected_hash) in shards.shard_hashes.iter().enumerate() {
            let path = directory.join(format!("shard-{index:02}.bin"));
            match fs::read(path) {
                Ok(bytes)
                    if bytes.len() == shards.shard_size
                        && blake3::hash(&bytes).as_bytes() == expected_hash => {}
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            return Ok(false);
        }
    }
    for (index, shard) in shards.shards.iter().enumerate() {
        write_file_atomic(&directory.join(format!("shard-{index:02}.bin")), shard)?;
    }
    write_file_atomic(&manifest_path, &manifest)?;
    if let Some(parent) = directory.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(true)
}

fn read_erasure_archive(directory: &Path) -> Result<ErasureArchiveData, StorageError> {
    let manifest = fs::read(directory.join("manifest.bin"))?;
    let (segment_id, shards) = decode_erasure_manifest(&manifest)?;
    let mut supplied = Vec::with_capacity(shards.shard_hashes.len());
    for index in 0..shards.shard_hashes.len() {
        let path = directory.join(format!("shard-{index:02}.bin"));
        match fs::read(path) {
            Ok(bytes) => supplied.push(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => supplied.push(None),
            Err(error) => return Err(StorageError::Io(error)),
        }
    }
    Ok((segment_id, shards, supplied))
}

fn recover_erasure_archives(root: &Path) -> Result<usize, StorageError> {
    let archive_root = root.join("erasure");
    if !archive_root.exists() {
        return Ok(0);
    }
    let packs = root.join("packs");
    fs::create_dir_all(&packs)?;
    let mut recovered = 0;
    for entry in fs::read_dir(&archive_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let directory = entry.path();
        if !directory.join("manifest.bin").exists() {
            continue;
        }
        let (segment_id, shards, supplied) = read_erasure_archive(&directory)?;
        let pack_path = packs.join(format!("pack-{segment_id:016x}.pack"));
        let healthy = match fs::read(&pack_path) {
            Ok(bytes) => blake3::hash(&bytes).as_bytes() == &shards.payload_hash,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(StorageError::Io(error)),
        };
        if healthy {
            continue;
        }
        let restored = shards.reconstruct(supplied).map_err(|error| {
            StorageError::Corrupt(format!("falha ao recuperar packfile {segment_id}: {error}"))
        })?;
        write_file_atomic(&pack_path, &restored)?;
        recovered += 1;
    }
    Ok(recovered)
}

fn cleanup_erasure_archives(
    root: &Path,
    referenced_segments: &HashSet<u64>,
) -> Result<(), StorageError> {
    let archive_root = root.join("erasure");
    if !archive_root.exists() {
        return Ok(());
    }
    let mut removed = false;
    for entry in fs::read_dir(&archive_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(hex_id) = name.strip_prefix("segment-") else {
            continue;
        };
        let Ok(segment_id) = u64::from_str_radix(hex_id, 16) else {
            continue;
        };
        if !referenced_segments.contains(&segment_id) {
            fs::remove_dir_all(entry.path())?;
            removed = true;
        }
    }
    if removed {
        File::open(&archive_root)?.sync_all()?;
    }
    Ok(())
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .ok_or_else(|| StorageError::Corrupt("caminho de arquivo sem diretorio pai".to_owned()))?;
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut file = File::create(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use tempfile::tempdir;

    use super::{Storage, StorageConfig, StorageError};
    use crate::crypto::encrypted_content_id;
    use crate::index::PersistentIndex;
    use crate::{
        AccountId, AccountMasterKey, ChunkingConfig, CryptoError, decrypt_chunk, encrypt_chunk,
    };

    fn account() -> AccountId {
        AccountId::new("conta-teste").expect("conta valida")
    }

    fn master_key() -> AccountMasterKey {
        AccountMasterKey::new([0x42_u8; 32])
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
    fn rotaciona_segmentos_ao_exceder_o_limite_com_registros_que_cabem() {
        let directory = tempdir().expect("diretorio temporario");
        let config = StorageConfig {
            max_segment_size: 300,
            max_block_size: 1024,
        };
        let storage = Storage::open(directory.path(), config).expect("armazenamento aberto");

        let first = storage
            .put(&account(), &[1_u8; 40])
            .expect("primeiro bloco");
        let second = storage.put(&account(), &[2_u8; 40]).expect("segundo bloco");
        let third = storage
            .put(&account(), &[3_u8; 40])
            .expect("terceiro bloco");

        assert_eq!(storage.segment_count().expect("segmentos listados"), 2);
        assert_eq!(
            storage.get(&account(), first).expect("primeiro"),
            [1_u8; 40]
        );
        assert_eq!(
            storage.get(&account(), second).expect("segundo"),
            [2_u8; 40]
        );
        assert_eq!(
            storage.get(&account(), third).expect("terceiro"),
            [3_u8; 40]
        );
        assert_eq!(
            fs::metadata(directory.path().join("packs/pack-0000000000000001.pack"))
                .expect("primeiro segmento")
                .len(),
            298
        );
    }

    #[test]
    fn registro_maior_que_o_limite_ocupa_segmento_exclusivo() {
        let directory = tempdir().expect("diretorio temporario");
        let config = StorageConfig {
            max_segment_size: 80,
            max_block_size: 1024,
        };
        let storage = Storage::open(directory.path(), config).expect("armazenamento aberto");

        let first = storage.put(&account(), &[1_u8; 40]).expect("bloco grande");
        let second = storage
            .put(&account(), b"bloco seguinte")
            .expect("bloco seguinte");

        assert_eq!(storage.segment_count().expect("segmentos"), 2);
        assert_eq!(
            storage.get(&account(), first).expect("bloco grande"),
            [1_u8; 40]
        );
        assert_eq!(
            storage.get(&account(), second).expect("bloco seguinte"),
            b"bloco seguinte"
        );
    }

    #[test]
    fn reinicializacao_preserva_segmento_antigo_e_grava_em_novo() {
        let directory = tempdir().expect("diretorio temporario");
        let first_id = {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            storage
                .put(&account(), b"registro original")
                .expect("gravacao")
        };
        let first_path = directory.path().join("packs/pack-0000000000000001.pack");
        let original_bytes = fs::read(&first_path).expect("segmento original");

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento reaberto");
        let second_id = reopened
            .put(&account(), b"registro posterior")
            .expect("nova gravacao");

        assert_eq!(reopened.segment_count().expect("segmentos"), 2);
        assert_eq!(
            fs::read(&first_path).expect("segmento original"),
            original_bytes
        );
        assert_eq!(
            reopened.get(&account(), first_id).expect("bloco original"),
            b"registro original"
        );
        assert_eq!(
            reopened.get(&account(), second_id).expect("bloco novo"),
            b"registro posterior"
        );
        assert!(
            directory
                .path()
                .join("packs/pack-0000000000000002.pack")
                .is_file()
        );
    }

    #[test]
    fn escritas_concorrentes_na_mesma_instancia_nao_colidem() {
        use std::sync::Arc;
        use std::thread;

        let directory = tempdir().expect("diretorio temporario");
        let storage = Arc::new(
            Storage::open(directory.path(), StorageConfig::default()).expect("armazenamento"),
        );
        let mut workers = Vec::new();

        for value in 0_u8..12 {
            let storage = Arc::clone(&storage);
            workers.push(thread::spawn(move || {
                let payload = vec![value; 4096];
                let block_id = storage
                    .put(&account(), &payload)
                    .expect("gravacao concorrente");
                (block_id, payload)
            }));
        }

        let mut identifiers = std::collections::HashSet::new();
        for worker in workers {
            let (block_id, payload) = worker.join().expect("thread concluida");
            assert!(identifiers.insert(block_id));
            assert_eq!(storage.get(&account(), block_id).expect("leitura"), payload);
        }
        assert_eq!(identifiers.len(), 12);
        assert_eq!(storage.segment_count().expect("segmentos"), 1);
    }

    #[test]
    fn rejeita_segmento_truncado_antes_de_ler_o_payload() {
        use std::fs::OpenOptions;

        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        storage
            .put(&account(), b"conteudo persistido")
            .expect("bloco");
        drop(storage);

        let path = directory.path().join("packs/pack-0000000000000001.pack");
        let file = OpenOptions::new().write(true).open(path).expect("packfile");
        file.set_len(20).expect("segmento truncado");
        file.sync_all().expect("truncamento sincronizado");

        assert!(matches!(
            Storage::open(directory.path(), StorageConfig::default()),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn rejeita_configuracao_com_limite_zero() {
        let directory = tempdir().expect("diretorio temporario");
        assert!(
            Storage::open(
                directory.path(),
                StorageConfig {
                    max_segment_size: 0,
                    max_block_size: 1,
                }
            )
            .is_err()
        );
        assert!(
            Storage::open(
                directory.path(),
                StorageConfig {
                    max_segment_size: 1,
                    max_block_size: 0,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn detecta_cabecalho_de_registro_corrompido() {
        use std::fs::OpenOptions;
        use std::io::{Seek, SeekFrom, Write};

        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        storage
            .put(&account(), b"cabecalho")
            .expect("bloco persistido");
        drop(storage);

        let path = directory.path().join("packs/pack-0000000000000001.pack");
        let mut file = OpenOptions::new().write(true).open(path).expect("packfile");
        file.seek(SeekFrom::Start(4)).expect("campo versao");
        file.write_all(&[0xff]).expect("versao corrompida");
        file.sync_all().expect("alteracao sincronizada");

        assert!(matches!(
            Storage::open(directory.path(), StorageConfig::default()),
            Err(StorageError::Corrupt(_))
        ));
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
        use std::fs::OpenOptions;
        use std::io::{Seek, SeekFrom, Write};

        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        storage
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

        assert!(matches!(
            Storage::open(directory.path(), StorageConfig::default()),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn reconstrui_indice_redb_ausente_a_partir_dos_packfiles() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        let account = account();
        let encrypted = encrypt_chunk(&account, &master, b"recuperacao do indice").unwrap();
        let identifier = encrypted_content_id(&encrypted).unwrap();
        let tamanho_segmento;

        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage.put_encrypted_payload(&account, &encrypted).unwrap();
            storage.flush().unwrap();
            let pack = directory.path().join("packs/pack-0000000000000001.pack");
            tamanho_segmento = fs::metadata(pack).unwrap().len();
        }

        fs::remove_file(directory.path().join("index.redb")).unwrap();
        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("indice reconstruido a partir dos packfiles");
        assert!(reopened.contains_cas(&account, &identifier).unwrap());
        assert_eq!(
            reopened.get_by_cas(&account, &identifier).unwrap(),
            encrypted
        );
        let report = reopened.verify_integrity().unwrap();
        assert_eq!(report.blocks_checked, 1);
        assert_eq!(report.cas_entries_checked, 1);
        assert_eq!(
            fs::metadata(directory.path().join("packs/pack-0000000000000001.pack"))
                .unwrap()
                .len(),
            tamanho_segmento
        );
    }

    #[test]
    fn reconstrui_indice_redb_vazio_apos_crash_durante_recuperacao() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        let account = account();
        let encrypted = encrypt_chunk(&account, &master, b"recuperacao apos crash").unwrap();
        let identifier = encrypted_content_id(&encrypted).unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage.put_encrypted_payload(&account, &encrypted).unwrap();
        }

        fs::remove_file(directory.path().join("index.redb")).unwrap();
        fs::write(
            directory.path().join("index.rebuild"),
            b"omega-index-rebuild-v1",
        )
        .unwrap();
        drop(PersistentIndex::open(&directory.path().join("index.redb")).unwrap());

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("indice vazio reconstruido a partir dos packfiles");
        assert!(reopened.contains_cas(&account, &identifier).unwrap());
        assert_eq!(
            reopened.get_by_cas(&account, &identifier).unwrap(),
            encrypted
        );
    }

    #[test]
    fn reconstrucao_do_indice_descarta_somente_cauda_incompleta() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        let account = account();
        let encrypted = encrypt_chunk(&account, &master, b"registro completo").unwrap();
        let identifier = encrypted_content_id(&encrypted).unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage.put_encrypted_payload(&account, &encrypted).unwrap();
        }

        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        let tamanho_valido = fs::metadata(&pack_path).unwrap().len();
        let mut pack = OpenOptions::new().append(true).open(&pack_path).unwrap();
        pack.write_all(b"OMGP").unwrap();
        pack.sync_all().unwrap();
        drop(pack);
        fs::remove_file(directory.path().join("index.redb")).unwrap();

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("registro completo recuperado e cauda parcial truncada");
        assert!(reopened.contains_cas(&account, &identifier).unwrap());
        assert_eq!(fs::metadata(pack_path).unwrap().len(), tamanho_valido);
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
    fn blocos_iguais_sao_gravados_separadamente_na_api_bruta() {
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

    #[test]
    fn persiste_payload_cifrado_pelo_cliente_sem_receber_chave() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();
        let plaintext = b"cifrado no cliente";
        let encrypted = encrypt_chunk(&account(), &master, plaintext).expect("cifragem no cliente");
        let identifier = crate::crypto::encrypted_content_id(&encrypted).expect("CAS do cliente");
        assert!(
            !storage
                .contains_cas(&account(), &identifier)
                .expect("probe inicial")
        );
        assert!(
            !storage
                .might_contain_cas(&account(), &identifier)
                .expect("Bloom inicial")
        );

        let first = storage
            .put_encrypted_payload(&account(), &encrypted)
            .expect("payload cifrado persistido");
        let second = storage
            .put_encrypted_payload(&account(), &encrypted)
            .expect("CAS reutilizado");

        assert_eq!(first, second);
        assert!(
            storage
                .contains_cas(&account(), &identifier)
                .expect("probe exato")
        );
        assert!(
            storage
                .might_contain_cas(&account(), &identifier)
                .expect("Bloom positivo")
        );
        assert_eq!(
            storage.get(&account(), first).expect("payload bruto"),
            encrypted
        );
        assert_ne!(
            storage.get(&account(), first).expect("payload bruto"),
            plaintext.as_slice()
        );
        assert_eq!(
            decrypt_chunk(&account(), &master, &encrypted).expect("decifragem no cliente"),
            plaintext
        );
        assert_eq!(storage.segment_count().expect("segmentos"), 1);
    }

    #[test]
    fn rejeita_payload_cifrado_com_formato_invalido() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        assert!(matches!(
            storage.put_encrypted_payload(&account(), &[1_u8; 48]),
            Err(StorageError::Crypto(CryptoError::InvalidFormat))
        ));
        assert!(matches!(
            storage.put_encrypted_payload(&account(), &[0_u8; 49]),
            Err(StorageError::Crypto(CryptoError::UnsupportedVersion))
        ));
    }

    #[test]
    fn deduplica_conteudo_na_mesma_conta() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();

        let first = storage
            .put_encrypted_chunk(&account(), &master, b"chunk repetido")
            .expect("primeiro chunk");
        let second = storage
            .put_encrypted_chunk(&account(), &master, b"chunk repetido")
            .expect("segundo chunk");

        assert_eq!(first, second);
        assert_eq!(storage.segment_count().expect("segmentos"), 1);
        assert_eq!(
            storage
                .get_encrypted_chunk(&account(), &master, first)
                .expect("chunk decifrado"),
            b"chunk repetido"
        );
    }

    #[test]
    fn nao_deduplica_entre_contas() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let first_key = master_key();
        let second_account = AccountId::new("outra-conta").expect("conta valida");
        let second_key = master_key();

        let first = storage
            .put_encrypted_chunk(&account(), &first_key, b"mesmo conteudo")
            .expect("primeira conta");
        let second = storage
            .put_encrypted_chunk(&second_account, &second_key, b"mesmo conteudo")
            .expect("segunda conta");

        assert_ne!(first, second);
        assert_eq!(storage.segment_count().expect("segmentos"), 1);
    }

    #[test]
    fn cas_persiste_apos_reinicio() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        let first = {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            storage
                .put_encrypted_chunk(&account(), &master, b"persistente")
                .expect("chunk persistido")
        };
        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento reaberto");
        let second = reopened
            .put_encrypted_chunk(&account(), &master, b"persistente")
            .expect("chunk encontrado");
        assert_eq!(first, second);
    }

    #[test]
    fn bloom_filter_e_reconstruido_se_estiver_corrompido() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            storage
                .put_encrypted_chunk(&account(), &master, b"indice autoritativo")
                .expect("chunk persistido");
            storage.flush().expect("Bloom persistido");
        }
        fs::write(directory.path().join("bloom.bin"), b"corrompido").expect("Bloom corrompido");

        let reopened =
            Storage::open(directory.path(), StorageConfig::default()).expect("Bloom reconstruido");
        assert!(
            reopened
                .contains_chunk(&account(), &master, b"indice autoritativo")
                .expect("consulta CAS")
        );
    }

    #[test]
    fn filtro_bloom_nao_substitui_a_confirmacao_no_indice() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();

        assert!(
            !storage
                .contains_chunk(&account(), &master, b"nao armazenado")
                .expect("consulta exata")
        );
    }

    #[test]
    fn falso_positivo_do_bloom_e_confirmado_no_indice_cas() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();
        let plaintext = b"nao armazenado";
        let identifier = crate::crypto::content_id(&account(), &master, plaintext);
        let key = super::make_cas_key(&account(), &identifier);

        storage.bloom.lock().expect("Bloom bloqueado").insert(&key);

        assert!(
            storage
                .might_contain_chunk(&account(), &master, plaintext)
                .expect("consulta probabilistica")
        );
        assert!(
            !storage
                .contains_cas(&account(), &identifier)
                .expect("consulta exata")
        );
    }

    #[test]
    fn edicao_incremental_reutiliza_chunks_inalterados() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();
        let mut original = Vec::with_capacity(2 * 1024 * 1024);
        let mut state = 0x1234_5678_u32;
        for _ in 0..2 * 1024 * 1024 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            original.push(state as u8);
        }
        let mut edited = original.clone();
        edited.splice(0..128, [0xAA_u8; 128]);

        let config = ChunkingConfig {
            min_size: 8 * 1024,
            average_size: 32 * 1024,
            max_size: 64 * 1024,
        };
        let first = storage
            .put_file(&account(), &master, &original, config)
            .expect("arquivo original");
        let second = storage
            .put_file(&account(), &master, &edited, config)
            .expect("arquivo editado");

        let reused = second
            .iter()
            .filter(|chunk| {
                first
                    .iter()
                    .any(|previous| previous.block_id == chunk.block_id)
            })
            .count();
        assert!(reused > 0);
    }

    #[test]
    fn put_reader_processa_streaming_e_reconstroi_arquivo() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default())
            .expect("armazenamento aberto");
        let master = master_key();
        let mut original = Vec::with_capacity(1024 * 1024);
        let mut state = 0xA5A5_1234_u32;
        for _ in 0..1024 * 1024 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            original.push(state as u8);
        }
        let config = ChunkingConfig {
            min_size: 8 * 1024,
            average_size: 32 * 1024,
            max_size: 64 * 1024,
        };
        let references = storage
            .put_reader(
                &account(),
                &master,
                std::io::Cursor::new(original.clone()),
                config,
            )
            .expect("arquivo processado em fluxo");

        assert!(!references.is_empty());
        let mut recovered = Vec::with_capacity(original.len());
        for reference in references {
            assert_eq!(reference.offset, recovered.len());
            let plaintext = storage
                .get_encrypted_chunk(&account(), &master, reference.block_id)
                .expect("chunk autenticado");
            assert_eq!(plaintext.len(), reference.length);
            recovered.extend_from_slice(&plaintext);
        }
        assert_eq!(recovered, original);
    }

    #[test]
    fn reconstrui_bloom_quando_fingerprint_diverge_com_mesma_contagem() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            storage
                .put_encrypted_chunk(&account(), &master, b"conteudo autoritativo")
                .expect("chunk persistido");
            storage.flush().expect("Bloom persistido");
        }

        let bloom_path = directory.path().join("bloom.bin");
        let mut bytes = fs::read(&bloom_path).expect("Bloom lido");
        bytes[33] ^= 0x80;
        let checksum_offset = bytes.len() - 32;
        let checksum = blake3::hash(&bytes[..checksum_offset]);
        bytes[checksum_offset..].copy_from_slice(checksum.as_bytes());
        fs::write(&bloom_path, bytes).expect("Bloom divergente gravado");

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("Bloom reconstruido pelo indice");
        assert!(
            reopened
                .contains_chunk(&account(), &master, b"conteudo autoritativo")
                .expect("consulta exata")
        );
    }

    #[test]
    fn reconstrui_bloom_versao_legada_apos_atualizacao_do_formato() {
        let directory = tempdir().expect("diretorio temporario");
        let master = master_key();
        let identifier;
        {
            let storage = Storage::open(directory.path(), StorageConfig::default())
                .expect("armazenamento aberto");
            let encrypted =
                encrypt_chunk(&account(), &master, b"migracao bloom").expect("chunk cifrado");
            identifier =
                crate::crypto::encrypted_content_id(&encrypted).expect("identificador CAS");
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .expect("chunk persistido");
            storage.flush().expect("Bloom persistido");
        }

        let bloom_path = directory.path().join("bloom.bin");
        let mut bytes = fs::read(&bloom_path).expect("Bloom lido");
        bytes[4] = 1;
        fs::write(&bloom_path, bytes).expect("formato legado simulado");

        let reopened = Storage::open(directory.path(), StorageConfig::default())
            .expect("Bloom legado reconstruido");
        assert!(
            reopened
                .contains_cas(&account(), &identifier)
                .expect("CAS encontrado")
        );
        assert_eq!(fs::read(bloom_path).expect("Bloom atualizado")[4], 2);
    }

    #[test]
    fn segmento_ativo_precisa_ser_selado_antes_de_entrar_no_inventario_gc() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let encrypted = encrypt_chunk(&account(), &master_key(), b"segmento ativo").unwrap();
        storage
            .put_encrypted_payload(&account(), &encrypted)
            .unwrap();
        assert!(storage.garbage_collection_inventory(0).unwrap().is_empty());
        storage.seal_active_segment().unwrap();
        assert_eq!(storage.garbage_collection_inventory(0).unwrap().len(), 1);
    }

    #[test]
    fn gc_remove_segmento_somente_apos_prova_de_orfandade() {
        let directory = tempdir().expect("diretorio temporario");
        let account = account();
        let identifier;
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            let encrypted = encrypt_chunk(&account, &master_key(), b"bloco para GC").unwrap();
            identifier = encrypted_content_id(&encrypted).unwrap();
            storage.put_encrypted_payload(&account, &encrypted).unwrap();
        }
        let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let inventory = storage.garbage_collection_inventory(0).unwrap();
        assert_eq!(inventory.len(), 1);
        let segment = inventory[0].segment_id;
        let mut segments = HashSet::new();
        segments.insert(segment);
        assert!(
            storage
                .collect_unreferenced_segments(&segments, &HashSet::new())
                .is_err()
        );
        assert!(storage.contains_cas(&account, &identifier).unwrap());

        let mut verified = HashSet::new();
        verified.insert((account.as_str().to_owned(), hex::encode(identifier)));
        assert_eq!(
            storage
                .collect_unreferenced_segments(&segments, &verified)
                .unwrap(),
            1
        );
        assert!(!storage.contains_cas(&account, &identifier).unwrap());
        assert_eq!(storage.segment_count().unwrap(), 0);
        assert_eq!(storage.verify_integrity().unwrap().blocks_checked, 0);
    }

    #[test]
    fn recupera_segmento_sem_indice_depois_de_interrupcao_do_gc() {
        let directory = tempdir().expect("diretorio temporario");
        let account = account();
        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            let encrypted = encrypt_chunk(&account, &master_key(), b"registro removido").unwrap();
            storage.put_encrypted_payload(&account, &encrypted).unwrap();
        }
        assert!(pack_path.exists());
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            let mut segments = HashSet::new();
            segments.insert(1);
            storage.index.remove_segments(&segments).unwrap();
        }
        assert!(pack_path.exists());

        let recovered = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let report = recovered.verify_integrity().unwrap();
        assert_eq!(report.blocks_checked, 0);
        assert_eq!(report.orphan_segments_removed, 1);
        assert!(!pack_path.exists());
    }

    #[test]
    fn nao_ressuscita_segmento_com_tombstone_apos_perda_do_indice() {
        let directory = tempdir().expect("diretorio temporario");
        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            let encrypted = encrypt_chunk(&account(), &master_key(), b"segmento coletado").unwrap();
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .unwrap();
        }
        assert!(pack_path.exists());

        let tombstone_dir = directory.path().join("gc-tombstones");
        fs::create_dir_all(&tombstone_dir).unwrap();
        fs::write(
            tombstone_dir.join("0000000000000001.delete"),
            b"omega-gc-delete-v1",
        )
        .unwrap();
        std::fs::File::open(&tombstone_dir)
            .unwrap()
            .sync_all()
            .unwrap();
        fs::remove_file(directory.path().join("index.redb")).unwrap();

        let recovered = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        assert_eq!(recovered.verify_integrity().unwrap().blocks_checked, 0);
        assert!(!pack_path.exists());
        assert!(!tombstone_dir.join("0000000000000001.delete").exists());
    }

    #[test]
    fn reconstrui_indice_redb_corrompido_sem_descartar_packfiles() {
        let directory = tempdir().expect("diretorio temporario");
        let encrypted = encrypt_chunk(
            &account(),
            &master_key(),
            b"recuperacao de indice corrompido",
        )
        .unwrap();
        let identifier = encrypted_content_id(&encrypted).unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .unwrap();
        }

        let index_path = directory.path().join("index.redb");
        fs::write(&index_path, b"redb-corrompido-intencionalmente").unwrap();

        let recovered = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        assert!(recovered.contains_cas(&account(), &identifier).unwrap());
        assert_eq!(recovered.verify_integrity().unwrap().blocks_checked, 1);
        assert!(directory.path().join("index.redb.corrupt").exists());
    }

    #[test]
    fn falha_fechado_quando_packfile_corrompido_durante_reconstrucao() {
        let directory = tempdir().expect("diretorio temporario");
        let encrypted = encrypt_chunk(
            &account(),
            &master_key(),
            b"packfile deve ser validado integralmente",
        )
        .unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .unwrap();
        }

        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        let mut bytes = fs::read(&pack_path).unwrap();
        let ultimo = bytes.last_mut().expect("packfile nao vazio");
        *ultimo ^= 0xff;
        fs::write(&pack_path, bytes).unwrap();
        fs::write(directory.path().join("index.redb"), b"redb-corrompido").unwrap();

        assert!(matches!(
            Storage::open(directory.path(), StorageConfig::default()),
            Err(StorageError::Corrupt(_))
        ));
        assert!(directory.path().join("index.redb.corrupt").exists());
        assert!(directory.path().join("index.rebuild").exists());
    }

    #[test]
    fn recupera_cauda_nao_indexada_apos_interrupcao_de_escrita() {
        let directory = tempdir().expect("diretorio temporario");
        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        let encrypted = encrypt_chunk(&account(), &master_key(), b"registro valido").unwrap();
        let identifier = encrypted_content_id(&encrypted).unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .unwrap();
        }
        let tamanho_indexado = fs::metadata(&pack_path).unwrap().len();
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&pack_path)
            .unwrap();
        use std::io::Write;
        file.write_all(b"cauda parcial de crash").unwrap();
        file.sync_all().unwrap();
        assert!(fs::metadata(&pack_path).unwrap().len() > tamanho_indexado);

        let recovered = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let report = recovered.verify_integrity().unwrap();
        assert_eq!(report.orphan_tail_segments_recovered, 1);
        assert_eq!(fs::metadata(&pack_path).unwrap().len(), tamanho_indexado);
        assert!(recovered.contains_cas(&account(), &identifier).unwrap());
    }

    #[test]
    fn falha_fechada_quando_integridade_do_packfile_e_corrompida() {
        let directory = tempdir().expect("diretorio temporario");
        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage
                .put_encrypted_payload(
                    &account(),
                    &encrypt_chunk(&account(), &master_key(), b"integridade").unwrap(),
                )
                .unwrap();
        }
        let mut bytes = fs::read(&pack_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        fs::write(&pack_path, bytes).unwrap();
        assert!(Storage::open(directory.path(), StorageConfig::default()).is_err());
    }

    #[test]
    fn cabecalho_corrompido_nao_e_tratado_como_cauda_de_escrita_interrompida() {
        let directory = tempdir().expect("diretorio temporario");
        let encrypted = encrypt_chunk(&account(), &master_key(), b"header protegido").unwrap();
        {
            let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            storage
                .put_encrypted_payload(&account(), &encrypted)
                .unwrap();
        }
        let pack_path = directory.path().join("packs/pack-0000000000000001.pack");
        let mut bytes = fs::read(&pack_path).unwrap();
        bytes[26] ^= 0x40;
        fs::write(&pack_path, bytes).unwrap();
        fs::write(directory.path().join("index.redb"), b"redb-corrompido").unwrap();
        assert!(matches!(
            Storage::open(directory.path(), StorageConfig::default()),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn payload_com_cabecalho_cifrado_invalido_falha_na_validacao_de_integridade() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        storage.put(&account(), &[1, 2, 3, 4]).unwrap();
        assert!(matches!(
            storage.verify_integrity(),
            Err(StorageError::Corrupt(_))
        ));
    }

    #[test]
    fn gc_interrompido_preserva_ou_conclui_remocao_de_forma_deterministica() {
        for stage in [1_usize, 2, 3, 4] {
            let directory = tempdir().expect("diretorio temporario");
            let account = account();
            let encrypted = encrypt_chunk(&account, &master_key(), b"janela de crash gc").unwrap();
            let identifier = encrypted_content_id(&encrypted).unwrap();
            {
                let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
                storage.put_encrypted_payload(&account, &encrypted).unwrap();
                storage.seal_active_segment().unwrap();
                let inventory = storage.garbage_collection_inventory(0).unwrap();
                let mut segments = HashSet::new();
                segments.insert(inventory[0].segment_id);
                let mut verified = HashSet::new();
                verified.insert((account.as_str().to_owned(), hex::encode(identifier)));
                storage.set_gc_failpoint(stage);
                assert!(
                    storage
                        .collect_unreferenced_segments(&segments, &verified)
                        .is_err()
                );
            }
            let recovered = Storage::open(directory.path(), StorageConfig::default()).unwrap();
            if stage == 1 {
                assert!(recovered.contains_cas(&account, &identifier).unwrap());
            } else {
                assert!(!recovered.contains_cas(&account, &identifier).unwrap());
            }
            assert!(recovered.verify_integrity().is_ok());
        }
    }

    #[test]
    fn gc_recupera_remocao_fisica_interrompida_no_meio_de_multiplos_packfiles() {
        let directory = tempdir().expect("diretorio temporario");
        let account = account();
        let config = StorageConfig {
            max_segment_size: 1,
            ..StorageConfig::default()
        };
        let first = encrypt_chunk(&account, &master_key(), b"primeiro pack").unwrap();
        let second = encrypt_chunk(&account, &master_key(), b"segundo pack").unwrap();
        let first_id = encrypted_content_id(&first).unwrap();
        let second_id = encrypted_content_id(&second).unwrap();
        {
            let storage = Storage::open(directory.path(), config.clone()).unwrap();
            storage.put_encrypted_payload(&account, &first).unwrap();
            storage.put_encrypted_payload(&account, &second).unwrap();
            storage.seal_active_segment().unwrap();
            let inventory = storage.garbage_collection_inventory(0).unwrap();
            assert_eq!(inventory.len(), 2);
            let segments = inventory
                .iter()
                .map(|block| block.segment_id)
                .collect::<HashSet<_>>();
            let verified = HashSet::from([
                (account.as_str().to_owned(), hex::encode(first_id)),
                (account.as_str().to_owned(), hex::encode(second_id)),
            ]);
            storage.set_remove_fail_after(1);
            assert!(
                storage
                    .collect_unreferenced_segments(&segments, &verified)
                    .is_err()
            );
        }
        let recovered = Storage::open(directory.path(), config).unwrap();
        assert!(!recovered.contains_cas(&account, &first_id).unwrap());
        assert!(!recovered.contains_cas(&account, &second_id).unwrap());
        assert_eq!(recovered.segment_count().unwrap(), 0);
        assert!(recovered.verify_integrity().is_ok());
    }

    #[test]
    fn chave_mestra_invalida_e_rejeitada() {
        assert!(AccountMasterKey::from_slice(&[1_u8; 31]).is_err());
    }
    #[test]
    fn range_cas_retorna_intervalo_exato_e_rejeita_limites_invalidos() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let account = account();
        let encrypted = encrypt_chunk(&account, &master_key(), b"0123456789abcdef").unwrap();
        let cas = encrypted_content_id(&encrypted).unwrap();
        storage.put_encrypted_payload(&account, &encrypted).unwrap();
        let total = storage.get_by_cas_len(&account, &cas).unwrap();
        let (range, verified_total) = storage.get_by_cas_range(&account, &cas, 3, 9).unwrap();
        assert_eq!(range, &encrypted[3..9]);
        assert_eq!(verified_total, total);
        assert!(storage.get_by_cas_range(&account, &cas, 9, 3).is_err());
        assert!(
            storage
                .get_by_cas_range(&account, &cas, 0, total + 1)
                .is_err()
        );
    }
    #[test]
    fn storage_codifica_e_reconstroi_cas_com_reed_solomon() {
        let directory = tempdir().expect("diretorio temporario");
        let storage = Storage::open(directory.path(), StorageConfig::default()).unwrap();
        let account = account();
        let encrypted =
            encrypt_chunk(&account, &master_key(), b"payload protegido por shards").unwrap();
        let cas = encrypted_content_id(&encrypted).unwrap();
        storage.put_encrypted_payload(&account, &encrypted).unwrap();
        let shard_set = storage
            .encode_cas_erasure_shards(&account, &cas, 4, 2)
            .unwrap();
        let mut supplied = shard_set
            .shards
            .iter()
            .cloned()
            .map(Some)
            .collect::<Vec<_>>();
        supplied[0] = None;
        supplied[4] = None;
        let recovered = storage
            .reconstruct_cas_erasure_shards(&cas, &shard_set, supplied)
            .unwrap();
        assert_eq!(recovered, encrypted);
    }

    #[test]
    fn closed_packfile_erasure_archive_recovers_missing_segment() {
        let directory = tempdir().expect("diretorio temporario");
        let config = StorageConfig {
            max_segment_size: 256,
            max_block_size: 128,
        };
        let account = account();
        let key = master_key();
        let mut cas_ids = Vec::new();
        let mut encrypted_payloads = Vec::new();
        {
            let storage = Storage::open(directory.path(), config.clone()).unwrap();
            for index in 0..4 {
                let plaintext = format!("closed-packfile-payload-{index}");
                let encrypted = encrypt_chunk(&account, &key, plaintext.as_bytes()).unwrap();
                let cas = encrypted_content_id(&encrypted).unwrap();
                storage.put_encrypted_payload(&account, &encrypted).unwrap();
                cas_ids.push(cas);
                encrypted_payloads.push(encrypted);
            }
            assert!(storage.process_closed_segments_erasure().unwrap() > 0);
            assert_eq!(storage.process_closed_segments_erasure().unwrap(), 0);
        }

        let archive_root = directory.path().join("erasure");
        let archive = fs::read_dir(&archive_root)
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| entry.file_type().unwrap().is_dir())
            .expect("archive sidecar");
        let segment_id = u64::from_str_radix(
            archive
                .file_name()
                .to_str()
                .unwrap()
                .strip_prefix("segment-")
                .unwrap(),
            16,
        )
        .unwrap();
        fs::remove_file(
            directory
                .path()
                .join("packs")
                .join(format!("pack-{segment_id:016x}.pack")),
        )
        .unwrap();
        fs::remove_file(archive.path().join("shard-00.bin")).unwrap();
        fs::remove_file(archive.path().join("shard-05.bin")).unwrap();

        let reopened = Storage::open(directory.path(), config).unwrap();
        for (cas, encrypted) in cas_ids.iter().zip(encrypted_payloads.iter()) {
            assert_eq!(reopened.get_by_cas(&account, cas).unwrap(), *encrypted);
        }
    }
}
