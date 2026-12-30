use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const RECORD_MAGIC: &[u8; 4] = b"OMGP";
pub(crate) const LEGACY_RECORD_VERSION: u8 = 1;
pub(crate) const RECORD_VERSION: u8 = 2;
pub(crate) const LEGACY_RECORD_HEADER_SIZE: usize = 66;
pub(crate) const RECORD_HEADER_SIZE: usize = 98;

pub(crate) struct SegmentManager {
    directory: PathBuf,
    max_segment_size: u64,
    next_id: u64,
    active: Option<ActiveSegment>,
    #[cfg(test)]
    remove_fail_after: AtomicUsize,
}

struct ActiveSegment {
    id: u64,
    file: File,
    length: u64,
}

impl SegmentManager {
    pub(crate) fn open(directory: &Path, max_segment_size: u64) -> io::Result<Self> {
        if max_segment_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tamanho maximo do segmento deve ser maior que zero",
            ));
        }

        fs::create_dir_all(directory)?;
        let mut highest_id: Option<u64> = None;

        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Some(id) = segment_id(&entry.path()) {
                highest_id = Some(highest_id.map_or(id, |current| current.max(id)));
            }
        }

        let next_id = match highest_id {
            Some(u64::MAX) => return Err(io::Error::other("limite de segmentos atingido")),
            Some(id) => id + 1,
            None => 1,
        };

        Ok(Self {
            directory: directory.to_path_buf(),
            max_segment_size,
            next_id,
            active: None,
            #[cfg(test)]
            remove_fail_after: AtomicUsize::new(0),
        })
    }

    pub(crate) fn append(&mut self, record: &[u8]) -> io::Result<(u64, u64)> {
        let record_len = u64::try_from(record.len())
            .map_err(|_| io::Error::other("registro excede o limite de tamanho"))?;

        let must_rotate = match self.active.as_ref() {
            Some(segment) if segment.length > 0 => {
                segment
                    .length
                    .checked_add(record_len)
                    .ok_or_else(|| io::Error::other("tamanho do segmento excedido"))?
                    > self.max_segment_size
            }
            _ => false,
        };

        if must_rotate {
            if let Some(segment) = self.active.take() {
                segment.file.sync_all()?;
            }
        }

        if self.active.is_none() {
            self.create_segment()?;
        }

        let segment = self.active.as_mut().expect("segmento criado");
        let offset = segment.length;
        let new_length = segment
            .length
            .checked_add(record_len)
            .ok_or_else(|| io::Error::other("tamanho do segmento excedido"))?;

        if let Err(error) = segment.file.write_all(record) {
            self.active = None;
            return Err(error);
        }
        if let Err(error) = segment.file.sync_data() {
            self.active = None;
            return Err(error);
        }

        segment.length = new_length;
        Ok((segment.id, offset))
    }

    #[cfg(test)]
    pub(crate) fn set_remove_fail_after(&self, count: usize) {
        self.remove_fail_after.store(count, Ordering::SeqCst);
    }

    pub(crate) fn seal_active(&mut self) -> io::Result<()> {
        if let Some(segment) = self.active.take() {
            segment.file.sync_all()?;
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(())
    }

    pub(crate) fn active_segment_id(&self) -> Option<u64> {
        self.active.as_ref().map(|segment| segment.id)
    }

    pub(crate) fn closed_segment_paths(&self) -> io::Result<Vec<(u64, PathBuf)>> {
        let active_id = self.active_segment_id();
        let mut segments = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Some(id) = segment_id(&entry.path()) {
                if Some(id) != active_id {
                    segments.push((id, entry.path()));
                }
            }
        }
        segments.sort_by_key(|(id, _)| *id);
        Ok(segments)
    }

    pub(crate) fn remove_unreferenced(
        &self,
        referenced: &std::collections::HashSet<u64>,
    ) -> io::Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Some(id) = segment_id(&entry.path()) {
                if !referenced.contains(&id) {
                    fs::remove_file(entry.path())?;
                    removed += 1;
                    #[cfg(test)]
                    if self.remove_fail_after.load(Ordering::SeqCst) > 0
                        && self.remove_fail_after.fetch_sub(1, Ordering::SeqCst) == 1
                    {
                        self.remove_fail_after.store(0, Ordering::SeqCst);
                        return Err(io::Error::other(
                            "falha injetada durante remocao fisica de packfile",
                        ));
                    }
                }
            }
        }
        if removed > 0 {
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(removed)
    }

    pub(crate) fn recover_unindexed_tails(
        &self,
        ranges: &std::collections::HashMap<u64, Vec<(u64, u64)>>,
    ) -> io::Result<usize> {
        let mut recovered = 0;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(id) = segment_id(&entry.path()) else {
                continue;
            };
            let Some(records) = ranges.get(&id) else {
                continue;
            };
            let mut records = records.clone();
            records.sort_unstable_by_key(|(offset, _)| *offset);
            let mut expected_end = 0_u64;
            for (offset, length) in records {
                if offset != expected_end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "lacuna ou sobreposicao no indice do packfile",
                    ));
                }
                expected_end = expected_end.checked_add(length).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "limites do packfile excedidos")
                })?;
            }
            let file = OpenOptions::new().write(true).open(entry.path())?;
            let actual_length = file.metadata()?.len();
            if actual_length < expected_end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "packfile truncado abaixo do ultimo registro indexado",
                ));
            }
            if actual_length > expected_end {
                file.set_len(expected_end)?;
                file.sync_all()?;
                recovered += 1;
            }
        }
        if recovered > 0 {
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(recovered)
    }

    pub(crate) fn count(&self) -> io::Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if entry.file_type()?.is_file() && segment_id(&entry.path()).is_some() {
                count += 1;
            }
        }
        Ok(count)
    }

    fn create_segment(&mut self) -> io::Result<()> {
        let id = self.next_id;
        let next_id = id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("limite de identificadores de segmentos atingido"))?;
        let path = self.directory.join(format!("pack-{id:016x}.pack"));
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(path)?;

        self.next_id = next_id;
        self.active = Some(ActiveSegment {
            id,
            file,
            length: 0,
        });
        Ok(())
    }
}

fn segment_id(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let hexadecimal = name.strip_prefix("pack-")?.strip_suffix(".pack")?;
    if hexadecimal.len() != 16 || !hexadecimal.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hexadecimal, 16).ok()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::SegmentManager;

    #[test]
    fn rotaciona_somente_quando_o_proximo_registro_excede_o_limite() {
        let directory = tempdir().expect("diretorio temporario");
        let mut manager = SegmentManager::open(directory.path(), 10).expect("gerenciador");
        let first = manager.append(&[1; 6]).expect("primeiro registro");
        let second = manager.append(&[2; 4]).expect("segundo registro");
        let third = manager.append(&[3; 1]).expect("terceiro registro");

        assert_eq!(first, (1, 0));
        assert_eq!(second, (1, 6));
        assert_eq!(third, (2, 0));
        assert_eq!(manager.count().expect("quantidade"), 2);
    }

    #[test]
    fn reinicializacao_cria_segmento_novo_sem_reabrir_o_anterior() {
        let directory = tempdir().expect("diretorio temporario");
        let original = {
            let mut manager = SegmentManager::open(directory.path(), 1024).expect("gerenciador");
            manager.append(b"registro original").expect("gravacao");
            fs::read(directory.path().join("pack-0000000000000001.pack"))
                .expect("segmento original")
        };

        let mut reopened = SegmentManager::open(directory.path(), 1024).expect("reinicializacao");
        let location = reopened.append(b"novo registro").expect("nova gravacao");

        assert_eq!(location, (2, 0));
        assert_eq!(
            fs::read(directory.path().join("pack-0000000000000001.pack"))
                .expect("segmento original"),
            original
        );
        assert_eq!(reopened.count().expect("quantidade"), 2);
    }

    #[test]
    fn ignora_arquivos_e_diretorios_que_nao_sao_segmentos_validos() {
        let directory = tempdir().expect("diretorio temporario");
        fs::write(directory.path().join("not-a-pack.pack"), b"ignorar").expect("arquivo");
        fs::create_dir(directory.path().join("pack-0000000000000009.pack"))
            .expect("diretorio com nome de segmento");

        let manager = SegmentManager::open(directory.path(), 1024).expect("gerenciador");
        assert_eq!(manager.count().expect("quantidade"), 0);
    }

    #[test]
    fn rejeita_limite_de_segmento_zero() {
        let directory = tempdir().expect("diretorio temporario");
        assert!(SegmentManager::open(directory.path(), 0).is_err());
    }
}
