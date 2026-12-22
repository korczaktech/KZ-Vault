use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(crate) const RECORD_MAGIC: &[u8; 4] = b"OMGP";
pub(crate) const RECORD_VERSION: u8 = 1;
pub(crate) const RECORD_HEADER_SIZE: usize = 66;

pub(crate) struct SegmentManager {
    directory: PathBuf,
    max_segment_size: u64,
    next_id: u64,
    active: Option<ActiveSegment>,
}

struct ActiveSegment {
    id: u64,
    file: File,
    length: u64,
}

impl SegmentManager {
    pub(crate) fn open(directory: &Path, max_segment_size: u64) -> io::Result<Self> {
        fs::create_dir_all(directory)?;
        let mut highest_id: Option<u64> = None;

        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(id) = name
                .strip_prefix("pack-")
                .and_then(|value| value.strip_suffix(".pack"))
                .and_then(|value| u64::from_str_radix(value, 16).ok())
            {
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
        })
    }

    pub(crate) fn append(&mut self, record: &[u8]) -> io::Result<(u64, u64)> {
        let record_len = u64::try_from(record.len())
            .map_err(|_| io::Error::other("registro excede o limite de tamanho"))?;
        let must_rotate = self.active.as_ref().is_some_and(|segment| {
            segment.length > 0
                && segment.length.saturating_add(record_len) > self.max_segment_size
        });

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
        if let Err(error) = segment.file.write_all(record) {
            self.active = None;
            return Err(error);
        }
        if let Err(error) = segment.file.sync_data() {
            self.active = None;
            return Err(error);
        }

        segment.length = segment.length.saturating_add(record_len);
        Ok((segment.id, offset))
    }

    pub(crate) fn count(&self) -> io::Result<usize> {
        Ok(fs::read_dir(&self.directory)?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".pack"))
            .count())
    }

    fn create_segment(&mut self) -> io::Result<()> {
        let id = self.next_id;
        let next_id = id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("limite de identificadores de segmentos atingido"))?;
        let path = self.directory.join(format!("pack-{id:016x}.pack"));
        let file = OpenOptions::new()
            .write(true)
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
