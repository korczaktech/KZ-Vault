use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Eq, PartialEq)]
pub struct ReplicationJob {
    pub account_id: String,
    pub cas_id: String,
    pub peers: Vec<String>,
    pub delivered_peers: Vec<String>,
    pub attempts: u32,
    pub next_attempt_unix: u64,
}

pub struct ReplicationOutbox {
    root: PathBuf,
    lock: Mutex<()>,
}

impl ReplicationOutbox {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, String> {
        fs::create_dir_all(root.as_ref()).map_err(|error| error.to_string())?;
        for entry in fs::read_dir(root.as_ref()).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            if entry.path().extension().and_then(|value| value.to_str()) == Some("tmp") {
                fs::remove_file(entry.path()).map_err(|error| error.to_string())?;
            }
        }
        File::open(root.as_ref())
            .and_then(|directory| directory.sync_all())
            .map_err(|error| error.to_string())?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        })
    }

    fn path_for(&self, account: &str, cas: &str) -> PathBuf {
        let mut hasher = blake3::Hasher::new();
        hasher.update(account.as_bytes());
        hasher.update(&[0]);
        hasher.update(cas.as_bytes());
        self.root
            .join(format!("{}.json", hasher.finalize().to_hex()))
    }

    pub fn enqueue(&self, account: &str, cas: &str, peers: &[String]) -> Result<(), String> {
        if account.is_empty()
            || cas.len() != 64
            || !cas.bytes().all(|byte| byte.is_ascii_hexdigit())
            || peers.is_empty()
        {
            return Err("invalid replication job".to_owned());
        }
        let canonical_cas = cas.to_ascii_lowercase();
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "replication outbox lock poisoned")?;
        let path = self.path_for(account, &canonical_cas);
        let mut job = if path.exists() {
            let bytes = fs::read(&path).map_err(|error| error.to_string())?;
            serde_json::from_slice::<ReplicationJob>(&bytes).map_err(|error| error.to_string())?
        } else {
            ReplicationJob {
                account_id: account.to_owned(),
                cas_id: canonical_cas.clone(),
                peers: Vec::new(),
                delivered_peers: Vec::new(),
                attempts: 0,
                next_attempt_unix: 0,
            }
        };
        if job.account_id != account || job.cas_id != canonical_cas {
            return Err("replication outbox key collision".to_owned());
        }
        for peer in peers {
            if !job.peers.contains(peer) {
                job.peers.push(peer.clone());
            }
        }
        persist_json(&self.root, &path, &job)
    }

    pub fn pending(&self) -> Result<Vec<ReplicationJob>, String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "replication outbox lock poisoned")?;
        let mut jobs = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            if !entry
                .file_type()
                .map_err(|error| error.to_string())?
                .is_file()
                || entry.path().extension().and_then(|value| value.to_str()) != Some("json")
            {
                continue;
            }
            let bytes = fs::read(entry.path()).map_err(|error| error.to_string())?;
            let job: ReplicationJob = match serde_json::from_slice(&bytes) {
                Ok(job) => job,
                Err(error) => {
                    let quarantine = entry
                        .path()
                        .with_extension(format!("{}.corrupt", uuid::Uuid::new_v4()));
                    fs::rename(entry.path(), quarantine).map_err(|rename_error| {
                        format!(
                            "corrupt replication job {}: {error}; quarantine failed: {rename_error}",
                            entry.path().display()
                        )
                    })?;
                    File::open(&self.root)
                        .and_then(|directory| directory.sync_all())
                        .map_err(|sync_error| sync_error.to_string())?;
                    return Err(format!(
                        "replication outbox job quarantined after corruption: {}",
                        entry.path().display()
                    ));
                }
            };
            if job
                .peers
                .iter()
                .any(|peer| !job.delivered_peers.contains(peer))
            {
                jobs.push(job);
            }
        }
        Ok(jobs)
    }

    /// CAS references with unfinished peer delivery are GC roots.
    pub fn active_pairs(
        &self,
    ) -> Result<std::collections::HashSet<(String, String)>, String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "replication outbox lock poisoned")?;
        let mut active = std::collections::HashSet::new();
        for entry in fs::read_dir(&self.root).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let path = entry.path();
            match path.extension().and_then(|value| value.to_str()) {
                Some("corrupt") => {
                    return Err(format!(
                        "corrupt replication outbox entry requires operator recovery: {}",
                        path.display()
                    ));
                }
                Some("json") => {
                    let bytes = fs::read(&path).map_err(|error| error.to_string())?;
                    let job: ReplicationJob = match serde_json::from_slice(&bytes) {
                        Ok(job) => job,
                        Err(error) => {
                            let quarantine = path.with_extension(format!(
                                "{}.corrupt",
                                uuid::Uuid::new_v4()
                            ));
                            fs::rename(&path, &quarantine)
                                .map_err(|rename_error| rename_error.to_string())?;
                            File::open(&self.root)
                                .and_then(|directory| directory.sync_all())
                                .map_err(|sync_error| sync_error.to_string())?;
                            return Err(format!(
                                "corrupt replication job {} quarantined: {error}",
                                quarantine.display()
                            ));
                        }
                    };
                    if job
                        .peers
                        .iter()
                        .any(|peer| !job.delivered_peers.contains(peer))
                    {
                        active.insert((job.account_id, job.cas_id));
                    }
                }
                _ => {}
            }
        }
        Ok(active)
    }

    pub fn mark_delivered(&self, account: &str, cas: &str, peer: &str) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "replication outbox lock poisoned")?;
        let path = self.path_for(account, cas);
        if !path.exists() {
            return Ok(());
        }
        let bytes = fs::read(&path).map_err(|error| error.to_string())?;
        let mut job: ReplicationJob =
            serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        if !job.peers.iter().any(|value| value == peer) {
            return Err("peer not registered in replication job".to_owned());
        }
        if !job.delivered_peers.iter().any(|value| value == peer) {
            job.delivered_peers.push(peer.to_owned());
        }
        if job
            .peers
            .iter()
            .all(|value| job.delivered_peers.contains(value))
        {
            fs::remove_file(&path).map_err(|error| error.to_string())?;
            File::open(&self.root)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        persist_json(&self.root, &path, &job)
    }

    pub fn defer(&self, account: &str, cas: &str) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "replication outbox lock poisoned")?;
        let path = self.path_for(account, cas);
        if !path.exists() {
            return Ok(());
        }
        let bytes = fs::read(&path).map_err(|error| error.to_string())?;
        let mut job: ReplicationJob =
            serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        job.attempts = job.attempts.saturating_add(1);
        let delay = 2_u64.saturating_pow(job.attempts.min(6)).min(60);
        job.next_attempt_unix = unix_now().saturating_add(delay);
        persist_json(&self.root, &path, &job)
    }
}

fn persist_json(root: &Path, path: &Path, value: &ReplicationJob) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut file = File::create(&temporary).map_err(|error| error.to_string())?;
    file.write_all(&bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::rename(&temporary, path).map_err(|error| error.to_string())?;
    File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs())
}

#[cfg(test)]
mod tests {
    use super::ReplicationOutbox;
    use tempfile::tempdir;

    #[test]
    fn outbox_persiste_jobs_e_entrega_parcial_entre_reinicios() {
        let directory = tempdir().unwrap();
        let peers = vec!["https://node-a".to_owned(), "https://node-b".to_owned()];
        {
            let queue = ReplicationOutbox::open(directory.path()).unwrap();
            queue.enqueue("account-a", &"a".repeat(64), &peers).unwrap();
            queue
                .mark_delivered("account-a", &"a".repeat(64), "https://node-a")
                .unwrap();
        }
        let reopened = ReplicationOutbox::open(directory.path()).unwrap();
        let pending = reopened.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].delivered_peers, vec!["https://node-a"]);
        reopened
            .mark_delivered("account-a", &"a".repeat(64), "https://node-b")
            .unwrap();
        assert!(reopened.pending().unwrap().is_empty());
    }

    #[test]
    fn outbox_mescla_peers_sem_repetir_entregas() {
        let directory = tempdir().unwrap();
        let queue = ReplicationOutbox::open(directory.path()).unwrap();
        queue
            .enqueue("account-a", &"b".repeat(64), &["https://node-a".to_owned()])
            .unwrap();
        queue
            .enqueue(
                "account-a",
                &"b".repeat(64),
                &["https://node-a".to_owned(), "https://node-b".to_owned()],
            )
            .unwrap();
        assert_eq!(queue.pending().unwrap()[0].peers.len(), 2);
    }
    #[test]
    fn outbox_normaliza_cas_hexadecimal_antes_de_indexar_job() {
        let directory = tempdir().unwrap();
        let queue = ReplicationOutbox::open(directory.path()).unwrap();
        let upper = "AB".repeat(32);
        queue
            .enqueue("account-a", &upper, &["https://node-a".to_owned()])
            .unwrap();
        let job = queue.pending().unwrap().pop().unwrap();
        assert_eq!(job.cas_id, "ab".repeat(32));
        queue
            .mark_delivered("account-a", &job.cas_id, "https://node-a")
            .unwrap();
        assert!(queue.pending().unwrap().is_empty());
    }
    #[test]
    fn outbox_expoe_cas_pendente_como_raiz_de_gc() {
        let directory = tempdir().unwrap();
        let queue = ReplicationOutbox::open(directory.path()).unwrap();
        queue
            .enqueue("account-a", &"c".repeat(64), &["https://node-a".to_owned()])
            .unwrap();
        assert!(
            queue
                .active_pairs()
                .unwrap()
                .contains(&("account-a".to_owned(), "c".repeat(64)))
        );
    }

    #[test]
    fn outbox_corrompida_falha_fechado_apos_quarentena() {
        let directory = tempdir().unwrap();
        let queue = ReplicationOutbox::open(directory.path()).unwrap();
        std::fs::write(directory.path().join("broken.json"), b"{").unwrap();
        assert!(queue.active_pairs().is_err());
        assert!(queue.active_pairs().is_err());
        assert_eq!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(
                    |entry| entry.path().extension().and_then(|value| value.to_str())
                        == Some("corrupt")
                )
                .count(),
            1
        );
    }
}
