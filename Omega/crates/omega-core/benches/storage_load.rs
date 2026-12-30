use std::sync::Arc;
use std::thread;
use std::time::Instant;

use omega_core::{
    AccountId, AccountMasterKey, Storage, StorageConfig, encrypt_chunk, encrypted_content_id,
};

fn main() {
    const WORKERS: usize = 8;
    const CHUNKS_PER_WORKER: usize = 32;
    const CHUNK_SIZE: usize = 64 * 1024;

    let directory = tempfile::tempdir().expect("temporary storage directory");
    let storage = Arc::new(
        Storage::open(directory.path(), StorageConfig::default()).expect("open benchmark storage"),
    );
    let started = Instant::now();

    thread::scope(|scope| {
        for worker in 0..WORKERS {
            let storage = Arc::clone(&storage);
            scope.spawn(move || {
                let account = AccountId::new(format!("load-account-{worker}"))
                    .expect("valid benchmark account");
                let master_key = AccountMasterKey::new([worker as u8 + 1; 32]);
                for chunk_index in 0..CHUNKS_PER_WORKER {
                    let seed = worker * CHUNKS_PER_WORKER + chunk_index;
                    let payload = (0..CHUNK_SIZE)
                        .map(|offset| ((offset + seed) % 251) as u8)
                        .collect::<Vec<_>>();
                    let encrypted =
                        encrypt_chunk(&account, &master_key, &payload).expect("encrypt payload");
                    let cas = encrypted_content_id(&encrypted).expect("derive CAS");
                    storage
                        .put_encrypted_payload(&account, &encrypted)
                        .expect("persist encrypted payload");
                    let recovered = storage
                        .get_by_cas(&account, &cas)
                        .expect("read encrypted payload");
                    assert_eq!(recovered, encrypted);
                }
            });
        }
    });

    let elapsed = started.elapsed();
    let report = storage
        .verify_integrity()
        .expect("verify storage integrity");
    let chunks = WORKERS * CHUNKS_PER_WORKER;
    let bytes = chunks * CHUNK_SIZE;
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

    println!(
        "Omega load: {chunks} encrypted chunks, {bytes} bytes, {:.3}s, {:.2} MiB/s, {} verified blocks",
        elapsed.as_secs_f64(),
        mib_per_second,
        report.blocks_checked
    );
}
