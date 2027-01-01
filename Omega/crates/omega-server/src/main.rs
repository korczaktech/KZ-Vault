#![forbid(unsafe_code)]

mod replication;

#[cfg(target_os = "linux")]
use rustix::fs::sendfile;
#[cfg(target_os = "linux")]
use rustix::pipe::{SpliceFlags, pipe, splice};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(test)]
use tokio::sync::Barrier;
use tokio::sync::Mutex as AsyncMutex;

use axum::body::{Body, Bytes, to_bytes};
#[cfg(target_os = "linux")]
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::{Extension, Path as RoutePath, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
#[cfg(target_os = "linux")]
use axum::serve::IncomingStream;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
#[cfg(test)]
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
#[cfg(target_os = "linux")]
use omega_core::VerifiedCasFileRange;
use omega_core::{AccountId, Storage, StorageConfig, StorageError, encrypted_content_id};
use replication::ReplicationOutbox;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::time::sleep;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use uuid::Uuid;

#[derive(Clone)]
struct AppConfig {
    #[cfg(test)]
    jwt_secret: Vec<u8>,
    #[cfg(test)]
    jwt_issuer: String,
    #[cfg(test)]
    jwt_audience: String,
    introspection_url: String,
    callback_url: String,
    gc_verify_url: String,
    upload_lease_ttl_secs: u64,
    callback_token: String,
    callback_application: String,
    callback_version: String,
    callback_key_id: String,
    callback_signing_key: [u8; 32],
    data_dir: PathBuf,
    bind: SocketAddr,
    public_keys: HashMap<String, HashMap<String, String>>,
    cors_origins: Vec<HeaderValue>,
    replication_peers: Vec<String>,
    cluster_secret: Option<[u8; 32]>,
    erasure_enabled: bool,
}

fn carregar_chaves_publicas() -> Result<HashMap<String, HashMap<String, String>>, String> {
    #[cfg(feature = "e2e-test-keys")]
    {
        let configuracao = std::env::var("OMEGA_E2E_PUBLIC_KEYS_JSON")
            .map_err(|_| "OMEGA_E2E_PUBLIC_KEYS_JSON obrigatoria na compilacao E2E".to_owned())?;
        serde_json::from_str(&configuracao)
            .map_err(|_| "OMEGA_E2E_PUBLIC_KEYS_JSON invalida".to_owned())
    }

    #[cfg(not(feature = "e2e-test-keys"))]
    {
        let registros = [(
            "vault",
            "8ddff5b3-8196-49e1-919f-9d3eee593cd1",
            "MAfZBgXRMqC9qWr24hNDUdq6ktkuJ1rfMoDUZEaj5ek=",
        )];
        let mut aplicativos = HashMap::new();
        for (aplicativo, identificador, codificada) in registros {
            let bytes = BASE64.decode(codificada).map_err(|_| {
                format!("Chave publica compilada invalida: {aplicativo}/{identificador}")
            })?;
            let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                format!("Tamanho de chave publica compilada invalido: {aplicativo}/{identificador}")
            })?;
            VerifyingKey::from_bytes(&bytes).map_err(|_| {
                format!("Chave Ed25519 compilada invalida: {aplicativo}/{identificador}")
            })?;
            aplicativos
                .entry(aplicativo.to_owned())
                .or_insert_with(HashMap::new)
                .insert(identificador.to_owned(), codificada.to_owned());
        }
        Ok(aplicativos)
    }
}

impl AppConfig {
    fn from_env() -> Result<Self, String> {
        let callback_url = std::env::var("ALPHA_CORE_COMMIT_URL").unwrap_or_else(|_| {
            "https://api.alphacore.korczaktech.com.br/api/v1/armazenamento/commits".to_owned()
        });
        let introspection_url =
            std::env::var("ALPHA_CORE_INTROSPECTION_URL").unwrap_or_else(|_| {
                "https://api.alphacore.korczaktech.com.br/api/v1/gateway/introspect".to_owned()
            });
        let gc_verify_url = std::env::var("ALPHA_CORE_GC_VERIFY_URL").unwrap_or_else(|_| {
            "https://api.alphacore.korczaktech.com.br/api/v1/armazenamento/gc/verify-orphans"
                .to_owned()
        });
        let upload_lease_ttl_secs = std::env::var("OMEGA_UPLOAD_LEASE_TTL_SECS")
            .unwrap_or_else(|_| "300".to_owned())
            .parse::<u64>()
            .map_err(|_| "OMEGA_UPLOAD_LEASE_TTL_SECS deve ser um inteiro".to_owned())?;
        if !(30..=3600).contains(&upload_lease_ttl_secs) {
            return Err(
                "OMEGA_UPLOAD_LEASE_TTL_SECS deve estar entre 30 e 3600 segundos".to_owned(),
            );
        }
        if (!callback_url.starts_with("https://") && !callback_url.starts_with("http://127.0.0.1"))
            || (!introspection_url.starts_with("https://")
                && !introspection_url.starts_with("http://127.0.0.1"))
            || (!gc_verify_url.starts_with("https://")
                && !gc_verify_url.starts_with("http://127.0.0.1"))
        {
            return Err(
                "URLs do Alpha Core devem usar HTTPS (HTTP somente para loopback)".to_owned(),
            );
        }
        let callback_token = std::env::var("ALPHA_CORE_TOKEN")
            .map_err(|_| "ALPHA_CORE_TOKEN nao configurado".to_owned())?;
        if callback_token.trim().is_empty() {
            return Err("ALPHA_CORE_TOKEN nao pode ficar vazio".to_owned());
        }
        let callback_application = "vault".to_owned();
        let callback_version = "0.1.0".to_owned();
        let callback_key_id = "37cae30c-d11c-41d2-9d54-18ac270ea6ac".to_owned();
        let signing_seed = std::env::var("ALPHA_CORE_SIGNING_SEED_BASE64")
            .map_err(|_| "ALPHA_CORE_SIGNING_SEED_BASE64 nao configurado".to_owned())?;
        let signing_seed = BASE64
            .decode(signing_seed)
            .map_err(|_| "ALPHA_CORE_SIGNING_SEED_BASE64 invalido".to_owned())?;
        let callback_signing_key: [u8; 32] = signing_seed
            .try_into()
            .map_err(|_| "A semente Ed25519 do Omega deve conter 32 bytes".to_owned())?;
        #[cfg(feature = "e2e-test-keys")]
        let chave_publica_esperada = BASE64
            .decode(std::env::var("OMEGA_E2E_PUBLIC_KEY_BASE64").map_err(|_| {
                "OMEGA_E2E_PUBLIC_KEY_BASE64 obrigatoria na compilacao E2E".to_owned()
            })?)
            .map_err(|_| "Chave publica E2E do Omega invalida".to_owned())?;

        #[cfg(not(feature = "e2e-test-keys"))]
        let chave_publica_esperada = BASE64
            .decode("sAc/+p5Vz2g+EwVyubRjP1baMXnJZtgdHjOJ5JGQRxk=")
            .map_err(|_| "Chave publica de provisionamento do Omega invalida".to_owned())?;
        let chave_publica_esperada: [u8; 32] = chave_publica_esperada.try_into().map_err(|_| {
            "Tamanho da chave publica de provisionamento do Omega invalido".to_owned()
        })?;
        let chave_publica_derivada = SigningKey::from_bytes(&callback_signing_key).verifying_key();
        if chave_publica_derivada.to_bytes() != chave_publica_esperada {
            return Err(
                "ALPHA_CORE_SIGNING_SEED_BASE64 nao corresponde a chave ativa compilada do Omega"
                    .to_owned(),
            );
        }
        let public_keys = carregar_chaves_publicas()?;
        let cors_origins_text = std::env::var("OMEGA_CORS_ORIGINS")
            .unwrap_or_else(|_| "https://korczaktech.com.br".to_owned());
        let cors_origins = cors_origins_text
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(|origin| origin.parse::<HeaderValue>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("OMEGA_CORS_ORIGINS invalido: {error}"))?;
        if cors_origins.is_empty() {
            return Err("OMEGA_CORS_ORIGINS precisa conter ao menos uma origem".to_owned());
        }
        let bind = std::env::var("OMEGA_BIND")
            .unwrap_or_else(|_| "0.0.0.0:10000".to_owned())
            .parse()
            .map_err(|_| "OMEGA_BIND invalido".to_owned())?;

        let configured_peers = std::env::var("OMEGA_REPLICATION_PEERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|peer| !peer.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if configured_peers.len() > 16 {
            return Err("OMEGA_REPLICATION_PEERS aceita no maximo 16 nos".to_owned());
        }
        let mut replication_peers = Vec::with_capacity(configured_peers.len());
        let mut unique_peers = HashSet::new();
        for peer in configured_peers {
            let parsed =
                reqwest::Url::parse(&peer).map_err(|_| format!("URL de peer invalida: {peer}"))?;
            let secure = parsed.scheme() == "https";
            let loopback = parsed.scheme() == "http"
                && matches!(parsed.host_str(), Some("127.0.0.1") | Some("[::1]"));
            if (!secure && !loopback)
                || parsed.path() != "/"
                || parsed.query().is_some()
                || parsed.fragment().is_some()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(
                    "peer deve ser uma URL de origem HTTPS (HTTP apenas loopback), sem credenciais ou caminho"
                        .to_owned(),
                );
            }
            let origin = parsed.origin().ascii_serialization();
            if !unique_peers.insert(origin.clone()) {
                return Err("OMEGA_REPLICATION_PEERS contem origem duplicada".to_owned());
            }
            replication_peers.push(origin);
        }
        let cluster_secret = match std::env::var("OMEGA_CLUSTER_SECRET_BASE64") {
            Ok(encoded) => {
                let decoded = BASE64
                    .decode(encoded)
                    .map_err(|_| "OMEGA_CLUSTER_SECRET_BASE64 invalido".to_owned())?;
                Some(decoded.try_into().map_err(|_| {
                    "OMEGA_CLUSTER_SECRET_BASE64 deve conter exatamente 32 bytes".to_owned()
                })?)
            }
            Err(_) if replication_peers.is_empty() => None,
            Err(_) => {
                return Err("OMEGA_CLUSTER_SECRET_BASE64 obrigatorio quando ha peers".to_owned());
            }
        };

        let erasure_enabled = match std::env::var("OMEGA_ERASURE_ENABLED") {
            Ok(value) if value.eq_ignore_ascii_case("true") => true,
            Ok(value) if value.eq_ignore_ascii_case("false") => false,
            Ok(_) => return Err("OMEGA_ERASURE_ENABLED deve ser true ou false".to_owned()),
            Err(_) => false,
        };
        Ok(Self {
            #[cfg(test)]
            jwt_secret: Vec::new(),
            #[cfg(test)]
            jwt_issuer: String::new(),
            #[cfg(test)]
            jwt_audience: String::new(),
            introspection_url,
            callback_url,
            gc_verify_url,
            upload_lease_ttl_secs,
            callback_token,
            callback_application,
            callback_version,
            callback_key_id,
            callback_signing_key,
            data_dir: std::env::var("OMEGA_DATA_DIR")
                .unwrap_or_else(|_| "./omega-data".to_owned())
                .into(),
            bind,
            public_keys,
            cors_origins,
            replication_peers,
            cluster_secret,
            erasure_enabled,
        })
    }
}

#[cfg(test)]
#[derive(Clone, Deserialize)]
struct Claims {
    #[serde(rename = "sub")]
    subject: String,
    #[serde(rename = "app")]
    application: String,
    #[serde(rename = "chave_id")]
    key_id: String,
    #[serde(rename = "permissoes")]
    permissions: Vec<String>,
    #[serde(rename = "exp")]
    expires_at: u64,
}

#[derive(Clone)]
struct AuthenticatedAccount {
    account: String,
    application: String,
    key_id: String,
    permissions: Vec<String>,
}

#[derive(Clone)]
struct CachedIdentity {
    identity: AuthenticatedAccount,
    expires_at: u64,
}

#[derive(Deserialize)]
#[cfg(not(test))]
struct IntrospectionResponse {
    valido: bool,
    sujeito: String,
    aplicativo: String,
    identificador_chave: String,
    permissoes: Vec<String>,
    expira_em: u64,
}

enum IntrospectionError {
    Rejected,
    Unavailable(String),
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ConnectionSocket(Option<Arc<tokio::net::TcpStream>>);

#[cfg(target_os = "linux")]
impl<'a> Connected<IncomingStream<'a, TcpListener>> for ConnectionSocket {
    fn connect_info(stream: IncomingStream<'a, TcpListener>) -> Self {
        let socket = rustix::io::dup(stream.io()).ok().and_then(|socket| {
            let socket = std::net::TcpStream::from(socket);
            if socket.set_nonblocking(true).is_err() {
                return None;
            }
            tokio::net::TcpStream::from_std(socket).ok().map(Arc::new)
        });
        Self(socket)
    }
}

#[derive(Clone)]
struct AppState {
    storage: Arc<Storage>,
    commits: Arc<CommitStore>,
    config: AppConfig,
    http: Client,
    in_flight: Arc<Mutex<HashSet<String>>>,
    nonces: Arc<Mutex<HashMap<String, u64>>>,
    token_cache: Arc<Mutex<HashMap<String, CachedIdentity>>>,
    leases: Arc<LeaseStore>,
    gc_lock: Arc<AsyncMutex<()>>,
    replication: Arc<ReplicationOutbox>,
    cluster_nonces: Arc<Mutex<HashMap<String, u64>>>,
    #[cfg(test)]
    upload_barrier: Option<(Arc<Barrier>, Arc<Barrier>)>,
}

impl AppState {
    fn open(config: AppConfig) -> Result<Self, String> {
        fs::create_dir_all(&config.data_dir).map_err(|error| error.to_string())?;
        let storage_dir = config.data_dir.join("storage");
        let commit_dir = config.data_dir.join("commits");
        let storage = Storage::open(storage_dir, StorageConfig::default())
            .map_err(|error| error.to_string())?;
        let commits = CommitStore::open(commit_dir).map_err(|error| error.to_string())?;
        let leases =
            LeaseStore::open(config.data_dir.join("leases")).map_err(|error| error.to_string())?;
        let replication = ReplicationOutbox::open(config.data_dir.join("replication"))?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            storage: Arc::new(storage),
            commits: Arc::new(commits),
            config,
            http,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            nonces: Arc::new(Mutex::new(HashMap::new())),
            token_cache: Arc::new(Mutex::new(HashMap::new())),
            leases: Arc::new(leases),
            gc_lock: Arc::new(AsyncMutex::new(())),
            replication: Arc::new(replication),
            cluster_nonces: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            upload_barrier: None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct ManifestChunk {
    cas_id: String,
    offset: u64,
    length: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct FileManifest {
    file_id: String,
    file_name: String,
    content_type: String,
    size: u64,
    chunks: Vec<ManifestChunk>,
}

fn serializar_manifesto_canonico(manifest: &FileManifest) -> Result<Vec<u8>, StoreError> {
    let value =
        serde_json::to_value(manifest).map_err(|error| StoreError::Io(error.to_string()))?;
    let canonical = canonicalizar_json(&value);
    serde_json::to_vec(&canonical).map_err(|error| StoreError::Io(error.to_string()))
}

fn canonicalizar_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut keys = object.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            let mut canonical = serde_json::Map::new();
            for key in keys {
                canonical.insert(key.clone(), canonicalizar_json(&object[key]));
            }
            serde_json::Value::Object(canonical)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.iter().map(canonicalizar_json).collect())
        }
        value => value.clone(),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredCommit {
    account: String,
    idempotency_key: String,
    manifest_hash: String,
    manifest: FileManifest,
    created_at_unix: u64,
    callback_delivered: bool,
    callback_blocked: bool,
    callback_error: Option<String>,
}

struct CommitStore {
    root: PathBuf,
    lock: Mutex<()>,
}

impl CommitStore {
    fn open(root: impl AsRef<Path>) -> Result<Self, String> {
        fs::create_dir_all(root.as_ref()).map_err(|error| error.to_string())?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        })
    }

    fn path_for(&self, account: &str, key: &str) -> PathBuf {
        let mut hash = blake3::Hasher::new();
        hash.update(account.as_bytes());
        hash.update(&[0]);
        hash.update(key.as_bytes());
        self.root
            .join(format!("{}.json", hex::encode(hash.finalize().as_bytes())))
    }

    fn persist(
        &self,
        account: &str,
        key: &str,
        manifest: FileManifest,
    ) -> Result<(StoredCommit, bool), StoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| StoreError::Io("trava de commits indisponivel".to_owned()))?;
        let serialized = serializar_manifesto_canonico(&manifest)?;
        let manifest_hash = blake3::hash(&serialized).to_hex().to_string();
        let path = self.path_for(account, key);
        if path.exists() {
            let existing: StoredCommit = read_json(&path)?;
            if existing.manifest_hash != manifest_hash {
                return Err(StoreError::Conflict);
            }
            return Ok((existing, false));
        }
        let created_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| StoreError::Io(error.to_string()))?
            .as_secs();
        let commit = StoredCommit {
            account: account.to_owned(),
            idempotency_key: key.to_owned(),
            manifest_hash,
            manifest,
            created_at_unix,
            callback_delivered: false,
            callback_blocked: false,
            callback_error: None,
        };
        write_json_atomic(&path, &commit)?;
        Ok((commit, true))
    }

    fn pending(&self) -> Result<Vec<StoredCommit>, StoreError> {
        let mut pending = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|error| StoreError::Io(error.to_string()))? {
            let entry = entry.map_err(|error| StoreError::Io(error.to_string()))?;
            if !entry
                .file_type()
                .map_err(|error| StoreError::Io(error.to_string()))?
                .is_file()
                || entry.path().extension().and_then(|value| value.to_str()) != Some("json")
            {
                continue;
            }
            let commit: StoredCommit = read_json(&entry.path())?;
            if !commit.callback_delivered && !commit.callback_blocked {
                pending.push(commit);
            }
        }
        Ok(pending)
    }

    fn pending_references(&self) -> Result<HashSet<(String, String)>, StoreError> {
        let mut references = HashSet::new();
        for entry in fs::read_dir(&self.root).map_err(|error| StoreError::Io(error.to_string()))? {
            let entry = entry.map_err(|error| StoreError::Io(error.to_string()))?;
            if !entry
                .file_type()
                .map_err(|error| StoreError::Io(error.to_string()))?
                .is_file()
                || entry.path().extension().and_then(|value| value.to_str()) != Some("json")
            {
                continue;
            }
            let commit: StoredCommit = read_json(&entry.path())?;
            if !commit.callback_delivered {
                for chunk in commit.manifest.chunks {
                    references.insert((commit.account.clone(), chunk.cas_id.to_ascii_lowercase()));
                }
            }
        }
        Ok(references)
    }

    fn mark_blocked(&self, commit: &StoredCommit, message: String) -> Result<(), StoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| StoreError::Io("trava de commits indisponivel".to_owned()))?;
        let path = self.path_for(&commit.account, &commit.idempotency_key);
        let mut current: StoredCommit = read_json(&path)?;
        current.callback_blocked = true;
        current.callback_error = Some(message);
        write_json_atomic(&path, &current)
    }

    fn reset_blocked(&self, account: &str, key: &str) -> Result<Option<StoredCommit>, StoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| StoreError::Io("trava de commits indisponivel".to_owned()))?;
        let path = self.path_for(account, key);
        if !path.exists() {
            return Ok(None);
        }
        let mut current: StoredCommit = read_json(&path)?;
        current.callback_blocked = false;
        current.callback_error = None;
        write_json_atomic(&path, &current)?;
        Ok(Some(current))
    }

    fn mark_delivered(&self, commit: &StoredCommit) -> Result<(), StoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| StoreError::Io("trava de commits indisponivel".to_owned()))?;
        let path = self.path_for(&commit.account, &commit.idempotency_key);
        let mut current: StoredCommit = read_json(&path)?;
        current.callback_delivered = true;
        write_json_atomic(&path, &current)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct LeaseRecord {
    lease_id: String,
    account: String,
    cas_ids: Vec<String>,
    created_at_unix: u64,
    expires_at_unix: u64,
}

struct LeaseStore {
    root: PathBuf,
    lock: Mutex<()>,
}

impl LeaseStore {
    fn open(root: impl AsRef<Path>) -> Result<Self, String> {
        fs::create_dir_all(root.as_ref()).map_err(|error| error.to_string())?;
        let store = Self {
            root: root.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        };
        store.remove_expired()?;
        Ok(store)
    }

    fn path_for(&self, lease_id: &str) -> PathBuf {
        self.root.join(format!("{lease_id}.json"))
    }

    fn acquire(
        &self,
        account: &str,
        cas_ids: Vec<String>,
        ttl_seconds: u64,
    ) -> Result<LeaseRecord, String> {
        if account.trim().is_empty() || account.len() > 256 {
            return Err("conta invalida para lease".to_owned());
        }
        if cas_ids.is_empty() || cas_ids.len() > 512 {
            return Err("lease deve proteger de 1 a 512 chunks".to_owned());
        }
        if !(30..=3600).contains(&ttl_seconds) {
            return Err("TTL de lease deve estar entre 30 e 3600 segundos".to_owned());
        }
        if cas_ids
            .iter()
            .any(|cas| cas.len() != 64 || !cas.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err("identificador CAS invalido no lease".to_owned());
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "trava de leases indisponivel".to_owned())?;
        let now = unix_now();
        let mut unique = cas_ids
            .into_iter()
            .map(|cas| cas.to_ascii_lowercase())
            .collect::<HashSet<_>>();
        if unique.len() > 512 {
            return Err("lease excede 512 chunks distintos".to_owned());
        }
        let record = LeaseRecord {
            lease_id: Uuid::new_v4().to_string(),
            account: account.to_owned(),
            cas_ids: unique.drain().collect(),
            created_at_unix: now,
            expires_at_unix: now.saturating_add(ttl_seconds),
        };
        write_json_atomic(&self.path_for(&record.lease_id), &record)
            .map_err(|error| format!("{error:?}"))?;
        Ok(record)
    }

    fn release(&self, account: &str, lease_id: &str) -> Result<bool, String> {
        Uuid::parse_str(lease_id).map_err(|_| "identificador de lease invalido".to_owned())?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "trava de leases indisponivel".to_owned())?;
        let path = self.path_for(lease_id);
        if !path.exists() {
            return Ok(false);
        }
        let record: LeaseRecord = read_json(&path).map_err(|error| format!("{error:?}"))?;
        if record.account != account {
            return Err("lease pertence a outra conta".to_owned());
        }
        fs::remove_file(path).map_err(|error| error.to_string())?;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| error.to_string())?;
        Ok(true)
    }

    fn quarantine_corrupt(&self, path: &Path) -> Result<PathBuf, String> {
        let mut destination = path.with_extension("corrupt");
        if destination.exists() {
            destination = path.with_extension(format!("{}.corrupt", Uuid::new_v4()));
        }
        fs::rename(path, &destination).map_err(|error| error.to_string())?;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| error.to_string())?;
        tracing::warn!(lease_path = %path.display(), quarantine_path = %destination.display(), "arquivo de lease corrompido movido para quarentena");
        Ok(destination)
    }

    fn reconciliar_quarentena(&self) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "trava de leases indisponivel".to_owned())?;
        let agora = std::time::SystemTime::now();
        let mut removidos = false;
        for entry in fs::read_dir(&self.root).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            if entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                != Some("corrupt")
            {
                continue;
            }
            let modified = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .map_err(|error| {
                    format!("nao foi possivel verificar idade da lease em quarentena: {error}")
                })?;
            if !quarentena_expirada(modified, agora) {
                return Err(format!(
                    "lease corrompida em quarentena ainda esta dentro da janela conservadora de 3600 segundos: {}; GC bloqueado",
                    entry.path().display()
                ));
            }
            fs::remove_file(entry.path()).map_err(|error| error.to_string())?;
            removidos = true;
        }
        if removidos {
            File::open(&self.root)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
            tracing::warn!("quarentenas de leases expiradas removidas apos janela conservadora");
        }
        Ok(())
    }

    fn active_pairs(&self) -> Result<HashSet<(String, String)>, String> {
        self.reconciliar_quarentena()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "trava de leases indisponivel".to_owned())?;
        let now = unix_now();
        let mut active = HashSet::new();
        let mut expired = Vec::new();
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
            let lease: LeaseRecord = match read_json(&entry.path()) {
                Ok(lease) => lease,
                Err(error) => {
                    let quarantined = self.quarantine_corrupt(&entry.path())?;
                    return Err(format!(
                        "lease corrompida em quarentena ({}): {error:?}; GC bloqueado ate reconciliacao",
                        quarantined.display()
                    ));
                }
            };
            if lease.expires_at_unix > now {
                for cas in lease.cas_ids {
                    active.insert((lease.account.clone(), cas));
                }
            } else {
                expired.push(entry.path());
            }
        }
        for path in &expired {
            fs::remove_file(path).map_err(|error| error.to_string())?;
        }
        if !expired.is_empty() {
            File::open(&self.root)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
        }
        Ok(active)
    }

    fn remove_expired(&self) -> Result<usize, String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "trava de leases indisponivel".to_owned())?;
        let now = unix_now();
        let mut removed = 0;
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
            let lease: LeaseRecord = match read_json(&entry.path()) {
                Ok(lease) => lease,
                Err(error) => {
                    self.quarantine_corrupt(&entry.path())?;
                    tracing::warn!(error = ?error, "lease truncada ou corrompida foi isolada durante a reconciliacao");
                    continue;
                }
            };
            if lease.expires_at_unix <= now {
                fs::remove_file(entry.path()).map_err(|error| error.to_string())?;
                removed += 1;
            }
        }
        if removed > 0 {
            File::open(&self.root)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| error.to_string())?;
        }
        Ok(removed)
    }
}

async fn sweep_expired_leases(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.tick().await;
    loop {
        interval.tick().await;
        match state.leases.remove_expired() {
            Ok(removed) if removed > 0 => {
                tracing::info!(removed, "leases expiradas removidas");
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(error = %error, "falha ao expirar leases");
            }
        }
    }
}

fn quarentena_expirada(modificada: std::time::SystemTime, agora: std::time::SystemTime) -> bool {
    agora
        .duration_since(modificada)
        .is_ok_and(|idade| idade >= std::time::Duration::from_secs(3600))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs())
}

#[derive(Debug)]
enum StoreError {
    Io(String),
    Conflict,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, StoreError> {
    let bytes = fs::read(path).map_err(|error| StoreError::Io(error.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|error| StoreError::Io(error.to_string()))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|error| StoreError::Io(error.to_string()))?;
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut file = File::create(&temporary).map_err(|error| StoreError::Io(error.to_string()))?;
    file.write_all(&bytes)
        .map_err(|error| StoreError::Io(error.to_string()))?;
    file.sync_all()
        .map_err(|error| StoreError::Io(error.to_string()))?;
    fs::rename(&temporary, path).map_err(|error| StoreError::Io(error.to_string()))?;
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| StoreError::Io(error.to_string()))?;
    }
    Ok(())
}

#[derive(Serialize)]
struct ErrorBody {
    codigo: &'static str,
    mensagem: String,
}

fn error_response(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            codigo: code,
            mensagem: message.into(),
        }),
    )
        .into_response()
}

struct ContextoAutenticacao {
    parts: axum::http::request::Parts,
    body: Vec<u8>,
    token: String,
    application: String,
    version: String,
    key_id: String,
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn reservar_nonce(
    state: &AppState,
    application: &str,
    key_id: &str,
    nonce: &str,
    now: u64,
) -> Result<(), Response> {
    let nonce_key = format!("{application}:{key_id}:{nonce}");
    let mut nonces = state.nonces.lock().map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "nonce_indisponivel",
            "Controle de repeticao indisponivel",
        )
    })?;
    nonces.retain(|_, expiration| *expiration > now);
    if nonces.insert(nonce_key, now.saturating_add(600)).is_some() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "requisicao_repetida",
            "Nonce ja utilizado",
        ));
    }
    Ok(())
}

fn obter_identidade_cache(
    state: &AppState,
    token_hash: &str,
    now: u64,
) -> Result<Option<CachedIdentity>, Response> {
    let mut cache = state.token_cache.lock().map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "cache_identidade_indisponivel",
            "Cache de identidade indisponivel",
        )
    })?;
    cache.retain(|_, identity| identity.expires_at > now);
    Ok(cache.get(token_hash).cloned())
}

fn guardar_identidade_cache(
    state: &AppState,
    token_hash: String,
    identity: CachedIdentity,
) -> Result<(), Response> {
    let mut cache = state.token_cache.lock().map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "cache_identidade_indisponivel",
            "Cache de identidade indisponivel",
        )
    })?;
    cache.insert(token_hash, identity);
    Ok(())
}

fn validar_requisicao(
    state: &AppState,
    parts: axum::http::request::Parts,
    body: Vec<u8>,
) -> Result<ContextoAutenticacao, Response> {
    let Some(token) = header_value(&parts.headers, "authorization")
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned))
    else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "token_ausente",
            "Bearer token obrigatorio",
        ));
    };
    let Some(application) = header_value(&parts.headers, "x-aplicativo") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-aplicativo obrigatorio",
        ));
    };
    let Some(version) = header_value(&parts.headers, "x-versao-aplicativo") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-versao-aplicativo obrigatorio",
        ));
    };
    let Some(key_id) = header_value(&parts.headers, "x-chave-id") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-chave-id obrigatorio",
        ));
    };
    let Some(date_text) = header_value(&parts.headers, "x-data-assinatura") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-data-assinatura obrigatorio",
        ));
    };
    let Some(nonce) = header_value(&parts.headers, "x-nonce") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-nonce obrigatorio",
        ));
    };
    let Some(signature_text) = header_value(&parts.headers, "x-assinatura") else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "cabecalho_obrigatorio",
            "x-assinatura obrigatoria",
        ));
    };
    let signature_version =
        header_value(&parts.headers, "x-versao-assinatura").unwrap_or_else(|| "0".to_owned());
    let idempotency_key = header_value(&parts.headers, "idempotency-key");
    if let Some(key) = &idempotency_key {
        if key.len() < 16
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "idempotency_key_invalida",
                "Idempotency-Key deve ter 16 a 128 caracteres ASCII seguros",
            ));
        }
    }
    let date = date_text.parse::<i64>().map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "data_assinatura_invalida",
            "Data de assinatura invalida",
        )
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    if date.abs_diff(now as i64) > 300 {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_fora_da_validade",
            "Assinatura fora da janela de cinco minutos",
        ));
    }
    if !(16..=128).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || value == b'-' || value == b'_')
    {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "nonce_invalido",
            "Nonce deve conter 16 a 128 caracteres ASCII",
        ));
    }
    let expected_signature_version = if idempotency_key.is_some() { "2" } else { "1" };
    if signature_version != expected_signature_version {
        return Err(error_response(
            StatusCode::UPGRADE_REQUIRED,
            "versao_assinatura_incompativel",
            "A versao da assinatura nao corresponde aos cabecalhos da requisicao",
        ));
    }
    let Some(encoded_key) = state
        .config
        .public_keys
        .get(&application)
        .and_then(|keys| keys.get(&key_id))
        .cloned()
    else {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "chave_nao_cadastrada",
            "Chave publica nao cadastrada no Omega",
        ));
    };
    let public_key_bytes = match BASE64.decode(encoded_key) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => {
            return Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "chave_publica_invalida",
                "Configuracao de chave publica invalida",
            ));
        }
    };
    let mut public_key = [0_u8; 32];
    public_key.copy_from_slice(&public_key_bytes);
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "chave_publica_invalida",
            "Chave Ed25519 invalida",
        )
    })?;
    let signature_bytes = BASE64.decode(signature_text).map_err(|_| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_invalida",
            "Assinatura em Base64 invalida",
        )
    })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_invalida",
            "Assinatura Ed25519 invalida",
        )
    })?;
    let path = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(parts.uri.path())
        .to_owned();
    let body_hash = hex::encode(Sha256::digest(&body));
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let canonical = if let Some(idempotency_key) = &idempotency_key {
        format!(
            "ALPHA-CORE-REQUEST-V2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            parts.method.as_str(),
            path,
            application,
            version,
            key_id,
            date_text,
            nonce,
            idempotency_key,
            token_hash,
            body_hash
        )
    } else {
        format!(
            "ALPHA-CORE-REQUEST-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            parts.method.as_str(),
            path,
            application,
            version,
            key_id,
            date_text,
            nonce,
            token_hash,
            body_hash
        )
    };
    if verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .is_err()
    {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_invalida",
            "Assinatura digital da requisicao recusada",
        ));
    }
    reservar_nonce(state, &application, &key_id, &nonce, now)?;

    Ok(ContextoAutenticacao {
        parts,
        body,
        token,
        application,
        version,
        key_id,
    })
}

async fn authenticate(request: Request<Body>, next: Next) -> Response {
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "estado_indisponivel",
            "Estado do servidor indisponivel",
        );
    };
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, 64 * 1024 * 1024 + 49).await {
        Ok(body) => body.to_vec(),
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "corpo_muito_grande",
                "Payload excede o limite permitido",
            );
        }
    };
    let contexto = match validar_requisicao(&state, parts, body) {
        Ok(contexto) => contexto,
        Err(response) => return response,
    };
    let token_hash = hex::encode(Sha256::digest(contexto.token.as_bytes()));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    let cache_key = format!(
        "{}:{}:{}:{}",
        token_hash, contexto.application, contexto.version, contexto.key_id
    );
    let cached = match obter_identidade_cache(&state, &cache_key, now) {
        Ok(cached) => cached,
        Err(response) => return response,
    };
    let cached = match cached {
        Some(identity) => identity,
        None => match introspect_client_token(
            &state,
            &contexto.token,
            &contexto.application,
            &contexto.version,
            &contexto.key_id,
        )
        .await
        {
            Ok(identity) => {
                if let Err(response) =
                    guardar_identidade_cache(&state, cache_key.clone(), identity.clone())
                {
                    return response;
                }
                identity
            }
            Err(IntrospectionError::Rejected) => {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "token_invalido",
                    "Alpha Core recusou o token do cliente",
                );
            }
            Err(IntrospectionError::Unavailable(message)) => {
                tracing::warn!(error = %message, "introspeccao Alpha Core indisponivel");
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "alpha_core_indisponivel",
                    "Nao foi possivel validar a identidade no Alpha Core",
                );
            }
        },
    };
    let identity = cached.identity;
    if identity.application != contexto.application
        || identity.key_id != contexto.key_id
        || !identity.permissions.iter().any(|permission| {
            matches!(
                permission.as_str(),
                "omega:acessar" | "vault:acessar" | "gateway:acessar" | "admin:*"
            )
        })
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "permissao_insuficiente",
            "Identidade ou permissao nao autorizada para Omega",
        );
    }
    let mut request = Request::from_parts(contexto.parts, Body::from(contexto.body));
    request.extensions_mut().insert(identity);
    next.run(request).await
}

#[cfg(test)]
async fn introspect_client_token(
    state: &AppState,
    token: &str,
    application: &str,
    _version: &str,
    key_id: &str,
) -> Result<CachedIdentity, IntrospectionError> {
    if state
        .config
        .introspection_url
        .starts_with("test-unavailable://")
    {
        return Err(IntrospectionError::Unavailable(
            "falha de introspeccao simulada em teste".to_owned(),
        ));
    }
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[state.config.jwt_issuer.as_str()]);
    validation.set_audience(&[state.config.jwt_audience.as_str()]);
    validation.leeway = 0;
    let decoded = decode::<Claims>(
        token,
        &DecodingKey::from_secret(&state.config.jwt_secret),
        &validation,
    )
    .map_err(|_| IntrospectionError::Rejected)?;
    let claims = decoded.claims;
    if claims.application != application || claims.key_id != key_id {
        return Err(IntrospectionError::Rejected);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    Ok(CachedIdentity {
        identity: AuthenticatedAccount {
            account: claims.subject,
            application: claims.application,
            key_id: claims.key_id,
            permissions: claims.permissions,
        },
        expires_at: claims.expires_at.min(now.saturating_add(30)),
    })
}

#[cfg(not(test))]
async fn introspect_client_token(
    state: &AppState,
    token: &str,
    application: &str,
    version: &str,
    key_id: &str,
) -> Result<CachedIdentity, IntrospectionError> {
    let payload = serde_json::json!({
        "token": token,
        "aplicativo": application,
        "versao_aplicativo": version,
        "identificador_chave": key_id
    });
    let body = serde_json::to_vec(&payload)
        .map_err(|error| IntrospectionError::Unavailable(error.to_string()))?;
    let (date, nonce, signature) = assinatura_servico(
        &state.config,
        "POST",
        &state.config.introspection_url,
        &body,
    )
    .map_err(IntrospectionError::Unavailable)?;
    let response = state
        .http
        .post(&state.config.introspection_url)
        .header(
            AUTHORIZATION,
            format!("Bearer {}", state.config.callback_token),
        )
        .header("x-aplicativo", &state.config.callback_application)
        .header("x-versao-aplicativo", &state.config.callback_version)
        .header("x-chave-id", &state.config.callback_key_id)
        .header("x-data-assinatura", date)
        .header("x-nonce", nonce)
        .header("x-versao-assinatura", "1")
        .header("x-assinatura", signature)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| IntrospectionError::Unavailable(error.to_string()))?;
    if response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::FORBIDDEN {
        return Err(IntrospectionError::Rejected);
    }
    if !response.status().is_success() {
        return Err(IntrospectionError::Unavailable(format!(
            "HTTP {}",
            response.status()
        )));
    }
    let result = response
        .json::<IntrospectionResponse>()
        .await
        .map_err(|error| IntrospectionError::Unavailable(error.to_string()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    if !result.valido
        || result.sujeito.trim().is_empty()
        || result.aplicativo != application
        || result.identificador_chave != key_id
        || result.expira_em <= now
    {
        return Err(IntrospectionError::Rejected);
    }
    Ok(CachedIdentity {
        identity: AuthenticatedAccount {
            account: result.sujeito,
            application: result.aplicativo,
            key_id: result.identificador_chave,
            permissions: result.permissoes,
        },
        expires_at: result.expira_em.min(now.saturating_add(30)),
    })
}

#[cfg(not(test))]
fn assinatura_servico(
    config: &AppConfig,
    method: &str,
    url_text: &str,
    body: &[u8],
) -> Result<(String, String, String), String> {
    let url = reqwest::Url::parse(url_text).map_err(|error| error.to_string())?;
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let date = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs())
        .to_string();
    let nonce = Uuid::new_v4().simple().to_string();
    let body_hash = hex::encode(Sha256::digest(body));
    let token_hash = hex::encode(Sha256::digest(config.callback_token.as_bytes()));
    let canonical = format!(
        "ALPHA-CORE-REQUEST-V1\n{method}\n{path}\n{}\n{}\n{}\n{date}\n{nonce}\n{token_hash}\n{body_hash}",
        config.callback_application, config.callback_version, config.callback_key_id
    );
    let signing_key = SigningKey::from_bytes(&config.callback_signing_key);
    let signature = BASE64.encode(signing_key.sign(canonical.as_bytes()).to_bytes());
    Ok((date, nonce, signature))
}

#[derive(Deserialize)]
struct ProbeRequest {
    chunks: Vec<String>,
}

#[derive(Serialize)]
struct ProbeItem {
    cas_id: String,
    exists: bool,
}

#[derive(Serialize)]
struct ProbeResponse {
    chunks: Vec<ProbeItem>,
}

async fn probe(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    Json(request): Json<ProbeRequest>,
) -> Response {
    let _gc_guard = state.gc_lock.lock().await;
    if request.chunks.is_empty() || request.chunks.len() > 512 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "lote_invalido",
            "Informe entre 1 e 512 identificadores CAS",
        );
    }
    let account = match AccountId::new(identity.account) {
        Ok(account) => account,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, "conta_invalida", error),
    };
    let mut results = Vec::with_capacity(request.chunks.len());
    for value in request.chunks {
        let bytes = match hex::decode(&value) {
            Ok(bytes) if bytes.len() == 32 => bytes,
            _ => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "cas_invalido",
                    "Cada CAS deve conter 64 caracteres hexadecimais",
                );
            }
        };
        let mut cas = [0_u8; 32];
        cas.copy_from_slice(&bytes);
        let exists = match state.storage.might_contain_cas(&account, &cas) {
            Ok(false) => false,
            Ok(true) => match state.storage.contains_cas(&account, &cas) {
                Ok(value) => value,
                Err(error) => return storage_error(error),
            },
            Err(error) => return storage_error(error),
        };
        results.push(ProbeItem {
            cas_id: value.to_ascii_lowercase(),
            exists,
        });
    }
    Json(ProbeResponse { chunks: results }).into_response()
}

async fn upload_chunk(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    RoutePath(cas_text): RoutePath<String>,
    body: Bytes,
) -> Response {
    let _gc_guard = state.gc_lock.lock().await;
    #[cfg(test)]
    if let Some((entered, release)) = &state.upload_barrier {
        entered.wait().await;
        release.wait().await;
    }
    let cas_bytes = match hex::decode(&cas_text) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cas_invalido",
                "CAS deve conter 64 caracteres hexadecimais",
            );
        }
    };
    let mut expected = [0_u8; 32];
    expected.copy_from_slice(&cas_bytes);
    let actual = match encrypted_content_id(&body) {
        Ok(value) => value,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "payload_invalido",
                error.to_string(),
            );
        }
    };
    if actual != expected {
        return error_response(
            StatusCode::BAD_REQUEST,
            "cas_divergente",
            "CAS da rota nao corresponde ao payload cifrado",
        );
    }
    let account = match AccountId::new(identity.account.clone()) {
        Ok(account) => account,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, "conta_invalida", error),
    };
    match state.storage.put_encrypted_payload(&account, &body) {
        Ok(block_id) => {
            if !state.config.replication_peers.is_empty() {
                if let Err(error) = state.replication.enqueue(
                    &identity.account,
                    &cas_text,
                    &state.config.replication_peers,
                ) {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "replicacao_indisponivel",
                        format!(
                            "Chunk persistido localmente, mas nao entrou na outbox de replicacao: {error}"
                        ),
                    );
                }
            }
            let lease = match state.leases.acquire(
                &identity.account,
                vec![cas_text.to_ascii_lowercase()],
                state.config.upload_lease_ttl_secs,
            ) {
                Ok(lease) => lease,
                Err(error) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "protecao_upload_indisponivel",
                        format!(
                            "Chunk persistido, mas a proteção transitória não pôde ser gravada: {error}"
                        ),
                    );
                }
            };
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "block_id": block_id.to_string(),
                    "cas_id": cas_text.to_ascii_lowercase(),
                    "persistido": true,
                    "lease_id": lease.lease_id,
                    "lease_expires_at_unix": lease.expires_at_unix
                })),
            )
                .into_response()
        }
        Err(error) => storage_error(error),
    }
}

fn parse_http_range(value: &str, total: u64) -> Result<(u64, u64), ()> {
    if total == 0 || !value.starts_with("bytes=") || value.contains(',') {
        return Err(());
    }
    let spec = &value[6..];
    let (left, right) = spec.split_once('-').ok_or(())?;
    let (start, end_inclusive) = if left.is_empty() {
        let suffix = right.parse::<u64>().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        (total.saturating_sub(suffix), total - 1)
    } else {
        let start = left.parse::<u64>().map_err(|_| ())?;
        let end = if right.is_empty() {
            total - 1
        } else {
            right.parse::<u64>().map_err(|_| ())?.min(total - 1)
        };
        (start, end)
    };
    if start >= total || start > end_inclusive {
        return Err(());
    }
    Ok((start, end_inclusive + 1))
}

async fn download_chunk(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    RoutePath(cas_text): RoutePath<String>,
    request: Request,
) -> Response {
    let request_version = request.version();
    let headers = request.headers();
    let bytes = match hex::decode(&cas_text) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cas_invalido",
                "CAS deve conter 64 caracteres hexadecimais",
            );
        }
    };
    let mut cas = [0_u8; 32];
    cas.copy_from_slice(&bytes);
    let account = match AccountId::new(identity.account) {
        Ok(account) => account,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, "conta_invalida", error),
    };
    let total = match state.storage.get_by_cas_len(&account, &cas) {
        Ok(total) => total,
        Err(error) => return storage_error(error),
    };
    let requested = headers
        .get(axum::http::header::RANGE)
        .and_then(|value| value.to_str().ok());
    let range = match requested {
        Some(value) => match parse_http_range(value, total) {
            Ok(range) => Some(range),
            Err(()) => {
                let mut response = error_response(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range_invalido",
                    "Range nao satisfaz o tamanho do chunk",
                );
                response.headers_mut().insert(
                    "content-range",
                    format!("bytes */{total}").parse().expect("header valido"),
                );
                response
                    .headers_mut()
                    .insert("accept-ranges", HeaderValue::from_static("bytes"));
                return response;
            }
        },
        None => None,
    };
    let (start, end) = range.unwrap_or((0, total));
    #[cfg(target_os = "linux")]
    if request_version == axum::http::Version::HTTP_11 {
        if let Some(ConnectInfo(ConnectionSocket(Some(connection)))) =
            request.extensions().get::<ConnectInfo<ConnectionSocket>>()
        {
            let verified = match state.storage.open_by_cas_range(&account, &cas, start, end) {
                Ok(result) => result,
                Err(error) => return storage_error(error),
            };
            if verified.total != total {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "indice_inconsistente",
                    "Tamanho do chunk mudou durante a leitura",
                );
            }
            let body = zero_copy_body(connection.clone(), verified);
            let status = if range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let mut response = (status, body).into_response();
            set_download_headers(
                response.headers_mut(),
                cas_text.as_str(),
                start,
                end,
                total,
                range.is_some(),
            );
            response.headers_mut().remove("content-length");
            response
                .headers_mut()
                .insert("transfer-encoding", HeaderValue::from_static("chunked"));
            response
                .headers_mut()
                .insert("connection", HeaderValue::from_static("close"));
            return response;
        }
    }

    let (payload, verified_total) = match state.storage.get_by_cas_range(&account, &cas, start, end)
    {
        Ok(result) => result,
        Err(error) => return storage_error(error),
    };
    if verified_total != total {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "indice_inconsistente",
            "Tamanho do chunk mudou durante a leitura",
        );
    }
    let status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut response = (status, Body::from(payload)).into_response();
    set_download_headers(
        response.headers_mut(),
        cas_text.as_str(),
        start,
        end,
        total,
        range.is_some(),
    );
    response
}

fn set_download_headers(
    headers: &mut HeaderMap,
    cas_text: &str,
    start: u64,
    end: u64,
    total: u64,
    partial: bool,
) {
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert("accept-ranges", HeaderValue::from_static("bytes"));
    headers.insert(
        "content-length",
        (end - start).to_string().parse().expect("length valido"),
    );
    headers.insert(
        "etag",
        format!("\"{}\"", cas_text.to_ascii_lowercase())
            .parse()
            .expect("ETag valido"),
    );
    if partial {
        headers.insert(
            "content-range",
            format!("bytes {}-{}/{total}", start, end - 1)
                .parse()
                .expect("header valido"),
        );
    }
}

#[cfg(target_os = "linux")]
fn zero_copy_body(socket: Arc<tokio::net::TcpStream>, verified: VerifiedCasFileRange) -> Body {
    let stream = futures_util::stream::try_unfold(Some((socket, verified)), |state| async move {
        if let Some((socket, verified)) = state {
            transfer_zero_copy(socket, verified).await?;
        }
        Ok::<_, std::io::Error>(
            None::<(
                Bytes,
                Option<(Arc<tokio::net::TcpStream>, VerifiedCasFileRange)>,
            )>,
        )
    });
    Body::from_stream(stream)
}

#[cfg(target_os = "linux")]
async fn write_all_socket(socket: &tokio::net::TcpStream, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        socket.writable().await?;
        match socket.try_write(bytes) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn transfer_zero_copy(
    socket: Arc<tokio::net::TcpStream>,
    verified: VerifiedCasFileRange,
) -> std::io::Result<()> {
    write_all_socket(&socket, format!("{:X}\r\n", verified.length).as_bytes()).await?;
    let mut offset = verified.offset;
    let mut remaining = verified.length;
    while remaining > 0 {
        socket.writable().await?;
        let attempt = socket.try_io(Interest::WRITABLE, || {
            sendfile(
                socket.as_ref(),
                &verified.file,
                Some(&mut offset),
                usize::try_from(remaining).unwrap_or(usize::MAX),
            )
            .map_err(std::io::Error::from)
        });
        match attempt {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(sent) => remaining -= sent as u64,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput
                ) =>
            {
                transfer_with_splice(&socket, &verified.file, offset, remaining).await?;
                remaining = 0;
            }
            Err(error) => return Err(error),
        }
    }
    write_all_socket(&socket, b"\r\n").await?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn transfer_with_splice(
    socket: &tokio::net::TcpStream,
    file: &std::fs::File,
    mut offset: u64,
    mut remaining: u64,
) -> std::io::Result<()> {
    let (pipe_read, pipe_write) = pipe().map_err(std::io::Error::from)?;
    while remaining > 0 {
        let requested = usize::try_from(remaining.min(16 * 1024)).expect("limite pequeno");
        let moved = splice(
            file,
            Some(&mut offset),
            &pipe_write,
            None,
            requested,
            SpliceFlags::NONBLOCK,
        )
        .map_err(std::io::Error::from)?;
        if moved == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        let mut pending = moved;
        while pending > 0 {
            socket.writable().await?;
            let attempt = socket.try_io(Interest::WRITABLE, || {
                splice(
                    &pipe_read,
                    None,
                    socket,
                    None,
                    pending,
                    SpliceFlags::NONBLOCK,
                )
                .map_err(std::io::Error::from)
            });
            match attempt {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(sent) => pending -= sent,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            }
        }
        remaining -= moved as u64;
    }
    Ok(())
}

#[derive(Deserialize)]
struct CommitRequest {
    manifest: FileManifest,
}

#[derive(Serialize)]
struct CommitResponse {
    idempotency_key: String,
    file_id: String,
    estado: &'static str,
    callback_pendente: bool,
    callback_bloqueado: bool,
    callback_erro: Option<String>,
    repetido: bool,
}

async fn commit_manifest(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    headers: HeaderMap,
    Json(request): Json<CommitRequest>,
) -> Response {
    let _gc_guard = state.gc_lock.lock().await;
    let Some(key) = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "idempotency_key_ausente",
            "Header Idempotency-Key obrigatorio",
        );
    };
    if key.len() < 16
        || key.len() > 128
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "idempotency_key_invalida",
            "Idempotency-Key deve ter 16 a 128 caracteres ASCII seguros",
        );
    }
    if let Err(message) = validate_manifest(&request.manifest) {
        return error_response(StatusCode::BAD_REQUEST, "manifesto_invalido", message);
    }
    let account = match AccountId::new(identity.account.clone()) {
        Ok(account) => account,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, "conta_invalida", error),
    };
    let mut missing = Vec::new();
    for chunk in &request.manifest.chunks {
        let decoded = hex::decode(&chunk.cas_id).expect("manifesto validado");
        let mut cas = [0_u8; 32];
        cas.copy_from_slice(&decoded);
        match state.storage.get_by_cas(&account, &cas) {
            Ok(payload) => match validar_comprimento_chunk(chunk.length, payload.len()) {
                Ok(true) => {}
                Ok(false) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "comprimento_chunk_invalido",
                        "O comprimento declarado no manifesto nao corresponde ao chunk armazenado",
                    );
                }
                Err(message) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "chunk_corrompido",
                        message,
                    );
                }
            },
            Err(StorageError::NotFound) => missing.push(chunk.cas_id.to_ascii_lowercase()),
            Err(error) => return storage_error(error),
        }
    }
    if !missing.is_empty() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "codigo": "missing_chunks",
                "mensagem": "O manifesto referencia chunks ausentes no indice autoritativo",
                "chunks": missing
            })),
        )
            .into_response();
    }
    let (commit, created) = match state
        .commits
        .persist(&identity.account, key, request.manifest)
    {
        Ok(result) => result,
        Err(StoreError::Conflict) => {
            return error_response(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                "A chave ja foi usada com outro manifesto",
            );
        }
        Err(StoreError::Io(error)) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "commit_persistencia_falhou",
                error,
            );
        }
    };
    schedule_delivery(state.clone(), commit.clone());
    let response = CommitResponse {
        idempotency_key: key.to_owned(),
        file_id: commit.manifest.file_id,
        estado: "persistido",
        callback_pendente: !commit.callback_delivered,
        callback_bloqueado: commit.callback_blocked,
        callback_erro: commit.callback_error.clone(),
        repetido: !created,
    };
    (
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(response),
    )
        .into_response()
}

async fn notify_commit(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    RoutePath(key): RoutePath<String>,
) -> Response {
    let commit = match state.commits.reset_blocked(&identity.account, &key) {
        Ok(Some(commit)) => commit,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "commit_nao_encontrado",
                "Commit nao encontrado para esta conta",
            );
        }
        Err(StoreError::Io(error)) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "commit_leitura_falhou",
                error,
            );
        }
        Err(StoreError::Conflict) => {
            return error_response(
                StatusCode::CONFLICT,
                "commit_invalido",
                "Registro de commit inconsistente",
            );
        }
    };
    schedule_delivery(state, commit);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"estado":"notificacao_agendada"})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct LeaseRequest {
    cas_ids: Vec<String>,
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
struct LeaseResponse {
    lease_id: String,
    expires_at_unix: u64,
    cas_count: usize,
}

async fn acquire_lease(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    Json(request): Json<LeaseRequest>,
) -> Response {
    let _gc_guard = state.gc_lock.lock().await;
    if request
        .cas_ids
        .iter()
        .any(|cas| cas.len() != 64 || !cas.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "cas_invalido",
            "Identificador CAS invalido",
        );
    }
    match state.leases.acquire(
        &identity.account,
        request.cas_ids,
        request.ttl_seconds.unwrap_or(300),
    ) {
        Ok(lease) => (
            StatusCode::CREATED,
            Json(LeaseResponse {
                lease_id: lease.lease_id,
                expires_at_unix: lease.expires_at_unix,
                cas_count: lease.cas_ids.len(),
            }),
        )
            .into_response(),
        Err(error) => error_response(StatusCode::BAD_REQUEST, "lease_invalido", error),
    }
}

async fn release_lease(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    RoutePath(lease_id): RoutePath<String>,
) -> Response {
    let _gc_guard = state.gc_lock.lock().await;
    match state.leases.release(&identity.account, &lease_id) {
        Ok(true) => Json(serde_json::json!({"released":true})).into_response(),
        Ok(false) => error_response(
            StatusCode::NOT_FOUND,
            "lease_nao_encontrado",
            "Lease nao encontrado",
        ),
        Err(error) if error == "lease pertence a outra conta" => {
            error_response(StatusCode::FORBIDDEN, "lease_de_outra_conta", error)
        }
        Err(error) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "lease_indisponivel",
            error,
        ),
    }
}

#[derive(Debug, Deserialize)]
struct GarbageCollectionRequest {
    minimum_age_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
struct GarbageCollectionResponse {
    segments_examined: usize,
    segments_removed: usize,
    blocks_removed: usize,
    minimum_age_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct AlphaGcVerificationResponse {
    account_id: String,
    referenced_cas_ids: Vec<String>,
}

async fn verify_orphans_in_alpha(
    state: &AppState,
    account_id: &str,
    cas_ids: &[String],
) -> Result<HashSet<String>, String> {
    let payload = serde_json::json!({"account_id":account_id,"cas_ids":cas_ids});
    let body = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    let url =
        reqwest::Url::parse(&state.config.gc_verify_url).map_err(|error| error.to_string())?;
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let date = unix_now().to_string();
    let nonce = Uuid::new_v4().simple().to_string();
    let body_hash = hex::encode(Sha256::digest(&body));
    let token_hash = hex::encode(Sha256::digest(state.config.callback_token.as_bytes()));
    let canonical = format!(
        "ALPHA-CORE-REQUEST-V1\nPOST\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        path,
        state.config.callback_application,
        state.config.callback_version,
        state.config.callback_key_id,
        date,
        nonce,
        token_hash,
        body_hash
    );
    let signing_key = SigningKey::from_bytes(&state.config.callback_signing_key);
    let signature = BASE64.encode(signing_key.sign(canonical.as_bytes()).to_bytes());
    let response = state
        .http
        .post(&state.config.gc_verify_url)
        .header(
            AUTHORIZATION,
            format!("Bearer {}", state.config.callback_token),
        )
        .header("x-aplicativo", &state.config.callback_application)
        .header("x-versao-aplicativo", &state.config.callback_version)
        .header("x-chave-id", &state.config.callback_key_id)
        .header("x-data-assinatura", date)
        .header("x-nonce", nonce)
        .header("x-versao-assinatura", "1")
        .header("x-assinatura", signature)
        .json(&payload)
        .send()
        .await
        .map_err(|error| format!("Alpha Core indisponivel: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "Alpha Core recusou verificacao de GC: HTTP {}",
            response.status()
        ));
    }
    let resposta: AlphaGcVerificationResponse = response
        .json()
        .await
        .map_err(|error| format!("Resposta de GC do Alpha Core invalida: {error}"))?;
    if resposta.account_id != account_id
        || resposta
            .referenced_cas_ids
            .iter()
            .any(|cas| !cas_ids.iter().any(|requested| requested == cas))
    {
        return Err("Alpha Core retornou referencias fora do lote solicitado".to_owned());
    }
    Ok(resposta.referenced_cas_ids.into_iter().collect())
}

async fn run_garbage_collection(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthenticatedAccount>,
    Json(request): Json<GarbageCollectionRequest>,
) -> Response {
    if !identity
        .permissions
        .iter()
        .any(|permission| permission == "omega:gc:run" || permission == "admin:*")
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "permissao_insuficiente",
            "A identidade nao pode iniciar a coleta de lixo",
        );
    }
    let minimum_age_seconds = request.minimum_age_seconds.unwrap_or(24 * 60 * 60);
    if !(60 * 60..=30 * 24 * 60 * 60).contains(&minimum_age_seconds) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "idade_gc_invalida",
            "A idade minima do GC deve estar entre 1 hora e 30 dias",
        );
    }
    let _gc_guard = state.gc_lock.lock().await;
    if let Err(error) = state.storage.seal_active_segment() {
        return storage_error(error);
    }
    let inventory = match state
        .storage
        .garbage_collection_inventory(minimum_age_seconds)
    {
        Ok(inventory) => inventory,
        Err(error) => return storage_error(error),
    };
    let leases = match state.leases.active_pairs() {
        Ok(leases) => leases,
        Err(error) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "leases_indisponiveis",
                error,
            );
        }
    };

    let mut protegidos = leases.clone();
    match state.replication.active_pairs() {
        Ok(replicating) => protegidos.extend(replicating),
        Err(error) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "replicacao_outbox_indisponivel",
                format!("GC bloqueado: outbox de replicacao indisponivel: {error}"),
            );
        }
    }
    match state.commits.pending_references() {
        Ok(references) => protegidos.extend(references),
        Err(StoreError::Io(error)) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "outbox_indisponivel",
                error,
            );
        }
        Err(StoreError::Conflict) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "outbox_invalida",
                "Outbox de commits inconsistente",
            );
        }
    }

    let mut por_conta: HashMap<String, HashSet<String>> = HashMap::new();
    for block in &inventory {
        if let Some(cas) = &block.cas_id {
            let key = (block.account_id.clone(), cas.clone());
            if !protegidos.contains(&key) {
                por_conta
                    .entry(block.account_id.clone())
                    .or_default()
                    .insert(cas.clone());
            }
        }
    }

    let mut orfaos_verificados = HashSet::new();
    for (account, cas_set) in por_conta {
        let cas_ids = cas_set.into_iter().collect::<Vec<_>>();
        for batch in cas_ids.chunks(256) {
            let referenced = match verify_orphans_in_alpha(&state, &account, batch).await {
                Ok(referenced) => referenced,
                Err(error) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "alpha_core_gc_indisponivel",
                        format!("GC cancelado sem excluir dados: {error}"),
                    );
                }
            };
            for cas in batch {
                if !referenced.contains(cas)
                    && !protegidos.contains(&(account.clone(), cas.clone()))
                {
                    orfaos_verificados.insert((account.clone(), cas.clone()));
                }
            }
        }
    }

    let mut por_segmento: HashMap<u64, Vec<&omega_core::GarbageCollectionBlock>> = HashMap::new();
    for block in &inventory {
        por_segmento
            .entry(block.segment_id)
            .or_default()
            .push(block);
    }
    let mut segmentos_seguros = HashSet::new();
    for (segment_id, blocks) in por_segmento {
        let todos_orfaos = blocks.iter().all(|block| {
            block.cas_id.as_ref().is_some_and(|cas| {
                !protegidos.contains(&(block.account_id.clone(), cas.clone()))
                    && orfaos_verificados.contains(&(block.account_id.clone(), cas.clone()))
            })
        });
        if todos_orfaos {
            segmentos_seguros.insert(segment_id);
        }
    }
    let segments_examined = inventory
        .iter()
        .map(|block| block.segment_id)
        .collect::<HashSet<_>>()
        .len();
    let blocks_removed = match state
        .storage
        .collect_unreferenced_segments(&segmentos_seguros, &orfaos_verificados)
    {
        Ok(removed) => removed,
        Err(error) => return storage_error(error),
    };
    (
        StatusCode::OK,
        Json(GarbageCollectionResponse {
            segments_examined,
            segments_removed: segmentos_seguros.len(),
            blocks_removed,
            minimum_age_seconds,
        }),
    )
        .into_response()
}

fn validar_comprimento_chunk(
    comprimento_declarado: u64,
    tamanho_cifrado: usize,
) -> Result<bool, String> {
    let tamanho_original = tamanho_cifrado
        .checked_sub(49)
        .ok_or_else(|| "Payload cifrado menor que o cabecalho e a tag AEAD".to_owned())?;
    Ok(
        u64::try_from(tamanho_original).map_err(|error| error.to_string())?
            == comprimento_declarado,
    )
}

fn validate_manifest(manifest: &FileManifest) -> Result<(), String> {
    if manifest.file_id.trim().is_empty() || manifest.file_id.len() > 128 {
        return Err("file_id deve conter entre 1 e 128 caracteres".to_owned());
    }
    if manifest.file_name.trim().is_empty() || manifest.file_name.len() > 1024 {
        return Err("file_name deve conter entre 1 e 1024 caracteres".to_owned());
    }
    if manifest.content_type.trim().is_empty() || manifest.content_type.len() > 255 {
        return Err("content_type deve conter entre 1 e 255 caracteres".to_owned());
    }
    if manifest.chunks.len() > 65_536 {
        return Err("manifesto excede 65.536 chunks".to_owned());
    }
    let mut expected_offset = 0_u64;
    for chunk in &manifest.chunks {
        if chunk.length == 0 || chunk.offset != expected_offset {
            return Err(
                "chunks devem ser contiguos, ordenados e possuir comprimento positivo".to_owned(),
            );
        }
        if hex::decode(&chunk.cas_id).map_or(true, |bytes| bytes.len() != 32) {
            return Err("cas_id deve conter 64 caracteres hexadecimais".to_owned());
        }
        expected_offset = expected_offset
            .checked_add(chunk.length)
            .ok_or_else(|| "soma dos comprimentos excede o limite".to_owned())?;
    }
    if expected_offset != manifest.size {
        return Err("soma dos chunks deve corresponder ao tamanho do arquivo".to_owned());
    }
    let canonical = serde_json::to_value(manifest).map_err(|error| error.to_string())?;
    let serialized = serde_json::to_vec(&canonical).map_err(|error| error.to_string())?;
    if serialized.len() > 4 * 1024 * 1024 {
        return Err("manifesto excede o limite de 4 MiB aceito pelo Alpha Core".to_owned());
    }
    if manifest.size == 0 && !manifest.chunks.is_empty() {
        return Err("arquivo vazio nao pode conter chunks".to_owned());
    }
    Ok(())
}

fn storage_error(error: StorageError) -> Response {
    match error {
        StorageError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "chunk_nao_encontrado",
            "Chunk nao encontrado",
        ),
        StorageError::InvalidConfiguration(message) => {
            error_response(StatusCode::BAD_REQUEST, "payload_invalido", message)
        }
        other => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "armazenamento_indisponivel",
            other.to_string(),
        ),
    }
}

fn schedule_delivery(state: AppState, commit: StoredCommit) {
    if commit.callback_delivered || commit.callback_blocked || state.config.callback_url.is_empty()
    {
        return;
    }
    let key = format!("{}:{}", commit.account, commit.idempotency_key);
    let Ok(mut in_flight) = state.in_flight.lock() else {
        return;
    };
    if !in_flight.insert(key.clone()) {
        return;
    }
    drop(in_flight);
    tokio::spawn(async move {
        deliver_commit(state.clone(), commit).await;
        if let Ok(mut in_flight) = state.in_flight.lock() {
            in_flight.remove(&key);
        }
    });
}

fn proximo_backoff_segundos(atual: u64) -> u64 {
    atual.saturating_mul(2).min(60)
}

async fn deliver_commit(state: AppState, commit: StoredCommit) {
    let mut delay_seconds = 1_u64;
    loop {
        let payload = serde_json::json!({
            "account_id": commit.account,
            "idempotency_key": commit.idempotency_key,
            "manifest": commit.manifest,
            "manifest_hash": commit.manifest_hash,
            "created_at_unix": commit.created_at_unix
        });
        let body = match serde_json::to_vec(&payload) {
            Ok(body) => body,
            Err(error) => {
                tracing::error!(error = %error, "nao foi possivel serializar callback");
                return;
            }
        };
        let url = match reqwest::Url::parse(&state.config.callback_url) {
            Ok(url) => url,
            Err(error) => {
                tracing::error!(error = %error, "URL do callback invalida");
                return;
            }
        };
        let path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let date = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |value| value.as_secs())
            .to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let body_hash = hex::encode(Sha256::digest(&body));
        let token_hash = hex::encode(Sha256::digest(state.config.callback_token.as_bytes()));
        let canonical = format!(
            "ALPHA-CORE-REQUEST-V1\nPOST\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            path,
            state.config.callback_application,
            state.config.callback_version,
            state.config.callback_key_id,
            date,
            nonce,
            token_hash,
            body_hash
        );
        let signing_key = SigningKey::from_bytes(&state.config.callback_signing_key);
        let signature = BASE64.encode(signing_key.sign(canonical.as_bytes()).to_bytes());
        let response = state
            .http
            .post(&state.config.callback_url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", state.config.callback_token),
            )
            .header("x-aplicativo", &state.config.callback_application)
            .header("x-versao-aplicativo", &state.config.callback_version)
            .header("x-chave-id", &state.config.callback_key_id)
            .header("x-data-assinatura", &date)
            .header("x-nonce", &nonce)
            .header("x-versao-assinatura", "1")
            .header("x-assinatura", signature)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => {
                if let Err(error) = state.commits.mark_delivered(&commit) {
                    tracing::error!(error = ?error, "nao foi possivel confirmar callback");
                }
                return;
            }
            Ok(response)
                if response.status().is_client_error()
                    && !matches!(
                        response.status(),
                        StatusCode::REQUEST_TIMEOUT
                            | StatusCode::TOO_EARLY
                            | StatusCode::TOO_MANY_REQUESTS
                    ) =>
            {
                let message = format!("Alpha Core recusou o callback com {}", response.status());
                if let Err(error) = state.commits.mark_blocked(&commit, message.clone()) {
                    tracing::error!(error = ?error, "nao foi possivel bloquear callback");
                }
                tracing::error!(error = %message, "callback bloqueado; notificacao explicita pode reativar");
                return;
            }
            Ok(response) => {
                tracing::warn!(status = %response.status(), "callback ainda nao confirmado");
            }
            Err(error) => {
                tracing::warn!(error = %error, "falha de callback");
            }
        }
        sleep(Duration::from_secs(delay_seconds)).await;
        delay_seconds = proximo_backoff_segundos(delay_seconds);
    }
}

async fn retry_pending_callbacks(state: AppState) {
    loop {
        match state.commits.pending() {
            Ok(commits) => {
                for commit in commits {
                    schedule_delivery(state.clone(), commit);
                }
            }
            Err(error) => tracing::error!(error = ?error, "falha ao consultar outbox"),
        }
        sleep(Duration::from_secs(2)).await;
    }
}

fn cluster_signature(
    secret: &[u8; 32],
    timestamp: &str,
    nonce: &str,
    account_id: &str,
    cas_id: &str,
    body: &[u8],
) -> Result<String, String> {
    let body_hash = hex::encode(Sha256::digest(body));
    let canonical = format!(
        "OMEGA-CLUSTER-V1\\nPOST\\n/internal/v1/replication/chunks\\n{timestamp}\\n{nonce}\\n{account_id}\\n{cas_id}\\n{body_hash}"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|error| error.to_string())?;
    mac.update(canonical.as_bytes());
    Ok(BASE64.encode(mac.finalize().into_bytes()))
}

fn verify_cluster_request(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), Response> {
    let secret = state.config.cluster_secret.as_ref().ok_or_else(|| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster_nao_configurado",
            "Replicacao de cluster nao configurada neste no",
        )
    })?;
    let account_id = header_value(headers, "x-omega-account-id").ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "conta_ausente",
            "Identificador da conta ausente",
        )
    })?;
    let cas_id = header_value(headers, "x-omega-cas-id").ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "cas_ausente",
            "Identificador CAS ausente",
        )
    })?;
    let timestamp = header_value(headers, "x-omega-cluster-timestamp").ok_or_else(|| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_cluster_ausente",
            "Timestamp ausente",
        )
    })?;
    let nonce = header_value(headers, "x-omega-cluster-nonce").ok_or_else(|| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_cluster_ausente",
            "Nonce ausente",
        )
    })?;
    let signature = header_value(headers, "x-omega-cluster-signature").ok_or_else(|| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_cluster_ausente",
            "Assinatura ausente",
        )
    })?;
    let timestamp_value = timestamp.parse::<u64>().map_err(|_| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "timestamp_cluster_invalido",
            "Timestamp invalido",
        )
    })?;
    if unix_now().abs_diff(timestamp_value) > 300
        || !(16..=128).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "requisicao_cluster_expirada",
            "Timestamp ou nonce fora dos limites",
        ));
    }
    let expected = cluster_signature(secret, &timestamp, &nonce, &account_id, &cas_id, body)
        .map_err(|error| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "assinatura_cluster_falhou",
                error,
            )
        })?;
    let expected_bytes = BASE64.decode(expected).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "assinatura_cluster_falhou",
            "Assinatura interna invalida",
        )
    })?;
    let received_bytes = BASE64.decode(signature).map_err(|_| {
        error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_cluster_invalida",
            "Assinatura Base64 invalida",
        )
    })?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|error| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "assinatura_cluster_falhou",
            error.to_string(),
        )
    })?;
    let body_hash = hex::encode(Sha256::digest(body));
    let canonical = format!(
        "OMEGA-CLUSTER-V1\\nPOST\\n/internal/v1/replication/chunks\\n{timestamp}\\n{nonce}\\n{account_id}\\n{cas_id}\\n{body_hash}"
    );
    mac.update(canonical.as_bytes());
    if mac.verify_slice(&received_bytes).is_err() || received_bytes != expected_bytes {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "assinatura_cluster_invalida",
            "Assinatura do peer recusada",
        ));
    }
    let mut nonces = state.cluster_nonces.lock().map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "nonce_cluster_indisponivel",
            "Controle de replay do cluster indisponivel",
        )
    })?;
    nonces.retain(|_, expires_at| *expires_at > unix_now());
    if nonces
        .insert(nonce, timestamp_value.saturating_add(600))
        .is_some()
    {
        return Err(error_response(
            StatusCode::CONFLICT,
            "requisicao_cluster_repetida",
            "Nonce de replicacao ja utilizado",
        ));
    }
    Ok(())
}

async fn receive_replication(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = verify_cluster_request(&state, &headers, &body) {
        return response;
    }
    let _gc_guard = state.gc_lock.lock().await;
    let account_text = match header_value(&headers, "x-omega-account-id") {
        Some(value) => value,
        None => return error_response(StatusCode::BAD_REQUEST, "conta_ausente", "Conta ausente"),
    };
    let account = match AccountId::new(account_text.clone()) {
        Ok(account) => account,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, "conta_invalida", error),
    };
    let cas_text = match header_value(&headers, "x-omega-cas-id") {
        Some(value) => value,
        None => return error_response(StatusCode::BAD_REQUEST, "cas_ausente", "CAS ausente"),
    };
    let cas_bytes = match hex::decode(&cas_text) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cas_invalido",
                "CAS deve conter 64 caracteres hexadecimais",
            );
        }
    };
    let mut expected_cas = [0_u8; 32];
    expected_cas.copy_from_slice(&cas_bytes);
    match encrypted_content_id(&body) {
        Ok(actual) if actual == expected_cas => {}
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "cas_divergente",
                "Payload cifrado nao corresponde ao CAS informado",
            );
        }
    }
    match state.storage.put_encrypted_payload(&account, &body) {
        Ok(block_id) => {
            let lease = match state.leases.acquire(
                &account_text,
                vec![cas_text.to_ascii_lowercase()],
                state.config.upload_lease_ttl_secs,
            ) {
                Ok(lease) => lease,
                Err(error) => {
                    return error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "lease_replica_indisponivel",
                        format!("Chunk replicado, mas nao foi possivel proteger a lease: {error}"),
                    );
                }
            };
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "persistido": true,
                    "block_id": block_id.to_string(),
                    "cas_id": cas_text,
                    "lease_id": lease.lease_id
                })),
            )
                .into_response()
        }
        Err(error) => storage_error(error),
    }
}

async fn replicate_pending(state: AppState) {
    loop {
        match state.replication.pending() {
            Ok(jobs) => {
                for job in jobs {
                    if job.next_attempt_unix > unix_now() {
                        continue;
                    }
                    let secret = match state.config.cluster_secret.as_ref() {
                        Some(secret) => secret,
                        None => continue,
                    };
                    let account = match AccountId::new(job.account_id.clone()) {
                        Ok(account) => account,
                        Err(error) => {
                            tracing::error!(error = %error, "conta invalida na outbox de replicacao");
                            let _ = state.replication.defer(&job.account_id, &job.cas_id);
                            continue;
                        }
                    };
                    let cas_bytes = match hex::decode(&job.cas_id) {
                        Ok(bytes) if bytes.len() == 32 => bytes,
                        _ => {
                            tracing::error!(cas_id = %job.cas_id, "CAS invalido na outbox de replicacao");
                            let _ = state.replication.defer(&job.account_id, &job.cas_id);
                            continue;
                        }
                    };
                    let mut cas = [0_u8; 32];
                    cas.copy_from_slice(&cas_bytes);
                    let payload = {
                        let _gc_guard = state.gc_lock.lock().await;
                        if let Err(error) = state.leases.acquire(
                            &job.account_id,
                            vec![job.cas_id.clone()],
                            state.config.upload_lease_ttl_secs,
                        ) {
                            tracing::error!(error = %error, cas_id = %job.cas_id, "falha ao proteger chunk durante replicacao");
                            let _ = state.replication.defer(&job.account_id, &job.cas_id);
                            continue;
                        }
                        state.storage.get_by_cas(&account, &cas)
                    };
                    let payload = match payload {
                        Ok(payload) => payload,
                        Err(error) => {
                            tracing::error!(error = %error, cas_id = %job.cas_id, "payload ausente para replicacao");
                            let _ = state.replication.defer(&job.account_id, &job.cas_id);
                            continue;
                        }
                    };
                    let body = Bytes::from(payload);
                    let mut failed = false;
                    for peer in &job.peers {
                        if job.delivered_peers.contains(peer) {
                            continue;
                        }
                        let timestamp = unix_now().to_string();
                        let nonce = Uuid::new_v4().simple().to_string();
                        let signature = match cluster_signature(
                            secret,
                            &timestamp,
                            &nonce,
                            &job.account_id,
                            &job.cas_id,
                            &body,
                        ) {
                            Ok(signature) => signature,
                            Err(error) => {
                                tracing::error!(error = %error, "falha ao assinar replicacao");
                                failed = true;
                                continue;
                            }
                        };
                        let url = format!(
                            "{}/internal/v1/replication/chunks",
                            peer.trim_end_matches('/')
                        );
                        let response = state
                            .http
                            .post(url)
                            .header("content-type", "application/octet-stream")
                            .header("x-omega-account-id", &job.account_id)
                            .header("x-omega-cas-id", &job.cas_id)
                            .header("x-omega-cluster-timestamp", timestamp)
                            .header("x-omega-cluster-nonce", nonce)
                            .header("x-omega-cluster-signature", signature)
                            .body(body.clone())
                            .send()
                            .await;
                        match response {
                            Ok(response) if response.status().is_success() => {
                                if let Err(error) = state.replication.mark_delivered(
                                    &job.account_id,
                                    &job.cas_id,
                                    peer,
                                ) {
                                    tracing::error!(error = %error, "falha ao confirmar entrega de replicacao");
                                    failed = true;
                                }
                            }
                            Ok(response) => {
                                tracing::warn!(peer = %peer, status = %response.status(), "peer recusou replicacao");
                                failed = true;
                            }
                            Err(error) => {
                                tracing::warn!(peer = %peer, error = %error, "peer indisponivel");
                                failed = true;
                            }
                        }
                    }
                    if failed {
                        if let Err(error) = state.replication.defer(&job.account_id, &job.cas_id) {
                            tracing::error!(error = %error, "falha ao reagendar replicacao");
                        }
                    }
                }
            }
            Err(error) => tracing::error!(error = %error, "falha ao ler outbox de replicacao"),
        }
        sleep(Duration::from_secs(2)).await;
    }
}

async fn process_closed_packfiles(state: AppState) {
    loop {
        let storage = Arc::clone(&state.storage);
        match tokio::task::spawn_blocking(move || storage.process_closed_segments_erasure()).await {
            Ok(Ok(processed)) if processed > 0 => {
                tracing::info!(
                    segments = processed,
                    "paridade Reed-Solomon persistida para packfiles fechados"
                );
            }
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::error!(error = %error, "falha no processamento de packfiles fechados");
            }
            Err(error) => {
                tracing::error!(error = %error, "worker de erasure coding falhou");
            }
        }
        sleep(Duration::from_secs(60)).await;
    }
}

fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/v1/chunks/probe", post(probe))
        .route(
            "/api/v1/chunks/{cas_id}",
            put(upload_chunk).get(download_chunk),
        )
        .route("/api/v1/manifests/commit", post(commit_manifest))
        .route("/api/v1/commits/{key}/notify", post(notify_commit))
        .route("/api/v1/leases", post(acquire_lease))
        .route("/api/v1/leases/{lease_id}/release", post(release_lease))
        .route("/api/v1/gc/run", post(run_garbage_collection))
        .route_layer(middleware::from_fn(authenticate))
        .layer(Extension(state.clone()))
        .with_state(state.clone());

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(state.config.cors_origins.clone()))
        .allow_methods([Method::GET, Method::POST, Method::PUT])
        .allow_headers(Any);
    let internal = Router::new()
        .route("/internal/v1/replication/chunks", post(receive_replication))
        .with_state(state.clone());
    Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({"service":"omega","status":"ok"})) }),
        )
        .merge(protected)
        .merge(internal)
        .layer(cors)
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024 + 49))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let config = AppConfig::from_env().map_err(std::io::Error::other)?;
    let bind = config.bind;
    let state = AppState::open(config).map_err(std::io::Error::other)?;
    #[cfg(not(test))]
    {
        match introspect_client_token(
            &state,
            &state.config.callback_token,
            &state.config.callback_application,
            &state.config.callback_version,
            &state.config.callback_key_id,
        )
        .await
        {
            Ok(identity) => {
                let required_permissions = [
                    "gateway:acessar",
                    "omega:commit:all",
                    "omega:auth:validate",
                    "omega:gc:verify",
                    "omega:references:manage",
                ];
                let valid_identity = identity.identity.account == "omega-service"
                    && identity.identity.application == "vault"
                    && identity.identity.key_id == state.config.callback_key_id
                    && required_permissions.iter().all(|required| {
                        identity
                            .identity
                            .permissions
                            .iter()
                            .any(|permission| permission.as_str() == *required)
                    });
                if !valid_identity {
                    return Err(std::io::Error::other(
                        "Alpha Core validou o JWT, mas a identidade ou as permissões do serviço Omega não correspondem ao contrato",
                    )
                    .into());
                }
                tracing::info!(
                    application = %identity.identity.application,
                    key_id = %identity.identity.key_id,
                    "Identidade de serviço validada pelo Alpha Core"
                );
            }
            Err(IntrospectionError::Rejected) => {
                return Err(std::io::Error::other(
                    "Alpha Core rejeitou o JWT de serviço do Omega; inicialização cancelada",
                )
                .into());
            }
            Err(IntrospectionError::Unavailable(message)) => {
                tracing::warn!(
                    error = %message,
                    "Pré-validação do Alpha Core indisponível; rotas protegidas continuarão fail-closed"
                );
            }
        }
    }
    tokio::spawn(retry_pending_callbacks(state.clone()));
    tokio::spawn(replicate_pending(state.clone()));
    if state.config.erasure_enabled {
        tokio::spawn(process_closed_packfiles(state.clone()));
    }
    tokio::spawn(sweep_expired_leases(state.clone()));
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(%bind, "Omega HTTP escutando");
    #[cfg(target_os = "linux")]
    let server = axum::serve(
        listener,
        build_router(state).into_make_service_with_connect_info::<ConnectionSocket>(),
    );
    #[cfg(not(target_os = "linux"))]
    let server = axum::serve(listener, build_router(state));
    server
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use omega_core::{AccountMasterKey, encrypt_chunk};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    fn test_state(directory: &Path) -> AppState {
        test_state_with_callback(directory, String::new())
    }

    fn test_state_with_callback(directory: &Path, callback_url: String) -> AppState {
        test_state_with_callback_and_gc(directory, callback_url, String::new())
    }

    fn test_state_with_callback_and_gc(
        directory: &Path,
        callback_url: String,
        gc_verify_url: String,
    ) -> AppState {
        let config = AppConfig {
            #[cfg(test)]
            jwt_secret: b"segredo-de-teste-com-mais-de-32-bytes".to_vec(),
            #[cfg(test)]
            jwt_issuer: "korczaktech".to_owned(),
            #[cfg(test)]
            jwt_audience: "alpha-core".to_owned(),
            introspection_url: String::new(),
            callback_url,
            gc_verify_url,
            upload_lease_ttl_secs: 300,
            callback_token: "token-omega-test".to_owned(),
            callback_application: "vault".to_owned(),
            callback_version: "1.0.0".to_owned(),
            callback_key_id: "omega-test-key".to_owned(),
            callback_signing_key: [9_u8; 32],
            data_dir: directory.to_path_buf(),
            bind: "127.0.0.1:0".parse().unwrap(),
            public_keys: HashMap::from([(
                "vault".to_owned(),
                HashMap::from([(
                    "vault-test-key".to_owned(),
                    BASE64.encode(
                        SigningKey::from_bytes(&[8_u8; 32])
                            .verifying_key()
                            .to_bytes(),
                    ),
                )]),
            )]),
            cors_origins: vec![HeaderValue::from_static("https://korczaktech.com.br")],
            replication_peers: Vec::new(),
            cluster_secret: None,
            erasure_enabled: false,
        };
        AppState::open(config).unwrap()
    }

    fn token() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = serde_json::json!({
            "sub":"conta-teste",
            "app":"vault",
            "chave_id":"vault-test-key",
            "permissoes":["omega:acessar"],
            "exp":now + 300,
            "iss":"korczaktech",
            "aud":"alpha-core"
        });
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"segredo-de-teste-com-mais-de-32-bytes"),
        )
        .unwrap()
    }

    fn request(method: &str, uri: &str, body: Vec<u8>) -> Request<Body> {
        signed_request(method, uri, body, "application/json")
    }

    fn signed_request(method: &str, uri: &str, body: Vec<u8>, content_type: &str) -> Request<Body> {
        let nonce = Uuid::new_v4().to_string();
        signed_request_with_nonce(method, uri, body, content_type, &nonce)
    }

    fn signed_request_with_nonce(
        method: &str,
        uri: &str,
        body: Vec<u8>,
        content_type: &str,
        nonce: &str,
    ) -> Request<Body> {
        let token = token();
        let application = "vault";
        let version = "1.0.0";
        let key_id = "vault-test-key";
        let date = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let body_hash = hex::encode(Sha256::digest(&body));
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let idempotency_key =
            (uri == "/api/v1/manifests/commit").then_some("idempotency-test-key-0001");
        let (signature_version, canonical) = if let Some(key) = idempotency_key {
            (
                "2",
                format!(
                    "ALPHA-CORE-REQUEST-V2\n{method}\n{uri}\n{application}\n{version}\n{key_id}\n{date}\n{nonce}\n{key}\n{token_hash}\n{body_hash}"
                ),
            )
        } else {
            (
                "1",
                format!(
                    "ALPHA-CORE-REQUEST-V1\n{method}\n{uri}\n{application}\n{version}\n{key_id}\n{date}\n{nonce}\n{token_hash}\n{body_hash}"
                ),
            )
        };
        let signing_key = SigningKey::from_bytes(&[8_u8; 32]);
        let signature = BASE64.encode(signing_key.sign(canonical.as_bytes()).to_bytes());
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header("x-aplicativo", application)
            .header("x-versao-aplicativo", version)
            .header("x-chave-id", key_id)
            .header("x-data-assinatura", date)
            .header("x-nonce", nonce)
            .header("x-versao-assinatura", signature_version)
            .header("x-assinatura", signature)
            .header("content-type", content_type);
        if let Some(key) = idempotency_key {
            builder = builder.header("Idempotency-Key", key);
        }
        builder.body(Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn cors_responde_preflight_para_origem_autorizada() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let response = build_router(state)
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/chunks/probe")
                    .header("origin", "https://korczaktech.com.br")
                    .header("access-control-request-method", "POST")
                    .header(
                        "access-control-request-headers",
                        "authorization,x-aplicativo,x-versao-aplicativo,x-chave-id,x-data-assinatura,x-nonce,x-versao-assinatura,x-assinatura,idempotency-key",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status().is_success());
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .unwrap(),
            "https://korczaktech.com.br"
        );
    }

    #[tokio::test]
    async fn cors_nao_autoriza_origem_desconhecida() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let response = build_router(state)
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/chunks/probe")
                    .header("origin", "https://origem-invalida.example")
                    .header("access-control-request-method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );
    }

    #[tokio::test]
    async fn assinatura_v2_impede_alteracao_do_idempotency_key() {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let signing_key = SigningKey::from_bytes(&[8_u8; 32]);
        let agora = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = encode(
            &Header::new(Algorithm::HS256),
            &serde_json::json!({
                "sub": "conta-v2",
                "app": "vault",
                "chave_id": "vault-test-key",
                "permissoes": ["omega:acessar"],
                "exp": agora + 600,
                "iss": "korczaktech",
                "aud": "alpha-core"
            }),
            &EncodingKey::from_secret(&state.config.jwt_secret),
        )
        .unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "manifest": {
                "file_id": "arquivo-v2",
                "file_name": "v2.bin",
                "content_type": "application/octet-stream",
                "size": 0,
                "chunks": []
            }
        }))
        .unwrap();
        let date = agora.to_string();
        let nonce = "nonce-assinatura-v2-00000001";
        let idempotency_key = "idempotency-original-0001";
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let body_hash = hex::encode(Sha256::digest(&body));
        let canonical = format!(
            "ALPHA-CORE-REQUEST-V2\nPOST\n/api/v1/manifests/commit\nvault\n1.0.0\nvault-test-key\n{date}\n{nonce}\n{idempotency_key}\n{token_hash}\n{body_hash}"
        );
        let signature = BASE64.encode(signing_key.sign(canonical.as_bytes()).to_bytes());
        let criar_requisicao = |key: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/manifests/commit")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header("x-aplicativo", "vault")
                .header("x-versao-aplicativo", "1.0.0")
                .header("x-chave-id", "vault-test-key")
                .header("x-data-assinatura", &date)
                .header("x-nonce", nonce)
                .header("x-versao-assinatura", "2")
                .header("x-assinatura", &signature)
                .header("Idempotency-Key", key)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap()
        };
        let router = build_router(state);
        let adulterada = router
            .clone()
            .oneshot(criar_requisicao("idempotency-alterada-0001"))
            .await
            .unwrap();
        assert_eq!(adulterada.status(), StatusCode::UNAUTHORIZED);

        let valida = router
            .oneshot(criar_requisicao(idempotency_key))
            .await
            .unwrap();
        assert_eq!(valida.status(), StatusCode::CREATED);
    }

    async fn receber_callback_teste(headers: HeaderMap, body: Bytes) -> StatusCode {
        let Some(authorization) = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            return StatusCode::UNAUTHORIZED;
        };
        let Some(application) = headers
            .get("x-aplicativo")
            .and_then(|value| value.to_str().ok())
        else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(version) = headers
            .get("x-versao-aplicativo")
            .and_then(|value| value.to_str().ok())
        else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(key_id) = headers
            .get("x-chave-id")
            .and_then(|value| value.to_str().ok())
        else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(date) = headers
            .get("x-data-assinatura")
            .and_then(|value| value.to_str().ok())
        else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(nonce) = headers.get("x-nonce").and_then(|value| value.to_str().ok()) else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(signature) = headers
            .get("x-assinatura")
            .and_then(|value| value.to_str().ok())
        else {
            return StatusCode::BAD_REQUEST;
        };
        if authorization != "token-omega-test"
            || application != "vault"
            || version != "1.0.0"
            || key_id != "omega-test-key"
        {
            return StatusCode::UNAUTHORIZED;
        }
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(manifest) = payload.get("manifest") else {
            return StatusCode::BAD_REQUEST;
        };
        let Some(manifest_hash) = payload
            .get("manifest_hash")
            .and_then(serde_json::Value::as_str)
        else {
            return StatusCode::BAD_REQUEST;
        };
        let Ok(manifest_bytes) = serde_json::to_vec(&canonicalizar_json(manifest)) else {
            return StatusCode::BAD_REQUEST;
        };
        if blake3::hash(&manifest_bytes).to_hex().as_str() != manifest_hash {
            return StatusCode::BAD_REQUEST;
        }
        let body_hash = hex::encode(Sha256::digest(&body));
        let token_hash = hex::encode(Sha256::digest(authorization.as_bytes()));
        let canonical = format!(
            "ALPHA-CORE-REQUEST-V1\nPOST\n/api/v1/armazenamento/commits\n{application}\n{version}\n{key_id}\n{date}\n{nonce}\n{token_hash}\n{body_hash}"
        );
        let Ok(signature_bytes) = BASE64.decode(signature) else {
            return StatusCode::UNAUTHORIZED;
        };
        let Ok(signature) = Signature::from_slice(&signature_bytes) else {
            return StatusCode::UNAUTHORIZED;
        };
        let signing_key = SigningKey::from_bytes(&[9_u8; 32]);
        if signing_key
            .verifying_key()
            .verify_strict(canonical.as_bytes(), &signature)
            .is_err()
        {
            return StatusCode::UNAUTHORIZED;
        }
        StatusCode::CREATED
    }

    #[tokio::test]
    async fn exige_token_alpha_core_valido() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let response = build_router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/chunks/probe")
                    .method("POST")
                    .body(Body::from(r#"{"chunks":["00"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejeita_corpo_alterado_apos_assinatura() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let request = signed_request(
            "POST",
            "/api/v1/chunks/probe",
            serde_json::to_vec(&serde_json::json!({"chunks":["00".repeat(32)]})).unwrap(),
            "application/json",
        );
        let (parts, _) = request.into_parts();
        let request = Request::from_parts(parts, Body::from(r#"{"chunks":[]}"#));
        let response = build_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejeita_reutilizacao_de_nonce() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let body = serde_json::to_vec(&serde_json::json!({"chunks":["00".repeat(32)]})).unwrap();
        let nonce = "nonce-replay-omega-000001";
        let first = signed_request_with_nonce(
            "POST",
            "/api/v1/chunks/probe",
            body.clone(),
            "application/json",
            nonce,
        );
        let second = signed_request_with_nonce(
            "POST",
            "/api/v1/chunks/probe",
            body,
            "application/json",
            nonce,
        );
        let first_response = build_router(state.clone()).oneshot(first).await.unwrap();
        assert_eq!(first_response.status(), StatusCode::OK);
        let second_response = build_router(state).oneshot(second).await.unwrap();
        assert_eq!(second_response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn envia_consulta_e_commita_manifesto_idempotente() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let key = AccountMasterKey::from_slice(&[7_u8; 32]).unwrap();
        let encrypted = encrypt_chunk(
            &AccountId::new("conta-teste").unwrap(),
            &key,
            b"conteudo do arquivo",
        )
        .unwrap();
        let cas = hex::encode(encrypted_content_id(&encrypted).unwrap());
        let upload = build_router(state.clone())
            .oneshot(signed_request(
                "PUT",
                &format!("/api/v1/chunks/{cas}"),
                encrypted.clone(),
                "application/octet-stream",
            ))
            .await
            .unwrap();
        assert_eq!(upload.status(), StatusCode::CREATED);

        let probe = build_router(state.clone())
            .oneshot(request(
                "POST",
                "/api/v1/chunks/probe",
                serde_json::to_vec(&serde_json::json!({"chunks":[cas]})).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);
        let body = to_bytes(probe.into_body(), 1024 * 1024).await.unwrap();
        assert!(
            String::from_utf8(body.to_vec())
                .unwrap()
                .contains("\"exists\":true")
        );

        let manifest = serde_json::json!({"manifest":{
            "file_id":"arquivo-1","file_name":"teste.bin","content_type":"application/octet-stream","size":19,
            "chunks":[{"cas_id":cas,"offset":0,"length":19}]
        }});
        let manifesto_com_tamanho_incorreto = serde_json::json!({"manifest":{
            "file_id":"arquivo-1","file_name":"teste.bin","content_type":"application/octet-stream","size":18,
            "chunks":[{"cas_id":cas,"offset":0,"length":18}]
        }});
        let resposta_tamanho_incorreto = build_router(state.clone())
            .oneshot(request(
                "POST",
                "/api/v1/manifests/commit",
                serde_json::to_vec(&manifesto_com_tamanho_incorreto).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resposta_tamanho_incorreto.status(), StatusCode::BAD_REQUEST);
        let corpo_tamanho_incorreto = to_bytes(resposta_tamanho_incorreto.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(
            String::from_utf8(corpo_tamanho_incorreto.to_vec())
                .unwrap()
                .contains("comprimento_chunk_invalido")
        );

        let first = request(
            "POST",
            "/api/v1/manifests/commit",
            serde_json::to_vec(&manifest).unwrap(),
        );
        let first_response = build_router(state.clone()).oneshot(first).await.unwrap();
        assert_eq!(first_response.status(), StatusCode::CREATED);
        let second = request(
            "POST",
            "/api/v1/manifests/commit",
            serde_json::to_vec(&manifest).unwrap(),
        );
        let second_response = build_router(state).oneshot(second).await.unwrap();
        assert_eq!(second_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn falso_positivo_ou_chunk_ausente_retorna_409_missing_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let manifest = serde_json::json!({"manifest":{
            "file_id":"arquivo-2","file_name":"teste.bin","content_type":"application/octet-stream","size":4,
            "chunks":[{"cas_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","offset":0,"length":4}]
        }});
        let request = request(
            "POST",
            "/api/v1/manifests/commit",
            serde_json::to_vec(&manifest).unwrap(),
        );
        let response = build_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert!(
            String::from_utf8(body.to_vec())
                .unwrap()
                .contains("missing_chunks")
        );
    }

    #[tokio::test]
    async fn rejeita_reutilizacao_da_chave_com_manifesto_diferente() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let manifest = FileManifest {
            file_id: "arquivo-a".to_owned(),
            file_name: "a.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        state
            .commits
            .persist("conta-teste", "chave-idempotencia-0003", manifest.clone())
            .unwrap();
        let mut altered = manifest;
        altered.file_id = "arquivo-b".to_owned();
        assert!(matches!(
            state
                .commits
                .persist("conta-teste", "chave-idempotencia-0003", altered),
            Err(StoreError::Conflict)
        ));
    }

    #[tokio::test]
    async fn recupera_payload_cifrado_por_cas() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let key = AccountMasterKey::from_slice(&[7_u8; 32]).unwrap();
        let encrypted = encrypt_chunk(
            &AccountId::new("conta-teste").unwrap(),
            &key,
            b"leitura cifrada",
        )
        .unwrap();
        let cas = hex::encode(encrypted_content_id(&encrypted).unwrap());
        state
            .storage
            .put_encrypted_payload(&AccountId::new("conta-teste").unwrap(), &encrypted)
            .unwrap();

        let response = build_router(state)
            .oneshot(signed_request(
                "GET",
                &format!("/api/v1/chunks/{cas}"),
                Vec::new(),
                "application/octet-stream",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let payload = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(payload.as_ref(), encrypted.as_slice());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn download_http11_real_usa_sendfile_e_preserva_payload_cas() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let account = AccountId::new("conta-teste").unwrap();
        let key = AccountMasterKey::from_slice(&[7_u8; 32]).unwrap();
        let encrypted = encrypt_chunk(&account, &key, b"download via sendfile").unwrap();
        let cas = hex::encode(encrypted_content_id(&encrypted).unwrap());
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = build_router(state).into_make_service_with_connect_info::<ConnectionSocket>();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let path = format!("/api/v1/chunks/{cas}");
        let signed = signed_request("GET", &path, Vec::new(), "application/octet-stream");
        let client = reqwest::Client::new();
        let response = client
            .get(format!("http://{address}{path}"))
            .headers(signed.headers().clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            encrypted.as_slice()
        );

        let range_signed = signed_request("GET", &path, Vec::new(), "application/octet-stream");
        let mut range_headers = range_signed.headers().clone();
        range_headers.insert("range", HeaderValue::from_static("bytes=3-11"));
        let range_response = client
            .get(format!("http://{address}{path}"))
            .headers(range_headers)
            .send()
            .await
            .unwrap();
        assert_eq!(
            range_response.status(),
            reqwest::StatusCode::PARTIAL_CONTENT
        );
        assert_eq!(
            range_response.headers().get("content-range").unwrap(),
            &format!("bytes 3-11/{}", encrypted.len())
        );
        assert_eq!(
            range_response.bytes().await.unwrap().as_ref(),
            &encrypted[3..12]
        );
        server.abort();
    }

    #[tokio::test]
    async fn cliente_pode_antecipar_callback_de_commit_pendente() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let manifest = FileManifest {
            file_id: "arquivo-notificacao".to_owned(),
            file_name: "vazio.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        state
            .commits
            .persist("conta-teste", "chave-notificacao-omega-01", manifest)
            .unwrap();
        let response = build_router(state)
            .oneshot(request(
                "POST",
                "/api/v1/commits/chave-notificacao-omega-01/notify",
                b"{}".to_vec(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn upload_durante_verificacao_gc_aguarda_e_commit_preserva_chunk() {
        use tokio::sync::Barrier;

        let directory = tempfile::tempdir().unwrap();
        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([7_u8; 32]);
        let encrypted = encrypt_chunk(&account, &master_key, b"corrida upload gc commit").unwrap();
        let cas_id = encrypted_content_id(&encrypted).unwrap();
        let cas_hex = hex::encode(cas_id);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let verificacao_iniciada = Arc::new(Barrier::new(2));
        let liberar_verificacao = Arc::new(Barrier::new(2));
        let iniciou = Arc::clone(&verificacao_iniciada);
        let liberar = Arc::clone(&liberar_verificacao);
        let router = Router::new().route(
            "/gc",
            post(move || {
                let iniciou = Arc::clone(&iniciou);
                let liberar = Arc::clone(&liberar);
                async move {
                    iniciou.wait().await;
                    liberar.wait().await;
                    Json(serde_json::json!({
                        "account_id": "conta-teste",
                        "referenced_cas_ids": []
                    }))
                }
            }),
        );
        let servidor = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let state = test_state_with_callback_and_gc(
            directory.path(),
            String::new(),
            format!("http://{address}/gc"),
        );
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        state.storage.seal_active_segment().unwrap();
        let pack_path = directory
            .path()
            .join("storage/packs/pack-0000000000000001.pack");
        let pack = std::fs::OpenOptions::new()
            .write(true)
            .open(&pack_path)
            .unwrap();
        pack.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();

        let identidade = AuthenticatedAccount {
            account: "conta-teste".to_owned(),
            application: "vault".to_owned(),
            key_id: "vault-test-key".to_owned(),
            permissions: vec!["omega:gc:run".to_owned()],
        };
        let gc_state = state.clone();
        let gc_identidade = identidade.clone();
        let gc = tokio::spawn(async move {
            run_garbage_collection(
                State(gc_state),
                Extension(gc_identidade),
                Json(GarbageCollectionRequest {
                    minimum_age_seconds: Some(3600),
                }),
            )
            .await
        });

        verificacao_iniciada.wait().await;
        let upload_state = state.clone();
        let upload_bytes = encrypted.clone();
        let upload_cas = cas_hex.clone();
        let upload = tokio::spawn(async move {
            build_router(upload_state)
                .oneshot(signed_request(
                    "PUT",
                    &format!("/api/v1/chunks/{upload_cas}"),
                    upload_bytes,
                    "application/octet-stream",
                ))
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!upload.is_finished());

        liberar_verificacao.wait().await;
        let gc_response = gc.await.unwrap();
        assert_eq!(gc_response.status(), StatusCode::OK);
        let gc_body = to_bytes(gc_response.into_body(), 64 * 1024).await.unwrap();
        let gc_json: serde_json::Value = serde_json::from_slice(&gc_body).unwrap();
        assert_eq!(gc_json["segments_removed"], 1);

        let upload_response = upload.await.unwrap();
        assert_eq!(upload_response.status(), StatusCode::CREATED);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());
        assert!(
            state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), cas_hex.clone()))
        );

        let manifesto = serde_json::json!({"manifest":{
            "file_id":"arquivo-corrida",
            "file_name":"corrida.bin",
            "content_type":"application/octet-stream",
            "size":24,
            "chunks":[{"cas_id":cas_hex,"offset":0,"length":24}]
        }});
        let corpo = serde_json::to_vec(&manifesto).unwrap();
        let mut primeira = request("POST", "/api/v1/manifests/commit", corpo.clone());
        primeira.headers_mut().insert(
            "idempotency-key",
            HeaderValue::from_static("idempotency-test-key-0001"),
        );
        let primeira = build_router(state.clone()).oneshot(primeira).await.unwrap();
        assert_eq!(primeira.status(), StatusCode::CREATED);
        let mut repetida = request("POST", "/api/v1/manifests/commit", corpo);
        repetida.headers_mut().insert(
            "idempotency-key",
            HeaderValue::from_static("idempotency-test-key-0001"),
        );
        let repetida = build_router(state.clone()).oneshot(repetida).await.unwrap();
        assert_eq!(repetida.status(), StatusCode::OK);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());

        servidor.abort();
    }

    #[tokio::test]
    async fn deduplicacao_upload_cria_lease_antes_do_gc_e_commit_preserva_segmento() {
        use tokio::sync::Barrier;

        let directory = tempfile::tempdir().unwrap();
        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([7_u8; 32]);
        let encrypted = encrypt_chunk(&account, &master_key, b"corrida upload gc commit").unwrap();
        let cas_id = encrypted_content_id(&encrypted).unwrap();
        let cas_hex = hex::encode(cas_id);
        let mut state = test_state_with_callback_and_gc(
            directory.path(),
            String::new(),
            "http://127.0.0.1:9/gc".to_owned(),
        );
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        state.storage.seal_active_segment().unwrap();
        let pack_path = directory
            .path()
            .join("storage/packs/pack-0000000000000001.pack");
        let pack = std::fs::OpenOptions::new()
            .write(true)
            .open(&pack_path)
            .unwrap();
        pack.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();

        let upload_entered = Arc::new(Barrier::new(2));
        let upload_release = Arc::new(Barrier::new(2));
        state.upload_barrier = Some((Arc::clone(&upload_entered), Arc::clone(&upload_release)));
        let upload_state = state.clone();
        let upload_cas = cas_hex.clone();
        let upload_bytes = encrypted.clone();
        let upload = tokio::spawn(async move {
            build_router(upload_state)
                .oneshot(signed_request(
                    "PUT",
                    &format!("/api/v1/chunks/{upload_cas}"),
                    upload_bytes,
                    "application/octet-stream",
                ))
                .await
                .unwrap()
        });
        upload_entered.wait().await;

        let identidade = AuthenticatedAccount {
            account: "conta-teste".to_owned(),
            application: "vault".to_owned(),
            key_id: "vault-test-key".to_owned(),
            permissions: vec!["omega:gc:run".to_owned()],
        };
        let gc_state = state.clone();
        let gc = tokio::spawn(async move {
            run_garbage_collection(
                State(gc_state),
                Extension(identidade),
                Json(GarbageCollectionRequest {
                    minimum_age_seconds: Some(3600),
                }),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(!gc.is_finished());

        upload_release.wait().await;
        let upload_response = upload.await.unwrap();
        assert_eq!(upload_response.status(), StatusCode::CREATED);
        assert!(
            state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), cas_hex.clone()))
        );

        let gc_response = gc.await.unwrap();
        assert_eq!(gc_response.status(), StatusCode::OK);
        let gc_body = to_bytes(gc_response.into_body(), 64 * 1024).await.unwrap();
        let gc_json: serde_json::Value = serde_json::from_slice(&gc_body).unwrap();
        assert_eq!(gc_json["segments_removed"], 0);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());
        assert!(pack_path.exists());

        let manifesto = serde_json::json!({"manifest":{
            "file_id":"arquivo-corrida",
            "file_name":"corrida.bin",
            "content_type":"application/octet-stream",
            "size":24,
            "chunks":[{"cas_id":cas_hex,"offset":0,"length":24}]
        }});
        let corpo = serde_json::to_vec(&manifesto).unwrap();
        let primeira = build_router(state.clone())
            .oneshot(request("POST", "/api/v1/manifests/commit", corpo.clone()))
            .await
            .unwrap();
        assert_eq!(primeira.status(), StatusCode::CREATED);
        let repetida = build_router(state.clone())
            .oneshot(request("POST", "/api/v1/manifests/commit", corpo))
            .await
            .unwrap();
        assert_eq!(repetida.status(), StatusCode::OK);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());
    }

    #[tokio::test]
    async fn gc_consulta_alpha_em_lotes_e_so_remove_cas_confirmados_orfaos() {
        let directory = tempfile::tempdir().unwrap();
        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([7_u8; 32]);
        let encrypted = encrypt_chunk(&account, &master_key, b"chunk para gc").unwrap();
        let cas_id = encrypted_content_id(&encrypted).unwrap();
        let cas_hex = hex::encode(cas_id);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let referenciados = Arc::new(Mutex::new(vec![cas_hex.clone()]));
        let resposta = Arc::clone(&referenciados);
        let router = Router::new().route(
            "/gc",
            post(move || {
                let cas = resposta.lock().unwrap().clone();
                async move {
                    Json(serde_json::json!({
                        "account_id":"conta-teste",
                        "referenced_cas_ids":cas
                    }))
                }
            }),
        );
        let servidor = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let state = test_state_with_callback_and_gc(
            directory.path(),
            String::new(),
            format!("http://{address}/gc"),
        );
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        state.storage.seal_active_segment().unwrap();
        let pack_path = directory
            .path()
            .join("storage/packs/pack-0000000000000001.pack");
        let pack = std::fs::OpenOptions::new()
            .write(true)
            .open(&pack_path)
            .unwrap();
        pack.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();

        let identidade = AuthenticatedAccount {
            account: "conta-teste".to_owned(),
            application: "vault".to_owned(),
            key_id: "vault-test-key".to_owned(),
            permissions: vec!["omega:gc:run".to_owned()],
        };
        let primeira = run_garbage_collection(
            State(state.clone()),
            Extension(identidade.clone()),
            Json(GarbageCollectionRequest {
                minimum_age_seconds: Some(3600),
            }),
        )
        .await;
        assert_eq!(primeira.status(), StatusCode::OK);
        let primeira_body = to_bytes(primeira.into_body(), 64 * 1024).await.unwrap();
        let primeira_json: serde_json::Value = serde_json::from_slice(&primeira_body).unwrap();
        assert_eq!(primeira_json["segments_removed"], 0);
        assert_eq!(state.storage.segment_count().unwrap(), 1);

        referenciados.lock().unwrap().clear();
        let guarda_gc = state.gc_lock.lock().await;
        let lease_future = acquire_lease(
            State(state.clone()),
            Extension(identidade.clone()),
            Json(LeaseRequest {
                cas_ids: vec![cas_hex.clone()],
                ttl_seconds: Some(300),
            }),
        );
        tokio::pin!(lease_future);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), &mut lease_future)
                .await
                .is_err()
        );

        let gc_future = run_garbage_collection(
            State(state.clone()),
            Extension(identidade.clone()),
            Json(GarbageCollectionRequest {
                minimum_age_seconds: Some(3600),
            }),
        );
        tokio::pin!(gc_future);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), &mut gc_future)
                .await
                .is_err()
        );
        drop(guarda_gc);

        let lease_response = lease_future.await;
        assert_eq!(lease_response.status(), StatusCode::CREATED);
        let lease_body = to_bytes(lease_response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let lease_json: serde_json::Value = serde_json::from_slice(&lease_body).unwrap();
        let lease_id = lease_json["lease_id"].as_str().unwrap().to_owned();

        let segunda = gc_future.await;
        assert_eq!(segunda.status(), StatusCode::OK);
        let segunda_body = to_bytes(segunda.into_body(), 64 * 1024).await.unwrap();
        let segunda_json: serde_json::Value = serde_json::from_slice(&segunda_body).unwrap();
        assert_eq!(segunda_json["segments_removed"], 0);
        assert_eq!(state.storage.segment_count().unwrap(), 1);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());

        assert!(state.leases.release("conta-teste", &lease_id).unwrap());
        let terceira = run_garbage_collection(
            State(state.clone()),
            Extension(identidade),
            Json(GarbageCollectionRequest {
                minimum_age_seconds: Some(3600),
            }),
        )
        .await;
        assert_eq!(terceira.status(), StatusCode::OK);
        let terceira_body = to_bytes(terceira.into_body(), 64 * 1024).await.unwrap();
        let terceira_json: serde_json::Value = serde_json::from_slice(&terceira_body).unwrap();
        assert_eq!(terceira_json["segments_removed"], 1);
        assert_eq!(terceira_json["blocks_removed"], 1);
        assert_eq!(state.storage.segment_count().unwrap(), 0);
        assert!(!state.storage.contains_cas(&account, &cas_id).unwrap());

        servidor.abort();
    }

    #[tokio::test]
    async fn gc_nao_remove_dados_quando_alpha_core_fica_indisponivel() {
        let directory = tempfile::tempdir().unwrap();
        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([8_u8; 32]);
        let encrypted = encrypt_chunk(
            &account,
            &master_key,
            b"preservar durante indisponibilidade",
        )
        .unwrap();
        let cas_id = encrypted_content_id(&encrypted).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route("/gc", post(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let servidor = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let state = test_state_with_callback_and_gc(
            directory.path(),
            String::new(),
            format!("http://{address}/gc"),
        );
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        state.storage.seal_active_segment().unwrap();
        let pack_path = directory
            .path()
            .join("storage/packs/pack-0000000000000001.pack");
        let pack = std::fs::OpenOptions::new()
            .write(true)
            .open(&pack_path)
            .unwrap();
        pack.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();

        let identidade = AuthenticatedAccount {
            account: "conta-teste".to_owned(),
            application: "vault".to_owned(),
            key_id: "vault-test-key".to_owned(),
            permissions: vec!["omega:gc:run".to_owned()],
        };
        let resposta = run_garbage_collection(
            State(state.clone()),
            Extension(identidade),
            Json(GarbageCollectionRequest {
                minimum_age_seconds: Some(3600),
            }),
        )
        .await;

        assert_eq!(resposta.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.storage.segment_count().unwrap(), 1);
        assert!(state.storage.contains_cas(&account, &cas_id).unwrap());
        assert!(pack_path.exists());
        servidor.abort();
    }

    #[test]
    fn outbox_pendente_protege_chunks_ate_confirmacao_do_alpha_core() {
        let directory = tempfile::tempdir().unwrap();
        let commits = CommitStore::open(directory.path()).unwrap();
        let manifest: FileManifest = serde_json::from_value(serde_json::json!({
            "file_id":"arquivo-pendente",
            "file_name":"pendente.bin",
            "content_type":"application/octet-stream",
            "size":7,
            "chunks":[{
                "cas_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "offset":0,
                "length":7
            }]
        }))
        .unwrap();
        let (commit, created) = commits
            .persist("conta-pendente", "commit-pendente-0001", manifest)
            .unwrap();
        assert!(created);
        let esperado = ("conta-pendente".to_owned(), "a".repeat(64));
        assert!(commits.pending_references().unwrap().contains(&esperado));
        commits
            .mark_blocked(&commit, "callback pendente".to_owned())
            .unwrap();
        assert!(commits.pending_references().unwrap().contains(&esperado));
        commits.mark_delivered(&commit).unwrap();
        assert!(!commits.pending_references().unwrap().contains(&esperado));
    }

    #[tokio::test]
    async fn lease_http_e_persistente_e_pode_ser_liberado() {
        let directory = tempfile::tempdir().unwrap();
        let state = test_state(directory.path());
        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([7_u8; 32]);
        let encrypted = encrypt_chunk(&account, &master_key, b"chunk protegido").unwrap();
        let cas = hex::encode(encrypted_content_id(&encrypted).unwrap());
        state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        let response = build_router(state.clone())
            .oneshot(signed_request(
                "POST",
                "/api/v1/leases",
                serde_json::to_vec(&serde_json::json!({
                    "cas_ids":[cas.clone()],
                    "ttl_seconds":300
                }))
                .unwrap(),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let lease: LeaseResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(lease.cas_count, 1);
        assert!(
            state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), cas.clone()))
        );

        let release = build_router(state.clone())
            .oneshot(signed_request(
                "POST",
                &format!("/api/v1/leases/{}/release", lease.lease_id),
                b"{}".to_vec(),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(release.status(), StatusCode::OK);
        assert!(
            !state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), cas))
        );

        let ausente = build_router(state.clone())
            .oneshot(signed_request(
                "POST",
                "/api/v1/leases",
                serde_json::to_vec(&serde_json::json!({
                    "cas_ids":["f".repeat(64)],
                    "ttl_seconds":300
                }))
                .unwrap(),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(ausente.status(), StatusCode::CREATED);
        assert!(
            state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), "f".repeat(64)))
        );
    }

    #[test]
    fn lease_sobrevive_reinicio_e_isola_conta() {
        let directory = tempfile::tempdir().unwrap();
        let lease_id;
        {
            let store = LeaseStore::open(directory.path()).unwrap();
            let lease = store.acquire("conta-a", vec!["b".repeat(64)], 300).unwrap();
            lease_id = lease.lease_id;
            assert!(store.release("conta-b", &lease_id).is_err());
        }
        let reopened = LeaseStore::open(directory.path()).unwrap();
        assert!(
            reopened
                .active_pairs()
                .unwrap()
                .contains(&("conta-a".to_owned(), "b".repeat(64)))
        );
        assert!(reopened.release("conta-a", &lease_id).unwrap());
    }

    #[test]
    fn lease_expirado_e_limpo_sem_reiniciar_o_servidor() {
        let directory = tempfile::tempdir().unwrap();
        let store = LeaseStore::open(directory.path()).unwrap();
        let mut lease = store.acquire("conta-a", vec!["d".repeat(64)], 300).unwrap();
        let path = store.path_for(&lease.lease_id);
        lease.expires_at_unix = 0;
        write_json_atomic(&path, &lease).unwrap();
        assert!(store.active_pairs().unwrap().is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn lease_corrompido_e_quarentenado_e_bloqueia_verificacao_de_gc() {
        let directory = tempfile::tempdir().unwrap();
        let store = LeaseStore::open(directory.path()).unwrap();
        let corrupt = directory.path().join("lease-truncada.json");
        fs::write(&corrupt, b"{").unwrap();

        assert!(store.active_pairs().is_err());
        assert!(!corrupt.exists());
        assert!(directory.path().join("lease-truncada.corrupt").exists());
    }

    #[test]
    fn reconciliacao_quarentena_lease_corrompida_e_continua_limpeza() {
        let directory = tempfile::tempdir().unwrap();
        let corrupt = directory.path().join("lease-corrompida.json");
        fs::write(&corrupt, b"{").unwrap();
        let store = LeaseStore::open(directory.path()).unwrap();

        assert!(!corrupt.exists());
        assert!(directory.path().join("lease-corrompida.corrupt").exists());
        assert_eq!(store.remove_expired().unwrap(), 0);
    }

    #[test]
    fn lease_corrompido_e_quarentenado_e_bloqueia_gc_na_janela_conservadora() {
        let directory = tempfile::tempdir().unwrap();
        let store = LeaseStore::open(directory.path()).unwrap();
        let corrupt = directory.path().join("lease-truncada.json");
        fs::write(&corrupt, b"{").unwrap();

        assert!(store.active_pairs().is_err());
        assert!(!corrupt.exists());
        assert!(directory.path().join("lease-truncada.corrupt").exists());
        assert!(store.active_pairs().is_err());
    }

    #[test]
    fn abertura_quarentena_lease_corrompida_sem_interromper_recuperacao() {
        let directory = tempfile::tempdir().unwrap();
        let corrupt = directory.path().join("lease-corrompida.json");
        fs::write(&corrupt, b"{").unwrap();

        let store = LeaseStore::open(directory.path()).unwrap();

        assert!(!corrupt.exists());
        assert!(directory.path().join("lease-corrompida.corrupt").exists());
        assert!(store.active_pairs().is_err());
    }

    #[test]
    fn janela_de_quarentena_e_deterministica() {
        let agora = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10_000);
        let recente = agora - std::time::Duration::from_secs(3_599);
        let expirada = agora - std::time::Duration::from_secs(3_600);

        assert!(!quarentena_expirada(recente, agora));
        assert!(quarentena_expirada(expirada, agora));
    }

    #[test]
    fn lease_expirado_e_removido_na_recuperacao() {
        let directory = tempfile::tempdir().unwrap();
        let lease_id;
        {
            let store = LeaseStore::open(directory.path()).unwrap();
            let mut lease = store.acquire("conta-a", vec!["c".repeat(64)], 300).unwrap();
            lease_id = lease.lease_id.clone();
            lease.expires_at_unix = 0;
            write_json_atomic(&store.path_for(&lease_id), &lease).unwrap();
        }
        let reopened = LeaseStore::open(directory.path()).unwrap();
        assert!(!reopened.path_for(&lease_id).exists());
        assert!(reopened.active_pairs().unwrap().is_empty());
    }

    #[test]
    fn manifesto_tem_hash_canonico_compativel_com_json_recebido_pelo_alpha_core() {
        let manifest = FileManifest {
            file_id: "arquivo-canonico".to_owned(),
            file_name: "documento.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 7,
            chunks: vec![ManifestChunk {
                cas_id: "a".repeat(64),
                offset: 0,
                length: 7,
            }],
        };
        let serialized = serializar_manifesto_canonico(&manifest).unwrap();
        let value = serde_json::to_value(&manifest).unwrap();
        let recebido_pelo_alpha = serde_json::to_vec(&canonicalizar_json(&value)).unwrap();
        assert_eq!(serialized, recebido_pelo_alpha);
        assert_eq!(
            String::from_utf8(serialized).unwrap(),
            format!(
                r#"{{"chunks":[{{"cas_id":"{}","length":7,"offset":0}}],"content_type":"application/octet-stream","file_id":"arquivo-canonico","file_name":"documento.bin","size":7}}"#,
                "a".repeat(64)
            )
        );
    }

    #[tokio::test]
    async fn callback_http_assina_requisicao_e_entrega_hash_canonico_ao_alpha_core() {
        let directory = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/api/v1/armazenamento/commits",
            post(receber_callback_teste),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let callback_url = format!("http://{address}/api/v1/armazenamento/commits");
        let state = test_state_with_callback(directory.path(), callback_url);
        let manifest = FileManifest {
            file_id: "arquivo-integracao".to_owned(),
            file_name: "integracao.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        let (commit, created) = state
            .commits
            .persist("conta-teste", "chave-integracao-omega-01", manifest)
            .unwrap();
        assert!(created);

        deliver_commit(state.clone(), commit).await;

        assert!(state.commits.pending().unwrap().is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn callback_reenvia_apos_503_e_confirma_apos_200() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn responder(State(tentativas): State<Arc<AtomicUsize>>) -> StatusCode {
            if tentativas.fetch_add(1, Ordering::SeqCst) == 0 {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let tentativas = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/api/v1/armazenamento/commits", post(responder))
            .with_state(tentativas.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let state = test_state_with_callback(
            directory.path(),
            format!("http://{address}/api/v1/armazenamento/commits"),
        );
        let manifest = FileManifest {
            file_id: "arquivo-retry-real".to_owned(),
            file_name: "retry.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        let (commit, created) = state
            .commits
            .persist("conta-teste", "chave-retry-http-0001", manifest)
            .unwrap();
        assert!(created);

        deliver_commit(state.clone(), commit).await;

        assert_eq!(tentativas.load(Ordering::SeqCst), 2);
        assert!(state.commits.pending().unwrap().is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn notificacao_reativa_callback_e_dispara_entrega_http() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn responder(State(tentativas): State<Arc<AtomicUsize>>) -> StatusCode {
            tentativas.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }

        let directory = tempfile::tempdir().unwrap();
        let tentativas = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/api/v1/armazenamento/commits", post(responder))
            .with_state(tentativas.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let state = test_state_with_callback(
            directory.path(),
            format!("http://{address}/api/v1/armazenamento/commits"),
        );
        let manifest = FileManifest {
            file_id: "arquivo-notificacao".to_owned(),
            file_name: "notificacao.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        let key = "chave-notificacao-http-01";
        let (commit, _) = state.commits.persist("conta-teste", key, manifest).unwrap();
        state
            .commits
            .mark_blocked(&commit, "HTTP 401".to_owned())
            .unwrap();
        let identity = AuthenticatedAccount {
            account: "conta-teste".to_owned(),
            application: "vault".to_owned(),
            key_id: "vault-test-key".to_owned(),
            permissions: vec!["omega:acessar".to_owned()],
        };

        let response = notify_commit(
            State(state.clone()),
            Extension(identity),
            RoutePath(key.to_owned()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if state.commits.pending().unwrap().is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(tentativas.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[test]
    fn manifesto_rejeita_comprimento_diferente_do_payload_cifrado() {
        assert!(validar_comprimento_chunk(100, 149).unwrap());
        assert!(!validar_comprimento_chunk(99, 149).unwrap());
        assert!(validar_comprimento_chunk(100, 48).is_err());
    }

    #[test]
    fn retry_usa_backoff_exponencial_com_teto_de_sessenta_segundos() {
        let mut atraso = 1;
        let mut sequencia = vec![atraso];
        for _ in 0..7 {
            atraso = proximo_backoff_segundos(atraso);
            sequencia.push(atraso);
        }
        assert_eq!(sequencia, vec![1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn callback_bloqueado_sai_da_fila_e_notificacao_reativa() {
        let directory = tempfile::tempdir().unwrap();
        let store = CommitStore::open(directory.path()).unwrap();
        let manifest = FileManifest {
            file_id: "arquivo-bloqueado".to_owned(),
            file_name: "vazio.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        let (commit, _) = store
            .persist("conta-teste", "chave-bloqueio-omega-01", manifest)
            .unwrap();
        store.mark_blocked(&commit, "HTTP 401".to_owned()).unwrap();
        assert!(store.pending().unwrap().is_empty());

        let reativado = store
            .reset_blocked("conta-teste", "chave-bloqueio-omega-01")
            .unwrap()
            .unwrap();
        assert!(!reativado.callback_blocked);
        assert_eq!(store.pending().unwrap().len(), 1);
    }

    #[test]
    fn outbox_pendente_sobrevive_a_reabertura() {
        let directory = tempfile::tempdir().unwrap();
        let commit_dir = directory.path().join("commits");
        let manifest = FileManifest {
            file_id: "arquivo-outbox".to_owned(),
            file_name: "vazio.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 0,
            chunks: Vec::new(),
        };
        let store = CommitStore::open(&commit_dir).unwrap();
        store
            .persist("conta-teste", "chave-outbox-omega-01", manifest)
            .unwrap();
        drop(store);

        let reopened = CommitStore::open(&commit_dir).unwrap();
        let pending = reopened.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].idempotency_key, "chave-outbox-omega-01");
    }

    #[test]
    fn valida_manifesto_contiguo_e_tamanho_total() {
        let manifest = FileManifest {
            file_id: "arquivo".to_owned(),
            file_name: "arquivo.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            size: 5,
            chunks: vec![ManifestChunk {
                cas_id: "00".repeat(32),
                offset: 0,
                length: 5,
            }],
        };
        assert!(validate_manifest(&manifest).is_ok());
        let mut invalid = manifest;
        invalid.chunks[0].offset = 1;
        assert!(validate_manifest(&invalid).is_err());
    }
    #[test]
    fn parser_range_http_cobre_intervalo_aberto_sufixo_e_rejeicoes() {
        assert_eq!(parse_http_range("bytes=2-5", 10).unwrap(), (2, 6));
        assert_eq!(parse_http_range("bytes=7-", 10).unwrap(), (7, 10));
        assert_eq!(parse_http_range("bytes=-3", 10).unwrap(), (7, 10));
        assert!(parse_http_range("bytes=10-", 10).is_err());
        assert!(parse_http_range("bytes=0-1,4-5", 10).is_err());
        assert!(parse_http_range("items=0-1", 10).is_err());
    }

    #[tokio::test]
    async fn replicacao_assinada_persiste_chunk_cifrado_e_rejeita_replay() {
        let directory = tempfile::tempdir().unwrap();
        let mut state = test_state(directory.path());
        let secret = [0x5a_u8; 32];
        state.config.cluster_secret = Some(secret);

        let account = AccountId::new("conta-teste").unwrap();
        let master_key = AccountMasterKey::new([0x31_u8; 32]);
        let encrypted = encrypt_chunk(&account, &master_key, b"chunk replicado entre nos").unwrap();
        let cas = encrypted_content_id(&encrypted).unwrap();
        let cas_text = hex::encode(cas);
        let timestamp = unix_now().to_string();
        let nonce = "replication-test-nonce-0001";
        let signature = cluster_signature(
            &secret,
            &timestamp,
            nonce,
            "conta-teste",
            &cas_text,
            &encrypted,
        )
        .unwrap();

        let app = build_router(state.clone());
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/internal/v1/replication/chunks")
                .header("content-type", "application/octet-stream")
                .header("x-omega-account-id", "conta-teste")
                .header("x-omega-cas-id", cas_text.as_str())
                .header("x-omega-cluster-timestamp", timestamp.as_str())
                .header("x-omega-cluster-nonce", nonce)
                .header("x-omega-cluster-signature", signature.as_str())
                .body(Body::from(encrypted.clone()))
                .unwrap()
        };

        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(state.storage.get_by_cas(&account, &cas).unwrap(), encrypted);
        assert!(
            state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&("conta-teste".to_owned(), cas_text.clone()))
        );

        let replay = app.oneshot(request()).await.unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn replicacao_assincrona_entrega_chunk_a_outro_no_http() {
        let source_directory = tempfile::tempdir().unwrap();
        let receiver_directory = tempfile::tempdir().unwrap();
        let secret = [0x6d_u8; 32];
        let mut source_state = test_state(source_directory.path());
        source_state.config.cluster_secret = Some(secret);
        let mut receiver_state = test_state(receiver_directory.path());
        receiver_state.config.cluster_secret = Some(secret);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = format!("http://{address}");
        source_state.config.replication_peers = vec![peer.clone()];
        let receiver_app = build_router(receiver_state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, receiver_app).await.unwrap();
        });

        let account_text = "replication-e2e-account";
        let account = AccountId::new(account_text).unwrap();
        let master_key = AccountMasterKey::new([0x42_u8; 32]);
        let encrypted = encrypt_chunk(
            &account,
            &master_key,
            b"replicacao assincrona entre duas instancias Omega",
        )
        .unwrap();
        let cas = encrypted_content_id(&encrypted).unwrap();
        let cas_text = hex::encode(cas);
        source_state
            .storage
            .put_encrypted_payload(&account, &encrypted)
            .unwrap();
        source_state
            .replication
            .enqueue(account_text, &cas_text, &[peer])
            .unwrap();

        let worker = tokio::spawn(replicate_pending(source_state.clone()));
        let mut received = false;
        let mut delivered = false;
        for _ in 0..100 {
            received = receiver_state.storage.get_by_cas(&account, &cas).is_ok();
            delivered = source_state.replication.pending().unwrap().is_empty();
            if received && delivered {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        worker.abort();
        server.abort();

        assert!(received, "peer remoto nao recebeu o chunk");
        assert!(delivered, "outbox nao confirmou a entrega remota");
        assert_eq!(
            receiver_state.storage.get_by_cas(&account, &cas).unwrap(),
            encrypted
        );
        assert!(
            receiver_state
                .leases
                .active_pairs()
                .unwrap()
                .contains(&(account_text.to_owned(), cas_text))
        );
        assert!(source_state.replication.pending().unwrap().is_empty());
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sendfile_transfere_intervalo_diretamente_para_socket_tcp() {
        use tokio::io::AsyncReadExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("payload.bin");
        std::fs::write(&path, b"0123456789abcdefghijklmnopqrstuvwxyz").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (server, client) = tokio::join!(
            async { listener.accept().await.unwrap().0 },
            tokio::net::TcpStream::connect(address)
        );
        let mut client = client.unwrap();
        let socket = std::net::TcpStream::from(rustix::io::dup(&server).unwrap());
        socket.set_nonblocking(true).unwrap();
        let socket = Arc::new(tokio::net::TcpStream::from_std(socket).unwrap());
        let verified = VerifiedCasFileRange {
            file: File::open(path).unwrap(),
            offset: 7,
            length: 12,
            total: 36,
        };

        let receiver = tokio::spawn(async move {
            let mut bytes = vec![0_u8; 17];
            client.read_exact(&mut bytes).await.unwrap();
            bytes
        });
        transfer_zero_copy(socket, verified).await.unwrap();
        assert_eq!(receiver.await.unwrap(), b"C\r\n789abcdefghi\r\n");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_transfere_intervalo_diretamente_para_socket_tcp() {
        use tokio::io::AsyncReadExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("payload.bin");
        std::fs::write(&path, b"0123456789abcdefghijklmnopqrstuvwxyz").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (server, client) = tokio::join!(
            async { listener.accept().await.unwrap().0 },
            tokio::net::TcpStream::connect(address)
        );
        let mut client = client.unwrap();
        let socket = std::net::TcpStream::from(rustix::io::dup(&server).unwrap());
        socket.set_nonblocking(true).unwrap();
        let socket = tokio::net::TcpStream::from_std(socket).unwrap();
        let file = File::open(path).unwrap();

        let receiver = tokio::spawn(async move {
            let mut bytes = vec![0_u8; 12];
            client.read_exact(&mut bytes).await.unwrap();
            bytes
        });
        transfer_with_splice(&socket, &file, 7, 12).await.unwrap();
        assert_eq!(receiver.await.unwrap(), b"789abcdefghi");
    }
}
