use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroize;

use crate::AccountId;

const FORMAT_VERSION: u8 = 1;
const CONTENT_ID_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const HEADER_SIZE: usize = 1 + CONTENT_ID_SIZE;
const KEY_CONTEXT: &[u8] = b"omega/chunk-encryption-key/v1";
const NONCE_CONTEXT: &[u8] = b"omega/chunk-encryption-nonce/v1";
const CONTENT_CONTEXT: &[u8] = b"omega/account-cas-content-id/v1";
const AAD_CONTEXT: &[u8] = b"omega/encrypted-chunk/v1";

/// Chave mestra de uma conta. A memoria e zerada ao descartar o valor.
pub struct AccountMasterKey([u8; 32]);

impl AccountMasterKey {
    /// Cria a chave mestra a partir de exatamente 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Cria a chave mestra a partir de uma fatia de 32 bytes.
    ///
    /// # Errors
    ///
    /// Retorna erro se o tamanho nao for exatamente 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self(key))
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for AccountMasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Erros de cifragem, decifragem e validacao criptografica.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    InvalidKeyLength,
    InvalidFormat,
    UnsupportedVersion,
    AuthenticationFailed,
    ContentIdMismatch,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidKeyLength => "a chave mestra deve conter 32 bytes",
            Self::InvalidFormat => "formato do bloco cifrado invalido",
            Self::UnsupportedVersion => "versao do bloco cifrado nao suportada",
            Self::AuthenticationFailed => "autenticacao do bloco cifrado falhou",
            Self::ContentIdMismatch => "identificador CAS nao corresponde ao conteudo",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for CryptoError {}

/// Identificador CAS deterministico, isolado pela chave mestra da conta.
#[must_use]
pub fn content_id(
    account: &AccountId,
    master_key: &AccountMasterKey,
    plaintext: &[u8],
) -> [u8; 32] {
    let plaintext_hash = blake3::hash(plaintext);
    keyed_digest(
        account,
        master_key,
        CONTENT_CONTEXT,
        plaintext_hash.as_bytes(),
    )
}

/// Extrai o identificador CAS de um payload cifrado sem conhecer a chave mestra.
pub fn encrypted_content_id(encrypted: &[u8]) -> Result<[u8; 32], CryptoError> {
    if encrypted.len() < HEADER_SIZE + TAG_SIZE {
        return Err(CryptoError::InvalidFormat);
    }
    if encrypted[0] != FORMAT_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    encrypted[1..HEADER_SIZE]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat)
}

/// Cifra um chunk no formato versionado do Omega.
///
/// A chamada deve ocorrer somente depois de consultar o CAS da conta. Um CAS
/// existente deve ser reutilizado em vez de cifrar novamente o mesmo conteudo.
pub fn encrypt_chunk(
    account: &AccountId,
    master_key: &AccountMasterKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let id = content_id(account, master_key, plaintext);
    let mut key = keyed_digest(account, master_key, KEY_CONTEXT, &id);
    let mut nonce_digest = keyed_digest(account, master_key, NONCE_CONTEXT, &id);
    let nonce = &nonce_digest[..NONCE_SIZE];
    let aad = associated_data(&id);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let result = cipher.encrypt(
        Nonce::from_slice(nonce),
        Payload {
            msg: plaintext,
            aad: &aad,
        },
    );
    key.zeroize();
    nonce_digest.zeroize();
    let ciphertext = result.map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut output = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    output.push(FORMAT_VERSION);
    output.extend_from_slice(&id);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decifra um chunk e verifica novamente o identificador CAS.
pub fn decrypt_chunk(
    account: &AccountId,
    master_key: &AccountMasterKey,
    encrypted: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if encrypted.len() < HEADER_SIZE + TAG_SIZE {
        return Err(CryptoError::InvalidFormat);
    }
    if encrypted[0] != FORMAT_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }

    let id: [u8; CONTENT_ID_SIZE] = encrypted[1..HEADER_SIZE]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat)?;
    let mut key = keyed_digest(account, master_key, KEY_CONTEXT, &id);
    let mut nonce_digest = keyed_digest(account, master_key, NONCE_CONTEXT, &id);
    let nonce = &nonce_digest[..NONCE_SIZE];
    let aad = associated_data(&id);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let result = cipher.decrypt(
        Nonce::from_slice(nonce),
        Payload {
            msg: &encrypted[HEADER_SIZE..],
            aad: &aad,
        },
    );
    key.zeroize();
    nonce_digest.zeroize();
    let plaintext = result.map_err(|_| CryptoError::AuthenticationFailed)?;

    if content_id(account, master_key, &plaintext) != id {
        return Err(CryptoError::ContentIdMismatch);
    }

    Ok(plaintext)
}

fn keyed_digest(
    account: &AccountId,
    master_key: &AccountMasterKey,
    domain: &[u8],
    input: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(master_key.as_bytes());
    hasher.update(&(account.as_bytes().len() as u64).to_be_bytes());
    hasher.update(account.as_bytes());
    hasher.update(domain);
    hasher.update(input);
    *hasher.finalize().as_bytes()
}

fn associated_data(content_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_CONTEXT.len() + content_id.len());
    aad.extend_from_slice(AAD_CONTEXT);
    aad.extend_from_slice(content_id);
    aad
}

#[cfg(test)]
mod tests {
    use super::{AccountMasterKey, CryptoError, content_id, decrypt_chunk, encrypt_chunk};
    use crate::AccountId;

    fn account() -> AccountId {
        AccountId::new("conta-a").expect("conta valida")
    }

    fn key() -> AccountMasterKey {
        AccountMasterKey::new([7_u8; 32])
    }

    #[test]
    fn cifra_e_decifra_chunk() {
        let master = key();
        let plaintext = b"conteudo confidencial";
        let encrypted = encrypt_chunk(&account(), &master, plaintext).expect("cifragem");
        assert_eq!(
            decrypt_chunk(&account(), &master, &encrypted).expect("decifragem"),
            plaintext
        );
    }

    #[test]
    fn derivacao_e_deterministica_para_o_mesmo_conteudo() {
        let master = key();
        let first = encrypt_chunk(&account(), &master, b"mesmo chunk").expect("primeira cifragem");
        let second = encrypt_chunk(&account(), &master, b"mesmo chunk").expect("segunda cifragem");
        assert_eq!(first, second);
    }

    #[test]
    fn chaves_mestra_diferentes_isolam_identificadores() {
        let first = key();
        let second = AccountMasterKey::new([8_u8; 32]);
        assert_ne!(
            content_id(&account(), &first, b"mesmo conteudo"),
            content_id(&account(), &second, b"mesmo conteudo")
        );
    }

    #[test]
    fn contas_diferentes_derivam_identificadores_e_cifras_diferentes_com_a_mesma_chave() {
        let master = key();
        let first = AccountId::new("conta-a").expect("conta");
        let second = AccountId::new("conta-b").expect("conta");
        assert_ne!(
            content_id(&first, &master, b"mesmo conteudo"),
            content_id(&second, &master, b"mesmo conteudo")
        );
        assert_ne!(
            encrypt_chunk(&first, &master, b"mesmo conteudo").expect("cifra"),
            encrypt_chunk(&second, &master, b"mesmo conteudo").expect("cifra")
        );
        let encrypted = encrypt_chunk(&first, &master, b"mesmo conteudo").expect("cifra");
        assert_eq!(
            decrypt_chunk(&second, &master, &encrypted),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn chave_incorreta_nao_decifra() {
        let encrypted = encrypt_chunk(&account(), &key(), b"segredo").expect("cifragem");
        let wrong_key = AccountMasterKey::new([9_u8; 32]);
        assert_eq!(
            decrypt_chunk(&account(), &wrong_key, &encrypted),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejeita_payload_alterado() {
        let mut encrypted = encrypt_chunk(&account(), &key(), b"segredo").expect("cifragem");
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0x80;
        assert_eq!(
            decrypt_chunk(&account(), &key(), &encrypted),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejeita_formato_curto() {
        assert_eq!(
            decrypt_chunk(&account(), &key(), &[1, 2, 3]),
            Err(CryptoError::InvalidFormat)
        );
    }
}
