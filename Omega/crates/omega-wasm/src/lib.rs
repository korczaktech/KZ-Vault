#![forbid(unsafe_code)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(test)]
use ed25519_dalek::{Signature, VerifyingKey};
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

use omega_core::{
    AccountId, AccountMasterKey, ChunkingConfig, content_id, decrypt_chunk, encrypt_chunk,
    split_content,
};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct CabecalhosAssinados {
    authorization: String,
    #[serde(rename = "x-aplicativo")]
    x_aplicativo: String,
    #[serde(rename = "x-versao-aplicativo")]
    x_versao_aplicativo: String,
    #[serde(rename = "x-chave-id")]
    x_chave_id: String,
    #[serde(rename = "x-data-assinatura")]
    x_data_assinatura: String,
    #[serde(rename = "x-nonce")]
    x_nonce: String,
    #[serde(rename = "x-versao-assinatura")]
    x_versao_assinatura: String,
    #[serde(rename = "x-assinatura")]
    x_assinatura: String,
    #[serde(rename = "Idempotency-Key", skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<String>,
}

fn campo_canonico_valido(valor: &str) -> bool {
    !valor.is_empty() && !valor.contains('\n') && !valor.contains('\r')
}

struct DadosAssinatura<'a> {
    metodo: &'a str,
    caminho: &'a str,
    aplicativo: &'a str,
    versao: &'a str,
    identificador_chave: &'a str,
    data: &'a str,
    nonce: &'a str,
    token: &'a str,
    idempotency_key: Option<&'a str>,
    corpo: &'a [u8],
    semente_privada: &'a [u8],
}

fn assinar_conteudo(dados: DadosAssinatura<'_>) -> Result<String, String> {
    let DadosAssinatura {
        metodo,
        caminho,
        aplicativo,
        versao,
        identificador_chave,
        data,
        nonce,
        token,
        idempotency_key,
        corpo,
        semente_privada,
    } = dados;
    for campo in [
        metodo,
        caminho,
        aplicativo,
        versao,
        identificador_chave,
        data,
        nonce,
        token,
    ] {
        if !campo_canonico_valido(campo) {
            return Err("campo da assinatura vazio ou com quebra de linha".to_owned());
        }
    }
    if !caminho.starts_with('/') {
        return Err("caminho da requisicao deve iniciar com /".to_owned());
    }
    if semente_privada.len() != 32 {
        return Err("semente Ed25519 deve conter exatamente 32 bytes".to_owned());
    }
    let mut semente = [0_u8; 32];
    semente.copy_from_slice(semente_privada);
    let chave = SigningKey::from_bytes(&semente);
    semente.fill(0);
    let hash_token = hex::encode(Sha256::digest(token.as_bytes()));
    let hash_corpo = hex::encode(Sha256::digest(corpo));
    let canonico = if let Some(chave_idempotencia) = idempotency_key {
        if chave_idempotencia.len() < 16
            || chave_idempotencia.len() > 128
            || !chave_idempotencia
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err("Idempotency-Key invalida".to_owned());
        }
        format!(
            "ALPHA-CORE-REQUEST-V2\n{metodo}\n{caminho}\n{aplicativo}\n{versao}\n{identificador_chave}\n{data}\n{nonce}\n{chave_idempotencia}\n{hash_token}\n{hash_corpo}"
        )
    } else {
        format!(
            "ALPHA-CORE-REQUEST-V1\n{metodo}\n{caminho}\n{aplicativo}\n{versao}\n{identificador_chave}\n{data}\n{nonce}\n{hash_token}\n{hash_corpo}"
        )
    };
    Ok(BASE64.encode(chave.sign(canonico.as_bytes()).to_bytes()))
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn assinar_requisicao(
    metodo: &str,
    caminho: &str,
    aplicativo: &str,
    versao: &str,
    identificador_chave: &str,
    token: &str,
    corpo: &[u8],
    semente_privada: &[u8],
) -> Result<JsValue, JsValue> {
    let mut nonce_bytes = [0_u8; 16];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|error| JsValue::from_str(&format!("falha ao gerar nonce: {error}")))?;
    let nonce = hex::encode(nonce_bytes);
    let instante = js_sys::Date::now() / 1000.0;
    if !instante.is_finite() || instante < 0.0 {
        return Err(JsValue::from_str("relogio do navegador invalido"));
    }
    let data = (instante.floor() as u64).to_string();
    let assinatura = assinar_conteudo(DadosAssinatura {
        metodo,
        caminho,
        aplicativo,
        versao,
        identificador_chave,
        data: &data,
        nonce: &nonce,
        token,
        idempotency_key: None,
        corpo,
        semente_privada,
    })
    .map_err(|error| JsValue::from_str(&error))?;
    let cabecalhos = CabecalhosAssinados {
        authorization: format!("Bearer {token}"),
        x_aplicativo: aplicativo.to_owned(),
        x_versao_aplicativo: versao.to_owned(),
        x_chave_id: identificador_chave.to_owned(),
        x_data_assinatura: data,
        x_nonce: nonce,
        x_versao_assinatura: "1".to_owned(),
        x_assinatura: assinatura,
        idempotency_key: None,
    };
    serde_wasm_bindgen::to_value(&cabecalhos).map_err(|error| JsValue::from_str(&error.to_string()))
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn assinar_requisicao_com_idempotencia(
    metodo: &str,
    caminho: &str,
    aplicativo: &str,
    versao: &str,
    identificador_chave: &str,
    token: &str,
    idempotency_key: &str,
    corpo: &[u8],
    semente_privada: &[u8],
) -> Result<JsValue, JsValue> {
    let mut nonce_bytes = [0_u8; 16];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|error| JsValue::from_str(&format!("falha ao gerar nonce: {error}")))?;
    let nonce = hex::encode(nonce_bytes);
    let instante = js_sys::Date::now() / 1000.0;
    if !instante.is_finite() || instante < 0.0 {
        return Err(JsValue::from_str("relogio do navegador invalido"));
    }
    let data = (instante.floor() as u64).to_string();
    let assinatura = assinar_conteudo(DadosAssinatura {
        metodo,
        caminho,
        aplicativo,
        versao,
        identificador_chave,
        data: &data,
        nonce: &nonce,
        token,
        idempotency_key: Some(idempotency_key),
        corpo,
        semente_privada,
    })
    .map_err(|error| JsValue::from_str(&error))?;
    let cabecalhos = CabecalhosAssinados {
        authorization: format!("Bearer {token}"),
        x_aplicativo: aplicativo.to_owned(),
        x_versao_aplicativo: versao.to_owned(),
        x_chave_id: identificador_chave.to_owned(),
        x_data_assinatura: data,
        x_nonce: nonce,
        x_versao_assinatura: "2".to_owned(),
        x_assinatura: assinatura,
        idempotency_key: Some(idempotency_key.to_owned()),
    };
    serde_wasm_bindgen::to_value(&cabecalhos).map_err(|error| JsValue::from_str(&error.to_string()))
}

/// Identifica a versao da interface WASM do Omega.
#[must_use]
#[wasm_bindgen]
pub fn versao_estrutural() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Deriva o identificador CAS no cliente antes de consultar o armazenamento.
#[wasm_bindgen]
pub fn identificador_cas(
    id_conta: &str,
    chave_mestra: &[u8],
    conteudo: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let account = AccountId::new(id_conta).map_err(JsValue::from_str)?;
    let key = AccountMasterKey::from_slice(chave_mestra)
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    Ok(content_id(&account, &key, conteudo).to_vec())
}

/// Cifra um chunk no cliente usando a chave mestra da conta.
#[wasm_bindgen]
pub fn cifrar_chunk(
    id_conta: &str,
    chave_mestra: &[u8],
    conteudo: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let account = AccountId::new(id_conta).map_err(JsValue::from_str)?;
    let key = AccountMasterKey::from_slice(chave_mestra)
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    encrypt_chunk(&account, &key, conteudo).map_err(|error| JsValue::from_str(&error.to_string()))
}

/// Decifra e autentica um chunk no cliente.
#[wasm_bindgen]
pub fn decifrar_chunk(
    id_conta: &str,
    chave_mestra: &[u8],
    conteudo_cifrado: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let account = AccountId::new(id_conta).map_err(JsValue::from_str)?;
    let key = AccountMasterKey::from_slice(chave_mestra)
        .map_err(|error| JsValue::from_str(&error.to_string()))?;
    decrypt_chunk(&account, &key, conteudo_cifrado)
        .map_err(|error| JsValue::from_str(&error.to_string()))
}

/// Retorna pares offset/tamanho para o cliente fatiar o arquivo original.
#[wasm_bindgen]
pub fn limites_chunks(
    conteudo: &[u8],
    tamanho_minimo: u32,
    tamanho_medio: u32,
    tamanho_maximo: u32,
) -> Result<Vec<u32>, JsValue> {
    let config = ChunkingConfig {
        min_size: tamanho_minimo as usize,
        average_size: tamanho_medio as usize,
        max_size: tamanho_maximo as usize,
    };
    let chunks = split_content(conteudo, config).map_err(JsValue::from_str)?;
    let mut limites = Vec::with_capacity(chunks.len() * 2);
    for chunk in chunks {
        let offset = u32::try_from(chunk.offset)
            .map_err(|_| JsValue::from_str("arquivo excede limite WASM de 4 GiB"))?;
        let length = u32::try_from(chunk.bytes.len())
            .map_err(|_| JsValue::from_str("chunk excede limite WASM de 4 GiB"))?;
        limites.push(offset);
        limites.push(length);
    }
    Ok(limites)
}

fn validar_entrada(
    finalizado: bool,
    tamanho_fragmento: usize,
    tamanho_maximo: usize,
) -> Result<(), &'static str> {
    if finalizado {
        return Err("sessao de chunking ja finalizada");
    }
    if tamanho_fragmento > tamanho_maximo {
        return Err("fragmento de entrada excede tamanho_maximo");
    }
    Ok(())
}

/// Sessao de chunking incremental para arquivos lidos em partes pelo navegador.
#[wasm_bindgen]
pub struct SessaoChunking {
    buffer: Vec<u8>,
    offset_base: u64,
    config: ChunkingConfig,
    finalizado: bool,
}

#[wasm_bindgen]
impl SessaoChunking {
    #[wasm_bindgen(constructor)]
    pub fn new(
        tamanho_minimo: u32,
        tamanho_medio: u32,
        tamanho_maximo: u32,
    ) -> Result<SessaoChunking, JsValue> {
        let config = ChunkingConfig {
            min_size: tamanho_minimo as usize,
            average_size: tamanho_medio as usize,
            max_size: tamanho_maximo as usize,
        };
        split_content(&[], config).map_err(JsValue::from_str)?;
        Ok(Self {
            buffer: Vec::new(),
            offset_base: 0,
            config,
            finalizado: false,
        })
    }

    /// Recebe o proximo fragmento e retorna pares offset/tamanho ja estaveis.
    ///
    /// Cada fragmento de entrada deve ter no maximo tamanho_maximo bytes.
    /// Defina finalizar como true no ultimo fragmento para liberar o restante.
    pub fn enviar(&mut self, dados: &[u8], finalizar: bool) -> Result<Vec<u32>, JsValue> {
        validar_entrada(self.finalizado, dados.len(), self.config.max_size)
            .map_err(JsValue::from_str)?;
        self.buffer.extend_from_slice(dados);

        let safe_end = if finalizar {
            self.buffer.len()
        } else {
            self.buffer.len().saturating_sub(self.config.max_size)
        };
        let chunks = split_content(&self.buffer, self.config).map_err(JsValue::from_str)?;
        let mut limites = Vec::new();
        let mut consumed = 0_usize;

        for chunk in chunks {
            let end = chunk
                .offset
                .checked_add(chunk.bytes.len())
                .ok_or_else(|| JsValue::from_str("limite de chunk excedido"))?;
            if end > safe_end {
                break;
            }
            let offset = self
                .offset_base
                .checked_add(chunk.offset as u64)
                .ok_or_else(|| JsValue::from_str("offset do arquivo excedido"))?;
            limites.push(
                u32::try_from(offset)
                    .map_err(|_| JsValue::from_str("arquivo excede limite WASM de 4 GiB"))?,
            );
            limites.push(
                u32::try_from(chunk.bytes.len())
                    .map_err(|_| JsValue::from_str("chunk excede limite WASM de 4 GiB"))?,
            );
            consumed = end;
        }

        if consumed > 0 {
            self.buffer.drain(..consumed);
            self.offset_base = self
                .offset_base
                .checked_add(consumed as u64)
                .ok_or_else(|| JsValue::from_str("offset do arquivo excedido"))?;
        }

        if finalizar {
            if !self.buffer.is_empty() {
                return Err(JsValue::from_str(
                    "chunk final nao foi completamente processado",
                ));
            }
            self.finalizado = true;
        }
        Ok(limites)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omega_core::{ChunkingConfig, split_content};

    #[test]
    fn assinatura_de_requisicao_compativel_com_alpha_core() {
        let seed = [0x31_u8; 32];
        let token = "jwt-de-teste";
        let body = br#"{"chunks":["abc"]}"#;
        let date = "1800000000";
        let nonce = "0123456789abcdef0123456789abcdef";
        let signature_text = super::assinar_conteudo(super::DadosAssinatura {
            metodo: "POST",
            caminho: "/api/v1/chunks/probe?lote=1",
            aplicativo: "vault",
            versao: "1.0.0",
            identificador_chave: "vault-key-01",
            data: date,
            nonce,
            token,
            idempotency_key: None,
            corpo: body,
            semente_privada: &seed,
        })
        .unwrap();
        let signature_bytes = BASE64.decode(signature_text).unwrap();
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key: VerifyingKey = signing_key.verifying_key();
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let body_hash = hex::encode(Sha256::digest(body));
        let canonical = format!(
            "ALPHA-CORE-REQUEST-V1\nPOST\n/api/v1/chunks/probe?lote=1\nvault\n1.0.0\nvault-key-01\n{date}\n{nonce}\n{token_hash}\n{body_hash}"
        );
        assert!(
            verifying_key
                .verify_strict(canonical.as_bytes(), &signature)
                .is_ok()
        );
    }

    #[test]
    fn assinatura_v2_vincula_idempotency_key_ao_conteudo_assinado() {
        let seed = [0x31_u8; 32];
        let primeira = super::assinar_conteudo(super::DadosAssinatura {
            metodo: "POST",
            caminho: "/api/v1/manifests/commit",
            aplicativo: "vault",
            versao: "1.0.0",
            identificador_chave: "vault-key-01",
            data: "1800000000",
            nonce: "0123456789abcdef0123456789abcdef",
            token: "jwt-de-teste",
            idempotency_key: Some("commit-chave-00000001"),
            corpo: br#"{"manifest":{"size":0,"chunks":[]}}"#,
            semente_privada: &seed,
        })
        .unwrap();
        let segunda = super::assinar_conteudo(super::DadosAssinatura {
            metodo: "POST",
            caminho: "/api/v1/manifests/commit",
            aplicativo: "vault",
            versao: "1.0.0",
            identificador_chave: "vault-key-01",
            data: "1800000000",
            nonce: "0123456789abcdef0123456789abcdef",
            token: "jwt-de-teste",
            idempotency_key: Some("commit-chave-00000002"),
            corpo: br#"{"manifest":{"size":0,"chunks":[]}}"#,
            semente_privada: &seed,
        })
        .unwrap();
        assert_ne!(primeira, segunda);
        let cabecalhos = super::CabecalhosAssinados {
            authorization: "Bearer jwt-de-teste".to_owned(),
            x_aplicativo: "vault".to_owned(),
            x_versao_aplicativo: "1.0.0".to_owned(),
            x_chave_id: "vault-key-01".to_owned(),
            x_data_assinatura: "1800000000".to_owned(),
            x_nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            x_versao_assinatura: "2".to_owned(),
            x_assinatura: primeira,
            idempotency_key: Some("commit-chave-00000001".to_owned()),
        };
        let serialized = serde_json::to_value(cabecalhos).unwrap();
        assert_eq!(serialized["Idempotency-Key"], "commit-chave-00000001");
        assert_eq!(serialized["x-versao-assinatura"], "2");
    }

    #[test]
    fn rejeita_semente_ed25519_com_tamanho_incorreto() {
        let resultado = super::assinar_conteudo(super::DadosAssinatura {
            metodo: "GET",
            caminho: "/health",
            aplicativo: "vault",
            versao: "1.0.0",
            identificador_chave: "vault-key-01",
            data: "1800000000",
            nonce: "0123456789abcdef",
            token: "jwt",
            idempotency_key: None,
            corpo: b"",
            semente_privada: &[1_u8; 31],
        });
        assert!(resultado.is_err());
    }

    #[test]
    fn identificador_cas_wasm_corresponde_ao_cabecalho_cifrado() {
        let key = [0x42_u8; 32];
        let plaintext = b"conteudo cliente";
        let identifier =
            identificador_cas("conta-teste", &key, plaintext).expect("identificador CAS");
        let encrypted = cifrar_chunk("conta-teste", &key, plaintext).expect("chunk cifrado");
        assert_eq!(identifier.as_slice(), &encrypted[1..33]);
    }

    #[test]
    fn sessao_incremental_reproduz_limites_do_arquivo() {
        let mut state = 0x9876_5432_u32;
        let content = (0..1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect::<Vec<_>>();
        let config = ChunkingConfig {
            min_size: 8 * 1024,
            average_size: 32 * 1024,
            max_size: 64 * 1024,
        };
        let expected = split_content(&content, config).expect("chunking de referencia");
        let mut session =
            SessaoChunking::new(8 * 1024, 32 * 1024, 64 * 1024).expect("sessao criada");
        let mut actual = Vec::new();

        for fragment in content.chunks(16 * 1024) {
            actual.extend(
                session
                    .enviar(fragment, false)
                    .expect("fragmento processado"),
            );
            assert!(session.buffer.len() <= 2 * config.max_size);
        }
        actual.extend(session.enviar(&[], true).expect("finalizacao"));

        let expected = expected
            .into_iter()
            .flat_map(|chunk| [chunk.offset as u32, chunk.bytes.len() as u32])
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        assert!(session.buffer.is_empty());
    }

    #[test]
    fn sessao_rejeita_dados_apos_finalizacao() {
        let mut session =
            SessaoChunking::new(8 * 1024, 16 * 1024, 32 * 1024).expect("sessao criada");
        session.enviar(&[], true).expect("sessao finalizada");
        assert!(validar_entrada(session.finalizado, 4, session.config.max_size).is_err());
    }

    #[test]
    fn sessao_rejeita_fragmento_maior_que_o_limite() {
        let session = SessaoChunking::new(8, 16, 32).expect("sessao criada");
        assert!(validar_entrada(session.finalizado, 33, session.config.max_size).is_err());
    }

    #[test]
    fn expoe_versao_do_pacote() {
        assert_eq!(versao_estrutural(), env!("CARGO_PKG_VERSION"));
    }
}
