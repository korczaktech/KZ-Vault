#![forbid(unsafe_code)]

use omega_core::{
    AccountId, AccountMasterKey, ChunkingConfig, content_id, decrypt_chunk, encrypt_chunk,
    split_content,
};
use wasm_bindgen::prelude::*;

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
    use super::{
        SessaoChunking, cifrar_chunk, identificador_cas, validar_entrada, versao_estrutural,
    };
    use omega_core::{ChunkingConfig, split_content};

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
