#![forbid(unsafe_code)]

use omega_core::{
    AccountId, AccountMasterKey, ChunkingConfig, decrypt_chunk, encrypt_chunk, split_content,
};
use wasm_bindgen::prelude::*;

/// Identifica a versao da interface WASM do Omega.
#[must_use]
#[wasm_bindgen]
pub fn versao_estrutural() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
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

#[cfg(test)]
mod tests {
    use super::versao_estrutural;

    #[test]
    fn expoe_versao_do_pacote() {
        assert_eq!(versao_estrutural(), env!("CARGO_PKG_VERSION"));
    }
}
