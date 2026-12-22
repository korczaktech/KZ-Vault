/// Limites usados pelo algoritmo FastCDC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkingConfig {
    pub min_size: usize,
    pub average_size: usize,
    pub max_size: usize,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self {
            min_size: 64 * 1024,
            average_size: 256 * 1024,
            max_size: 1024 * 1024,
        }
    }
}

/// Um trecho de conteudo e sua posicao no arquivo de origem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chunk {
    pub offset: usize,
    pub bytes: Vec<u8>,
}

/// Divide um arquivo em chunks content-defined com limites deterministas.
///
/// # Errors
///
/// Retorna erro se os limites nao forem validos ou excederem o tamanho do arquivo.
pub fn split_content(content: &[u8], config: ChunkingConfig) -> Result<Vec<Chunk>, &'static str> {
    if config.min_size == 0
        || config.min_size > config.average_size
        || config.average_size > config.max_size
        || config.max_size > u32::MAX as usize
        || !config.min_size.is_multiple_of(2)
        || !config.average_size.is_multiple_of(2)
        || !config.max_size.is_multiple_of(2)
    {
        return Err("limites FastCDC invalidos");
    }
    if content.is_empty() {
        return Ok(Vec::new());
    }
    let min_size = u32::try_from(config.min_size).map_err(|_| "tamanho minimo excede u32")?;
    let average_size =
        u32::try_from(config.average_size).map_err(|_| "tamanho medio excede u32")?;
    let max_size = u32::try_from(config.max_size).map_err(|_| "tamanho maximo excede u32")?;
    let chunker = fastcdc::v2020::FastCDC::new(content, min_size, average_size, max_size);
    let mut chunks = Vec::new();
    for entry in chunker {
        let end = entry
            .offset
            .checked_add(entry.length)
            .ok_or("limite do chunk excedido")?;
        let bytes = content
            .get(entry.offset..end)
            .ok_or("limites FastCDC fora do conteudo")?
            .to_vec();
        chunks.push(Chunk {
            offset: entry.offset,
            bytes,
        });
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::{ChunkingConfig, split_content};

    fn sample() -> Vec<u8> {
        let mut value = 0x1234_5678_u32;
        (0..2 * 1024 * 1024)
            .map(|_| {
                value ^= value << 13;
                value ^= value >> 17;
                value ^= value << 5;
                value as u8
            })
            .collect()
    }

    #[test]
    fn produz_chunks_deterministas_e_cobertura_completa() {
        let content = sample();
        let config = ChunkingConfig {
            min_size: 8 * 1024,
            average_size: 32 * 1024,
            max_size: 64 * 1024,
        };
        let first = split_content(&content, config).expect("chunking");
        let second = split_content(&content, config).expect("chunking repetido");

        assert_eq!(first, second);
        assert!(!first.is_empty());
        assert_eq!(first.first().expect("primeiro").offset, 0);
        assert_eq!(
            first.iter().map(|chunk| chunk.bytes.len()).sum::<usize>(),
            content.len()
        );
        assert!(
            first
                .iter()
                .all(|chunk| chunk.bytes.len() <= config.max_size)
        );
    }

    #[test]
    fn arquivo_vazio_nao_produz_chunks() {
        assert!(
            split_content(&[], ChunkingConfig::default())
                .expect("arquivo vazio")
                .is_empty()
        );
    }

    #[test]
    fn rejeita_limites_invalidos() {
        let invalid = ChunkingConfig {
            min_size: 20,
            average_size: 10,
            max_size: 30,
        };
        assert!(split_content(b"conteudo", invalid).is_err());
        let odd = ChunkingConfig {
            min_size: 9,
            average_size: 32,
            max_size: 64,
        };
        assert!(split_content(b"conteudo", odd).is_err());
    }
}
