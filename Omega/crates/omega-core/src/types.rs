use std::fmt;

use uuid::Uuid;

/// Identificador opaco de uma conta no contexto do Omega.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AccountId(String);

impl AccountId {
    /// Cria um identificador de conta a partir de uma string nao vazia.
    ///
    /// # Errors
    ///
    /// Retorna erro se o identificador estiver vazio ou exceder 65.535 bytes.
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err("identificador de conta nao pode ser vazio");
        }
        if value.len() > u16::MAX as usize {
            return Err("identificador de conta excede o limite de tamanho");
        }
        Ok(Self(value))
    }

    /// Retorna o valor textual do identificador.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Identificador unico de um bloco fisico.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BlockId(Uuid);

impl BlockId {
    pub(crate) fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::AccountId;

    #[test]
    fn aceita_identificador_valido() {
        let account = AccountId::new("conta-1").expect("conta valida");
        assert_eq!(account.as_str(), "conta-1");
    }

    #[test]
    fn rejeita_identificador_vazio() {
        assert!(AccountId::new("  ").is_err());
    }

    #[test]
    fn rejeita_identificador_acima_do_limite() {
        assert!(AccountId::new("a".repeat(usize::from(u16::MAX) + 1)).is_err());
    }
}
