#![forbid(unsafe_code)]

//! Tipos e contratos compartilhados do Omega.
//!
//! A implementacao funcional de armazenamento sera introduzida na Fase 1.

/// Identificador opaco de uma conta no contexto do Omega.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AccountId(String);

impl AccountId {
    /// Cria um identificador de conta a partir de uma string nao vazia.
    ///
    /// # Errors
    ///
    /// Retorna erro quando o identificador contem apenas espacos em branco.
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();

        if value.trim().is_empty() {
            return Err("identificador de conta nao pode ser vazio");
        }

        Ok(Self(value))
    }

    /// Retorna o valor textual do identificador.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::AccountId;

    #[test]
    fn aceita_identificador_de_conta_valido() {
        let account = AccountId::new("conta-1").expect("identificador valido");

        assert_eq!(account.as_str(), "conta-1");
    }

    #[test]
    fn rejeita_identificador_vazio() {
        assert!(AccountId::new("  ").is_err());
    }
}
