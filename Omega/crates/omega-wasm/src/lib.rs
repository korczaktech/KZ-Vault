#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

/// Identifica a versao estrutural da interface WASM do Omega.
#[must_use]
#[wasm_bindgen]
pub fn versao_estrutural() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

#[cfg(test)]
mod tests {
    use super::versao_estrutural;

    #[test]
    fn expoe_versao_do_pacote() {
        assert_eq!(versao_estrutural(), env!("CARGO_PKG_VERSION"));
    }
}
