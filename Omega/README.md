# Omega

Motor de armazenamento distribuido da Korczak Technologies.

Esta pasta contem exclusivamente a implementacao do Omega dentro do monorepositorio KZ-Vault. A Fase 0 prepara a estrutura; nao implementa armazenamento funcional, criptografia, deduplicacao, protocolo de upload, GC ou redundancia, que pertencem as Fases 1 a 5.

## Estrutura

- `crates/omega-core`: contratos e tipos compartilhados do motor.
- `crates/omega-server`: ponto de entrada do servico, ainda sem protocolo de armazenamento.
- `crates/omega-wasm`: fronteira inicial do cliente WebAssembly.
- `docs/`: arquitetura, contratos e roadmap.

## Desenvolvimento

Requisitos: Rust 1.85 ou superior e o target `wasm32-unknown-unknown` para validar o cliente WASM.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p omega-wasm --target wasm32-unknown-unknown
```

A Fase 0 corresponde a 0% do escopo funcional. Sua conclusao apenas libera o inicio da Fase 1.