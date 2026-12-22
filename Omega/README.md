# Omega

Motor de armazenamento distribuido da Korczak Technologies.

O Omega e implementado em Rust. Esta pasta contem o motor, o servidor, a fronteira do cliente WASM e a documentacao tecnica.

## Estado

- Fase 0: fundacao estrutural concluida e validada.
- Fase 1: 100% concluida (20% do motor funcional); Packfiles append-only, rotacao validada por limite real, segmentos imutaveis apos reinicializacao, indice redb, persistencia, leitura e validacao de integridade.
- Fase 2: 100% concluida (40% acumulado); BLAKE3 keyed por conta, ChaCha20-Poly1305 no cliente WASM, persistencia exclusiva de payload cifrado, CAS isolado com probe exato, FastCDC incremental com buffer limitado e Bloom Filter v2 persistente com fingerprint e migracao.
- Fases 3 a 5: ainda nao implementadas.

## Estrutura

- `crates/omega-core`: tipos, packfiles, indice persistente e API local de armazenamento.
- `crates/omega-server`: processo do servico.
- `crates/omega-wasm`: fronteira do cliente WebAssembly.
- `docs/`: arquitetura, contratos e roadmap.

## Desenvolvimento

Requisitos: Rust 1.88 ou superior e o target `wasm32-unknown-unknown` para validar o cliente WASM.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p omega-wasm --target wasm32-unknown-unknown
```

O armazenamento de producao recebe somente payloads ja cifrados e nao recebe a chave mestra nem o plaintext. O motor local ainda nao expoe endpoints HTTP; o protocolo pertence a Fase 3.
