# Roadmap de desenvolvimento

A Fase 0 e preparatoria e nao compoe os 100% funcionais. Cada fase funcional possui exatamente 20% do escopo, divididos em quatro entregas de 5%.

| Fase | Escopo | Peso | Acumulado |
|---|---|---:|---:|
| 0 | Fundacao estrutural | Preparacao | 0% |
| 1 | Motor de armazenamento | 20% | 20% |
| 2 | Criptografia e deduplicacao | 20% | 40% |
| 3 | Protocolo e integracao | 20% | 60% |
| 4 | Seguranca operacional e recuperacao | 20% | 80% |
| 5 | Performance, redundancia e producao | 20% | 100% |

## Fase 0 — Fundacao estrutural

- [x] Estrutura do repositorio e workspace Rust
- [x] Separacao entre core, servidor e cliente WASM
- [x] Configuracao de compilacao e dependencias iniciais
- [x] Testes automatizados e workflow inicial de CI
- [x] Documentacao tecnica e fronteiras Alpha Core

**Estado:** concluida e validada pelo workflow remoto antes do inicio da Fase 1.

## Fase 1 — Motor de armazenamento (20%)

- [x] Append-Only Packfiles (5%)
- [x] Gerenciamento de blocos e segmentos (5%)
- [x] Indice persistente redb (5%)
- [x] Persistencia, leitura e integridade basica (5%)

**Estado:** concluida (20%). Os quatro entregaveis foram implementados e validados com testes de rotacao real, fronteira de capacidade, segmento exclusivo para registro grande, reinicializacao sem reescrita de segmentos anteriores, concorrencia na instancia, persistencia redb, isolamento por conta e corrupcao de cabecalho/payload.

**Evidencia de CI:** execucao `51014518391`, com Rustfmt, Clippy, 38 testes do omega-core e verificacao WebAssembly aprovados.

## Fase 2 — Criptografia e deduplicacao (20%)

- [x] Derivacao de chaves BLAKE3 keyed vinculada a conta e separacao de dominios (5%)
- [x] Criptografia autenticada ChaCha20-Poly1305 antes da persistencia, com limites de payload coerentes (5%)
- [x] Deduplicacao CAS isolada criptograficamente por conta (5%)
- [x] FastCDC, edicao incremental e Bloom Filter persistente/reconstruivel (5%)

**Estado:** concluida (20%). Derivacao BLAKE3 keyed vinculada ao identificador da conta, ChaCha20-Poly1305 autenticado, escrita de usuario exclusivamente cifrada, CAS isolado por conta, FastCDC incremental e Bloom Filter persistente com reconstrução a partir do indice redb.

**Evidencia de CI:** execucao `51016279120`, com Rustfmt, Clippy, 39 testes do omega-core e verificacao WebAssembly aprovados.

## Fase 3 — Protocolo e integracao (20%)

- [ ] API de envio e consulta de chunks (5%)
- [ ] Manifestos, validacao e 409 MissingChunks (5%)
- [ ] Commit idempotente (5%)
- [ ] Callback Alpha Core, retry exponencial, idempotency key e notificacao do cliente (5%)

## Fase 4 — Seguranca operacional e recuperacao (20%)

- [ ] Leases (5%)
- [ ] Garbage Collection seguro (5%)
- [ ] Verificacao de referencias no Alpha Core em lotes (5%)
- [ ] Recuperacao apos crashes e validacao de integridade (5%)

## Fase 5 — Performance, redundancia e producao (20%)

- [ ] HTTP Range e Zero-Copy quando suportado (5%)
- [ ] Erasure Coding Reed-Solomon (5%)
- [ ] Processamento assincrono e redundancia multi-no (5%)
- [ ] Integracao final, testes de carga e preparacao para producao (5%)

## Regra de conclusao

Compilar nao encerra uma fase. Cada entrega precisa de implementacao, testes adequados e verificacao dos criterios de aceite. As funcionalidades de fases posteriores nao sao contabilizadas antecipadamente.
