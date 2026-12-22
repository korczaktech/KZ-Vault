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

- [x] Estrutura do repositorio dentro de `KZ-Vault/Omega`
- [x] Workspace Rust
- [x] Separacao entre core, servidor e cliente WASM
- [x] Dependencias iniciais
- [x] Estrutura de modulos
- [x] Configuracao de compilacao
- [x] Testes automatizados iniciais
- [x] Workflow inicial de CI
- [x] Documentacao tecnica
- [x] Fronteiras e contratos planejados com Alpha Core

**Estado:** implementacao estrutural criada. A validacao automatizada remota ainda precisa concluir com sucesso para que a fase seja formalmente encerrada.

## Fase 1 — Motor de armazenamento (20%)

- [ ] Append-Only Packfiles (5%)
- [ ] Gerenciamento de blocos e segmentos (5%)
- [ ] Indice persistente redb ou Fjall (5%)
- [ ] Persistencia, leitura e integridade basica (5%)

## Fase 2 — Criptografia e deduplicacao (20%)

- [ ] Derivacao de chaves BLAKE3 keyed (5%)
- [ ] Criptografia ChaCha20-Poly1305 (5%)
- [ ] Deduplicacao CAS isolada por conta (5%)
- [ ] Chunking, edicao incremental e Bloom Filter persistente/reconstruivel (5%)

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

Compilar nao encerra uma fase. Cada entrega precisa de implementacao, testes adequados e verificacao dos criterios de aceite. Nenhuma funcionalidade das fases 1 a 5 e contabilizada como concluida nesta fundacao.
