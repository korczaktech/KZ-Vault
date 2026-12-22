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

**Estado:** concluida (20%). BLAKE3 keyed vinculado a conta e com dominios separados; ChaCha20-Poly1305 executado no cliente WASM; armazenamento de producao aceita somente payload cifrado, sem receber plaintext ou chave mestra; CAS isolado por conta com consulta probabilistica e confirmacao exata; FastCDC incremental no cliente com buffer limitado a duas vezes o chunk maximo; reutilizacao de chunks inalterados; Bloom Filter v2 persistente, com fingerprint CAS atualizado na mesma transacao redb, deteccao de divergencia mesmo com contagem igual e reconstrucao de formatos antigos/corrompidos.

**Evidencia de CI:** execucao `51019512730`, com Rustfmt, Clippy, 48 testes do omega-core, 5 testes do omega-wasm e verificacao WebAssembly aprovados.

## Fase 3 — Protocolo e integracao (20%)

- [x] API de envio e consulta de chunks (5%)
- [x] Manifestos, validacao e 409 MissingChunks (5%)
- [x] Commit idempotente (5%)
- [x] Callback Alpha Core, retry exponencial, idempotency key e notificacao do cliente (5%)

**Estado:** concluida (20%; 60% funcional acumulado). O Omega expoe upload/consulta/probe de chunks, validacao de manifesto com confirmacao exata no indice CAS e HTTP 409 para chunks ausentes, commit idempotente e outbox persistente. O cliente WASM gera os cabecalhos Ed25519 do protocolo. Omega e Alpha Core ordenam recursivamente as chaves dos objetos JSON antes de calcular o BLAKE3 do manifesto, com vetor de contrato identico nos dois repositorios. O Alpha Core persiste commits com indice unico e responde de forma idempotente. O callback usa retry exponencial, bloqueio diagnostico de erros 4xx permanentes e reativacao por notificacao do cliente. O cache de introspeccao e separado por token, aplicativo, versao e chave. O servidor inclui CORS com allowlist configuravel para a interface web. O Alpha Core tambem fornece introspeccao de JWT e emissao controlada do token de servico; o segredo HS256 nao e compartilhado com Omega.

**Evidencia de CI:**
- Omega: execucao [51031843949](https://github.com/korczaktech/KZ-Vault/actions/runs/51031843949), Rustfmt, Clippy, 48 testes do omega-core, 16 testes do omega-server, 7 testes do omega-wasm e verificacao WebAssembly aprovados. O teste de callback executa uma requisicao HTTP assinada e valida assinatura Ed25519 e hash do manifesto.
- Alpha Core: execucao [51032662273](https://github.com/korczaktech/Alpha-Core/actions/runs/51032662273), Rustfmt, Clippy, 63 testes aprovados, 5 ignorados, teste de persistencia/idempotencia executado contra MongoDB descartavel e build release aprovado.

**Ativacao operacional:** antes de usar o servico implantado, ainda e necessario cadastrar a chave publica exclusiva do Omega em `configuracao_sistema`, emitir o JWT de servico pela rota administrativa e configurar a semente privada/token no ambiente de runtime. Isso e provisionamento de ambiente, nao entregavel de codigo pendente da Fase 3.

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
