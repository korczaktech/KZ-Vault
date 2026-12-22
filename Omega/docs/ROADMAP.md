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

**Estado:** concluida (20%; 60% funcional acumulado). O Omega expoe upload/consulta/probe de chunks, validacao estrutural de manifesto e confirmacao exata no indice CAS, HTTP 409 para chunks ausentes e verificacao do comprimento original de cada chunk contra o payload cifrado armazenado. O commit e idempotente e persiste em outbox duravel. O cliente WASM usa Ed25519 V1 nas operacoes comuns e Ed25519 V2 nos commits; a V2 inclui o cabecalho `Idempotency-Key` no conteudo assinado, impedindo sua alteracao sem invalidar a assinatura. Omega e Alpha Core ordenam recursivamente as chaves dos objetos JSON antes de calcular o BLAKE3 do manifesto, com contrato compartilhado. O Alpha Core persiste commits em MongoDB com indice unico e responde de forma idempotente. O callback e assincrono, usa retry exponencial, trata erros permanentes e pode ser reativado por notificacao do cliente. O teste de retry executa HTTP real com resposta 503 seguida de 200; o teste de notificacao comprova que a chamada dispara uma entrega HTTP. O Alpha Core possui teste HTTP da rota real, com middleware de autenticacao, assinatura Ed25519, autorizacao e persistencia MongoDB, incluindo repeticao idempotente e conflito. O cache de introspeccao e separado por token, aplicativo, versao e chave. O servidor inclui CORS com allowlist configuravel para a interface web.

**Evidencia de CI:**
- Omega: execucao [51038380805](https://github.com/korczaktech/KZ-Vault/actions/runs/51038380805), Rustfmt, Clippy, 48 testes do omega-core, 20 testes do omega-server, 8 testes do omega-wasm e verificacao WebAssembly aprovados. Inclui teste de assinatura V2 contra adulteracao de `Idempotency-Key`, rejeicao de manifesto com tamanho incorreto, retry HTTP 503→200 e notificacao que dispara entrega HTTP.
- Alpha Core: execucao [51038298962](https://github.com/korczaktech/Alpha-Core/actions/runs/51038298962), Rustfmt, Clippy, 63 testes aprovados e 6 ignorados; dois testes de integracao MongoDB executados separadamente, incluindo o fluxo HTTP autenticado do callback Omega, alem do build release.

**Ativacao operacional:** antes de usar o servico implantado, ainda e necessario cadastrar a chave publica exclusiva do Omega em `configuracao_sistema`, emitir o JWT de servico pela rota administrativa e configurar a semente privada/token no ambiente de runtime. Isso e provisionamento de ambiente, nao entregavel de codigo pendente da Fase 3.

## Fase 4 — Seguranca operacional e recuperacao (20%)

- [x] Sistema de leases persistentes, isolados por conta, com TTL, liberacao e expiracao (5%)
- [x] Garbage Collection conservador por segmentos selados, protegendo leases e callbacks pendentes (5%)
- [x] Endpoint Alpha Core `POST /api/v1/armazenamento/gc/verify-orphans`, com autorizacao e lotes de ate 256 CAS (5%)
- [x] Recuperacao apos crashes, reconstrucao do indice redb e validacao de integridade dos packfiles (5%)

**Estado:** concluida (20%; 80% funcional acumulado). Leases sao persistidos atomicamente em `OMEGA_DATA_DIR/leases`, associados a conta autenticada e removidos na expiracao ou liberacao. O GC sela o segmento ativo, considera somente segmentos antigos, protege CAS com leases e commits cujo callback ainda esta pendente, consulta o Alpha Core em lotes e aborta sem excluir dados se o Control Plane estiver indisponivel. Um segmento so e removido quando todos os seus registros sao confirmados como orfaos. O Alpha Core mantem referencias logicas atuais por conta/arquivo em `omega_referencias`, com tombstones para exclusoes e reconstrucao recuperavel a partir do log de commits. Na inicializacao, Omega valida limites, cabecalhos, contas, BlockIds e checksums. Se `index.redb` estiver ausente, usa o marcador duravel `index.rebuild` para reconstruir o indice a partir dos packfiles; o marcador permite repetir a reconstrucao com seguranca apos outro crash. Um indice vazio sem marcador e tratado como estado valido de GC interrompido, evitando ressuscitar segmentos ja coletados. O Bloom Filter e reconstruido depois do indice, a partir do conjunto CAS autoritativo.

**Evidencia de CI:**
- Omega: execucao [51048256298](https://github.com/korczaktech/KZ-Vault/actions/runs/51048256298), Rustfmt, Clippy, 56 testes do omega-core, 26 testes do omega-server, 8 testes do omega-wasm e verificacao WebAssembly aprovados.
- Alpha Core: execucao [51044863143](https://github.com/korczaktech/Alpha-Core/actions/runs/51044863143), Rustfmt, Clippy, 63 testes aprovados e 6 ignorados; dois testes de integracao com MongoDB descartavel executados separadamente, incluindo persistencia de referencias, tombstone, endpoint HTTP autenticado de verificacao GC, callback e idempotencia; build release aprovado.

## Fase 5 — Performance, redundancia e producao (20%)

- [ ] HTTP Range e Zero-Copy quando suportado (5%)
- [ ] Erasure Coding Reed-Solomon (5%)
- [ ] Processamento assincrono e redundancia multi-no (5%)
- [ ] Integracao final, testes de carga e preparacao para producao (5%)

## Regra de conclusao

Compilar nao encerra uma fase. Cada entrega precisa de implementacao, testes adequados e verificacao dos criterios de aceite. As funcionalidades de fases posteriores nao sao contabilizadas antecipadamente.
