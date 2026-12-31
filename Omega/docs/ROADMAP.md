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

**Evidencia de CI:** execucao [51014518391](https://github.com/korczaktech/KZ-Vault/actions/runs/51014518391), com Rustfmt, Clippy, testes do omega-core e verificacao WebAssembly aprovados.

## Fase 2 — Criptografia e deduplicacao (20%)

- [x] Derivacao de chaves BLAKE3 keyed vinculada a conta e separacao de dominios (5%)
- [x] Criptografia autenticada ChaCha20-Poly1305 antes da persistencia, com limites de payload coerentes (5%)
- [x] Deduplicacao CAS isolada criptograficamente por conta (5%)
- [x] FastCDC, edicao incremental e Bloom Filter persistente/reconstruivel (5%)

**Estado:** concluida (20%). BLAKE3 keyed vinculado a conta e com dominios separados; ChaCha20-Poly1305 executado no cliente WASM; armazenamento de producao aceita somente payload cifrado, sem receber plaintext ou chave mestra; CAS isolado por conta com consulta probabilistica e confirmacao exata; FastCDC incremental no cliente com buffer limitado a duas vezes o chunk maximo; reutilizacao de chunks inalterados; Bloom Filter v2 persistente, com fingerprint CAS atualizado na mesma transacao redb, deteccao de divergencia mesmo com contagem igual e reconstrucao de formatos antigos/corrompidos.

**Evidencia de CI:** execucao [51019512730](https://github.com/korczaktech/KZ-Vault/actions/runs/51019512730), com Rustfmt, Clippy, testes do omega-core, testes do omega-wasm e verificacao WebAssembly aprovados.

## Fase 3 — Protocolo e integracao (20%)

- [x] API de envio e consulta de chunks (5%)
- [x] Manifestos, validacao e 409 MissingChunks (5%)
- [x] Commit idempotente (5%)
- [x] Callback Alpha Core, retry exponencial, idempotency key e notificacao do cliente (5%)

**Estado:** concluida (20%; 60% funcional acumulado). O Omega expoe upload/consulta/probe de chunks, validacao estrutural de manifesto e confirmacao exata no indice CAS, HTTP 409 para chunks ausentes e verificacao do comprimento original de cada chunk contra o payload cifrado armazenado. O commit e idempotente e persiste em outbox duravel. O cliente WASM usa Ed25519 V1 nas operacoes comuns e Ed25519 V2 nos commits; a V2 inclui o cabecalho `Idempotency-Key` no conteudo assinado, impedindo sua alteracao sem invalidar a assinatura. Omega e Alpha Core ordenam recursivamente as chaves dos objetos JSON antes de calcular o BLAKE3 do manifesto, com contrato compartilhado. O Alpha Core persiste commits em MongoDB com indice unico e responde de forma idempotente. O callback e assincrono, usa retry exponencial, trata erros permanentes e pode ser reativado por notificacao do cliente. O servidor inclui CORS com allowlist configuravel para a interface web.

**Evidencia de CI:**
- Omega: execucao [51038380805](https://github.com/korczaktech/KZ-Vault/actions/runs/51038380805), Rustfmt, Clippy, testes do omega-core, omega-server, omega-wasm e verificacao WebAssembly aprovados.
- Alpha Core: execucao [51038298962](https://github.com/korczaktech/Alpha-Core/actions/runs/51038298962), Rustfmt, Clippy, testes, integracao MongoDB, callback HTTP autenticado e build release aprovados.

**Ativacao operacional:** provisionamento concluido no Alpha Core e no Render: chave publica exclusiva do Omega cadastrada para `vault`, JWT de servico emitido/rotacionado e armazenado em `ALPHA_CORE_TOKEN`, e semente Ed25519 correspondente armazenada em `ALPHA_CORE_SIGNING_SEED_BASE64`. O Omega valida a correspondencia da semente com a chave publica no startup e agora executa introspeccao assinada do proprio JWT no Alpha Core, conferindo sujeito, aplicativo, identificador e permissoes exigidas. Rejeicao do token ou divergencia de identidade impede a inicializacao; indisponibilidade temporaria do Alpha Core mantem as rotas protegidas fail-closed.

## Fase 4 — Seguranca operacional e recuperacao (20%)

- [x] Leases persistentes, reserva previa e protecao de upload/deduplicacao (5%)
- [x] Garbage Collection coordenado com upload, probe, commit, leases e outbox (5%)
- [x] Checkpoint BLAKE3 estritamente fail-closed e verificacao de referencias no Alpha Core (5%)
- [x] Reconstrucao por geracao atomica, lock distribuido, recuperacao de crash e integridade (5%)

**Estado:** concluida (20%; 80% funcional acumulado). Os quatro entregaveis foram revalidados depois da auditoria forense e das sete correcoes obrigatorias.

**Leases e Garbage Collection**
- Upload e deduplicacao persistem auto-lease antes de liberar a coordenacao critica; a reserva manual pode proteger um CAS antes da chegada do blob.
- O TTL e configuravel por `OMEGA_UPLOAD_LEASE_TTL_SECS`, padrao 300 segundos e faixa validada de 30 a 3600 segundos.
- Upload, probe, commit e GC compartilham a coordenacao de exclusao; o GC tambem protege leases e commits/outbox pendentes.
- Arquivos de lease JSON truncados/corrompidos sao movidos para `*.corrupt`, com alerta estruturado e fsync do diretorio. O GC permanece conservador durante a janela maxima de lease (3600 segundos); quarentenas vencidas sao removidas com novo fsync, evitando bloqueio indefinido sem descartar uma lease potencialmente ativa.

**Alpha Core: checkpoint, geracao e lock**
- `eventos_v1` exige `rolling_hash`, `event_count` e `last_sequence`. Campo ausente, tipo invalido ou divergencia do encadeamento BLAKE3 sobre `omega_referencias_eventos` retorna erro e bloqueia GC e operacoes dependentes. O checkpoint nao e reinicializado silenciosamente; se o documento estiver ausente enquanto houver eventos anteriores, a reconstrucao tambem falha fechada.
- A visao de referencias e materializada com `generation_id`. A nova geracao so e publicada em `active_generation` depois da materializacao completa e de uma segunda validacao do checkpoint. `active_generation_count` e validado em cada consulta do GC; geracao ausente, contagem divergente ou ponteiro inconsistente bloqueiam a verificacao.
- `verificar_referencias_lote` consulta exclusivamente a geracao ativa publicada. Geracoes antigas permanecem disponiveis para leitores que iniciaram antes da promocao, evitando visao vazia/parcial.
- `omega_locks` usa `find_one_and_update` atomico e expiracao por timestamp, com serializacao local das escritas. Reconstrucao, ordenacao logica historica e operacoes de escrita passam pelo lock distribuido.
- A sequencia dos eventos permanece append-only e estavel para o checkpoint. A visao materializada aplica a ordem logica por `updated_at_unix`, com `sequence` como desempate; a reconstrucao nao altera sequencias temporariamente nem invalida o checkpoint em uma janela de crash.
- `DocumentoEvento`, `DocumentoDelta` e `DocumentoInscricao` nao dependem de `#[allow(dead_code)]`: os campos persistidos relevantes sao lidos e validados nos fluxos reais.

**Omega: failpoints, recuperacao e observabilidade**
- O estado de falha de remocao fisica e isolado por instancia de `SegmentManager`/`Storage`; nao existe mais `static REMOVE_FAIL_AFTER` compartilhado entre testes.
- Testes deterministas cobrem as quatro janelas de crash: tombstone antes do redb; redb antes do Bloom; Bloom antes da remocao dos packs; remocao fisica antes da limpeza dos tombstones. Cada caso reabre `Storage` e executa `verify_integrity()`.
- O servidor usa subscriber `tracing` real; os placeholders e `eprintln!` foram removidos. Falhas de rede/5xx da introspeccao usam `IntrospectionError::Unavailable`, e `introspection_url` e consumida pelo cliente.
- Testes de concorrencia cobrem upload/GC/commit e deduplicacao/auto-lease/GC. O E2E sobe Omega HTTP real, Alpha Core HTTP real e MongoDB descartavel, valida callback, persistencia, expiracao de lease, endpoint de verificacao de orfaos e remocao fisica do packfile.

**Evidencia final de CI (2026-12-22):**
- Omega / KZ-Vault: [execucao 51085855878](https://github.com/korczaktech/KZ-Vault/actions/runs/51085855878), commit `62ad7bbf591766a5a8554091ccf8d3e17864406d60af917ebe52f99307d57f09`; Rustfmt, Clippy, testes do workspace, verificacao WebAssembly e testes de crash/lease aprovados.
- Alpha Core: [execucao 51091089482](https://github.com/korczaktech/Alpha-Core/actions/runs/51091089482), commit `c2957bd068a30ff1616bffa438d2faa4ef62acd007af7556fcd6275868bfdab7`; Rustfmt, Clippy, testes gerais, todos os testes `--ignored` com MongoDB, reconstrucao concorrente, lock distribuido, checkpoint degradado, E2E real, callback HTTP e build release aprovados.

## Fase 5 — Performance, redundancia e producao (20%)

- [x] HTTP Range e Zero-Copy com sendfile/splice quando suportado (5%)
- [x] Erasure Coding Reed-Solomon (5%)
- [x] Processamento assincrono em background sobre packfiles fechados e redundancia multi-no (5%)
- [x] Integracao final, testes de carga/integracao e preparacao operacional (5%)

**Estado:** concluida (20% da fase; 100% funcional acumulado).

**Entregaveis validados**
- HTTP Range retorna 206/416 conforme o intervalo e preserva ETag, Content-Range e Accept-Ranges. Antes do envio, o Omega valida o BLAKE3 do payload cifrado completo usando buffer fixo de 64 KiB.
- Em Linux/HTTP/1.1, o download transfere o intervalo diretamente do descritor do packfile ao socket TCP por `sendfile(2)`. Quando a syscall nao e suportada, usa `splice(2)` via pipe. O corpo usa framing chunked explicito para que o Hyper finalize a resposta sem copiar os bytes do arquivo para um buffer de usuario. HTTP/2, outros sistemas operacionais ou falha ao duplicar o descritor usam fallback bufferizado. As syscalls sao acessadas por wrappers seguros `rustix`, sem `unsafe`.
- Reed-Solomon 4+2 persiste seis shards e manifesto por packfile fechado. Na inicializacao, o Omega reconstrui packfiles ausentes ou corrompidos com quatro shards validos. O GC remove os sidecars do segmento eliminado.
- Worker opt-in `OMEGA_ERASURE_ENABLED=true` processa packfiles fechados em background. A outbox persistente replica chunks cifrados entre nos por HTTP, com HMAC-SHA256, protecao anti-replay, leases nos nos origem/destino e protecao fail-closed do GC enquanto houver replicacao pendente.
- Teste de integracao sobe duas instancias HTTP Omega e confirma entrega do chunk, persistencia remota, lease e confirmacao da outbox. Teste HTTP real cobre download integral e Range no caminho sendfile; testes de syscall cobrem sendfile e splice.
- Benchmark concorrente no CI: 256 chunks cifrados (16 MiB), oito workers, 256 leituras verificadas; resultado do runner GitHub em 30/12/2026: 89,48 MiB/s. Esse numero nao representa desempenho do Render Free.

**Evidencia de CI:** [Omega CI 52773756289](https://github.com/korczaktech/KZ-Vault/actions/runs/52773756289) — Rustfmt, Clippy com `-D warnings`, 70 testes core, 45 testes servidor, 8 testes WASM, benchmark de carga e verificacao WebAssembly aprovados.

## Regra de conclusao

Compilar nao encerra uma fase. Cada entrega precisa de implementacao, testes adequados e verificacao dos criterios de aceite. As funcionalidades de fases posteriores nao sao contabilizadas antecipadamente.
