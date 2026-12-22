# Status do Omega

Data da validacao: 2026-12-22

## Estado geral

- Fase 0: concluida.
- Fase 1: concluida (20%).
- Fase 2: concluida (20%; 40% acumulado).
- Fase 3: concluida (20%; 60% acumulado).
- Fase 4: concluida (20%; 80% funcional acumulado).
- Fase 5: nao iniciada.

## Fase 4 — Seguranca operacional e recuperacao

A Fase 4 foi revalidada integralmente depois da auditoria forense. As sete correcoes obrigatorias foram aplicadas diretamente em `main`, sem PRs e sem antecipar funcionalidades da Fase 5.

- Leases persistentes, auto-lease antes da secao critica de upload/deduplicacao e reserva previa de CAS.
- TTL configuravel de 30 a 3600 segundos; leases corrompidas/truncadas sao movidas para `*.corrupt`, com `tracing::warn!` e fsync. O GC bloqueia conservadoramente durante a janela maxima de lease e limpa quarentenas expiradas apos essa janela.
- GC coordenado com upload, probe, commit, leases e outbox; verificacao Alpha Core em lotes de ate 256 CAS.
- Failpoints isolados por instancia de `SegmentManager`/`Storage`, sem estado global compartilhado.
- Quatro janelas de crash cobertas por falha deterministica, reabertura de `Storage` e `verify_integrity()`: tombstone/redb, redb/Bloom, Bloom/packfiles e remocao fisica/limpeza de tombstones.
- Subscriber `tracing` real no omega-server; placeholders e `eprintln!` removidos. `introspection_url` e `IntrospectionError::Unavailable` usados nos fluxos correspondentes.
- O Alpha Core valida estritamente `rolling_hash`, `event_count` e `last_sequence`; ausencia ou divergencia bloqueia GC. Nao ha reinicializacao silenciosa do checkpoint.
- Referencias sao materializadas por `generation_id` e publicadas por `active_generation` somente depois da materializacao completa e validacao final do checkpoint. `active_generation_count` e validado antes de cada consulta do GC.
- Lock distribuido MongoDB em `omega_locks`, adquirido atomicamente com `find_one_and_update` e expiracao por timestamp; reconstrucao, ordenacao logica e escritas sao coordenadas entre instancias.
- A sequencia append-only dos eventos nao e reescrita durante reconstrucao. A visao usa `updated_at_unix` e `sequence` como desempate, preservando o checkpoint durante crashes.
- Modelos de eventos/sincronizacao tiveram os `#[allow(dead_code)]` removidos e os campos persistidos relevantes sao validados nos fluxos reais.

## Evidencias aprovadas

- KZ-Vault / Omega: [GitHub Actions 51085855878](https://github.com/korczaktech/KZ-Vault/actions/runs/51085855878), commit `62ad7bbf591766a5a8554091ccf8d3e17864406d60af917ebe52f99307d57f09`.
- Alpha Core: [GitHub Actions 51091089482](https://github.com/korczaktech/Alpha-Core/actions/runs/51091089482), commit `c2957bd068a30ff1616bffa438d2faa4ef62acd007af7556fcd6275868bfdab7`.

Ambas as execucoes terminaram com sucesso. O workflow Alpha Core executou tambem todos os testes `--ignored` com MongoDB e o E2E real Omega -> Alpha Core -> MongoDB -> remocao fisica do packfile. A Fase 4 esta em 100% (80% acumulado). A Fase 5 permanece fora do escopo implementado nesta entrega.
