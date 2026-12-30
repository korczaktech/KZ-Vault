# Omega

Motor de armazenamento distribuido da Korczak Technologies.

O Omega e implementado em Rust. Esta pasta contem o motor, o servidor HTTP, a fronteira do cliente WASM e a documentacao tecnica.

## Estado do roadmap

- Fase 0: fundacao estrutural concluida.
- Fase 1: 100% concluida (20% funcional acumulado): Packfiles append-only, rotacao, segmentos, indice redb, persistencia, leitura e integridade.
- Fase 2: 100% concluida (40% acumulado): derivacao BLAKE3 keyed, ChaCha20-Poly1305, CAS isolado por conta, FastCDC incremental e Bloom Filter v2 persistente.
- Fase 3: 100% concluida (60% acumulado): API HTTP de chunks, consulta CAS, manifestos, validacao de chunks ausentes com HTTP 409, commit idempotente, outbox duravel, callbacks assincronos com retry/backoff, notificacao do cliente e integracao autenticada com Alpha Core.
- Fase 4: 100% concluida (80% funcional acumulado).
- Fase 5: 100% concluida; Omega 100% funcional conforme o roadmap. Zero-Copy Linux HTTP/1.1 integrado com sendfile e fallback splice.

## Estrutura

- `crates/omega-core`: tipos, Packfiles, indice persistente, CAS, criptografia e chunking.
- `crates/omega-server`: API HTTP, autenticacao, manifestos, commits e callbacks.
- `crates/omega-wasm`: criptografia, chunking incremental e assinatura Ed25519 de requisicoes do navegador.
- `docs/`: arquitetura, protocolo HTTP, contratos e roadmap.

## Integracao Alpha Core

O Omega valida localmente a assinatura Ed25519 do cliente e consulta o endpoint de introspeccao do Alpha Core para validar JWT, permissao, versao, chave e revogacao. O segredo HS256 permanece somente no Alpha Core. A resposta de introspeccao e armazenada em cache por ate 30 segundos.

O callback de commit usa uma identidade de servico exclusiva, outbox persistente e chave de idempotencia estavel. O manifesto e serializado com chaves JSON ordenadas recursivamente antes do BLAKE3, com vetor de contrato compartilhado entre os repositorios. Antes do commit, o servidor verifica o comprimento original de cada chunk a partir do payload cifrado. Falhas temporarias usam backoff exponencial; erros HTTP 4xx permanentes bloqueiam a entrega ate uma notificacao explicita reativar a tentativa. O cache de introspeccao separa token, aplicativo, versao e identificador de chave.

O cliente WASM expoe `assinar_requisicao` para operacoes comuns e `assinar_requisicao_com_idempotencia` para commits. A segunda funcao produz `Idempotency-Key` e assinatura Ed25519 V2, vinculando a chave idempotente a assinatura. A semente Ed25519 do cliente nao e enviada ao servidor.

## Configuracao de runtime

- `OMEGA_DATA_DIR`: diretorio persistente de dados.
- `OMEGA_CORS_ORIGINS`: origens autorizadas para o navegador, separadas por virgulas.
- `ALPHA_CORE_TOKEN`: JWT de servico emitido pelo Alpha Core (segredo).
- `ALPHA_CORE_SIGNING_SEED_BASE64`: semente privada Ed25519 do servico Omega, em Base64 (segredo).
- `ALPHA_CORE_COMMIT_URL`, `ALPHA_CORE_INTROSPECTION_URL` e `ALPHA_CORE_GC_VERIFY_URL`: endpoints do Alpha Core; possuem padroes.
- `OMEGA_CLUSTER_SECRET_BASE64`: segredo HMAC compartilhado (obrigatorio somente quando houver peers de replicacao).
- `OMEGA_REPLICATION_PEERS`: origens HTTPS dos nos de replicacao.
- `OMEGA_ERASURE_ENABLED`: ativa o arquivamento Reed-Solomon quando definido como `true`.

A identidade estatica nao e configurada no Render. O codigo fixa o aplicativo `vault`, a versao `0.1.0` e a chave de servico `37cae30c-d11c-41d2-9d54-18ac270ea6ac`. A semente privada no Render precisa corresponder a chave publica de servico compilada; o Omega valida essa correspondencia ao iniciar. A chave publica de cliente permitida tambem e compilada no repositorio: `8ddff5b3-8196-49e1-919f-9d3eee593cd1`.

O token de servico e emitido por `POST /api/v1/privado/armazenamento/servico/token` para a chave ativa `37cae30c-d11c-41d2-9d54-18ac270ea6ac` e versao `0.1.0`. O JWT e a semente privada permanecem exclusivamente nos secrets do Render. O registro de identidade no MongoDB do Alpha Core preserva o estado operacional (ativa/revogada); chaves publicas e versoes autorizadas sao definidas no codigo do Alpha Core. A chave `82e86ddf-a576-4f48-b16a-449a72da1265` foi revogada e nao deve ser usada.

## Validacao

Requisitos: Rust 1.88 ou superior e o target `wasm32-unknown-unknown`.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p omega-wasm --target wasm32-unknown-unknown
```

Ultima validacao da Fase 3:
- Omega CI: 76 testes aprovados (48 core, 20 servidor, 8 WASM), Rustfmt, Clippy e verificacao WASM aprovados. Inclui teste de assinatura V2, validacao de tamanho de chunk, retry HTTP 503→200 e notificacao com entrega HTTP. [GitHub Actions](https://github.com/korczaktech/KZ-Vault/actions/runs/51038380805)
- Alpha Core CI: 63 testes aprovados, 6 ignorados, Rustfmt, Clippy e build release aprovados; dois testes de integracao MongoDB executados separadamente, incluindo a rota HTTP real do callback Omega. [GitHub Actions](https://github.com/korczaktech/Alpha-Core/actions/runs/51038298962)

Detalhes do protocolo, endpoints, cabecalhos e provisionamento estao em `docs/PROTOCOLO-HTTP.md` e `docs/CONTRATOS-ALPHA-CORE.md`.

## Fase 5 — concluida

O download HTTP/1.1 no Linux agora usa Zero-Copy real: o servidor associa um descritor duplicado do socket TCP a cada conexao, valida o payload cifrado e transfere o intervalo do packfile diretamente ao socket com `sendfile(2)`. Se o kernel/arquivo/socket nao suportar `sendfile`, usa `splice(2)` atraves de pipe. O framing HTTP e preservado com chunked transfer; HTTP/2, plataformas sem essas syscalls e conexoes sem descritor disponivel usam o caminho bufferizado de 64 KiB. As chamadas usam wrappers seguros de `rustix`, sem `unsafe` no projeto. A verificacao BLAKE3 integral continua ocorrendo antes do envio, portanto a transferencia de rede evita a copia para buffer de usuario, mas a verificacao ainda faz uma leitura sequencial do payload.

O `omega-core` expoe `ShardSet`, com codificacao Reed-Solomon, hash BLAKE3 por shard, descarte de shards corrompidos e reconstrucao com qualquer conjunto suficiente. A API `Storage::encode_cas_erasure_shards` integra o codec ao CAS e `Storage::reconstruct_cas_erasure_shards` valida a identidade CAS apos recuperar dados. O processamento de packfiles fechados grava sidecars persistentes 4+2 em `OMEGA_DATA_DIR/erasure`; na inicializacao, segmentos ausentes ou corrompidos podem ser reconstruidos com quatro shards validos. O GC remove sidecars quando remove o segmento correspondente.

A replicacao multi-no usa uma outbox duravel em `OMEGA_DATA_DIR/replication`, envio assincrono de payloads cifrados, autenticacao HMAC-SHA256 com timestamp/nonce e retry com backoff. Os nos receptores validam o CAS contra o payload cifrado antes de persistir. A replicacao e opt-in.

Configuracao de cluster:
- `OMEGA_CLUSTER_SECRET_BASE64`: segredo compartilhado de exatamente 32 bytes, codificado em Base64. Configure-o em todos os nos participantes, inclusive receptores.
- `OMEGA_REPLICATION_PEERS`: lista separada por virgulas de URLs de origem dos nos remotos, sem endpoint ou barra final; somente HTTPS e loopback HTTP sao aceitos.
- `OMEGA_ERASURE_ENABLED`: quando `true`, ativa o worker em background que processa packfiles fechados e persiste paridade Reed-Solomon 4+2; padrao `false` para evitar custo de CPU/memoria sem opt-in.
- Cada no replica apenas para os peers configurados localmente. O endpoint interno e `POST /internal/v1/replication/chunks`.

A verificacao de carga executada no CI usa oito workers concorrentes, grava e le chunks cifrados e valida a integridade final. O benchmark mede throughput no runner; o resultado nao representa desempenho de producao no Render Free.

### Validacao automatizada da Fase 5

Em 30/12/2026, o [Omega CI 52773756289](https://github.com/korczaktech/KZ-Vault/actions/runs/52773756289) passou integralmente: Rustfmt, Clippy com `-D warnings`, 70 testes do core, 45 testes do servidor, 8 testes WASM, benchmark de carga e verificacao WebAssembly. O benchmark processou 256 chunks cifrados (16 MiB) com oito workers, verificou 256 leituras e mediu 89,48 MiB/s no runner GitHub.

O teste HTTP multi-no inicia duas instancias Omega e valida a replicacao assinada, persistencia remota, lease do receptor e confirmacao da outbox. O teste de recuperacao remove um packfile e dois dos seis shards; a inicializacao reconstroi o segmento com os quatro restantes.

**Zero-Copy validado:** teste HTTP real confirma download integral e `Range` via sendfile; testes de syscall validam envio direto com sendfile e transferencia via splice. O caminho otimizado e restrito a Linux/HTTP/1.1; demais transportes mantem fallback bufferizado.
