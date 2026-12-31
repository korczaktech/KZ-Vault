# Protocolo HTTP do Omega — Fase 3

## Endpoints

Todas as rotas abaixo, exceto `GET /health`, exigem JWT HS256 emitido pelo Alpha Core e assinatura Ed25519. As operacoes comuns usam `ALPHA-CORE-REQUEST-V1`; commits com `Idempotency-Key` usam `ALPHA-CORE-REQUEST-V2`, que inclui essa chave na canonizacao assinada. O Omega valida a assinatura localmente e consulta `POST /api/v1/gateway/introspect` no Alpha Core para validar o JWT, permissoes, versao, chave e revogacao. O resultado e armazenado em cache por no maximo 30 segundos; uma indisponibilidade do Alpha Core interrompe a autenticacao com HTTP 503.

Na inicializacao, o Omega executa uma introspeccao assinada do proprio JWT de servico. O processo confirma sujeito `omega-service`, aplicativo `vault`, identificador da chave e as cinco permissoes operacionais exigidas. Se o Alpha Core rejeitar o token ou a identidade nao corresponder ao contrato, a inicializacao e cancelada. Se o Alpha Core estiver temporariamente indisponivel, o processo registra um alerta e inicia; as rotas protegidas continuam fail-closed e respondem HTTP 503 ate que a introspeccao possa ser concluida.

| Metodo | Rota | Funcao |
|---|---|---|
| GET | `/health` | Saude do processo |
| POST | `/api/v1/chunks/probe` | Consulta CAS em lote |
| PUT | `/api/v1/chunks/{cas_id}` | Persiste payload cifrado |
| GET | `/api/v1/chunks/{cas_id}` | Recupera payload cifrado |
| POST | `/api/v1/manifests/commit` | Valida e confirma manifesto |
| POST | `/api/v1/commits/{key}/notify` | Solicita envio imediato do callback |
| POST | `/api/v1/leases` | Cria lease para proteger chunks durante uso |
| POST | `/api/v1/leases/{lease_id}/release` | Libera lease da propria conta |
| POST | `/api/v1/gc/run` | Executa GC administrativo com verificacao Alpha Core |

## Autenticacao

O cliente WASM expoe `assinar_requisicao` para operacoes comuns e `assinar_requisicao_com_idempotencia` para commits. A segunda funcao recebe tambem a chave idempotente e devolve `Idempotency-Key` e `x-versao-assinatura: 2`; a chave e parte do conteudo Ed25519 assinado. Ambas recebem metodo HTTP, caminho completo com query, aplicativo, versao, identificador da chave, JWT, corpo em bytes e semente privada Ed25519 de 32 bytes. O nonce e gerado com fonte criptografica do navegador; a semente permanece no cliente e a chave de assinatura e zerada ao descartar o objeto.

O cliente envia os cabecalhos:

- `Authorization: Bearer <JWT>`
- `x-aplicativo`
- `x-versao-aplicativo`
- `x-chave-id`
- `x-data-assinatura` (Unix em segundos)
- `x-nonce` (16 a 128 caracteres)
- `x-versao-assinatura: 1` nas operacoes comuns; `2` nos commits
- `Idempotency-Key` (obrigatoria no commit e incluida na assinatura V2)
- `x-assinatura` (Ed25519 em Base64)

A canonizacao e identica a do Alpha Core: metodo, path e query, aplicativo, versao, identificador da chave, data, nonce, SHA-256 do token e SHA-256 do corpo, separados por LF e precedidos por `ALPHA-CORE-REQUEST-V1`. O Omega verifica a assinatura com a chave publica cadastrada para o aplicativo. O Alpha Core verifica emissor, audiencia, expiracao, versao permitida, chave cadastrada e revogacao do JWT. Nonces repetidos sao recusados durante a vida do processo.

A permissao aceita e `omega:acessar`, `vault:acessar`, `gateway:acessar` ou `admin:*`. A identidade da conta vem exclusivamente do claim `sub`; o cliente nao escolhe o namespace CAS por cabecalho.

## Consulta e envio de chunks

`POST /api/v1/chunks/probe`:

```json
{"chunks":["<64 caracteres hexadecimais>"]}
```

Aceita de 1 a 512 identificadores CAS. O Bloom Filter e usado como filtro inicial, mas cada resultado positivo e confirmado no indice redb.

`PUT /api/v1/chunks/{cas_id}` recebe o payload cifrado do WASM como `application/octet-stream`. O Omega extrai o CAS do cabecalho versionado, compara com o CAS da rota e persiste somente ciphertext. A resposta inclui o BlockId fisico.

`GET /api/v1/chunks/{cas_id}` devolve os mesmos bytes cifrados. O cliente continua responsavel por validar a tag AEAD e decifrar. O servidor nunca recebe a chave mestra da conta.

## Manifesto e commit

`POST /api/v1/manifests/commit` recebe `Idempotency-Key` e:

```json
{
  "manifest": {
    "file_id": "identificador-logico",
    "file_name": "arquivo.bin",
    "content_type": "application/octet-stream",
    "size": 19,
    "chunks": [
      {
        "cas_id": "<64 caracteres hexadecimais>",
        "offset": 0,
        "length": 19
      }
    ]
  }
}
```

Os chunks precisam estar ordenados, contiguos, sem lacunas ou sobreposicoes, com comprimento positivo e soma igual a `size`. O manifesto aceita no maximo 65.536 chunks. O arquivo vazio usa tamanho zero e lista vazia.

Antes de gravar o commit, Omega recupera o payload cifrado de cada CAS no indice autoritativo e compara o comprimento original armazenado (tamanho cifrado menos 49 bytes de cabecalho/tag) com o comprimento declarado no manifesto. Se algum estiver ausente, responde HTTP 409:

```json
{
  "codigo": "missing_chunks",
  "mensagem": "O manifesto referencia chunks ausentes no indice autoritativo",
  "chunks": ["<cas ausente>"]
}
```

A chave de idempotencia e isolada por conta. Repetir a mesma chave e o mesmo manifesto retorna o commit existente; reutilizar a chave com outro manifesto retorna HTTP 409 `idempotency_conflict`.

O registro do commit e gravado atomicamente em `OMEGA_DATA_DIR/commits`. Ele tambem funciona como outbox duravel: callbacks ainda nao confirmados sao retomados depois de reiniciar o processo. A resposta informa `callback_pendente`, `callback_bloqueado` e, quando aplicavel, `callback_erro`.

## Callback Alpha Core

Depois da persistencia do manifesto, Omega envia o callback assincrono para:

`POST /api/v1/armazenamento/commits`

O callback e assinado com o mesmo protocolo Ed25519 do Alpha Core e inclui:

- `account_id`
- `idempotency_key`
- `manifest`
- `manifest_hash`
- `created_at_unix`

O Alpha Core persiste o manifesto na colecao `commits_omega`, com indice unico por conta e chave de idempotencia. Repeticoes com o mesmo hash sao aceitas; a mesma chave com hash diferente retorna 409.

Falhas de rede, HTTP 408, 425, 429 e respostas 5xx sao repetidas com backoff exponencial de 1, 2, 4, 8, 16, 32 e no maximo 60 segundos. Respostas 4xx permanentes bloqueiam o registro e preservam o erro para diagnostico. Depois de corrigir credencial ou configuracao, `POST /api/v1/commits/{key}/notify` limpa o bloqueio e reativa a tentativa. O registro so e marcado como entregue depois de uma resposta 2xx.

## Leases e Garbage Collection

Antes de iniciar uma leitura ou operacao que dependa de chunks, o cliente pode criar um lease:

`POST /api/v1/leases`

```json
{"cas_ids":["<64 caracteres hexadecimais>"],"ttl_seconds":300}
```

O lote aceita de 1 a 512 CAS distintos. O TTL permitido e de 30 a 3.600 segundos; o padrao e 300. A lease e persistida em `OMEGA_DATA_DIR/leases`, isolada pela conta autenticada e sobrevive a reinicializacao. O cliente deve liberar a lease ao concluir:

`POST /api/v1/leases/{lease_id}/release`

A expiracao e automatica; uma lease de outra conta nunca pode ser liberada pelo chamador.

O GC e administrativo e exige permissao `omega:gc:run` ou `admin:*`:

`POST /api/v1/gc/run`

```json
{"minimum_age_seconds":86400}
```

A idade padrao e 24 horas e o intervalo aceito e de 1 hora a 30 dias. O Omega ignora segmentos ativos, blocos sem CAS e CAS protegidos por leases ou commits locais cujo callback ainda nao foi confirmado. Para cada lote de ate 256 CAS por conta, consulta o Alpha Core em `POST /api/v1/armazenamento/gc/verify-orphans`. O Alpha Core consulta a colecao `omega_referencias`, que guarda somente os CAS dos manifestos ativos por conta e arquivo; o log de commits idempotentes permanece separado. A coleta so prossegue se todas as consultas forem concluidas; indisponibilidade do Control Plane cancela a execucao sem excluir dados. Um segmento so e removido se todos os seus registros indexados forem confirmados como orfaos. A exclusao primeiro remove entradas do indice redb em uma transacao e depois remove o packfile; se houver crash entre as etapas, a inicializacao seguinte remove segmentos sem referencias. O Bloom Filter e reconstruido a partir do indice autoritativo.

A remocao logica de um arquivo e registrada no Alpha Core por `POST /api/v1/armazenamento/referencias/remover`, com `account_id` e `file_id`, usando a permissao `omega:references:manage`. O Alpha Core grava um tombstone monotônico, sem apagar o log idempotente. O endpoint de verificacao exige `omega:gc:verify`. Reemita o token do servico Omega depois de atualizar o Alpha Core para receber essas permissoes.

## Configuracao do servidor Omega

Segredos obrigatorios no Render:

- `ALPHA_CORE_TOKEN`: JWT de servico para `vault`, com `gateway:acessar`, `omega:commit:all`, `omega:auth:validate`, `omega:gc:verify` e `omega:references:manage`.
- `ALPHA_CORE_SIGNING_SEED_BASE64`: semente Ed25519 de 32 bytes, Base64, exclusiva do servico Omega.
- `OMEGA_CLUSTER_SECRET_BASE64`: segredo compartilhado HMAC, obrigatorio somente quando `OMEGA_REPLICATION_PEERS` estiver configurado.

Configuracao publica compilada no repositorio:

- Aplicativo: `vault`.
- Versao autorizada: `0.1.0`.
- Identidade de servico: `37cae30c-d11c-41d2-9d54-18ac270ea6ac`, chave publica `sAc/+p5Vz2g+EwVyubRjP1baMXnJZtgdHjOJ5JGQRxk=`.
- Chave publica de cliente autorizada: `vault/8ddff5b3-8196-49e1-919f-9d3eee593cd1`, chave `MAfZBgXRMqC9qWr24hNDUdq6ktkuJ1rfMoDUZEaj5ek=`.

O Omega verifica no startup se `ALPHA_CORE_SIGNING_SEED_BASE64` deriva exatamente a chave publica da identidade de servico compilada. Os identificadores, versoes e chaves publicas nao precisam ser configurados no Render. `ALPHA_CORE_COMMIT_URL`, `ALPHA_CORE_INTROSPECTION_URL` e `ALPHA_CORE_GC_VERIFY_URL` possuem padroes; `OMEGA_BIND`, `OMEGA_DATA_DIR`, `OMEGA_CORS_ORIGINS`, `OMEGA_UPLOAD_LEASE_TTL_SECS`, `OMEGA_REPLICATION_PEERS` e `OMEGA_ERASURE_ENABLED` sao configuracoes operacionais opcionais.

Nunca coloque a chave mestra da conta no servidor. Ela permanece no cliente WASM.

## Provisionamento da identidade de servico

1. A chave de servico ativa e `37cae30c-d11c-41d2-9d54-18ac270ea6ac`. A chave `82e86ddf-a576-4f48-b16a-449a72da1265` foi revogada antes da ativacao e nao deve ser reutilizada.
2. A chave publica e a versao autorizada ficam compiladas no Alpha Core (`src/configuracao.rs`) e a lista de chaves de clientes fica compilada no Omega. O MongoDB do Alpha Core conserva o registro operacional da identidade para estado e revogacao.
3. A semente privada correspondente a chave publica de servico fica no secret `ALPHA_CORE_SIGNING_SEED_BASE64` do Render. O startup do Omega valida a correspondencia criptografica.
4. Com uma sessao de fundador, emita o JWT por `POST /api/v1/privado/armazenamento/servico/token` usando `{"identificador_chave":"37cae30c-d11c-41d2-9d54-18ac270ea6ac","versao_aplicativo":"0.1.0"}`.
5. Armazene o campo `token` da resposta em `ALPHA_CORE_TOKEN` nos secrets do Render. O JWT expira em 30 dias e pode ser reemitido pela mesma rota.

O token de servico e privilegiado: `omega:commit:all` permite registrar metadados de qualquer conta. Nao reutilize a chave privada de servico para clientes. A semente privada permanece exclusivamente no ambiente do Omega.

## Leitura parcial de chunks

`GET /api/v1/chunks/{cas_id}` aceita um unico cabecalho HTTP `Range: bytes=start-end`, `bytes=start-` ou `bytes=-suffix`. Intervalos validos retornam `206 Partial Content`, `Content-Range`, `Accept-Ranges: bytes` e ETag baseado no CAS. Sem Range, a rota retorna `200 OK`. Intervalos invalidos ou multiplos retornam `416 Range Not Satisfiable` e `Content-Range: bytes */total`. O caminho bufferizado inclui `Content-Length`; o caminho Zero-Copy Linux/HTTP/1.1 usa `Transfer-Encoding: chunked`, preservando a mesma representacao e os mesmos bytes.

Antes de expor qualquer intervalo, o Omega verifica o checksum BLAKE3 do payload cifrado completo usando buffer fixo de 64 KiB. Em Linux/HTTP/1.1, apos essa verificacao, o intervalo e enviado do arquivo ao socket TCP por `sendfile(2)`, sem copiar os bytes do payload para um buffer de usuario. Se `sendfile` nao for suportado, o Omega usa `splice(2)` atraves de pipe. A verificacao de integridade ainda faz uma leitura sequencial do payload; o Zero-Copy elimina a copia intermediaria durante a transferencia de rede. HTTP/2, outros sistemas operacionais e falha na duplicacao do descritor usam fallback bufferizado.

## Replicacao interna entre nos

`POST /internal/v1/replication/chunks` recebe o payload cifrado bruto (`application/octet-stream`), com `x-omega-account-id` e `x-omega-cas-id`. A rota nao usa JWT de usuario: exige HMAC-SHA256 do segredo compartilhado do cluster, timestamp com tolerancia de cinco minutos e nonce de uso unico em memoria. A assinatura vincula metodo, caminho, timestamp, nonce, conta, CAS e hash SHA-256 do corpo. O receptor valida que o BLAKE3/CAS do payload cifrado corresponde ao identificador informado antes de persistir. O payload nunca e descriptografado no servidor.

A outbox local persiste cada CAS e a lista de peers pendentes, confirma entregas por peer e aplica retry exponencial limitado. Recebimentos de replicacao nao sao reenfileirados, evitando ciclos de replicacao.

## Arquivamento e recuperacao de packfiles

Com `OMEGA_ERASURE_ENABLED=true`, o worker de background processa somente packfiles fechados. Cada segmento recebe um arquivo de manifesto e seis shards Reed-Solomon (4 dados + 2 paridade) em `OMEGA_DATA_DIR/erasure/segment-{id}`. O manifesto registra tamanho original, BLAKE3 do packfile e hashes individuais dos shards. A inicializacao verifica os arquivos; se o packfile estiver ausente ou divergente, reconstrui-o com quatro shards validos antes de abrir o gerenciador de segmentos. O GC remove os sidecars do segmento removido.
