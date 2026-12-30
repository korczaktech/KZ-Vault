# Fronteiras de integracao com Alpha Core

Este documento separa contratos implementados na Fase 3 dos contratos planejados para fases posteriores.

## Responsabilidades

### Alpha Core

- Autenticar e autorizar aplicacoes e contas.
- Manter metadados logicos e referencias de arquivos.
- Efetivar commits por chave de idempotencia.
- Responder se blocos candidatos a coleta ainda possuem referencias ativas.

### Omega

- Persistir e servir os bytes dos blocos.
- Manter indice fisico local.
- Informar conclusao de persistencia ao Alpha Core.
- Solicitar verificacao de orfandade antes de apagar dados.

## Fluxos por fase

### Commit — implementado na Fase 3

1. O cliente envia os chunks e o manifesto ao Omega.
2. Omega valida a disponibilidade dos chunks.
3. Depois de persistir o manifesto, Omega notifica Alpha Core de forma assincrona.
4. A notificacao leva uma chave de idempotencia estavel.
5. Alpha Core efetiva o commit uma unica vez na colecao `commits_omega`.
6. O cliente pode chamar a rota de notificacao para antecipar a tentativa; o registro HTTP do commit ja informa o estado local e a pendencia do callback.

### Garbage Collection — planejado para a Fase 4

### Garbage Collection

1. Um lease expirado torna um bloco elegivel para verificacao, nao para exclusao imediata.
2. Omega agrupa candidatos.
3. Omega chama `POST /gc/verify-orphans` no Alpha Core.
4. Somente blocos confirmados como sem referencias ativas podem ser removidos.
5. Falhas ou respostas ambiguas mantem os dados preservados.

## Requisitos transversais

- API versionada e autenticada.
- Timeouts explicitos.
- Retry com backoff exponencial para falhas transientes.
- Idempotencia nas operacoes repetiveis.
- Correlacao por identificador de requisicao.
- Nenhuma dependencia direta do Omega em colecoes MongoDB internas do Alpha Core.

## Contrato implementado na Fase 3

Omega envia commits para `POST /api/v1/armazenamento/commits` no Alpha Core. A rota passa pelo Gateway existente e exige JWT HS256, assinatura Ed25519 versao 1, nonce unico, versao de aplicativo permitida e permissao `gateway:acessar`. O handler tambem exige a permissao `omega:commit:all` e aplicativo `vault`.

Corpo do callback:

- `account_id`: sujeito da conta cujo manifesto foi confirmado no Omega.
- `idempotency_key`: chave estavel do commit.
- `manifest`: manifesto validado pelo Omega.
- `manifest_hash`: BLAKE3 do manifesto serializado no Omega.
- `created_at_unix`: instante de persistencia do commit.

O Alpha Core grava em `commits_omega` com indice unico composto por `account_id` e `idempotency_key`. Repeticoes com o mesmo hash retornam sucesso idempotente; a mesma chave com hash divergente retorna HTTP 409. O endpoint nao recebe bytes dos chunks nem chaves de criptografia.

A configuracao do Omega precisa conter um JWT de servico com `gateway:acessar`, `omega:commit:all` e `omega:auth:validate`, mais uma chave privada Ed25519 cuja chave publica esteja registrada para o aplicativo `vault` no Alpha Core. O token e emitido por `POST /api/v1/privado/armazenamento/servico/token`, protegido por sessao de fundador e `identidade:gerenciar`. A identidade de servico nao deve ser a chave privada de um usuario final.

O cliente WASM assina cada chamada com `assinar_requisicao`, usando a semente Ed25519 do aplicativo, o JWT, o hash do corpo e um nonce criptografico. Omega valida a assinatura localmente e consulta `POST /api/v1/gateway/introspect` para verificar JWT, emissor, audiencia, expiracao, versao permitida, chave cadastrada e revogacao. O segredo HS256 permanece exclusivamente no Alpha Core; o cache de introspeccao no Omega tem TTL maximo de 30 segundos.

A identidade do aplicativo e `vault`; a versao inicial integrada e `0.1.0`. O `identificador` armazenado no Alpha Core e o mesmo valor enviado como `ALPHA_CORE_KEY_ID` (claim `chave_id` e cabecalho `x-chave-id`). Nao confundir esse identificador com o nome do aplicativo.

A especificacao HTTP completa, incluindo rotas, payloads, codigos e variaveis de ambiente, esta em [PROTOCOLO-HTTP.md](PROTOCOLO-HTTP.md).


## Hash canonico do manifesto

Omega e Alpha Core calculam o BLAKE3 sobre JSON canonico do manifesto. Antes da serializacao, ambos convertem o objeto para uma arvore JSON e ordenam recursivamente as chaves de todos os objetos; a ordem dos arrays e preservada. O hash e hexadecimal minusculo de 64 caracteres. O vetor de teste compartilhado esta nos testes de `omega-server` e `armazenamento` e deve permanecer identico nos dois repositorios.

## CORS do cliente web

O Omega responde preflight OPTIONS com CORS restrito a `OMEGA_CORS_ORIGINS`. Configure o valor como lista de origens exatas da interface publicada. Os metodos autorizados sao GET, POST e PUT; os cabecalhos da API sao aceitos pelo middleware. Credenciais por cookie nao sao habilitadas.
