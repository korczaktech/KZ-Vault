# Fronteiras de integracao com Alpha Core

Este documento registra os contratos que Omega precisara consumir ou expor. Ele nao representa uma API implementada.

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

## Fluxos planejados

### Commit

1. O cliente envia os chunks e o manifesto ao Omega.
2. Omega valida a disponibilidade dos chunks.
3. Depois de persistir o ultimo chunk, Omega notifica Alpha Core de forma assincrona.
4. A notificacao leva uma chave de idempotencia estavel.
5. Alpha Core efetiva o commit uma unica vez.
6. O cliente pode notificar o Control Plane para reduzir a latencia percebida na interface; a idempotencia evita duplicacao.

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

## Campos e codigos HTTP

Os esquemas JSON, os campos de autenticacao, os limites de lote e os codigos completos de erro ainda precisam ser definidos em conjunto com a API real do Alpha Core antes da Fase 3. Nao inventar compatibilidade com endpoints que ainda nao foram confirmados.
