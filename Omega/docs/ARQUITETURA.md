# Arquitetura do Omega

## Objetivo

Omega e o motor de armazenamento distribuido da Korczak Technologies. O motor e o cliente sao escritos em Rust; o cliente pode ser compilado para WebAssembly.

## Separacao de responsabilidades

- **Omega (Data Plane):** recebe e persiste blocos, mantem o indice local e atende leituras.
- **Alpha Core (Control Plane):** permanece responsavel pelas identidades, autorizacoes e referencias logicas dos arquivos.
- **Cliente WASM:** executa chunking e operacoes criptograficas no lado do cliente.
- **Frontend:** distribuicao estatica pelo GitHub Pages.

## Fase 1 — Motor de armazenamento

O nucleo implementa tres componentes:

1. **Packfiles append-only:** registros binarios versionados sao anexados a arquivos `packs/pack-<16 digitos hexadecimais>.pack`. A criacao usa exclusividade; nenhum segmento existente e reaberto para escrita depois de reiniciar o processo.
2. **Gerenciador de segmentos:** considera somente arquivos regulares com nome canonico, cria identificadores sequenciais e rotaciona quando o proximo registro ultrapassaria `max_segment_size`. Um registro individual maior que esse limite pode ocupar sozinho um segmento, desde que respeite `max_block_size`.
3. **Indice redb:** `index.redb` mapeia a chave composta por conta e identificador do bloco para segmento, offset, tamanho e checksum. As entradas sao confirmadas em transacoes redb.

A leitura valida os limites do registro contra o tamanho fisico do segmento antes de alocar o payload. Em seguida valida assinatura, versao, campos reservados, identificador, conta, comprimento registrado e checksum BLAKE3. O checksum protege o payload persistido.

### Validacao da Fase 1

Os testes automatizados cobrem:
- Rotacao quando registros individuais cabem no segmento, incluindo a fronteira exata do limite.
- Registro maior que o limite do segmento ocupando segmento exclusivo.
- Reinicializacao iniciando novo segmento, preservando byte a byte os segmentos anteriores.
- Rejeicao de segmentos truncados antes da leitura/alocacao do payload.
- Ignorar arquivos e diretorios que nao correspondem a segmentos regulares canonicos.
- Escritas concorrentes na mesma instancia sem colisao de identificadores ou perda de dados.
- Persistencia do indice e recuperacao dos blocos apos reabrir o armazenamento.
- Isolamento de consulta por conta, rejeicao de configuracao invalida e deteccao de corrupcao no cabecalho e no payload.


## Fase 2 — Criptografia e deduplicacao

### Derivacao de material criptografico

A chave mestra da conta e fornecida pelo cliente como exatamente 32 bytes. O tipo `AccountMasterKey` zera sua memoria Rust ao ser descartado; o Omega nao persiste a chave mestra.

Para cada chunk:

1. Calcula-se `plaintext_hash = BLAKE3(plaintext)`.
2. O identificador CAS e derivado com BLAKE3 keyed usando a chave mestra, o identificador da conta e o dominio `omega/account-cas-content-id/v1`.
3. A chave ChaCha20 e derivada com BLAKE3 keyed usando a mesma vinculacao a conta e o dominio `omega/chunk-encryption-key/v1`.
4. O nonce de 96 bits e derivado separadamente com BLAKE3 keyed, incluindo a conta, e o dominio `omega/chunk-encryption-nonce/v1`.
5. O AAD vincula o dominio do formato e o identificador CAS.

Os dominios independentes impedem reutilizar a mesma saida derivada para papeis diferentes. O identificador CAS e keyed por conta; o hash simples do plaintext nao e armazenado como identificador publico.

**Regra de uso:** a cifragem convergente e deterministica. O cliente deve consultar o CAS antes de cifrar e reutilizar o bloco existente quando houver correspondencia. Nao use a funcao de cifragem como cifragem generica de mensagens arbitrarias nem volte a cifrar um chunk que ja foi encontrado no CAS. O identificador revela igualdade de chunks dentro da mesma conta, que e a propriedade necessaria para deduplicacao.

### Formato do bloco cifrado

O payload cifrado possui:

| Campo | Tamanho |
|---|---:|
| Versao do formato | 1 byte |
| Identificador CAS keyed | 32 bytes |
| Ciphertext ChaCha20-Poly1305, incluindo tag | Variavel |

O identificador e autenticado como AAD. Na leitura pelo cliente, o WASM valida a tag AEAD e recalcula o identificador CAS a partir do plaintext recuperado. O Data Plane armazena e devolve o payload opaco.

### Deduplicacao CAS por conta

A tabela `omega_cas` no redb mapeia uma chave composta por comprimento da conta, identificador da conta e identificador CAS keyed para o BlockId fisico. O registro de bloco, a entrada CAS e o fingerprint do conjunto CAS sao confirmados na mesma transacao redb. Indices anteriores sem o fingerprint sao migrados na abertura, calculando-o a partir das chaves existentes.

A escrita e serializada no processo para impedir que duas operacoes concorrentes da mesma instancia gravem o mesmo CAS ao mesmo tempo. Uma correspondencia CAS retorna o BlockId existente sem anexar outro registro. Contas distintas possuem namespaces CAS distintos.

A interface de producao de `Storage` nao recebe plaintext nem chave mestra. `put_encrypted_payload` extrai o identificador do cabecalho versionado e persiste o ciphertext opaco. `contains_cas` confirma a existencia no indice redb; `might_contain_cas` oferece somente a consulta probabilistica. Os caminhos que recebem plaintext e chave mestra existem apenas nos testes.

### Chunking incremental

O algoritmo FastCDC (perfil v2020) divide o arquivo em chunks content-defined. Os limites padrao sao 64 KiB minimo, 256 KiB medio e 1 MiB maximo. Os parametros devem permanecer estaveis entre edicoes do mesmo arquivo para maximizar a reutilizacao.

No cliente, `SessaoChunking` recebe fragmentos de `File.stream()` em chamadas sucessivas. O algoritmo FastCDC v2020 retém somente uma janela limitada a duas vezes `max_size` e emite pares offset/tamanho quando os limites ficam estaveis. O cliente le cada `File.slice()`, deriva o identificador CAS com `identificador_cas`, consulta o armazenamento e chama `cifrar_chunk` apenas quando o chunk esta ausente. Assim, o arquivo inteiro nao precisa ser carregado na memoria e edicoes reutilizam os chunks inalterados. `Storage::put_file` e `Storage::put_reader` permanecem como auxiliares exclusivos dos testes. Manifestos de arquivo e commits atomicos pertencem a Fase 3.

### Bloom Filter

O Bloom Filter e um indice probabilistico auxiliar sobre as chaves CAS:

- `bloom.bin` versao 2 persiste dimensao, quantidade de hashes, quantidade de itens, fingerprint do conjunto CAS, bits e checksum BLAKE3. Versoes antigas sao descartadas e reconstruidas.
- A persistencia usa arquivo temporario, sincronizacao e renomeacao.
- O redb mantem um fingerprint incremental do conjunto CAS na mesma transacao que grava cada entrada. Na inicializacao, o filtro so e aceito quando contagem e fingerprint correspondem ao indice autoritativo; divergencia, checksum invalido, formato invalido ou arquivo ausente provoca reconstrucao.
- A consulta positiva e sempre confirmada no indice CAS. Falso positivo nunca significa que o chunk existe.
- Uma interrupcao depois do commit CAS e antes da persistencia do Bloom causa divergencia do fingerprint e reconstrucao na proxima inicializacao. O fingerprint tambem detecta filtro divergente com a mesma contagem.

### Interface WebAssembly

O cliente WASM expoe `identificador_cas`, cifragem e decifragem autenticada. `SessaoChunking` recebe fragmentos de `File.stream()` em chamadas sucessivas e devolve somente limites estaveis; o buffer interno e limitado a duas vezes `max_size`. O cliente usa os offsets para obter cada `File.slice()`, consulta `contains_cas` e chama `cifrar_chunk` antes do envio somente quando o chunk esta ausente. A chave mestra e passada pelo chamador e nao e armazenada no modulo.

O armazenamento oferece `put_encrypted_payload`, que recebe o payload ja cifrado pelo WASM, extrai o identificador CAS do cabecalho e persiste os bytes opacos sem receber a chave mestra nem o plaintext. O Data Plane nao possui API de producao que aceite plaintext ou chave mestra. A autenticacao AEAD e validada pelo cliente na decifragem.

## Consistencia de escrita

A ordem de persistencia de um bloco e:

1. Construir o registro com identificador UUID e checksum BLAKE3.
2. Anexar o registro ao segmento ativo.
3. Executar `sync_data` no packfile.
4. Inserir a localizacao no indice, a chave CAS e atualizar o fingerprint autoritativo na mesma transacao redb.
5. Confirmar a transacao redb.
6. Atualizar o Bloom Filter em memoria, incluindo o fingerprint; a persistencia ocorre em `flush` ou ao descartar o armazenamento.

Se o processo falhar entre os passos 3 e 5, pode restar um registro sem entrada no indice. Esse registro nao e exposto por consultas; o segmento antigo nao e reutilizado depois de reiniciar. A coleta desses registros nao e feita nesta fase.

## Formato do registro Packfile

| Campo | Tamanho |
|---|---:|
| Magic `OMGP` | 4 bytes |
| Versao | 1 byte |
| Reservado | 3 bytes |
| Comprimento da conta | 2 bytes |
| UUID do bloco | 16 bytes |
| Comprimento do payload | 8 bytes |
| Checksum BLAKE3 | 32 bytes |
| Identificador da conta | Variavel |
| Payload | Variavel |

Todos os inteiros multibyte usam big-endian. O checksum cobre o payload persistido, cifrado ou nao.

## Limites

`StorageConfig` permite configurar `max_segment_size` e `max_block_size`. Os valores padrao sao 64 MiB. `max_block_size` limita o plaintext original; o registro cifrado pode acrescentar 49 bytes (versao, identificador CAS e tag AEAD). O tamanho maximo do identificador de conta e 65.535 bytes.

## Fronteira Alpha Core

- Alpha Core permanece autoridade para identidades, autorizacoes e referencias logicas.
- Omega nao acessa diretamente colecoes MongoDB do Alpha Core.
- A comunicacao autenticada e versionada com Alpha Core sera implementada na Fase 3.
- Leases e verificacao de orfaos pertencem a Fase 4.

## Fase 4 — Seguranca operacional e recuperacao

### Leases

Leases persistentes ficam em `OMEGA_DATA_DIR/leases`. Cada registro associa uma conta autenticada a um conjunto limitado de CAS e a um vencimento. A criacao e a liberacao sao sincronizadas com a entrada do GC por um mutex de processo; o registro atomico e sincronizado no disco. O lease e isolado por conta, tem TTL limitado e e recuperado/expirado na inicializacao. O GC nunca considera elegivel um CAS protegido por lease ativo.

### Garbage Collection conservador

O GC atua por segmento fechado e antigo, nao por exclusao de registro isolado. O inventario associa cada registro indexado ao segmento, conta e CAS. Registros sem CAS, segmentos ativos e dados recentes nunca sao elegiveis. O Omega tambem protege todos os CAS citados por commits locais cujo callback ainda nao foi confirmado. O Omega envia CAS em lotes limitados ao Alpha Core, que consulta `omega_referencias`, a colecao de manifestos atualmente ativos por conta e arquivo; o log imutavel `commits_omega` e mantido separado para idempotencia. A falha ou resposta invalida do Alpha Core aborta a coleta inteira antes de qualquer exclusao.

Um segmento so e elegivel quando todos os seus registros indexados possuem CAS, nenhum CAS esta protegido por lease ou por callback local pendente e o Alpha Core confirma que nenhum manifesto ativo o referencia. A exclusao de um arquivo grava um tombstone em `omega_referencias`; novos commits podem reativar a referencia, enquanto repeticoes antigas de idempotencia nao ressuscitam arquivos excluidos. O Omega remove as entradas BLOCKS/CAS e recalcula o fingerprint na mesma transacao redb; depois remove o packfile e reconstrui o Bloom Filter. Esse criterio e intencionalmente conservador: segmentos mistos permanecem intactos ate que todos os seus blocos possam ser coletados juntos.

### Recuperacao e integridade

Na inicializacao, Omega valida registros indexados, incluindo limites fisicos, cabecalho, conta, BlockId, tamanho e checksum BLAKE3. O mapeamento CAS tambem e verificado contra os blocos existentes e seu namespace. Corrupcao ou divergencia de dados referenciados interrompe a inicializacao (fail-closed), sem apagar dados potencialmente validos.

Se `index.redb` estiver ausente, Omega grava e sincroniza o marcador duravel `index.rebuild` antes de criar o banco. O indice e reconstruido pela leitura sequencial dos packfiles, validando cada cabecalho, conta, tamanho e checksum; entradas BLOCKS, CAS e fingerprint sao recriadas em transacoes redb. Caudas finais incompletas de escrita sao truncadas somente depois dos registros completos terem sido recuperados. O Bloom Filter so e carregado ou reconstruido depois da recuperacao do indice, usando contagem e fingerprint CAS autoritativos. O marcador e removido e o diretorio sincronizado apenas depois da reconstrucao concluida. Se ocorrer outro crash durante a recuperacao, o marcador permanece e a proxima inicializacao descarta o indice parcial e repete a reconstrucao.

Um indice vazio sem marcador e considerado um estado valido, pois pode representar uma coleta que ja confirmou a remocao logica no redb e sofreu crash antes de excluir o packfile. Nesse caso, o packfile sem referencias e removido, sem ser reindexado. Isso impede ressuscitar dados ja coletados. Arquivos de segmento que nao correspondem a registros indexados sao removidos apenas depois de a recuperacao do indice ter sido concluida com sucesso.

A exclusao de segmentos segue a ordem indice primeiro, arquivo depois. Um crash depois do commit redb e antes da remocao fisica deixa apenas um packfile sem referencias, que a proxima inicializacao elimina. Um crash antes do commit redb mantem o indice e os dados originais. O GC nunca apaga um segmento ativo.

## Itens fora das Fases 1 e 2

API HTTP, manifestos, validacao de arquivos, `409 MissingChunks`, commit idempotente, callback Alpha Core, leases, GC, HTTP Range, zero-copy, Erasure Coding e redundancia multi-no pertencem as fases posteriores.


## Fase 3 — Protocolo e integracao

O servidor Axum expoe as rotas documentadas em `PROTOCOLO-HTTP.md`. Todas as rotas de dados exigem JWT do Alpha Core e assinatura Ed25519 no formato `ALPHA-CORE-REQUEST-V1`; o sujeito autenticado define o namespace da conta. O Omega valida a assinatura e o nonce localmente, e consulta o endpoint de introspeccao do Alpha Core para validar emissor, audiencia, expiracao, versao, chave, permissoes e revogacao. O cache local de introspeccao dura no maximo 30 segundos. As chaves publicas de clientes, o identificador da identidade de servico e a versao autorizada sao compilados no repositorio; somente o JWT de servico e a semente privada Ed25519 ficam nos secrets do Render. O segredo HS256 permanece exclusivamente no Alpha Core.

O envio recebe exclusivamente payload cifrado pelo WASM. O cliente calcula o CAS, consulta `POST /api/v1/chunks/probe` e envia somente os payloads ausentes por `PUT /api/v1/chunks/{cas_id}`. A leitura por CAS devolve ciphertext opaco.

O manifesto exige chunks ordenados e contiguos, comprimento positivo e tamanho total consistente. Cada CAS e confirmado no indice redb autoritativo antes do commit. Um CAS ausente, inclusive em caso de falso positivo Bloom, produz `409 missing_chunks` com os identificadores faltantes.

O commit e persistido atomicamente por conta e `Idempotency-Key`. Uma repeticao identica retorna o registro original; uma chave reutilizada com manifesto divergente retorna 409. O registro pendente tambem funciona como outbox duravel.

Depois da persistencia local, o callback assinado e enviado ao Alpha Core em `POST /api/v1/armazenamento/commits`. O Alpha Core armazena metadados em `commits_omega` com indice unico por conta e chave. O worker do Omega repete falhas de rede, 429 e 5xx com backoff exponencial limitado a 60 segundos; o estado de entrega e persistido para retomada apos reinicializacao. O cliente pode chamar `POST /api/v1/commits/{key}/notify` para antecipar uma tentativa.

A identidade de servico do callback e da introspeccao usa chave Ed25519 propria, registrada no Alpha Core, e JWT emitido pela rota administrativa de provisionamento com `gateway:acessar`, `omega:commit:all` e `omega:auth:validate`. O manifesto e metadados atravessam o Control Plane; os bytes dos chunks e as chaves mestras nao.
