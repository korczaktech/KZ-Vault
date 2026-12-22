# Arquitetura do Omega

## Objetivo

Omega e o motor de armazenamento distribuido da Korczak Technologies. O motor e o cliente sao escritos em Rust; o cliente pode ser compilado para WebAssembly.

## Separacao de responsabilidades

- **Omega (Data Plane):** recebe e persiste blocos, mantem o indice local e atende leituras.
- **Alpha Core (Control Plane):** permanece responsavel pelas identidades, autorizacoes e referencias logicas dos arquivos.
- **Cliente WASM:** participa das operacoes de arquivo e, nas fases correspondentes, da derivacao criptografica.
- **Frontend:** distribuicao estatica pelo GitHub Pages.

## Fase 1 — Motor de armazenamento

O nucleo implementa tres componentes:

1. **Packfiles append-only:** registros binarios versionados sao anexados a arquivos `packs/pack-<id>.pack`. Arquivos existentes nunca sao reabertos para escrita depois de reiniciar o processo.
2. **Gerenciador de segmentos:** cria segmentos sequenciais e rotaciona antes de exceder o limite configurado. Um bloco maior que o limite do segmento pode ocupar sozinho um segmento, desde que respeite `max_block_size`.
3. **Indice redb:** `index.redb` mapeia a chave composta por conta e identificador do bloco para segmento, offset, tamanho e checksum. A gravacao do registro e sincronizada antes do commit da transacao redb.

A leitura valida assinatura, versao, campos reservados, identificador, conta, tamanhos e checksum BLAKE3. Blocos repetidos ainda sao gravados separadamente; deduplicacao pertence a Fase 2.

## Consistencia de escrita

A ordem de persistencia e:

1. Construir o registro com identificador UUID e checksum BLAKE3.
2. Anexar o registro ao segmento ativo.
3. Executar `sync_data` no packfile.
4. Inserir a localizacao e o checksum no redb.
5. Confirmar a transacao redb.

Se o processo falhar entre os passos 3 e 5, pode restar um registro sem entrada no indice. Esse registro nao e exposto por consultas; o segmento antigo nao e reutilizado depois de reiniciar. A coleta desses registros nao e feita nesta fase.

## Formato do registro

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

Todos os inteiros multibyte usam big-endian. O checksum cobre somente o payload.

## Limites

`StorageConfig` permite configurar `max_segment_size` e `max_block_size`. Os valores padrao sao 64 MiB. O tamanho maximo do identificador de conta e 65.535 bytes.

## Fronteira Alpha Core

- Alpha Core permanece autoridade para identidades, autorizacoes e referencias logicas.
- Omega nao acessa diretamente colecoes MongoDB do Alpha Core.
- A comunicacao autenticada e versionada com Alpha Core sera implementada na Fase 3.
- Leases e verificacao de orfaos pertencem a Fase 4.

## Itens fora da Fase 1

Criptografia, deduplicacao CAS, chunking, Bloom Filter, API HTTP, manifestos, commit idempotente, callback Alpha Core, leases, GC, HTTP Range, zero-copy e redundancia nao estao incluidos.
