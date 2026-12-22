# Arquitetura do Omega

## Objetivo

Omega e o motor de armazenamento distribuido da Korczak Technologies. O codigo do motor e do cliente e escrito em Rust; o cliente pode ser compilado para WebAssembly.

## Separacao de responsabilidades

- **Omega (Data Plane):** recebe e persiste blocos, mantem o indice local, atende leituras e executa tarefas de armazenamento.
- **Alpha Core (Control Plane):** permanece responsavel pelas identidades, autorizacoes e referencias logicas dos arquivos. Omega nao deve assumir o papel de provedor de identidade.
- **Cliente WASM:** prepara operacoes de arquivo e, conforme a arquitetura definida, participa da derivacao criptografica e da comunicacao com Omega e Alpha Core.
- **Frontend:** distribuicao estatica pelo GitHub Pages. A interface nao substitui os contratos do motor.

## Estrutura atual

```text
Omega/
  Cargo.toml
  rust-toolchain.toml
  crates/
    omega-core/
    omega-server/
    omega-wasm/
  docs/
```

### omega-core

Concentra tipos e contratos compartilhados. Nesta fundacao existe somente um identificador opaco de conta, com validacao basica. Nao ha persistencia ou formato de bloco implementado.

### omega-server

Ponto de entrada do processo de servidor. Nesta fase apenas confirma inicializacao; ainda nao abre portas nem expoe endpoints.

### omega-wasm

Fronteira inicial do cliente WebAssembly. A exportacao de versao comprova que o crate e compilavel como modulo WASM; nao implementa upload, chunking ou criptografia.

## Diretrizes de arquitetura

1. O armazenamento fisico pertence ao Omega.
2. Metadados de identidade e referencias logicas permanecem sob autoridade do Alpha Core.
3. A deduplicacao nunca atravessa contas diferentes.
4. O cliente nao deve precisar carregar um arquivo inteiro para suportar edicao incremental.
5. Operacoes de commit devem ser idempotentes.
6. O Garbage Collection deve confirmar ausencia de referencias no Alpha Core antes de remover blocos.
7. Packfiles fechados podem ser processados em background sem bloquear o caminho de leitura.
8. O motor deve permitir testes deterministas de persistencia, recuperacao e integridade.

## Contratos de integracao com Alpha Core

Os contratos abaixo sao fronteiras planejadas, nao endpoints implementados nesta fase:

- Confirmacao idempotente de commit, com chave de idempotencia.
- Callback assincrono do Omega apos persistir o ultimo chunk.
- Notificacao opcional do cliente para atualizacao rapida da interface.
- Verificacao em lotes de blocos candidatos a coleta por meio de `POST /gc/verify-orphans`.
- Respostas de autorizacao e referencias logicas fornecidas pelo Control Plane.

O Omega nao deve acessar diretamente colecoes internas do MongoDB do Alpha Core. A integracao ocorre por API autenticada e versionada.

## Decisoes pendentes antes das fases funcionais

- Selecionar redb ou Fjall por meio de benchmark e avaliacao de recuperacao.
- Formalizar versoes e esquemas dos contratos HTTP.
- Revisar o desenho de derivacao de chave e nonce antes da Fase 2, garantindo unicidade de nonce e separacao de dominios.
- Definir limites de tamanho, alinhamento e rotacao de segmentos.
- Definir topologia e politica de colocacao para redundancia multi-no.

Essas decisoes nao bloqueiam a fundacao estrutural, mas devem ser resolvidas antes dos componentes correspondentes entrarem em producao.
