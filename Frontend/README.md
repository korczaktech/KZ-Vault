# Vault — interface web

Frontend do Vault, produto da Korczak Technologies. A interface inicia em modo local/visitante e não apresenta organizações, pessoas, documentos, anotações, espaços, cotas, hashes, assinaturas ou atividades fictícias.

## Estado atual

- Página local sem dados de demonstração.
- Aviso abaixo do cabeçalho com acesso ao login.
- Tela básica de login preparada, sem simular autenticação.
- Navegação livre no modo local: todas as áreas e ferramentas podem ser exploradas, mas operações que utilizam recursos protegidos exigem autenticação.
- Páginas próprias de Termos de Uso e Política de Privacidade.
- Modelos de domínio e adaptador de integração preparados para o Alpha Core.
- Preferências visuais (tema e densidade) permanecem locais; dados de negócio não são persistidos no navegador.
- Links externos para Vault, Meet, Nexus, Nexa, Korvo, Veya, Web, Formly, Chrona, Pulse, Acta, Memo, People e Klash usam `https://{app}.korczaktech.com.br`.
- Nenhuma chave privada, credencial de serviço ou segredo do Alpha Core é incluído no frontend.

## Camada de dados

`app.js` define modelos validados de organizações, espaços, perfis, documentos e anotações, além de repositórios que delegam operações ao cliente Alpha Core. As rotas são injetadas por configuração (`window.VAULT_ALPHA_CONFIG`) quando o contrato oficial de API de contas/metadados existir. Nenhuma rota de autenticação ou CRUD foi inventada nesta etapa. Até lá, as operações retornam indisponibilidade explícita.

Os bytes e chunks dos arquivos continuam sob responsabilidade do Omega. Metadados lógicos, organizações, espaços, perfis, anotações, permissões e referências pertencem ao Alpha Core, conforme os contratos existentes.

## Limite conhecido

A autenticação real e a persistência remota ainda não podem funcionar: o Alpha Core ainda não disponibilizou o contrato de sessão de usuário final e os endpoints de metadados do Vault. O formulário não envia nem armazena credenciais.

## Validação

O workflow raiz `.github/workflows/frontend-ci.yml` valida o HTML, verifica a sintaxe JavaScript e executa testes automatizados dos modelos e do adaptador, sem clonar o motor Omega.

## Executar

Abra `index.html` ou execute `python3 -m http.server 8000` nesta pasta e acesse `http://localhost:8000`.
