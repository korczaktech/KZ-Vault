# Vault — interface web
Frontend demonstrativo do Vault, produto da Korczak Technologies para armazenamento e organização de arquivos escolares.

## Escopo
- App shell responsivo, navegação, breadcrumb e busca.
- Visualizações em lista e grade; pastas navegáveis e arquivos mockados.
- Seleção múltipla, ações em lote, menus contextuais e inspector lateral.
- Metadados, hash BLAKE3, assinatura, Walled Garden e versões apenas ilustrativos.
- Criação local de pastas e documentos, filtros, ordenação, modais e notificações.

**Backend não implementado.** Persistência, permissões, hash real, assinatura, download, sincronização e dados de usuários são simulações. Não inserir dados reais de alunos.

## Executar
Abra index.html ou execute python3 -m http.server 8000 na raiz e acesse http://localhost:8000.

## Arquivos
- index.html: estrutura semântica e SVGs inline.
- styles.css: tokens visuais, layout e responsividade.
- app.js: estado local, dados mockados e interações.
- .github/workflows/ci.yml: validação.
- .github/workflows/pages.yml: publicação GitHub Pages.
