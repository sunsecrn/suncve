# SunCVE

Dashboard para pesquisa e análise de CVEs (Common Vulnerabilities and Exposures).

## Tech Stack

- **Framework** - [Next.js 16](https://nextjs.org)
- **Language** - [TypeScript](https://www.typescriptlang.org)
- **Styling** - [Tailwind CSS v4](https://tailwindcss.com)
- **Components** - [Shadcn UI](https://ui.shadcn.com)
- **Database** - SQLite (sql.js) para dados de CVEs
- **Internationalization** - [next-intl](https://next-intl.dev) (PT-BR / EN)
- **State Management** - [Zustand](https://zustand-demo.pmnd.rs)
- **Tables** - [Tanstack Data Tables](https://tanstack.com/table)

## Features

- 🔍 **Pesquisa de CVEs** - Busca textual e filtros avançados (severidade, CVSS, CWE, ecossistema, exploit, KEV, Nuclei e mais)
- 📦 **Busca de repositórios** - Repositórios GitHub vinculados a CVEs, com stars, downloads, ecossistema e commits de correção; modal de detalhes
- 📊 **Dashboard** - Estatísticas, gráficos e CVEs críticas com tags de origem (exploit, commit, Nuclei, KEV) ao lado do CVSS
- 🧩 **Enriquecimento multi-fonte** - Cada CVE cruzada com Nuclei, Wordfence, CISA KEV, PoCs, commits de correção e pacotes (npm/Packagist/WordPress)
- 🎯 **Templates Nuclei** - Cada CVE mapeada para os templates do [Nuclei](https://github.com/projectdiscovery/nuclei-templates) que a detectam (filtro, badge e link)
- 🤖 **API & MCP local** - Interface read-only "de máquina" sobre o SQLite (HTTP + [MCP](https://modelcontextprotocol.io)), para rodar localmente
- 🌐 **Internacionalização** - Suporte para Português e Inglês
- 🎨 **Temas** - Múltiplos temas de cores
- 📱 **Responsivo** - Funciona em desktop e mobile
- 🚀 **Static Export** - Deploy em GitHub Pages

## Fontes de dados

As CVEs são construídas e enriquecidas cruzando múltiplas fontes públicas:

| Fonte | O que agrega |
|-------|--------------|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Base de CVEs — metadados, descrição, CVSS, CWE e produtos afetados |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | Enriquece (e cria) CVEs — referências, CVSS, CWE e pacotes afetados |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Provas de conceito / exploits públicos |
| [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates) | Templates de detecção que cobrem a CVE |
| [Wordfence Nuclei CVE](https://github.com/topscoder/nuclei-wordfence-cve) | Templates Nuclei da Wordfence (identificados pela fonte) |
| [Missing CVE Nuclei Templates](https://github.com/edoardottt/missing-cve-nuclei-templates) | Indicador de "template pendente" (CVE sem template oficial) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilidades exploradas conhecidas — data de inclusão, prazo e uso em ransomware |
| [EPSS Scores](https://github.com/empiricalsec/epss_scores) | [EPSS](https://www.first.org/epss/) — probabilidade de exploração nos próximos 30 dias e percentil |
| [npm](https://www.npmjs.com) · [Packagist](https://packagist.org) · [WordPress](https://wordpress.org/plugins/) | Ecossistema do pacote, downloads e instalações ativas |

## Filtros disponíveis

**Busca de CVEs:** texto (CVE, fornecedor, produto, descrição), faixa de CVSS, severidade, CWE (e categoria de vulnerabilidade), período de publicação, ecossistema (GitHub/WordPress/npm/Packagist), stars e tamanho do repositório, faixa de downloads, linguagem, e flags: tem exploit, tem repositório, tem commit de correção, tem template Nuclei, está no KEV (CISA) e template pendente (comunidade). Também há filtro por faixa de EPSS (probabilidade de exploração) e ordenação por EPSS.

**Busca de repositórios:** texto, ecossistema, linguagem, stars, tamanho, downloads, instalações ativas (WordPress) e flags: tem CVEs e tem commit de correção.

## Getting Started

**Pré-requisitos**: Node.js >=20.9.0 (preferir 22, ver `.nvmrc`), [gh CLI](https://cli.github.com) autenticado.

```bash
# Instalar dependências
npm install

# Provisionar banco de dados de CVEs (~141 MB)
bash scripts/setup-db.sh

# Rodar em desenvolvimento
npm run dev

# Build para produção
npm run build

# Build para GitHub Pages
npm run build:gh-pages
```

Sem o banco de dados, a UI renderiza mas não exibe dados de CVEs ou repositórios.

Acesse http://localhost:3000 para ver a aplicação.

## API & MCP local

Além da UI web, o projeto inclui um pacote **isolado e read-only** em [`local-api/`](local-api/README.md)
que expõe os mesmos dados como **API HTTP** e **servidor [MCP](https://modelcontextprotocol.io)**.
É opcional e não afeta o site: basta baixar o último snapshot do SQLite e rodar localmente
para consumir as CVEs de forma "de máquina" (scripts, integrações, agentes de IA).

```bash
cd local-api
npm install
npm run db:download        # baixa o último snapshot -> ./data/source.sqlite
npm run start:api          # HTTP em http://localhost:8787
npm run start:mcp          # servidor MCP (stdio)
```

Consulte [`local-api/README.md`](local-api/README.md) para a lista completa de
endpoints, as 15 tools MCP e a configuração do cliente (ex.: Claude Desktop).

## Pipeline de dados & enriquecimento

O banco é construído/enriquecido por `scripts/create-manifest.py` (executado
diariamente pelo workflow `db-snapshots.yml`). O comando aceita subcomandos por
fonte, por exemplo:

```bash
python scripts/create-manifest.py cves              # base de CVEs (cvelistV5)
python scripts/create-manifest.py advisories        # GitHub Advisory Database
python scripts/create-manifest.py pocs              # PoC-in-GitHub
python scripts/create-manifest.py nuclei            # templates Nuclei
python scripts/create-manifest.py wordfence-nuclei  # templates Nuclei da Wordfence
python scripts/create-manifest.py missing-templates # indicador de template pendente
python scripts/create-manifest.py kev               # catálogo CISA KEV
python scripts/create-manifest.py epss              # scores EPSS (empiricalsec/epss_scores)
python scripts/create-manifest.py npm               # metadados npm (downloads)
python scripts/create-manifest.py packagist         # metadados Packagist
```

O enriquecimento **Nuclei** mapeia cada CVE aos seus templates via uma única
chamada à **Git Trees API** do repositório `projectdiscovery/nuclei-templates`
(sem clonar/baixar templates), guardando o link em `cves.list_nuclei`. Templates
da **Wordfence** entram na mesma lista, marcados com `source: "wordfence"`.

### Versões afetadas e comparação entre tags (Fase 0)

A tabela `cves` tem quatro colunas para guardar, por CVE, a versão corrigida, a
última vulnerável e o link de comparação entre as duas tags. Na Fase 0 elas
existem mas **ainda não são preenchidas**: a coleta vem nas fases seguintes
(1: CVE List/GHSA; 2: OSV; 3: resolvedor de tags com `git ls-remote`).

| Coluna | Conteúdo |
|---|---|
| `exists_version_ranges` | 1 se algum item de `list_version_ranges` tem `fixed` ou `last_affected` |
| `list_version_ranges` | JSON: `[{"range_type", "introduced", "fixed", "last_affected", "source"}]` |
| `exists_version_compare` | 1 se `list_version_compare` tem pelo menos um item |
| `list_version_compare` | JSON: `[{"url", "method", "confidence"}]` |

- `range_type`: `SEMVER` · `ECOSYSTEM` · `GIT` · `custom`. `source` é uma lista
  aberta em kebab-case (`cvelist`, `osv-ghsa`, `nvd`…).
- `"0"`, `"*"`, `"n/a"`, `"unspecified"` e `""` viram `null`. Por isso
  `introduced = null` significa "desde a primeira versão ou desconhecido".
- `url` é `https://github.com/<owner>/<repo>/compare/<a>...<b>`. `method`:
  `osv-git-tag` · `versao-declarada` · `proxima-tag` · `tag-contains`.
  `confidence`: `validada` · `alta` · `media` · `baixa`.
- Toda escrita passa por `databaseSQLite.setVersionData`, que valida os itens com
  `scripts/version_data.py`, remove duplicados e recalcula os `exists_*`. O
  `insertCVE` usa UPSERT, então essas colunas (e nuclei, KEV, EPSS) não são
  zeradas quando um delta da cvelistV5 republica o CVE.
- Limitação conhecida: um item de intervalo não diz a qual pacote ou produto
  pertence.

Para medir a linha de base (só leitura):

```bash
python scripts/version_data.py --selftest                       # valida as regras do formato
python scripts/create-manifest.py version-baseline --cvelist-sample 0     # só o banco, sem rede
python scripts/create-manifest.py version-baseline --cvelist-sample 20000 \
  --baseline-output data/version-baseline.json                  # + amostra da cvelistV5
```

O `scan-metadata.json` de cada snapshot também traz `version_data`, com as
contagens de `exists_version_ranges` e `exists_version_compare`.

### Snapshot manual (local)

Quando o `db-snapshots.yml` não cabe no limite de 6h do GitHub Actions (por
exemplo, depois de muitos dias parado, com centenas de deltas do cvelistV5 em
atraso), o mesmo pipeline pode rodar localmente e publicar o resultado no
release `db-snapshots`:

```bash
bash scripts/manual-db-snapshot.sh --pause-schedule
```

Requer `gh` autenticado (`gh auth login`), `python3`, `git`, `tar`, `curl` e
`jq`. O script cria o venv `.venv-db/`, baixa o snapshot mais recente do
release e roda os mesmos passos do workflow. Em seguida valida o banco (mínimo
de 1000 CVEs, ajustável com `MIN_CVE_COUNT`), envia o novo snapshot, mantém os
3 mais recentes e dispara o `deploy.yml`.

- `--pause-schedule` desativa o `db-snapshots.yml` durante a execução e só o
  reativa quando tudo termina com sucesso.
- **Retomada:** se a execução for interrompida, rode o mesmo comando de novo. O
  script continua do `data/source.sqlite` local e pula os passos já concluídos
  (marcadores em `data/.local-run/state/`). Para recomeçar do zero, use `--fresh`.
- **Logs:** `data/.local-run/logs/run-<UTC>.log`.
- Outras opções: `--advisories-full` e `--batch-size N`.

## Estrutura do Projeto

```
src/
├── app/              # Next.js App Router
├── components/       # Componentes compartilhados
├── features/         # Módulos por feature
│   ├── search/       # Pesquisa de CVEs
│   ├── repositories/ # Pesquisa de repositórios
│   └── overview/     # Dashboard (estatísticas e gráficos)
├── i18n/             # Internacionalização
├── lib/              # Utilitários e configurações
│   └── sqlite/       # Integração com SQLite
└── hooks/            # Custom hooks

local-api/            # API HTTP + servidor MCP local (read-only, opcional)
scripts/              # Pipeline de dados (create-manifest.py) e utilitários de DB
```

## License

MIT
