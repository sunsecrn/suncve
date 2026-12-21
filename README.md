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

**Busca de CVEs:** texto (CVE, fornecedor, produto, descrição), faixa de CVSS, severidade, CWE (e categoria de vulnerabilidade), período de publicação, ecossistema (GitHub/WordPress/npm/Packagist), stars e tamanho do repositório, faixa de downloads, linguagem, e flags: tem exploit, tem repositório, tem commit de correção, tem template Nuclei, está no KEV (CISA), template pendente (comunidade), tem faixa de versão e tem comparação de versões (link `compare` validado entre a tag anterior e a corrigida; o detalhe da CVE mostra as faixas e os links com o selo da evidência). Também há filtro por faixa de EPSS (probabilidade de exploração) e ordenação por EPSS.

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
python scripts/create-manifest.py osv-versions      # OSV: faixas de versão, repos e WordPress
python scripts/create-manifest.py nvd-versions      # NVD: faixas dos CPEs (reserva)
python scripts/create-manifest.py version-compare   # tags → links de comparação validados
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

### Versões afetadas e comparação entre tags

A tabela `cves` tem quatro colunas para guardar, por CVE, a versão corrigida, a
última vulnerável e o link de comparação entre as duas tags. A Fase 0 criou a
estrutura; a Fase 1 preenche `list_version_ranges` a partir do CVE List V5, a
Fase 2 completa com o OSV e a Fase 3 com os CPEs da NVD, só onde nenhuma outra
fonte tem faixa. A Fase 4 acha as tags no repositório (`git ls-remote`), monta o
par "anterior → corrigida", valida e preenche `list_version_compare`.

| Coluna | Conteúdo |
|---|---|
| `exists_version_ranges` | 1 se algum item de `list_version_ranges` tem `fixed` ou `last_affected` |
| `list_version_ranges` | JSON: `[{"range_type", "introduced", "fixed", "last_affected", "source"}]` |
| `exists_version_compare` | 1 se `list_version_compare` tem pelo menos um item |
| `list_version_compare` | JSON: `[{"url", "method", "confidence"}]` |

- `range_type`: `SEMVER` · `ECOSYSTEM` · `GIT` · `custom`. `source` é uma lista
  aberta em kebab-case (`cvelist`, `osv-ghsa`, `nvd`…).
- `"0"`, `"*"`, `"n/a"`, `"unspecified"`, `""`, `"-"`, `"unknown"` e `"all"`
  viram `null`. Por isso
  `introduced = null` significa "desde a primeira versão ou desconhecido".
- `url` é `https://github.com/<owner>/<repo>/compare/<anterior>...<corrigida>`.
  `method` diz como a corrigida foi achada: `osv-git-tag` · `versao-declarada` ·
  `proxima-tag` · `tag-contains`. `confidence` é a evidência que validou o par, da mais forte para
  a mais fraca: `commit` · `osv-tag` · `mencao` · `estrutural` (ver Fase 4).
- Toda escrita passa por `databaseSQLite.setVersionData`, que valida os itens com
  `scripts/version_data.py`, remove duplicados e recalcula os `exists_*`. O
  `insertCVE` usa UPSERT, então essas colunas (e nuclei, KEV, EPSS) não são
  zeradas quando um delta da cvelistV5 republica o CVE.
- Limitação conhecida: um item de intervalo não diz a qual pacote ou produto
  pertence. Cada item descreve uma linha de versões por si (ex.: no kernel,
  `6.17 → 7.2` é a linha principal e `6.18 → 6.18.39` a estável 6.18); não use a
  união das faixas para decidir se uma versão de outra linha está afetada.

#### Fase 1: faixas do CVE List V5

`scripts/cvelist_versions.py` lê `containers.cna.affected[].versions` de cada
registro (função pura, autoteste com `--selftest`). Fontes gravadas:

| `source` | De onde vem |
|---|---|
| `cvelist` | bloco `cna` (inclui o texto `"All versions < V4.1.4"` da Siemens) |
| `cvelist-github-text` | operadores em texto no campo `version` (`">= 20.8.0, < 22.7.7"`, CNA do GitHub) |
| `cvelist-adp` | ADP da CISA, só quando o bloco `cna` não gerou nenhum item |

- Entradas descartadas: `status: unknown`; `versionType` `rpm`/`deb`; versões
  com formato de distro (`0:`, `.el9`, `+deb`…); itens de `affected[]` cujo
  produto é uma distro (RHEL, Oracle Linux, Amazon Linux, Ubuntu, Debian,
  Fedora, SUSE Linux). O filtro é pelo produto, não pelo fornecedor.
- `lessThan` vira `fixed`, `lessThanOrEqual` vira `last_affected`, e
  `changes[{at, status: unaffected}]` dá o `fixed`. Texto livre só é aceito com
  exatamente uma versão, sem "after"/"+"/">=" e sem qualificador ("3.3 Service
  Pack 1" não vira 3.3); no `lessThan`, "X or later" (Dell) é lido como a
  correção X. `version` igual ao `lessThan` (Chrome) vale como "< X".
- Versões não afetadas: `X ≤ "Y.*"` vira `introduced=Y, fixed=X`; `X ≤ "*"`
  vira `fixed=X`; uma versão solta só vira `fixed` ao lado de uma faixa afetada.
  A corrigida nunca é deduzida somando 1.
- Faixas `GIT` (hashes) só entram quando o CVE não tem nenhuma outra faixa com
  `fixed`/`last_affected` (evita duplicar o kernel Linux em hashes). Um
  `versionType: git` com tags em vez de hashes vira `custom`.
- `defaultStatus` é ignorado: só contam as entradas explícitas de `versions[]`.
- Itens sem `fixed` nem `last_affected` não são gravados.

Os deltas diários (passo `cves`) gravam as faixas de cada CVE republicado,
substituindo só os itens das fontes `cvelist*`; itens de outras fontes ficam.
No fim do passo, o log mostra quantos CVEs ganharam faixa e as entradas de
versão não reconhecidas mais comuns. Para os CVEs que já estavam no banco há um
backfill único, que o `db-snapshots.yml` roda logo depois de `cves`:

```bash
python scripts/create-manifest.py cvelist-versions --if-missing   # sai na hora se já foi feito
python scripts/create-manifest.py cvelist-versions --cvelist-zip caminho/all_CVEs.zip  # zip local
```

Ele baixa o zip `all_CVEs`, lê os JSON sem extrair tudo e grava o marcador
`cvelistV5-versions` na tabela `sources`.

#### Fase 2: OSV

O passo `osv-versions` (no `db-snapshots.yml`, logo depois de `advisories`) baixa
os zips do OSV por ecossistema
(`https://osv-vulnerabilities.storage.googleapis.com/<ecossistema>/all.zip`, ~620 MB
no total) e, só para CVEs que já estão no banco, faz três coisas. As regras de
leitura ficam em `scripts/osv_versions.py` (função pura, autoteste com `--selftest`).

1. **Faixas de versão** em `list_version_ranges`:

   | `source` | De onde vem |
   |---|---|
   | `osv-ghsa`, `osv-pysec`, `osv-go`, `osv-rustsec`, `osv-bit`, `osv-drupal`… | registros de pacotes (`osv-` + prefixo do id) |
   | `osv-git` | faixas `GIT` (hashes) desses mesmos registros |

   - Ecossistemas lidos: GIT, WordPress, npm, PyPI, Go, Maven, Packagist,
     RubyGems, NuGet, crates.io, Hex, Pub, GitHub Actions, SwiftURL, Hackage, opam,
     Julia e Bitnami. Ficam de fora distros, Linux (é o próprio CVE List
     convertido), Android (nível de patch, não tag) e OSS-Fuzz (sem CVE).
     Registros `MAL-*` e `withdrawn` são ignorados.
   - Os registros `CVE-*` do OSV são o CVE List convertido: as faixas de versão
     deles repetem a Fase 1 e são ignoradas (inclusive as do WordPress). As
     faixas de CPE que o osv.dev guarda neles (`extracted_events`, `CPE_RANGE`)
     são a NVD, que a Fase 3 lê direto: também são ignoradas.
   - Faixa aberta só usa `last_known_affected_version_range` quando é `<= X`.
     `0.0.0-0` (RustSec) vale como `introduced = null`.
   - Faixa igual a uma já gravada pelo CVE List não é repetida; a mesma faixa em
     várias fontes OSV fica uma vez (base nativa > `osv-ghsa` > `osv-bit`). Itens
     `nvd` não contam nessa comparação, porque a NVD é reserva.
   - Reserva: `osv-git` só entra quando não há nenhuma faixa que não seja GIT
     do CVE List ou de pacotes do OSV. Faixa `nvd` não derruba o `osv-git`: o hash
     da tag é o melhor dado para a comparação entre tags, e a faixa da NVD é mais
     fraca (produto incerto, muitas vezes só "até X").
   - O hash `fixed` de uma faixa `GIT` do OSV é o commit da **tag** da versão
     corrigida, não o commit do patch. Por isso ele não entra em `list_commit`.
   - A cada execução os itens `osv-*` de cada CVE são substituídos pelos novos, e
     os de CVEs que saíram do OSV são removidos. Se algum zip não baixar, as
     faixas não são mexidas naquela execução.
2. **Repositórios GitHub das faixas GIT**: cada `repo` do GitHub vira um vínculo
   em `cve_repositories` com `relation_type = 'osv-git'`. Repositório novo fica
   pendente para o passo `repos` verificar. Outros hosts (git.kernel.org,
   GitLab…) ficam de fora.
3. **WordPress pelo slug**: `WordPress:Plugin` liga a CVE a
   `wordpress.org/plugins/<slug>` e `WordPress:Theme` a
   `wordpress.org/themes/<slug>` (mesmo `ecosystem = 'wordpress'`), com
   `relation_type = 'package'`. O passo `wordpress` só traz métricas de plugins.

Os vínculos só acrescentam: um vínculo que já existia mantém o `relation_type`
dele.

```bash
python scripts/create-manifest.py osv-versions                     # baixa os zips
python scripts/create-manifest.py osv-versions --osv-dir pasta/    # usa pasta/<ecossistema>.zip
python scripts/osv_versions.py --selftest                          # valida o parser do OSV
```

#### Fase 3: NVD

O passo `nvd-versions` (no `db-snapshots.yml`, logo depois de `osv-versions`) lê
as faixas dos CPEs (`configurations`) do espelho público da NVD no GitHub,
[fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds), e
grava em `list_version_ranges` com `source = "nvd"` e `range_type = "custom"`. As
regras de leitura ficam em `scripts/nvd_versions.py` (autoteste com `--selftest`).

- Do CPE vulnerável: `versionStartIncluding` vira `introduced`,
  `versionEndExcluding` vira `fixed` e `versionEndIncluding` vira `last_affected`.
  `versionStartExcluding` sozinho vira `introduced = null`.
- Ficam de fora: versão exata sem faixa, `*` sem faixa, faixa só com início, CPE
  não vulnerável (como "roda em Windows" ou o hardware de um firmware), nós com
  `negate`, hardware (`cpe:2.3:h:`), as próprias distribuições Linux
  (`debian_linux`, `ubuntu_linux`, `fedora`, `enterprise_linux`, SUSE/openSUSE,
  Oracle e Amazon Linux) e CVEs rejeitadas. Softwares dessas empresas
  (`debian:dpkg`…) e o kernel ficam.
- **Reserva:** a NVD só entra em CVE sem nenhuma faixa não-GIT de outra fonte.
  Só os itens `nvd` são trocados; nada das outras fontes muda. A cada execução,
  CVEs com itens `nvd` que passaram a ter faixa de outra fonte (CVE List
  republicado, OSV novo) perdem os itens `nvd`. Os hashes `osv-git` ficam ao
  lado dos itens `nvd`.
- Faixas iguais de produtos diferentes viram um item só. O item não diz o
  produto: escolher o produto certo fica para a Fase 4.
- **Dia a dia:** lê `CVE-modified.json.xz` (o que mudou nos últimos 8 dias).
  **Carga completa** (um arquivo por ano, `CVE-YYYY.json.xz`, ~123 MB) na
  primeira vez, com `--full`, quando a última execução tem 7 dias ou mais (buraco
  na janela) ou quando a última completa tem 30 dias ou mais. O marcador fica em
  `sources.nvd-versions` (`last_updated` = data do arquivo lido,
  `base_release_file` = data da última completa).
- Cada arquivo só é gravado depois de lido inteiro e conferido (sha256 do `.meta`
  e `cve_count` do cabeçalho). Um ano que falhar não é mexido e o marcador não
  avança: a próxima execução refaz a completa.
- O log separa as CVEs com faixa pela qualidade da informação
  (`version_data.range_quality`): com versão corrigida (`fixed`), só "até X"
  (`last_affected`) ou só hash GIT, no total e nos itens `nvd`. Cerca de 58% das
  CVEs que só têm `nvd` ficam em "até X", que costuma ser a última versão testada
  quando a falha foi reportada, não a versão que corrigiu.

```bash
python scripts/create-manifest.py nvd-versions                     # dia a dia (ou completa, se precisar)
python scripts/create-manifest.py nvd-versions --full              # força a carga completa
python scripts/create-manifest.py nvd-versions --nvd-dir pasta/    # usa pasta/CVE-*.json.xz (+ .meta)
python scripts/nvd_versions.py --selftest                          # valida o parser da NVD
```

#### Fase 4: comparação entre tags

O passo `version-compare` (no `db-snapshots.yml`, depois de `update-fixes`)
preenche `list_version_compare`. Regras em `scripts/version_compare.py` (funções
puras, autoteste com `--selftest`).

- **Quem entra:** CVE com `exists_version_ranges = 1` e repositório GitHub em
  `cve_repositories` (sem PoC, sem `wordpress.org/…`, sem repo inexistente).
- **Tags:** `git ls-remote --tags` (sem API, timeout de 10 min; o kernel às vezes
  passa de 5). O git usa o `GITHUB_TOKEN` (no CI) ou o token do `gh` logado: sem
  token, o GitHub responde 401 depois de muitos pedidos. Erro de rede mantém os
  pares já validados. Cada tag vira esquema + versão:
  `v3.8.3`, `gnutls_3_8_3`, `nome-1.2.3`, `pkg@1.2.3`, ImageMagick `7.1.1-41`,
  OpenSSL `1_1_1w`, minio `RELEASE.2026-03-17T21-25-16Z`, ffmpeg `n7.0.1`. O nível
  de patch numerado (magento `2.4.4-p2`, checkmk `v2.2.0p20`, OpenSSH `V_9_8_P1`) e
  o GA do liferay (`7.4.3.108-ga108`) entram como mais um número da versão
  (`2.4.4` < `2.4.4-p1` < `2.4.4-p2`). `3.5` e `3.5.0` são a mesma versão;
  rc/beta/alpha/pre/dev são pré-release. Esquemas cujas tags apontam para o mesmo
  commit (`mysql-8.0.46` = `mysql-cluster-8.0.46`) contam como um só; se o hash do
  OSV é de um commit com rc e final (`v4.1.2-rc1` = `v4.1.2`), vale a final.
- **Par:** head = tag da versão corrigida; base = a maior versão estável menor
  que ela, no mesmo esquema (ordem de versão, não de data). A corrigida é o
  `fixed` declarado (`versao-declarada`), a tag cujo commit é o hash GIT `fixed`
  do OSV (`osv-git-tag`) ou, com só `last_affected`, a primeira tag estável
  depois dela (`proxima-tag`; nunca soma 1). Sem par por essas rotas, mas com
  commit de correção (link em `list_commit` ou hash GIT), a corrigida é a menor tag
  estável que contém o commit (`tag-contains`).
  - GnuTLS corrigida em 3.8.3 → `compare/3.8.2...3.8.3`. Última afetada 3.4.4 e
    próxima tag 3.5.0 → `compare/3.4.4...3.5.0`.
  - Uma correção por linha de release: backport em 2.4.10 e 3.1.2 dá
    `2.4.9...2.4.10` e `3.1.1...3.1.2`. Corrigida que abre linha nova (3.5.0) tem
    como base a última da linha anterior.
  - `fixed` vence `last_affected`; se houver tag entre a última afetada e a
    corrigida, a base é a tag logo antes da corrigida e a divergência vai para o
    log. Fontes divergentes na mesma linha: OSV > CVE List > NVD (empate: a menor
    corrigida). No máximo 10 pares por CVE e repositório.
  - Sem corrigida nem tag depois da última afetada: nenhum par.
- **Validação:** clone só de commits (`git fetch --filter=tree:0 --no-tags`, só
  as tags dos pares; todas as tags quando há `tag-contains`), apagado no fim. As
  provas usam `git log base..head`, os mesmos commits que a comparação de três
  pontos do GitHub mostra, mesmo quando a base não é ancestral da head (tags em
  branches de release). A `confidence` é a evidência mais forte:
  1. `commit`: um commit de correção da CVE (link `…/commit/<sha>` do mesmo repo
     em `list_commit` ou hash GIT `fixed`) está em `base..head`;
  2. `osv-tag`: o commit da head é o hash GIT `fixed` do OSV;
  3. `mencao`: uma mensagem de commit em `base..head` cita o ID da CVE ou um ID
     GHSA das referências dela;
  4. `estrutural`: nenhuma das anteriores, mas a base é ancestral da head, o
     repositório é da própria CVE (`fix_commit`, `osv-git`, `package` ou o repo
     que publicou o advisory em `/security/advisories/`; não só `referenced`) e a
     versão casou com um único commit de tag.
  Sem evidência, o par não é gravado.
- **Cache (`url_cache`, coluna `kind`):** as linhas da checagem de exploit são
  `kind = 'exploit'`. A Fase 4 grava `tags` (repositório e data do último
  ls-remote), `compare-cve` (`https://github.com/o/r#CVE-X`: resultado, impressão
  digital da entrada e pares montados) e `compare`
  (`…/compare/a...b#CVE-X`: evidência). Positivo vale para sempre; uma CVE só é
  refeita quando a faixa, os commits ou as relações mudam, ou quando um negativo
  vence: tag não encontrada ou sem correção em 14 dias, sem prova em 30, erro em
  2. Mudar a regra (`RULES_VERSION`) refaz os negativos. O ls-remote só roda nos
  repositórios com CVE pendente.
- Depois da rede, uma passada sem rede regrava `list_version_compare` de todas
  as CVEs elegíveis a partir do cache e apaga a das que deixaram de ser elegíveis.
- No CI o passo tem 60 minutos de rede (`--compare-budget 60`); o que sobra fica
  para o dia seguinte. A carga inicial roda sem limite pelo `manual-db-snapshot.sh`.

```bash
python scripts/create-manifest.py version-compare                       # incremental, sem limite
python scripts/create-manifest.py version-compare --compare-budget 60   # como no CI
python scripts/create-manifest.py version-compare --full                # refaz tudo, mantém os positivos
python scripts/create-manifest.py version-compare --compare-repos gnutls/gnutls   # teste
python scripts/version_compare.py --selftest                            # valida as regras do par
```

Para medir a linha de base (só leitura):

```bash
python scripts/version_data.py --selftest                       # valida as regras do formato
python scripts/cvelist_versions.py --selftest                   # valida o parser do CVE List
python scripts/create-manifest.py version-baseline --cvelist-sample 0     # só o banco, sem rede
python scripts/create-manifest.py version-baseline --cvelist-sample 20000 \
  --baseline-output data/version-baseline.json                  # + amostra da cvelistV5
```

O `scan-metadata.json` de cada snapshot também traz `version_data`, com as
contagens de `exists_version_ranges` e `exists_version_compare` e o total de
bytes de cada lista (`bytes_version_ranges`, `bytes_version_compare`).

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
