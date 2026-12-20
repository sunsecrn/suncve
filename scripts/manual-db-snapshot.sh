#!/usr/bin/env bash
set -euo pipefail

# Reproduz localmente o workflow .github/workflows/db-snapshots.yml, publica o
# snapshot no release "db-snapshots" e dispara o deploy.yml.
#
# Pensado para quando o workflow estoura o limite de 6h do GitHub Actions
# (ex.: muitos deltas do cvelistV5 acumulados). Pode ser interrompido e rodado
# de novo: retoma do data/source.sqlite local e pula os passos já concluídos.
#
# Uso:
#   bash scripts/manual-db-snapshot.sh [--pause-schedule] [--advisories-full]
#                                      [--batch-size N] [--fresh]
#
#   --pause-schedule   desativa o db-snapshots.yml durante a execução (evita que
#                      o cron rode em paralelo) e reativa no fim, com sucesso.
#   --advisories-full  varredura completa do GitHub Advisory DB (igual ao input
#                      advisories_full do workflow).
#   --batch-size N     lote da verificação de repositórios (padrão 200).
#   --fresh            descarta o estado local (data/source.sqlite e marcadores)
#                      e recomeça do snapshot mais recente do release.
#
# Variáveis: SNAPSHOT_TAG (db-snapshots), KEEP_SNAPSHOTS (3), MIN_CVE_COUNT
# (1000), PYTHON_BIN (python3, usado só para criar o venv .venv-db/).
# Logs: data/.local-run/logs/

SNAPSHOT_TAG="${SNAPSHOT_TAG:-db-snapshots}"
KEEP_SNAPSHOTS="${KEEP_SNAPSHOTS:-3}"
MIN_CVE_COUNT="${MIN_CVE_COUNT:-1000}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
REPO_BATCH_SIZE="${REPO_BATCH_SIZE:-200}"
SNAPSHOT_WORKFLOW="db-snapshots.yml"
DEPLOY_WORKFLOW="deploy.yml"

PAUSE_SCHEDULE=0
ADVISORIES_FULL=0
FRESH=0

usage() {
  sed -n '3,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pause-schedule) PAUSE_SCHEDULE=1 ;;
    --advisories-full) ADVISORIES_FULL=1 ;;
    --fresh) FRESH=1 ;;
    --batch-size)
      [[ $# -ge 2 ]] || { echo "[ERROR] --batch-size requires a value" >&2; exit 2; }
      REPO_BATCH_SIZE="$2"
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

RUN_DIR="data/.local-run"
STATE_DIR="${RUN_DIR}/state"
LOG_DIR="${RUN_DIR}/logs"
VENV_DIR=".venv-db"
mkdir -p "$STATE_DIR" "$LOG_DIR" public/db

LOG_FILE="${LOG_DIR}/run-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG_FILE") 2>&1

# Sem buffer: o log mostra o progresso real dos passos Python.
export PYTHONUNBUFFERED=1

log() { printf '[INFO] %s %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
warn() { printf '[WARN] %s %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
die() { printf '[ERROR] %s %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; exit 1; }

SCHEDULE_PAUSED=0
PUBLISHED=0
TMP_DIR=""

on_exit() {
  local code=$?
  [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] && rm -rf "$TMP_DIR"
  if [[ $code -ne 0 ]]; then
    warn "Execução interrompida (código ${code}). Log: ${LOG_FILE}"
    warn "Para retomar, rode o mesmo comando de novo: os passos concluídos serão pulados."
    if [[ $SCHEDULE_PAUSED -eq 1 && $PUBLISHED -eq 0 ]]; then
      warn "O workflow ${SNAPSHOT_WORKFLOW} continua DESATIVADO para não rodar a partir do snapshot antigo."
      warn "Se desistir da execução local, reative com: gh workflow enable ${SNAPSHOT_WORKFLOW} --repo ${REPO_SLUG:-<owner/repo>}"
    fi
  fi
}
trap on_exit EXIT

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Comando necessário não encontrado: $1"
}

for cmd in gh git tar curl jq "$PYTHON_BIN"; do
  require_cmd "$cmd"
done

if ! gh auth status >/dev/null 2>&1; then
  die "gh não está autenticado. Rode: gh auth login"
fi

REPO_SLUG="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  GITHUB_TOKEN="$(gh auth token)"
  export GITHUB_TOKEN
fi

log "Repo: ${REPO_SLUG}"
log "Release: ${SNAPSHOT_TAG} | manter: ${KEEP_SNAPSHOTS} | mínimo de CVEs: ${MIN_CVE_COUNT}"
log "Batch size (repos): ${REPO_BATCH_SIZE} | advisories --full: ${ADVISORIES_FULL}"
log "Log: ${LOG_FILE}"

# --- Execuções concorrentes do workflow ------------------------------------
ACTIVE_RUNS="$(
  gh run list --repo "$REPO_SLUG" --workflow "$SNAPSHOT_WORKFLOW" --limit 20 \
    --json databaseId,status \
    --jq '[.[] | select(.status != "completed")] | map(.databaseId | tostring) | join(" ")'
)"
if [[ -n "$ACTIVE_RUNS" ]]; then
  die "Há execuções do ${SNAPSHOT_WORKFLOW} em andamento ou na fila (${ACTIVE_RUNS}). Cancele ou aguarde antes de rodar localmente."
fi

if [[ $PAUSE_SCHEDULE -eq 1 ]]; then
  log "Desativando ${SNAPSHOT_WORKFLOW} durante a execução local..."
  gh workflow disable "$SNAPSHOT_WORKFLOW" --repo "$REPO_SLUG" 2>/dev/null \
    || log "(${SNAPSHOT_WORKFLOW} já estava desativado)"
  SCHEDULE_PAUSED=1
fi

# --- Ambiente Python ---------------------------------------------------------
if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  log "Criando venv ${VENV_DIR}..."
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
PY="${ROOT_DIR}/${VENV_DIR}/bin/python"
if ! "$PY" -c 'import requests, urllib3, bs4, cvss' >/dev/null 2>&1; then
  log "Instalando dependências Python no venv..."
  "$PY" -m pip install --quiet --upgrade pip
  "$PY" -m pip install --quiet requests urllib3 beautifulsoup4 cvss
fi

# --- Estado inicial ----------------------------------------------------------
if [[ $FRESH -eq 1 ]]; then
  log "--fresh: descartando estado local (data/source.sqlite e marcadores)."
  rm -f data/source.sqlite "${STATE_DIR}"/*.done
fi

if [[ -f data/source.sqlite ]]; then
  log "Retomando de data/source.sqlite local (sem baixar snapshot)."
  shopt -s nullglob
  done_steps=("${STATE_DIR}"/*.done)
  shopt -u nullglob
  if [[ ${#done_steps[@]} -gt 0 ]]; then
    log "Passos já concluídos: $(basename -a -s .done "${done_steps[@]}" | tr '\n' ' ')"
  fi
else
  rm -f "${STATE_DIR}"/*.done
  if ! gh release view "$SNAPSHOT_TAG" --repo "$REPO_SLUG" >/dev/null 2>&1; then
    log "Release ${SNAPSHOT_TAG} não existe; criando..."
    gh release create "$SNAPSHOT_TAG" --repo "$REPO_SLUG" \
      --title "DB Snapshots" \
      --notes "Rolling snapshots for incremental CVE DB state"
  fi

  LATEST_ASSET_NAME="$(
    gh release view "$SNAPSHOT_TAG" --repo "$REPO_SLUG" --json assets --jq '
      .assets
      | map(select(.name | test("^snapshot-.*\\.tar\\.gz$")))
      | sort_by(.createdAt) | reverse
      | .[0].name // ""'
  )"

  if [[ -n "$LATEST_ASSET_NAME" ]]; then
    log "Baixando snapshot mais recente: ${LATEST_ASSET_NAME}"
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/suncve-snapshot.XXXXXX")"
    gh release download "$SNAPSHOT_TAG" --repo "$REPO_SLUG" \
      --pattern "$LATEST_ASSET_NAME" --dir "$TMP_DIR"
    tar -xzf "${TMP_DIR}/${LATEST_ASSET_NAME}" -C .
    rm -rf "$TMP_DIR"; TMP_DIR=""
  else
    log "Nenhum snapshot no release; partindo do estado local."
  fi

  if [[ -f public/db/source_com_repositorios.sqlite.gz ]]; then
    log "Descompactando public/db/source_com_repositorios.sqlite.gz -> data/source.sqlite"
    mkdir -p data
    "$PY" - <<'PY'
import gzip
import shutil
from pathlib import Path

src = Path("public/db/source_com_repositorios.sqlite.gz")
tmp = Path("data/source.sqlite.partial")
with gzip.open(src, "rb") as f_src, tmp.open("wb") as f_dst:
    shutil.copyfileobj(f_src, f_dst, length=1024 * 1024)
tmp.replace("data/source.sqlite")
PY
  fi
fi

# --- Passos do pipeline (mesma ordem do db-snapshots.yml) ----------------
run_step() {
  local name="$1"; shift
  local marker="${STATE_DIR}/${name}.done"
  if [[ -f "$marker" ]]; then
    log "[${name}] já concluído, pulando."
    return 0
  fi
  log "[${name}] iniciando: $*"
  local start=$SECONDS
  "$@"
  touch "$marker"
  log "[${name}] concluído em $(( (SECONDS - start) / 60 )) min."
}

ADVISORIES_ARGS=()
[[ $ADVISORIES_FULL -eq 1 ]] && ADVISORIES_ARGS=(--full)

CM=(scripts/create-manifest.py)
run_step cves              "$PY" "${CM[@]}" cves --year-auto
run_step cvelist-versions  "$PY" "${CM[@]}" cvelist-versions --if-missing
run_step advisories        "$PY" "${CM[@]}" advisories "${ADVISORIES_ARGS[@]}"
run_step osv-versions      "$PY" "${CM[@]}" osv-versions
run_step nvd-versions      "$PY" "${CM[@]}" nvd-versions
run_step pocs              "$PY" "${CM[@]}" pocs
run_step nuclei            "$PY" "${CM[@]}" nuclei
run_step wordfence-nuclei  "$PY" "${CM[@]}" wordfence-nuclei
run_step missing-templates "$PY" "${CM[@]}" missing-templates
run_step kev               "$PY" "${CM[@]}" kev
run_step epss              "$PY" "${CM[@]}" epss
run_step wordpress         "$PY" "${CM[@]}" wordpress
run_step repos             "$PY" "${CM[@]}" repos --batch-size "$REPO_BATCH_SIZE"
run_step scan-manifests    "$PY" "${CM[@]}" scan-manifests
run_step osv-npm           "$PY" "${CM[@]}" osv-npm
run_step npm               "$PY" "${CM[@]}" npm
run_step packagist         "$PY" "${CM[@]}" packagist
run_step update-fixes      "$PY" "${CM[@]}" update-fixes
# Sem --compare-budget: a carga inicial da Fase 4 roda aqui inteira (no CI são 60 min).
run_step version-compare   "$PY" "${CM[@]}" version-compare
# Artefatos são sempre regerados: refletem o source.sqlite atual.
log "[build] gerando manifest + sqlite.gz..."
PYTHON_BIN="$PY" bash scripts/build-db-artifacts.sh

# --- Validação ---------------------------------------------------------------
TOTAL_CVES="$("$PY" -c 'import sqlite3; print(sqlite3.connect("data/source.sqlite").execute("SELECT COUNT(*) FROM cves").fetchone()[0])')"
log "Total de CVEs no snapshot candidato: ${TOTAL_CVES}"
if [[ "$TOTAL_CVES" -lt "$MIN_CVE_COUNT" ]]; then
  die "Snapshot abortado: só ${TOTAL_CVES} CVEs (< ${MIN_CVE_COUNT}). Estado do banco provavelmente incompleto."
fi
test -f public/db/manifest.json || die "public/db/manifest.json não foi gerado"
test -f public/db/source_com_repositorios.sqlite.gz || die "public/db/source_com_repositorios.sqlite.gz não foi gerado"

# --- Empacotar e publicar ---------------------------------------------------
to_token() {
  local t
  t="$(printf '%s' "${1:-unknown}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g')"
  printf '%s' "${t:-unknown}"
}
RANGE_FROM="$(jq -r '.scan_metadata.cve_range.from // "unknown"' public/db/manifest.json)"
RANGE_TO="$(jq -r '.scan_metadata.cve_range.to // "unknown"' public/db/manifest.json)"
SNAPSHOT_NAME="snapshot-$(to_token "$RANGE_FROM")-to-$(to_token "$RANGE_TO")-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
SNAPSHOT_PATH="${RUN_DIR}/${SNAPSHOT_NAME}"

log "Empacotando ${SNAPSHOT_NAME} (cve_range ${RANGE_FROM} -> ${RANGE_TO})"
tar -czf "$SNAPSHOT_PATH" public/db/manifest.json public/db/source_com_repositorios.sqlite.gz
ls -lh "$SNAPSHOT_PATH"

log "Enviando ao release ${SNAPSHOT_TAG}..."
gh release upload "$SNAPSHOT_TAG" "$SNAPSHOT_PATH" --repo "$REPO_SLUG"
PUBLISHED=1
rm -f "${STATE_DIR}"/*.done "$SNAPSHOT_PATH"

log "Removendo snapshots antigos (mantendo ${KEEP_SNAPSHOTS})..."
gh release view "$SNAPSHOT_TAG" --repo "$REPO_SLUG" --json assets --jq "
  .assets
  | map(select(.name | test(\"^snapshot-.*\\\\.tar\\\\.gz\$\")))
  | sort_by(.createdAt) | reverse
  | .[${KEEP_SNAPSHOTS}:]
  | .[].name" |
while IFS= read -r asset; do
  [[ -z "$asset" ]] && continue
  log "Apagando snapshot antigo: ${asset}"
  gh release delete-asset "$SNAPSHOT_TAG" "$asset" --yes --repo "$REPO_SLUG"
done

log "Disparando ${DEPLOY_WORKFLOW}..."
gh workflow run "$DEPLOY_WORKFLOW" --repo "$REPO_SLUG" --ref main

if [[ $SCHEDULE_PAUSED -eq 1 ]]; then
  log "Reativando ${SNAPSHOT_WORKFLOW}..."
  gh workflow enable "$SNAPSHOT_WORKFLOW" --repo "$REPO_SLUG"
  SCHEDULE_PAUSED=0
fi

log "Concluído. Snapshot publicado: ${SNAPSHOT_NAME} (${TOTAL_CVES} CVEs, ${RANGE_FROM} -> ${RANGE_TO})"
