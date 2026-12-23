// Checagem best-effort "a versão X é afetada por esta CVE?" sobre
// cves.list_version_ranges (formato em scripts/version_data.py).
//
// Comparador: versão analisada como em scripts/version_compare.py, de forma
// simplificada. Componentes numéricos sem zeros à direita, letra final no
// estilo OpenSSL (1.1.1w), nível de patch (2.4.4-p2) e pré-release
// (alpha < beta < rc < estável). Qualquer outro sufixo deixa a versão sem
// análise, e a faixa que depende dela é pulada em vez de dar um palpite.
//
// Faixas (semântica OSV): introduced inclusivo (null = desde o início), fixed
// exclusivo, last_affected inclusivo. Faixa só com introduced fica aberta.
// Faixas GIT (hashes) não são comparáveis e são puladas.

import {
  COMPARE_CONFIDENCE_ORDER,
  type VersionCompare,
  type VersionRange
} from './types.js';

export interface ParsedVersion {
  nums: number[];
  /** 0 = pré-release, 1 = estável */
  stable: 0 | 1;
  /** posto do marcador de pré-release (só vale com stable = 0) */
  preRank: number;
  preNum: number;
}

const PRE_RANKS: Record<string, number> = {
  dev: 0,
  snapshot: 0,
  nightly: 0,
  canary: 0,
  a: 1,
  alpha: 1,
  b: 2,
  beta: 2,
  preview: 3,
  pre: 3,
  m: 3,
  c: 4,
  rc: 4,
  cr: 4
};

const NUMS_RE = /^\d+(?:[._-]\d+)*/;
const PRE_RE =
  /^[-._+~]?(dev|snapshot|nightly|canary|alpha|beta|preview|pre|rc|cr|a(?=\d)|b(?=\d)|c(?=\d)|m(?=\d))[-._]?(\d*)$/;
const LETTER_RE = /^[a-z]$/;
const PATCH_RE = /^[-._]?(?:p|patch|pl)[-._]?(\d+)$/;
// Metadado de build (semver "+build") não entra na ordem.
const BUILD_RE = /\+[0-9a-z.-]*$/;

function stripZeros(nums: number[]): number[] {
  const out = nums.slice();
  while (out.length > 1 && out[out.length - 1] === 0) out.pop();
  return out;
}

/** Analisa uma versão ou tag ("v3.0.2", "1.1.1w", "2.0.0-rc1"). null se não der. */
export function parseVersion(text: unknown): ParsedVersion | null {
  if (typeof text !== 'string') return null;
  let t = text.trim().toLowerCase();
  if (!t) return null;
  // Prefixos comuns de tag: "v1.2", "release-1.2", "openssl-3.0.2", "pkg@1.2".
  // Só quando não começa com dígito, para não cortar "1.2.3-1".
  if (!/^\d/.test(t)) t = t.replace(/^(?:v|.*?[-_/@]v?)(?=\d)/, '');
  const m = NUMS_RE.exec(t);
  if (!m) return null;
  const nums = m[0].split(/[._-]/).map(Number);
  if (nums.some((n) => !Number.isFinite(n))) return null;
  const rest = t.slice(m[0].length).replace(BUILD_RE, '');
  if (rest === '') {
    return { nums: stripZeros(nums), stable: 1, preRank: 0, preNum: 0 };
  }
  if (LETTER_RE.test(rest)) {
    return {
      nums: stripZeros([...nums, rest.charCodeAt(0) - 96]),
      stable: 1,
      preRank: 0,
      preNum: 0
    };
  }
  const patch = PATCH_RE.exec(rest);
  if (patch) {
    return {
      nums: stripZeros([...nums, Number(patch[1])]),
      stable: 1,
      preRank: 0,
      preNum: 0
    };
  }
  const pre = PRE_RE.exec(rest);
  if (pre) {
    return {
      nums: stripZeros(nums),
      stable: 0,
      preRank: PRE_RANKS[pre[1]] ?? 0,
      preNum: pre[2] ? Number(pre[2]) : 0
    };
  }
  return null;
}

/** Ordem total: <0 se a<b, 0 se iguais, >0 se a>b. */
export function compareParsed(a: ParsedVersion, b: ParsedVersion): number {
  const len = Math.max(a.nums.length, b.nums.length);
  for (let i = 0; i < len; i++) {
    const d = (a.nums[i] ?? 0) - (b.nums[i] ?? 0);
    if (d !== 0) return d;
  }
  if (a.stable !== b.stable) return a.stable - b.stable;
  if (a.preRank !== b.preRank) return a.preRank - b.preRank;
  return a.preNum - b.preNum;
}

export function compareVersions(a: string, b: string): number | null {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  return pa && pb ? compareParsed(pa, pb) : null;
}

export type RangeOutcome = 'affected' | 'not_affected' | 'skipped';

export interface RangeCheck {
  range: VersionRange;
  outcome: RangeOutcome;
  /** motivo, quando skipped */
  reason?: string;
}

/** Testa uma versão já analisada contra uma faixa. */
export function checkRange(v: ParsedVersion, range: VersionRange): RangeCheck {
  if (range.range_type === 'GIT') {
    return { range, outcome: 'skipped', reason: 'faixa GIT (hash de commit)' };
  }
  const bound = (value: string | null) =>
    value == null ? undefined : parseVersion(value);
  const intro = bound(range.introduced);
  const fixed = bound(range.fixed);
  const last = bound(range.last_affected);
  if (intro === null || fixed === null || last === null) {
    return { range, outcome: 'skipped', reason: 'limite da faixa não analisável' };
  }
  if (intro && compareParsed(v, intro) < 0) return { range, outcome: 'not_affected' };
  if (fixed) {
    return { range, outcome: compareParsed(v, fixed) < 0 ? 'affected' : 'not_affected' };
  }
  if (last) {
    return { range, outcome: compareParsed(v, last) <= 0 ? 'affected' : 'not_affected' };
  }
  // Só introduced (ou nada): aberta, como no OSV.
  return { range, outcome: 'affected' };
}

export type Verdict = 'affected' | 'not_affected' | 'unknown';

export interface VersionCheckResult {
  cve_id: string;
  version: string;
  verdict: Verdict;
  /** faixas em que a versão cai */
  matched_ranges: VersionRange[];
  /** faixas comparáveis em que a versão não cai */
  unmatched_ranges: VersionRange[];
  /** faixas não comparáveis (GIT, limite não analisável) */
  skipped_ranges: (VersionRange & { reason: string })[];
  /** versões corrigidas das faixas que casaram: candidatas a atualização */
  fixed_versions: string[];
  /** fontes com faixa comparável que casaram / não casaram */
  sources_affected: string[];
  sources_not_affected: string[];
  /**
   * true se uma fonte diz afetada e outra, com faixas comparáveis, não casa.
   * Pode ser só outra linha de produto da mesma CVE: veja as faixas.
   */
  sources_disagree: boolean;
  /** todas as fontes de faixa da CVE (para escolher o filtro source) */
  available_sources: string[];
  /** filtro de fonte aplicado (vazio = todas) */
  source_filter: string[];
  /** comparações entre tags, da evidência mais forte para a mais fraca */
  version_compare: VersionCompare[];
  note: string;
}

const NOTE =
  'Best-effort: a versão é comparada às faixas de list_version_ranges (introduced inclusivo, fixed exclusivo, last_affected inclusivo). As faixas não guardam o nome do pacote: fontes como osv-rustsec/osv-bit podem ser de pacotes derivados (crate, imagem Bitnami) com outra numeração. Para o produto upstream, filtre com source=cvelist (ou nvd) e confira matched_ranges.';

/** "cvelist" casa cvelist, cvelist-adp...; "osv" casa osv-*; ou o nome exato. */
export function sourceMatches(source: string, filters: string[]): boolean {
  return (
    filters.length === 0 ||
    filters.some((f) => source === f || source.startsWith(`${f}-`))
  );
}

export function checkVersionAgainstRanges(
  cveId: string,
  version: string,
  ranges: VersionRange[],
  compares: VersionCompare[],
  sourceFilter: string[] = []
): VersionCheckResult {
  const available = [...new Set(ranges.map((r) => r.source))].sort();
  ranges = ranges.filter((r) => sourceMatches(r.source, sourceFilter));
  const rank = (c: VersionCompare) => {
    const i = COMPARE_CONFIDENCE_ORDER.indexOf(c.confidence);
    return i < 0 ? COMPARE_CONFIDENCE_ORDER.length : i;
  };
  const result: VersionCheckResult = {
    cve_id: cveId,
    version,
    verdict: 'unknown',
    matched_ranges: [],
    unmatched_ranges: [],
    skipped_ranges: [],
    fixed_versions: [],
    sources_affected: [],
    sources_not_affected: [],
    sources_disagree: false,
    available_sources: available,
    source_filter: sourceFilter,
    version_compare: compares.slice().sort((a, b) => rank(a) - rank(b)),
    note: NOTE
  };

  const parsed = parseVersion(version);
  if (!parsed) {
    result.note = `Versão "${version}" não analisável. ${NOTE}`;
    result.skipped_ranges = ranges.map((r) => ({ ...r, reason: 'versão consultada não analisável' }));
    return result;
  }

  const hit = new Set<string>();
  const miss = new Set<string>();
  for (const range of ranges) {
    const check = checkRange(parsed, range);
    if (check.outcome === 'skipped') {
      result.skipped_ranges.push({ ...range, reason: check.reason ?? '' });
    } else if (check.outcome === 'affected') {
      result.matched_ranges.push(range);
      hit.add(range.source);
      if (range.fixed && !result.fixed_versions.includes(range.fixed)) {
        result.fixed_versions.push(range.fixed);
      }
    } else {
      result.unmatched_ranges.push(range);
      miss.add(range.source);
    }
  }
  result.sources_affected = [...hit].sort();
  // Uma fonte com uma faixa que casa conta como "afetada", mesmo que outras
  // faixas dela (outras linhas) não casem.
  result.sources_not_affected = [...miss].filter((s) => !hit.has(s)).sort();
  result.sources_disagree =
    result.sources_affected.length > 0 && result.sources_not_affected.length > 0;
  result.fixed_versions.sort((a, b) => compareVersions(a, b) ?? a.localeCompare(b));

  if (result.matched_ranges.length > 0) result.verdict = 'affected';
  else if (result.unmatched_ranges.length > 0) result.verdict = 'not_affected';
  return result;
}
