#!/usr/bin/env python3
"""
Fase 4: tags do repositório → par "anterior → corrigida" para list_version_compare.

Funções puras (sem rede, sem banco); quem faz ls-remote, fetch e grava é a classe
VersionCompares em create-manifest.py.

Regra única do par: head = tag da versão corrigida; base = a tag estável
imediatamente anterior a ela (maior versão estável menor que a head, no mesmo
esquema de tag). A corrigida vem, nesta ordem de rota:
  - hash GIT `fixed` do OSV que é o commit (ou o ^{}) de uma tag  → osv-git-tag
  - `fixed` declarado                                             → versao-declarada
  - só `last_affected`: a primeira tag estável depois dela         → proxima-tag
  - nenhuma das anteriores, mas há commit de correção: a menor tag
    estável que contém o commit                                    → tag-contains
Uma correção por linha de release; fontes divergentes na mesma linha: OSV > CVE
List > NVD (e, empatado, a menor corrigida).

Autoteste: python scripts/version_compare.py --selftest
"""

from __future__ import annotations

import bisect
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Iterable

import version_data as vd

# Muda quando a regra de montagem/validação muda: força refazer todos os pares.
RULES_VERSION = "3"

METHOD_RANK = {"osv-git-tag": 0, "versao-declarada": 1, "proxima-tag": 2, "tag-contains": 3}
MAX_PAIRS = 10
# Relações de repositório que fazem dele "o repo da CVE" (libera a evidência estrutural).
# "advisory": o repo publicou o advisory da CVE em /security/advisories/.
OWN_RELATIONS = frozenset({"fix_commit", "osv-git", "package", "advisory"})

# Nome de tag aceito numa URL de comparação (sem espaço, '#', '?', '%', '..').
TAG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-/+@]*$")
HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")
# Início da versão: começo do nome, logo depois de um separador, de um "v" que vem no
# começo ou depois de um separador ("v1.2", "release-v1.2") ou de uma letra no começo ("n7.0").
_NUMS_RE = re.compile(r"\d+(?:[._-]\d+)*")
_SEPS = "-_/@."


def _find_version(text: str):
    """Primeiro grupo numérico que começa no início, depois de um separador ou de um
    "v" que vem no começo ou depois de um separador ("python3-1.2" → "1.2")."""
    for i, ch in enumerate(text):
        if not ch.isdigit() or (i and text[i - 1].isdigit()):
            continue
        prev = text[i - 1] if i else ""
        # "v" no começo ou depois de separador ("v1.2", "release-v1.2"); outra letra só
        # no começo do nome ("n7.0" do ffmpeg, "r1.2"). "pam_p11-0.1" e "python3-1.2" não.
        if i == 0 or prev in _SEPS or (prev in "vV" and (i == 1 or text[i - 2] in _SEPS)):
            return _NUMS_RE.match(text, i)
        if i == 1 and prev.isalpha():
            # Letra no começo só é prefixo se o número não continua em letra:
            # "n7.0" sim, "n8n@2.1" (nome do pacote) não.
            m = _NUMS_RE.match(text, i)
            if m.end() == len(text) or not text[m.end()].isalpha():
                return m
    return None
_PRE_RE = re.compile(
    r"^[-._+~]?(?:alpha|beta|rc|pre|preview|dev|snapshot|nightly|canary|insiders|ea|cr|"
    r"(?:a|b|c|m)(?=\d))[-._]?\d*(?:[-._+].*)?$"
)
_LETTER_RE = re.compile(r"^[a-z]$")  # OpenSSL 1.1.1w
_DATETIME_RE = re.compile(r"^t(\d+)[-:](\d+)[-:](\d+)z?$")  # minio RELEASE.2026-03-17T21-25-16Z
# Nível de patch e GA numerados: magento 2.4.4-p4, checkmk v2.2.0p20, OpenSSH V_9_8_P1,
# liferay 7.4.3.108-ga108. O número vira mais um componente; "p" fica no mesmo esquema
# da versão simples (2.4.4 < 2.4.4-p1 < 2.4.4-p2), "ga"/"sp" ficam no sufixo.
_NUMBERED_RE = re.compile(r"^[-._]?(p|patch|pl|ga|sp)[-._]?(\d+)$")
_PATCH_LEVEL = ("p", "patch", "pl")
GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)
_ADVISORY_RE = re.compile(
    r"github\.com/([^/\s]+)/([^/\s#?]+)/security/advisories/(GHSA(?:-[0-9a-z]{4}){3})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TagVersion:
    scheme: tuple  # (prefixo, separador, sufixo estável)
    nums: tuple  # componentes numéricos, sem zeros à direita
    pre: str  # "" para estável; senão o marcador normalizado ("rc1", "beta3")
    width: int  # nº de componentes como escritos (desempate)
    numbered: bool = False  # último número veio de "-p2"/"_P1"/"-ga108"

    @property
    def stable(self) -> bool:
        return not self.pre

    @property
    def order(self) -> tuple:
        # Estável depois de qualquer pré-release da mesma versão.
        return (self.nums, self.stable, self.pre)

    @property
    def line(self) -> tuple:
        padded = self.nums + (0,) * max(0, 3 - len(self.nums))
        return padded[: max(2, len(padded) - 1)]


def _strip_zeros(nums: tuple) -> tuple:
    out = list(nums)
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return tuple(out)


def parse_version_text(text: str) -> TagVersion | None:
    """Analisa uma tag ou uma versão declarada. None se não houver número."""
    if not isinstance(text, str) or not text.strip():
        return None
    text = text.strip()
    m = _find_version(text)
    if not m:
        return None
    raw = m.group(0)
    prefix = text[: m.start()]
    rest = text[m.end() :].lower()
    seps = re.findall(r"[._-]", raw)
    main_sep = "_" if seps and seps[0] == "_" else "."
    try:
        nums = [int(n) for n in re.split(r"[._-]", raw)]
    except ValueError:
        return None
    pre = ""
    suffix = ""
    numbered = False
    if rest:
        if _LETTER_RE.match(rest):
            nums.append(ord(rest) - 96)
        elif _DATETIME_RE.match(rest):
            nums.extend(int(n) for n in _DATETIME_RE.match(rest).groups())
        elif _PRE_RE.match(rest):
            pre = re.sub(r"[^a-z0-9]", "", rest)
        elif _NUMBERED_RE.match(rest):
            word, n = _NUMBERED_RE.match(rest).groups()
            nums.append(int(n))
            numbered = True
            if word not in _PATCH_LEVEL:
                suffix = "-" + word
        else:
            suffix = rest
    return TagVersion(
        scheme=(prefix.lower(), main_sep, suffix),
        nums=_strip_zeros(tuple(nums)),
        pre=pre,
        width=len(nums),
        numbered=numbered,
    )


@dataclass
class Tag:
    name: str
    sha: str  # objeto da ref (tag anotada ou commit)
    peeled: str  # commit (^{}); igual a sha na tag leve
    version: TagVersion


class TagIndex:
    """Tags de um repositório agrupadas por esquema e ordenadas por versão."""

    def __init__(self, tags: Iterable[Tag]):
        self.tags = list(tags)
        self.by_scheme: dict[tuple, list[Tag]] = {}
        self.by_sha: dict[str, list[Tag]] = {}
        self.by_name: dict[str, Tag] = {t.name: t for t in self.tags}
        for t in self.tags:
            self.by_scheme.setdefault(t.version.scheme, []).append(t)
            for sha in {t.sha, t.peeled}:
                self.by_sha.setdefault(sha, []).append(t)
        self._orders: dict[tuple, list[tuple]] = {}
        for scheme, lst in self.by_scheme.items():
            lst.sort(key=lambda t: (t.version.order, t.version.width, t.name))
            self._orders[scheme] = [t.version.order for t in lst]

    @classmethod
    def from_ls_remote(cls, output: str) -> "TagIndex":
        refs: dict[str, dict] = {}
        for line in (output or "").splitlines():
            parts = line.strip().split("\t")
            if len(parts) != 2 or not parts[1].startswith("refs/tags/"):
                continue
            sha, ref = parts[0].lower(), parts[1][len("refs/tags/") :]
            peeled = ref.endswith("^{}")
            name = ref[:-3] if peeled else ref
            entry = refs.setdefault(name, {})
            entry["peeled" if peeled else "sha"] = sha
        tags = []
        for name, e in refs.items():
            if not TAG_NAME_RE.match(name) or ".." in name or "sha" not in e:
                continue
            v = parse_version_text(name)
            if v is None:
                continue
            tags.append(Tag(name, e["sha"], e.get("peeled", e["sha"]), v))
        return cls(tags)

    def match(self, version: str) -> list[Tag]:
        """Tags com a mesma versão (números e pré-release): uma por commit."""
        v = parse_version_text(version)
        if v is None:
            return []
        out = []
        for scheme, lst in self.by_scheme.items():
            hits = [t for t in lst if t.version.nums == v.nums and t.version.pre == v.pre]
            if not hits and not v.numbered:
                # A fonte diz "7.9" e a tag é V_7_9_P1 (ou 7.4.0 e 7.4.0-ga1): vale o
                # menor patch numerado daquela versão.
                hits = [t for t in lst if t.version.numbered and t.version.pre == v.pre
                        and _strip_zeros(t.version.nums[:-1]) == v.nums]
                hits = [t for t in hits if t.version.order == min(h.version.order for h in hits)]
            if hits:
                # Mesmo nº de componentes que a versão declarada, se houver.
                hits.sort(key=lambda t: (t.version.width != v.width, t.name))
                out.append(hits[0])
        return self.one_per_commit(out)

    def one_per_commit(self, tags: Iterable[Tag]) -> list[Tag]:
        """Esquemas cujas tags apontam para o mesmo commit (mysql-8.0.46 =
        mysql-cluster-8.0.46, 3.6.12 = gnutls_3_6_12) não são ambíguos: fica a tag do
        esquema com mais tags (depois o prefixo mais curto). Commits diferentes
        (monorepo) continuam todos, e a ambiguidade é len() > 1."""
        best: dict[str, Tag] = {}
        for t in tags:
            key = (-len(self.by_scheme[t.version.scheme]), len(t.version.scheme[0]), t.name)
            cur = best.get(t.peeled)
            if cur is None or key < (-len(self.by_scheme[cur.version.scheme]),
                                     len(cur.version.scheme[0]), cur.name):
                best[t.peeled] = t
        return sorted(best.values(), key=lambda t: t.name)

    def prev_stable(self, tag: Tag) -> Tag | None:
        lst = self.by_scheme[tag.version.scheme]
        i = bisect.bisect_left(self._orders[tag.version.scheme], tag.version.order)
        cands = [t for t in lst[:i] if t.version.stable]
        if not cands:
            return None
        top = cands[-1].version.order
        same = [t for t in cands if t.version.order == top]
        same.sort(key=lambda t: (t.version.width != tag.version.width, t.name))
        return same[0]

    def next_stable(self, tag: Tag) -> Tag | None:
        lst = self.by_scheme[tag.version.scheme]
        i = bisect.bisect_right(self._orders[tag.version.scheme], tag.version.order)
        for t in lst[i:]:
            if t.version.stable and t.version.nums > tag.version.nums:
                return t
        return None


def source_priority(source: str) -> int:
    if source in vd.CVELIST_SOURCES:
        return 2
    if source in vd.NVD_SOURCES:
        return 3
    if source.startswith(vd.OSV_SOURCE_PREFIX):
        return 1
    return 4


@dataclass
class Pair:
    base: Tag
    head: Tag
    method: str
    multi_scheme: bool

    def url(self, repo: str) -> str:
        return f"https://github.com/{repo}/compare/{self.base.name}...{self.head.name}"


@dataclass
class PairResult:
    pairs: list[Pair] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reason: str | None = None  # motivo quando não sai nenhum par


def git_hashes(ranges: Iterable[dict], osv_only: bool = False) -> set[str]:
    out = set()
    for i in ranges or ():
        if not isinstance(i, dict) or i.get("range_type") != "GIT":
            continue
        if osv_only and not str(i.get("source", "")).startswith(vd.OSV_SOURCE_PREFIX):
            continue
        h = str(i.get("fixed") or "").strip().lower()
        if HEX_RE.match(h):
            out.add(h)
    return out


def build_pairs(ranges: Iterable[dict], index: TagIndex) -> PairResult:
    """Monta os pares de uma CVE num repositório (ver docstring do módulo)."""
    res = PairResult()
    ranges = [i for i in (ranges or ()) if isinstance(i, dict)]
    # candidatos: (rank do método, prioridade da fonte, head, nº de esquemas da versão)
    fixed_c: list[tuple] = []
    for h in git_hashes(ranges, osv_only=True):
        if len(h) == 40:
            tags = list(index.by_sha.get(h, []))
        else:
            tags = list({id(t): t for sha, ts in index.by_sha.items()
                         if sha.startswith(h) for t in ts}.values())
        # Várias tags no mesmo commit e esquema (v4.1.2-rc1 = v4.1.2): fica uma,
        # a estável se houver.
        per_scheme: dict[tuple, Tag] = {}
        for t in sorted(tags, key=lambda t: (not t.version.stable, t.version.order, t.name)):
            per_scheme.setdefault(t.version.scheme, t)
        for t in per_scheme.values():
            fixed_c.append((0, 0, t, len(per_scheme)))
    lasts: list[tuple] = []
    not_found = []
    for i in ranges:
        if i.get("range_type") == "GIT":
            continue
        prio = source_priority(str(i.get("source", "")))
        fixed = vd.normalize_version(i.get("fixed"))
        last = vd.normalize_version(i.get("last_affected"))
        if fixed:
            hits = index.match(fixed)
            if not hits:
                not_found.append(fixed)
            for t in hits:
                fixed_c.append((1, prio, t, len(hits)))
        elif last:
            hits = index.match(last)
            if not hits:
                not_found.append(last)
            for t in hits:
                lasts.append((prio, t, len(hits)))

    proxima_c: list[tuple] = []
    for prio, last_tag, n in lasts:
        scheme = last_tag.version.scheme
        later = [c for c in fixed_c if c[2].version.scheme == scheme
                 and c[2].version.order > last_tag.version.order]
        if later:
            f = min(later, key=lambda c: c[2].version.order)[2]
            base = index.prev_stable(f)
            if base is not None and base.name != last_tag.name:
                res.notes.append(
                    f"ultima afetada {last_tag.name}, corrigida {f.name}: base {base.name}"
                )
            continue
        nxt = index.next_stable(last_tag)
        if nxt is None:
            res.notes.append(f"sem tag depois de {last_tag.name}")
            continue
        proxima_c.append((2, prio, nxt, n))

    _select(fixed_c + proxima_c, index, res)
    if not res.pairs:
        if fixed_c or proxima_c:
            res.reason = "sem-base"
        elif lasts:
            res.reason = "sem-correcao"
        else:
            res.reason = "tag-nao-encontrada"
    return res


def pairs_from_contains(index: TagIndex, containing: dict[str, Iterable[str]]) -> PairResult:
    """Rota tag-contains: para cada commit de correção, a menor tag estável (por
    esquema) que o contém vira a corrigida. `containing` = hash → nomes das tags
    que contêm o commit (git for-each-ref --contains)."""
    res = PairResult()
    cands: list[tuple] = []
    for _h, names in sorted(containing.items()):
        per_scheme: dict[tuple, Tag] = {}
        for n in names:
            t = index.by_name.get(n)
            if t is None or not t.version.stable:
                continue
            cur = per_scheme.get(t.version.scheme)
            if cur is None or t.version.order < cur.version.order:
                per_scheme[t.version.scheme] = t
        heads = index.one_per_commit(per_scheme.values())
        for t in heads:
            cands.append((3, 0, t, len(heads)))
    _select(cands, index, res)
    if not res.pairs:
        res.reason = "sem-base" if cands else "sem-correcao"
    return res


def _select(cands: list[tuple], index: TagIndex, res: PairResult) -> None:
    """Uma corrigida por linha (método, fonte, menor versão) → pares em res."""
    by_line: dict[tuple, list[tuple]] = {}
    for c in cands:
        t = c[2]
        by_line.setdefault((t.version.scheme, t.version.line), []).append(c)
    chosen = []
    for key in sorted(by_line, key=repr):
        cands = sorted(by_line[key], key=lambda c: (c[0], c[1], c[2].version.order, c[2].name))
        best = cands[0]
        heads = {c[2].name for c in cands}
        if len(heads) > 1:
            res.notes.append(f"fontes divergem na linha {'.'.join(map(str, key[1]))}: "
                             f"{sorted(heads)} -> {best[2].name}")
        chosen.append(best)

    pairs: dict[str, Pair] = {}
    method_names = {v: k for k, v in METHOD_RANK.items()}
    for rank, _prio, head, n in chosen:
        base = index.prev_stable(head)
        if base is None:
            res.notes.append(f"sem tag estavel antes de {head.name}")
            continue
        p = Pair(base, head, method_names[rank], n > 1)
        k = f"{base.name}...{head.name}"
        old = pairs.get(k)
        if old is None or METHOD_RANK[p.method] < METHOD_RANK[old.method]:
            pairs[k] = p
    out = sorted(pairs.values(), key=lambda p: (p.head.version.order, p.head.name))
    if len(out) > MAX_PAIRS:
        res.notes.append(f"{len(out)} pares, mantidos {MAX_PAIRS}")
        out = out[-MAX_PAIRS:]
    res.pairs = out


def classify(
    cve_id: str,
    pair: Pair,
    is_ancestor: bool,
    range_commits: Iterable[str],
    messages: str,
    fix_hashes: Iterable[str],
    osv_hashes: Iterable[str],
    own_repo: bool,
    aliases: Iterable[str] = (),
) -> str:
    """Evidência do par: commit, osv-tag, mencao, estrutural, ou o negativo.

    `range_commits`/`messages` são os de `git log base..head`: os mesmos commits que
    a comparação de três pontos do GitHub mostra, mesmo quando a base não é
    ancestral da head (tags em branches de release). Por isso só a evidência
    estrutural exige base ancestral. `messages` pode ser só a lista de IDs citados;
    `aliases` são outros IDs da CVE (GHSA)."""
    head_commits = {pair.head.sha, pair.head.peeled}
    commits = set(range_commits)
    osv = set(osv_hashes)
    candidates = (set(fix_hashes) | osv) - {h for h in osv if any(c.startswith(h) for c in head_commits)}
    for h in candidates:
        if h in commits or (len(h) < 40 and any(c.startswith(h) for c in commits)):
            return "commit"
    if any(c.startswith(h) for h in osv for c in head_commits):
        return "osv-tag"
    for ident in [cve_id, *sorted(aliases)]:
        if re.search(rf"(?<![\w-]){re.escape(ident)}(?![\w])", messages or "", re.IGNORECASE):
            return "mencao"
    if not is_ancestor:
        return "nao-ancestral"
    if own_repo and not pair.multi_scheme:
        return "estrutural"
    return "sem-prova"


_COMMIT_URL_RE = re.compile(
    r"github\.com/([^/\s]+)/([^/\s#?]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})"
)


def commit_hashes_for_repo(commit_urls: Iterable[str], repo: str) -> set[str]:
    """Hashes dos links de commit (list_commit) que apontam para este repositório."""
    repo = repo.lower()
    out = set()
    for u in commit_urls or ():
        m = _COMMIT_URL_RE.search(str(u))
        if m and f"{m.group(1)}/{m.group(2)}".lower().removesuffix(".git") == repo:
            out.add(m.group(3).lower())
    return out


def advisory_info(reference_urls: Iterable[str], repo: str) -> tuple[bool, set[str]]:
    """(o repo publicou o advisory da CVE em /security/advisories/, IDs GHSA citados
    nas referências)."""
    repo = repo.lower()
    own = False
    ghsa = set()
    for u in reference_urls or ():
        u = str(u)
        m = _ADVISORY_RE.search(u)
        if m and f"{m.group(1)}/{m.group(2)}".lower() == repo:
            own = True
        ghsa.update(g.upper() for g in GHSA_RE.findall(u))
    return own, ghsa


def fingerprint(ranges: Iterable[dict], fix_hashes: Iterable[str], relations: Iterable[str]) -> str:
    payload = json.dumps(
        [RULES_VERSION, sorted(json.dumps(r, sort_keys=True) for r in ranges or ()),
         sorted(fix_hashes), sorted(relations)],
        sort_keys=True,
    )
    return hashlib.sha1(payload.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------- selftest

def _ls(*names: str, annotated: Iterable[str] = ()) -> str:
    lines = []
    for n in names:
        sha = hashlib.sha1(n.encode()).hexdigest()
        lines.append(f"{sha}\trefs/tags/{n}")
        if n in annotated:
            lines.append(f"{hashlib.sha1((n + '^').encode()).hexdigest()}\trefs/tags/{n}^{{}}")
    return "\n".join(lines)


def _r(fixed=None, last=None, source="cvelist", rt="SEMVER"):
    return vd.make_range(rt, None, fixed, last, source)


def _urls(res: PairResult) -> list[str]:
    return [f"{p.base.name}...{p.head.name}" for p in res.pairs]


def _selftest() -> None:
    pv = parse_version_text
    assert pv("v3.8.3").nums == (3, 8, 3) and pv("v3.8.3").scheme == ("v", ".", "")
    assert pv("gnutls_3_8_3").scheme == ("gnutls_", "_", "") and pv("gnutls_3_8_3").nums == (3, 8, 3)
    assert pv("3.5").nums == pv("3.5.0").nums == (3, 5)
    assert pv("7.1.1-41").nums == (7, 1, 1, 41) and pv("7.1.1-41").stable
    assert pv("v2.0.0-rc1").pre == "rc1" and pv("1.0a1").pre == "a1" and pv("2.0.0-beta.3").pre == "beta3"
    assert pv("OpenSSL_1_1_1w").nums == (1, 1, 1, 23) and pv("1.1.1w").nums == (1, 1, 1, 23)
    assert pv("python3-1.2.3").nums == (1, 2, 3) and pv("python3-1.2.3").scheme[0] == "python3-"
    assert pv("pkg/v1.2.3").scheme[0] == "pkg/v" and pv("release-v1.2").scheme[0] == "release-v"
    assert pv("31.0-jre").scheme == ("", ".", "-jre") and pv("31.0-jre").stable
    assert pv("latest") is None and pv("") is None and pv(None) is None
    assert pv("3.5.0").line == (3, 5) and pv("3.5").line == (3, 5) and pv("7.1.1-41").line == (7, 1, 1)

    # ls-remote: anotada (^{}) e leve; nomes inválidos ignorados
    idx = TagIndex.from_ls_remote(_ls("3.8.2", "3.8.3", "bad tag", "x..y", annotated=("3.8.3",)))
    t = idx.match("3.8.3")[0]
    assert t.sha != t.peeled and idx.by_sha[t.peeled] == [t]
    assert [x.name for x in idx.tags] == ["3.8.2", "3.8.3"]

    # GnuTLS: corrigida declarada → anterior...corrigida
    idx = TagIndex.from_ls_remote(_ls("3.8.0", "3.8.1", "3.8.2", "3.8.3", "3.8.4"))
    assert _urls(build_pairs([_r("3.8.3")], idx)) == ["3.8.2...3.8.3"]
    # Esquema igual ao da corrigida, nunca outro
    idx = TagIndex.from_ls_remote(_ls("gnutls_3_8_2", "v3.8.2", "v3.8.3", "gnutls_3_7_9"))
    assert _urls(build_pairs([_r("3.8.3")], idx)) == ["v3.8.2...v3.8.3"]
    # CVE-2026-70462: ≤3.4.4, próxima tag 3.5.0 → 3.4.4...3.5.0 (nunca soma 1)
    idx = TagIndex.from_ls_remote(_ls("3.4.3", "3.4.4", "3.5.0", "3.5.1"))
    r = build_pairs([_r(last="3.4.4")], idx)
    assert _urls(r) == ["3.4.4...3.5.0"] and r.pairs[0].method == "proxima-tag", _urls(r)
    # ≤3.4.4 mas a corrigida (outra fonte) é 3.5.0 e existe 3.4.5: base 3.4.5, divergência no log
    idx = TagIndex.from_ls_remote(_ls("3.4.4", "3.4.5", "3.5.0"))
    r = build_pairs([_r(last="3.4.4"), _r("3.5.0", source="osv-ghsa")], idx)
    assert _urls(r) == ["3.4.5...3.5.0"] and any("base 3.4.5" in n for n in r.notes), (r.pairs, r.notes)
    # Pré-release nunca é base
    idx = TagIndex.from_ls_remote(_ls("3.4.4", "3.5.0-rc1", "3.5.0-rc2", "3.5.0"))
    assert _urls(build_pairs([_r("3.5.0")], idx)) == ["3.4.4...3.5.0"]
    # head pré-release declarada é aceita
    assert _urls(build_pairs([_r("3.5.0-rc2")], idx)) == ["3.4.4...3.5.0-rc2"]
    # last_affected não pula para pré-release
    assert _urls(build_pairs([_r(last="3.4.4")], idx)) == ["3.4.4...3.5.0"]
    # Backport: duas linhas, dois pares
    idx = TagIndex.from_ls_remote(_ls("2.4.9", "2.4.10", "3.1.1", "3.1.2", "3.0.5"))
    assert _urls(build_pairs([_r("2.4.10"), _r("3.1.2")], idx)) == ["2.4.9...2.4.10", "3.1.1...3.1.2"]
    # Corrigida abre linha nova: base é a última da linha anterior (ordem de versão, não de data)
    idx = TagIndex.from_ls_remote(_ls("3.4.4", "3.4.9", "3.5.0", "3.3.0"))
    assert _urls(build_pairs([_r("3.5.0")], idx)) == ["3.4.9...3.5.0"]
    assert _urls(build_pairs([_r("3.5")], idx)) == ["3.4.9...3.5.0"]  # 3.5 = 3.5.0
    # Sem corrigida e sem tag depois da última afetada: nenhum par
    r = build_pairs([_r(last="3.5.0")], idx)
    assert not r.pairs and r.reason == "sem-correcao"
    assert build_pairs([_r("9.9.9")], idx).reason == "tag-nao-encontrada"
    assert build_pairs([_r("3.3.0")], idx).reason == "sem-base"
    assert build_pairs([], idx).reason == "tag-nao-encontrada"
    # Prioridade: OSV > CVE List > NVD na mesma linha; empate → menor corrigida
    idx = TagIndex.from_ls_remote(_ls("3.8.2", "3.8.3", "3.8.4"))
    r = build_pairs([_r("3.8.4", source="cvelist"), _r("3.8.3", source="osv-ghsa")], idx)
    assert _urls(r) == ["3.8.2...3.8.3"] and any("divergem" in n for n in r.notes)
    assert _urls(build_pairs([_r("3.8.4", source="nvd"), _r("3.8.3", source="nvd")], idx)) == ["3.8.2...3.8.3"]
    # fixed vence last_affected na mesma linha
    r = build_pairs([_r(last="3.8.2", source="osv-ghsa"), _r("3.8.4", source="nvd")], idx)
    assert _urls(r) == ["3.8.3...3.8.4"], _urls(r)
    # Hash GIT do OSV = ^{} da tag (anotada) → osv-git-tag; hash de cvelist não conta como rota
    idx = TagIndex.from_ls_remote(_ls("v1.0.0", "v1.0.1", "v1.1.0", annotated=("v1.0.1",)))
    peeled = idx.match("1.0.1")[0].peeled
    r = build_pairs([_r(peeled, rt="GIT", source="osv-git")], idx)
    assert _urls(r) == ["v1.0.0...v1.0.1"] and r.pairs[0].method == "osv-git-tag"
    assert not build_pairs([_r(peeled, rt="GIT", source="cvelist")], idx).pairs
    # mesma URL por duas rotas: vale a de maior prioridade
    r = build_pairs([_r(peeled, rt="GIT", source="osv-git"), _r("1.0.1", source="nvd")], idx)
    assert len(r.pairs) == 1 and r.pairs[0].method == "osv-git-tag"
    # ImageMagick 7.1.1-41 e OpenSSL com letra
    idx = TagIndex.from_ls_remote(_ls("7.1.1-39", "7.1.1-40", "7.1.1-41", "6.9.13-5"))
    assert _urls(build_pairs([_r("7.1.1-41")], idx)) == ["7.1.1-40...7.1.1-41"]
    idx = TagIndex.from_ls_remote(_ls("OpenSSL_1_1_1v", "OpenSSL_1_1_1w", "openssl-3.0.12"))
    assert _urls(build_pairs([_r("1.1.1w")], idx)) == ["OpenSSL_1_1_1v...OpenSSL_1_1_1w"]
    # Prefixo de uma letra (ffmpeg n7.0); "python3-1.2" continua com prefixo "python3-"
    idx = TagIndex.from_ls_remote(_ls("n6.1.2", "n7.0", "n7.0.1", "n7.0.2"))
    assert idx.by_name["n7.0.1"].version.scheme == ("n", ".", "")
    assert _urls(build_pairs([_r("7.0.2")], idx)) == ["n7.0.1...n7.0.2"]
    assert _urls(build_pairs([_r("7.0")], idx)) == ["n6.1.2...n7.0"]
    assert parse_version_text("python3-1.2").scheme[0] == "python3-"
    assert parse_version_text("pam_p11-0.1.1").scheme[0] == "pam_p11-"
    assert parse_version_text("n8n@2.25.7").scheme[0] == "n8n@"
    assert parse_version_text("n8n@2.25.7").nums == (2, 25, 7)
    # Nível de patch: magento -pN, checkmk pN e OpenSSH _PN no esquema da versão simples
    idx = TagIndex.from_ls_remote(_ls("2.4.3", "2.4.4", "2.4.4-p1", "2.4.4-p2", "2.4.5"))
    assert _urls(build_pairs([_r("2.4.4-p2")], idx)) == ["2.4.4-p1...2.4.4-p2"]
    assert _urls(build_pairs([_r("2.4.4-p1")], idx)) == ["2.4.4...2.4.4-p1"]
    assert _urls(build_pairs([_r("2.4.4")], idx)) == ["2.4.3...2.4.4"]
    idx = TagIndex.from_ls_remote(_ls("v2.2.0", "v2.2.0p19", "v2.2.0p20", "v2.3.0"))
    assert _urls(build_pairs([_r("2.2.0p20")], idx)) == ["v2.2.0p19...v2.2.0p20"]
    idx = TagIndex.from_ls_remote(_ls("V_9_7_P1", "V_9_8_P1", "V_9_8_P2"))
    assert _urls(build_pairs([_r("9.8p1")], idx)) == ["V_9_7_P1...V_9_8_P1"]
    # A fonte diz só "9.8": vale o menor patch numerado (V_9_8_P1)
    assert _urls(build_pairs([_r("9.8")], idx)) == ["V_9_7_P1...V_9_8_P1"]
    # Com a versão simples presente, ela vence (2.4.4, não 2.4.4-p1)
    idx = TagIndex.from_ls_remote(_ls("2.4.3", "2.4.4", "2.4.4-p1"))
    assert _urls(build_pairs([_r("2.4.4")], idx)) == ["2.4.3...2.4.4"]
    # GA numerado (liferay 7.4.3.108-ga108): o sufixo é "-ga", o número é componente
    idx = TagIndex.from_ls_remote(_ls("7.4.3.107-ga107", "7.4.3.108-ga108"))
    assert idx.by_name["7.4.3.108-ga108"].version.scheme == ("", ".", "-ga")
    assert _urls(build_pairs([_r("7.4.3.108-ga108")], idx)) == ["7.4.3.107-ga107...7.4.3.108-ga108"]
    idx = TagIndex.from_ls_remote(_ls("7.3.7-ga8", "7.4.0-ga1"))
    assert _urls(build_pairs([_r("7.4.0")], idx)) == ["7.3.7-ga8...7.4.0-ga1"]
    # Hash do OSV num commit com rc e final (mattermost v4.1.2-rc1 = v4.1.2): vale a final
    same = hashlib.sha1(b"c412").hexdigest()
    ls = _ls("v4.1.1") + f"\n{same}\trefs/tags/v4.1.2-rc1\n{same}\trefs/tags/v4.1.2"
    idx = TagIndex.from_ls_remote(ls)
    r = build_pairs([vd.make_range("GIT", None, same, None, "osv-git")], idx)
    assert _urls(r) == ["v4.1.1...v4.1.2"] and r.pairs[0].method == "osv-git-tag", _urls(r)
    assert not any("divergem" in n for n in r.notes), r.notes
    # Monorepo: a versão casa em dois esquemas → dois pares, multi_scheme
    idx = TagIndex.from_ls_remote(_ls("a@1.0.0", "a@1.0.1", "b@1.0.0", "b@1.0.1"))
    r = build_pairs([_r("1.0.1")], idx)
    assert _urls(r) == ["a@1.0.0...a@1.0.1", "b@1.0.0...b@1.0.1"] and all(p.multi_scheme for p in r.pairs)
    # Limite de pares
    names = [f"{m}.{n}" for m in range(1, 13) for n in (0, 1)]
    idx = TagIndex.from_ls_remote(_ls(*names))
    r = build_pairs([_r(f"{m}.1") for m in range(1, 13)], idx)
    assert len(r.pairs) == MAX_PAIRS and any("mantidos" in n for n in r.notes)

    # classify
    idx = TagIndex.from_ls_remote(_ls("3.8.2", "3.8.3", annotated=("3.8.3",)))
    p = build_pairs([_r("3.8.3")], idx).pairs[0]
    fix = "a" * 40
    args = dict(range_commits={fix, p.head.peeled}, messages="", fix_hashes=set(), osv_hashes=set())
    # base não ancestral: commit/mencao valem (mesmo intervalo do GitHub), estrutural não
    assert classify("CVE-2024-1", p, False, **{**args, "fix_hashes": {fix}}, own_repo=True) == "commit"
    assert classify("CVE-2024-1", p, False, **{**args, "messages": "CVE-2024-1"}, own_repo=True) == "mencao"
    assert classify("CVE-2024-1", p, False, **args, own_repo=True) == "nao-ancestral"
    # GHSA da CVE citado no commit
    ghsa = "GHSA-2xxj-v9p6-9jg6"
    assert classify("CVE-2024-1", p, True, **{**args, "messages": "fix ghsa-2xxj-v9p6-9jg6"},
                    own_repo=False, aliases={ghsa}) == "mencao"
    assert classify("CVE-2024-1", p, True, **{**args, "fix_hashes": {fix[:12]}}, own_repo=False) == "commit"
    assert classify("CVE-2024-1", p, True, **{**args, "osv_hashes": {p.head.peeled}}, own_repo=False) == "osv-tag"
    assert classify("CVE-2024-1", p, True, **{**args, "messages": "Fix cve-2024-1 overflow"}, own_repo=False) == "mencao"
    assert classify("CVE-2024-1", p, True, **{**args, "messages": "CVE-2024-12 fix"}, own_repo=False) == "sem-prova"
    assert classify("CVE-2024-1", p, True, **args, own_repo=True) == "estrutural"
    multi = Pair(p.base, p.head, p.method, True)
    assert classify("CVE-2024-1", multi, True, **args, own_repo=True) == "sem-prova"
    # commit de correção fora do intervalo não conta
    assert classify("CVE-2024-1", p, True, **{**args, "fix_hashes": {"b" * 40}}, own_repo=False) == "sem-prova"
    for ev in ("commit", "osv-tag", "mencao", "estrutural"):
        assert ev in vd.CONFIDENCES

    # Mesmo commit em dois esquemas não é ambíguo (mysql / mysql-cluster; 3.6.12 / gnutls_3_6_12)
    same = "\n".join([
        f"{'1' * 40}\trefs/tags/mysql-8.0.45", f"{'2' * 40}\trefs/tags/mysql-8.0.46",
        f"{'2' * 40}\trefs/tags/mysql-cluster-8.0.46", f"{'3' * 40}\trefs/tags/mysql-cluster-8.0.45",
        f"{'4' * 40}\trefs/tags/mysql-8.0.44",
    ])
    idx = TagIndex.from_ls_remote(same)
    r = build_pairs([_r("8.0.46", source="nvd")], idx)
    assert _urls(r) == ["mysql-8.0.45...mysql-8.0.46"] and not r.pairs[0].multi_scheme, _urls(r)
    # Tags de data/hora (minio)
    idx = TagIndex.from_ls_remote(_ls("RELEASE.2026-03-10T01-02-03Z", "RELEASE.2026-03-17T21-25-16Z",
                                      "RELEASE.2026-03-17T09-00-00Z"))
    assert _urls(build_pairs([_r("RELEASE.2026-03-17T21-25-16Z")], idx)) == [
        "RELEASE.2026-03-17T09-00-00Z...RELEASE.2026-03-17T21-25-16Z"]
    # tag-contains: menor tag estável que contém o commit; rc e tags de outro esquema
    idx = TagIndex.from_ls_remote(_ls("v1.0.0", "v1.0.1", "v1.1.0-rc1", "v1.1.0", "v1.2.0", "other-9"))
    r = pairs_from_contains(idx, {"abc1234": ["v1.1.0-rc1", "v1.1.0", "v1.2.0", "desconhecida"]})
    assert _urls(r) == ["v1.0.1...v1.1.0"] and r.pairs[0].method == "tag-contains", _urls(r)
    # backport: dois commits em duas linhas
    r = pairs_from_contains(idx, {"aaa1111": ["v1.0.1", "v1.1.0", "v1.2.0"], "bbb2222": ["v1.2.0"]})
    assert _urls(r) == ["v1.0.0...v1.0.1", "v1.1.0...v1.2.0"], _urls(r)
    assert pairs_from_contains(idx, {"abc1234": []}).reason == "sem-correcao"
    assert pairs_from_contains(idx, {"abc1234": ["v1.0.0"]}).reason == "sem-base"

    # advisory do próprio repo e GHSA das referências
    own, g = advisory_info([
        "https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-2xxj-v9p6-9jg6",
        "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        "https://example.com/x",
    ], "imagemagick/imagemagick")
    assert own and g == {"GHSA-2XXJ-V9P6-9JG6"}, (own, g)  # "aaaa-bbbb" não é ID GHSA (alfabeto)
    assert advisory_info(["https://github.com/other/repo/security/advisories/GHSA-2xxj-v9p6-9jg6"],
                         "imagemagick/imagemagick")[0] is False

    # links de commit
    hs = commit_hashes_for_repo([
        "https://github.com/GnuTLS/gnutls/commit/ABCDEF1234567",
        "https://github.com/gnutls/gnutls/pull/12/commits/1234567abc",
        "https://github.com/other/repo/commit/fedcba9876543",
        "https://gitlab.com/gnutls/gnutls/-/commit/1111111",
    ], "gnutls/gnutls")
    assert hs == {"abcdef1234567", "1234567abc"}, hs
    assert git_hashes([_r("ABCDEF1234567", rt="GIT", source="cvelist"), _r("zz", rt="GIT")]) == {"abcdef1234567"}

    # impressão digital
    a = fingerprint([_r("1.0")], {"abc1234"}, ["package"])
    assert a == fingerprint([_r("1.0")], {"abc1234"}, ["package"]) != fingerprint([_r("1.1")], {"abc1234"}, ["package"])
    print("version_compare selftest: OK")


if __name__ == "__main__":
    import sys

    if "--selftest" in sys.argv:
        _selftest()
    else:
        print(__doc__)
