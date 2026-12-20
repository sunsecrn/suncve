#!/usr/bin/env python3
"""
Normalização e validação dos dados de versão dos CVEs (Fase 0).

Define o formato dos itens gravados em `cves.list_version_ranges` e
`cves.list_version_compare` e as regras dos flags `exists_version_*`. Toda fonte
(fases 1–4) deve construir os itens por `make_range` / `make_compare` e gravar
via `databaseSQLite.setVersionData`, que usa `merge_*` e `exists_*` daqui.

Item de list_version_ranges (exatamente estes cinco campos):
    {"range_type": "SEMVER", "introduced": "3.7.0", "fixed": "3.8.3",
     "last_affected": null, "source": "nvd"}

Item de list_version_compare (exatamente estes três campos):
    {"url": "https://github.com/gnutls/gnutls/compare/3.8.2...3.8.3",
     "method": "versao-declarada", "confidence": "commit"}

Semântica: `introduced = null` significa "desde a primeira versão ou
desconhecido" (o "0" do OSV, que quer dizer "desde o início", também vira null).

Autoteste sem rede: python scripts/version_data.py --selftest
"""

from __future__ import annotations

import re
from typing import Any, Iterable

RANGE_TYPES = ("SEMVER", "ECOSYSTEM", "GIT", "custom")
# Como a Fase 4 achou a versão corrigida (head do par): pelo hash GIT do OSV, pelo
# `fixed` declarado, pela primeira tag depois do `last_affected` ou pela menor tag
# que contém o commit de correção.
COMPARE_METHODS = ("osv-git-tag", "versao-declarada", "proxima-tag", "tag-contains")
# Evidência que validou o par, da mais forte para a mais fraca (merge_compares usa
# esta ordem): commit de correção no intervalo, hash OSV = commit da tag, menção à
# CVE numa mensagem de commit do intervalo, só estrutura (tags vizinhas, ancestral).
CONFIDENCES = ("commit", "osv-tag", "mencao", "estrutural")

# Fontes conhecidas. A lista é aberta: valores novos são aceitos desde que
# estejam em kebab-case (SOURCE_RE).
KNOWN_SOURCES = (
    "cvelist",
    "cvelist-github-text",
    "cvelist-adp",
    "osv-ghsa",
    "osv-pysec",
    "osv-go",
    "osv-rustsec",
    "osv-git",
    "osv-bit",
    "osv-wordpress",
    "nvd",
    "descricao",
    "git",
)
SOURCE_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

# Fontes da Fase 1 (CVE List V5). Republicar um CVE substitui só os itens delas
# (setVersionData(..., replace_sources=CVELIST_SOURCES)); OSV/GHSA etc. ficam.
CVELIST_SOURCES = frozenset({"cvelist", "cvelist-github-text", "cvelist-adp"})

# Fontes da Fase 2 (OSV): todas começam com este prefixo (osv-ghsa, osv-pysec, osv-git,
# osv-bit…). A cada execução o passo osv-versions substitui todos os itens delas.
OSV_SOURCE_PREFIX = "osv-"

# Fonte da Fase 3 (NVD, CPEs). Reserva: só entra em CVE sem faixa não-GIT de outra
# fonte; o passo nvd-versions substitui só estes itens.
NVD_SOURCES = frozenset({"nvd"})

# Valores que contam como "sem versão".
EMPTY_VERSIONS = frozenset({"0", "*", "n/a", "unspecified", "", "-", "unknown", "all"})

RANGE_FIELDS = ("range_type", "introduced", "fixed", "last_affected", "source")
COMPARE_FIELDS = ("url", "method", "confidence")

# https://github.com/<owner>/<repo>/compare/<base>...<head>
COMPARE_URL_RE = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/compare/[^\s/.][^\s]*\.\.\.[^\s]+$"
)


def normalize_version(value: Any) -> str | None:
    """Versão como string sem espaços nas pontas, ou None para "sem versão"."""
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in EMPTY_VERSIONS:
        return None
    return text


def make_range(
    range_type: str,
    introduced: Any = None,
    fixed: Any = None,
    last_affected: Any = None,
    source: str = "",
) -> dict:
    """Constrói e valida um item de list_version_ranges (só os 5 campos)."""
    if range_type not in RANGE_TYPES:
        raise ValueError(f"range_type inválido: {range_type!r} (esperado um de {RANGE_TYPES})")
    if not isinstance(source, str) or not SOURCE_RE.match(source):
        raise ValueError(f"source inválido: {source!r} (esperado kebab-case)")
    return {
        "range_type": range_type,
        "introduced": normalize_version(introduced),
        "fixed": normalize_version(fixed),
        "last_affected": normalize_version(last_affected),
        "source": source,
    }


def make_compare(url: str, method: str, confidence: str) -> dict:
    """Constrói e valida um item de list_version_compare (só os 3 campos)."""
    if not isinstance(url, str) or not COMPARE_URL_RE.match(url.strip()):
        raise ValueError(f"url de comparação inválida: {url!r}")
    if method not in COMPARE_METHODS:
        raise ValueError(f"method inválido: {method!r} (esperado um de {COMPARE_METHODS})")
    if confidence not in CONFIDENCES:
        raise ValueError(
            f"confidence inválido: {confidence!r} (esperado um de {CONFIDENCES})"
        )
    return {"url": url.strip(), "method": method, "confidence": confidence}


def coerce_range(item: dict) -> dict:
    """Revalida um item de range já existente (ex.: lido do banco)."""
    if not isinstance(item, dict):
        raise ValueError(f"item de range não é objeto: {item!r}")
    return make_range(**{k: item.get(k) for k in RANGE_FIELDS})


def coerce_compare(item: dict) -> dict:
    """Revalida um item de comparação já existente (ex.: lido do banco)."""
    if not isinstance(item, dict):
        raise ValueError(f"item de comparação não é objeto: {item!r}")
    return make_compare(**{k: item.get(k) for k in COMPARE_FIELDS})


def _sort_key(item: dict, fields: tuple[str, ...]) -> tuple:
    # None ordena antes de qualquer string, de forma estável.
    return tuple((item[f] is not None, item[f] or "") for f in fields)


def merge_ranges(*groups: Iterable[dict] | None) -> list[dict]:
    """Une listas de ranges, revalida, remove duplicados e ordena de forma estável."""
    seen: dict[tuple, dict] = {}
    for group in groups:
        for item in group or ():
            norm = coerce_range(item)
            seen.setdefault(tuple(norm[f] for f in RANGE_FIELDS), norm)
    return sorted(seen.values(), key=lambda i: _sort_key(i, RANGE_FIELDS))


def merge_compares(*groups: Iterable[dict] | None) -> list[dict]:
    """
    Une listas de comparações, deduplicando por URL. Em conflito de URL vence o
    item de evidência mais forte (commit > osv-tag > mencao > estrutural).
    """
    rank = {c: i for i, c in enumerate(CONFIDENCES)}
    best: dict[str, dict] = {}
    for group in groups:
        for item in group or ():
            norm = coerce_compare(item)
            cur = best.get(norm["url"])
            if cur is None or rank[norm["confidence"]] < rank[cur["confidence"]]:
                best[norm["url"]] = norm
    return sorted(best.values(), key=lambda i: _sort_key(i, COMPARE_FIELDS))


def exists_ranges(items: Iterable[dict] | None) -> bool:
    """1 se algum item tem `fixed` ou `last_affected` não nulo."""
    return any(
        normalize_version(i.get("fixed")) is not None
        or normalize_version(i.get("last_affected")) is not None
        for i in items or ()
    )


def range_quality(items: Iterable[dict] | None) -> str | None:
    """
    Qualidade da informação de versão de um CVE, para relatórios:
      "fixed"          alguma faixa não-GIT com versão corrigida;
      "last_affected"  faixas não-GIT só com a última afetada ("até X");
      "git"            só hashes GIT;
      None             sem faixa.
    """
    kinds = set()
    for i in items or ():
        if not isinstance(i, dict):
            continue
        fixed = normalize_version(i.get("fixed")) is not None
        last = normalize_version(i.get("last_affected")) is not None
        if not (fixed or last):
            continue
        if i.get("range_type") == "GIT":
            kinds.add("git")
        else:
            kinds.add("fixed" if fixed else "last_affected")
    for kind in ("fixed", "last_affected", "git"):
        if kind in kinds:
            return kind
    return None


def exists_compare(items: Iterable[dict] | None) -> bool:
    """1 se há pelo menos um item de comparação."""
    return bool(list(items or ()))


def _selftest() -> None:
    # normalização
    for empty in (
        None, "0", "*", "n/a", "N/A", "unspecified", "Unspecified", "", "  ", "-", "Unknown", "ALL",
    ):
        assert normalize_version(empty) is None, empty
    assert normalize_version(" 3.8.3 ") == "3.8.3"
    assert normalize_version(0) is None
    assert normalize_version("0.1") == "0.1"
    assert normalize_version("all-in-one-1.0") == "all-in-one-1.0"
    assert CVELIST_SOURCES <= set(KNOWN_SOURCES)
    assert all(SOURCE_RE.match(s) for s in KNOWN_SOURCES)
    assert not any(s.startswith(OSV_SOURCE_PREFIX) for s in CVELIST_SOURCES)
    assert NVD_SOURCES <= set(KNOWN_SOURCES) and not NVD_SOURCES & CVELIST_SOURCES
    # range_quality
    assert range_quality(None) is None and range_quality([{"fixed": None}]) is None
    git = {"range_type": "GIT", "fixed": "abc1234", "last_affected": None}
    last = {"range_type": "custom", "fixed": None, "last_affected": "3.1"}
    fix = {"range_type": "SEMVER", "fixed": "3.2", "last_affected": None}
    assert range_quality([git]) == "git"
    assert range_quality([git, last]) == "last_affected"
    assert range_quality([last, fix, git]) == "fixed"

    # make_range: só os 5 campos, normalizados
    r = make_range("SEMVER", "3.7.0", "3.8.3", None, "nvd")
    assert r == {
        "range_type": "SEMVER",
        "introduced": "3.7.0",
        "fixed": "3.8.3",
        "last_affected": None,
        "source": "nvd",
    }
    assert make_range("ECOSYSTEM", "0", "*", "", "osv-ghsa")["introduced"] is None
    make_range("custom", source="fonte-nova-2")  # fonte nova em kebab-case é aceita
    for bad_type in ("semver", "Custom", "", None):
        try:
            make_range(bad_type, source="nvd")
            raise AssertionError(f"range_type aceito: {bad_type!r}")
        except ValueError:
            pass
    for bad_source in ("", "OSV-GHSA", "osv_ghsa", "-osv", "osv-", "osv--ghsa", None):
        try:
            make_range("GIT", source=bad_source)
            raise AssertionError(f"source aceito: {bad_source!r}")
        except ValueError:
            pass

    # coerce descarta campos extras
    assert set(coerce_range({**r, "extra": 1})) == set(RANGE_FIELDS)

    # make_compare
    c = make_compare(
        "https://github.com/gnutls/gnutls/compare/3.8.2...3.8.3", "osv-git-tag", "osv-tag"
    )
    assert set(c) == set(COMPARE_FIELDS)
    for bad in (
        ("https://gitlab.com/a/b/-/compare/1...2", "osv-git-tag", "commit"),
        ("https://github.com/a/b/compare/1..2", "osv-git-tag", "commit"),
        ("https://github.com/a/b/commit/abc", "osv-git-tag", "commit"),
        ("https://github.com/a/b/compare/1...2", "outro", "commit"),
        ("https://github.com/a/b/compare/1...2", "tag_contains", "commit"),
        ("https://github.com/a/b/compare/1...2", "proxima-tag", "alta"),
    ):
        try:
            make_compare(*bad)
            raise AssertionError(f"compare aceito: {bad!r}")
        except ValueError:
            pass
    assert set(coerce_compare({**c, "repo": "x"})) == set(COMPARE_FIELDS)

    # merge: dedup + ordem estável + revalidação
    r2 = make_range("GIT", None, "abc123", None, "osv-git")
    assert merge_ranges([r, r2], [dict(r)]) == merge_ranges([r2], [r]) == sorted(
        [r, r2], key=lambda i: _sort_key(i, RANGE_FIELDS)
    )
    assert len(merge_ranges([r], [r])) == 1
    low = {**c, "confidence": "estrutural"}
    merged = merge_compares([low], [c])
    assert merged == [c], merged  # evidência mais forte vence
    strong = {**c, "confidence": "commit"}
    assert merge_compares([c], [strong]) == [strong]
    assert make_compare("https://github.com/a/b/compare/pkg/v1.2.2...pkg/v1.2.3",
                        "proxima-tag", "mencao")
    assert merge_ranges(None, []) == [] and merge_compares(None) == []

    # exists_*
    assert exists_ranges([r]) is True
    assert exists_ranges([make_range("SEMVER", "1.0", None, None, "nvd")]) is False
    assert exists_ranges([make_range("SEMVER", None, None, "2.0", "nvd")]) is True
    assert exists_ranges([]) is False and exists_ranges(None) is False
    assert exists_compare([c]) is True and exists_compare([]) is False

    print("[OK] version_data selftest passou")


if __name__ == "__main__":
    import sys

    if "--selftest" in sys.argv:
        _selftest()
    else:
        print(__doc__)
