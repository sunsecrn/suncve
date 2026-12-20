#!/usr/bin/env python3
"""
Leitura dos registros do OSV (osv.dev) para a Fase 2.

Funções puras, sem banco:

    parse_osv_record(rec) -> OsvRecord
    select_osv_ranges(osv_items, other_items) -> list[dict]

`parse_osv_record` extrai de um registro OSV os CVEs a que ele se refere, as faixas
de versão (itens de `list_version_ranges`), os repositórios GitHub das faixas GIT e
os plugins/temas WordPress. Nunca levanta exceção por dado ruim: o motivo vai para
`OsvRecord.skipped`.

`select_osv_ranges` decide, por CVE, quais itens do OSV gravar diante dos itens que
o CVE já tem de outras fontes (CVE List).

Fontes (`source`):
  - osv-<prefixo>  prefixo do id em minúsculas: GHSA-… -> osv-ghsa, PYSEC-… -> osv-pysec,
                   GO-… -> osv-go, RUSTSEC-… -> osv-rustsec, BIT-… -> osv-bit…
  - osv-git        faixas GIT (hashes) dos registros que o osv.dev converte do CVE List
                   (id CVE-…). O hash `fixed` é o commit da tag da versão corrigida, não
                   o commit do patch: não serve como commit de correção.

Regras:
  - Registro -> CVEs: o id quando começa com CVE-, senão os aliases CVE-*. Registros
    MAL-* (pacotes maliciosos) e withdrawn são ignorados.
  - Eventos em ordem: cada `introduced` abre um par e `fixed`/`last_affected` fecha.
    Vários pares viram vários itens; `introduced: "0"` vira null; `limit` é ignorado.
  - Faixa aberta (só introduced): `last_known_affected_version_range` "<= X" dá
    last_affected X; "< X" não dá nada (X não é uma versão corrigida conhecida).
  - Registros convertidos do CVE List (id CVE-…): as faixas não-GIT repetem a Fase 1 e
    são ignoradas; só entram os hashes GIT. As faixas CPE_RANGE desses registros
    (extracted_events) são a NVD, que a Fase 3 lê direto: também são ignoradas.
  - Pacotes de distro, Android (nível de patch) e Linux (convertido do CVE List) são
    ignorados.
  - Itens sem fixed e sem last_affected não são gravados.

Seleção por CVE (select_osv_ranges):
  - Faixa igual (introduced, fixed, last_affected) a uma já gravada por outra fonte não
    é repetida.
  - A mesma faixa vinda de várias fontes OSV fica uma vez: base nativa do ecossistema
    > osv-ghsa > osv-bit > osv-git. Itens nvd (reserva da Fase 3) não contam aqui.
  - Reserva: faixas GIT só entram se não houver nenhuma faixa não-GIT do CVE List ou de
    pacotes OSV. Itens nvd não derrubam o GIT: o hash da tag é o melhor dado para a
    comparação entre tags, e a faixa da NVD é mais fraca (produto incerto, muitas
    vezes só "até X").

Autoteste sem rede: python scripts/osv_versions.py --selftest
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import version_data as vd  # noqa: E402

# Zips por ecossistema em https://osv-vulnerabilities.storage.googleapis.com/<eco>/all.zip.
# Fora: distros (pacotes de distro, como na Fase 1), Linux (convertido do CVE List),
# Android (nível de patch, não tag) e OSS-Fuzz (sem CVE).
OSV_ECOSYSTEMS = (
    "GIT",
    "WordPress",
    "npm",
    "PyPI",
    "Go",
    "Maven",
    "Packagist",
    "RubyGems",
    "NuGet",
    "crates.io",
    "Hex",
    "Pub",
    "GitHub Actions",
    "SwiftURL",
    "Hackage",
    "opam",
    "Julia",
    "Bitnami",
)

SOURCE_GIT = "osv-git"
SOURCE_GHSA = "osv-ghsa"
SOURCE_BITNAMI = "osv-bit"

# Ecossistemas (package.ecosystem, parte antes de ":") cujas faixas não entram.
EXCLUDED_ECOSYSTEMS = frozenset(
    e.lower()
    for e in (
        "Android", "Linux", "OSS-Fuzz",
        "AlmaLinux", "Alpaquita", "Alpine", "Azure Linux", "BellSoft Hardened Containers",
        "Chainguard", "CleanStart", "Debian", "Docker Hardened Images", "Echo", "Mageia",
        "MinimOS", "openEuler", "openSUSE", "Red Hat", "Red Hat Lightwell", "Rocky Linux",
        "Root", "SUSE", "TuxCare", "Ubuntu", "Wolfi",
    )
)

WORDPRESS_KINDS = {"wordpress:plugin": "plugins", "wordpress:theme": "themes"}

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
ID_PREFIX_RE = re.compile(r"^([A-Za-z0-9]+)-")
LAST_KNOWN_LE_RE = re.compile(r"^\s*<=\s*(\S+)\s*$")
# "Desde o início" escrito como versão zero: 0.0.0-0 (RustSec), 0.0.0, 0.0, v0...
ZERO_VERSION_RE = re.compile(r"^v?0+(?:\.0+)*(?:-0)?$", re.IGNORECASE)


@dataclass
class OsvRecord:
    id: str = ""
    cve_ids: list[str] = field(default_factory=list)
    ranges: list[dict] = field(default_factory=list)
    github_repos: list[str] = field(default_factory=list)  # URLs https://github.com/o/r
    wordpress: list[tuple[str, str]] = field(default_factory=list)  # (plugins|themes, slug)
    skipped: Counter = field(default_factory=Counter)


def source_for_id(record_id: str) -> str | None:
    """Fonte kebab-case a partir do prefixo do id (GHSA-x -> osv-ghsa)."""
    match = ID_PREFIX_RE.match(record_id or "")
    if not match:
        return None
    source = f"osv-{match.group(1).lower()}"
    return source if vd.SOURCE_RE.match(source) else None


def _cve_ids(rec: dict) -> list[str]:
    rid = str(rec.get("id") or "").strip().upper()
    if CVE_ID_RE.match(rid):
        return [rid]
    out: list[str] = []
    for alias in rec.get("aliases") or ():
        alias = str(alias).strip().upper() if isinstance(alias, str) else ""
        if CVE_ID_RE.match(alias) and alias not in out:
            out.append(alias)
    return out


def _event_pairs(events: Any) -> tuple[list[tuple[Any, Any, Any]], Any, bool]:
    """
    Pares (introduced, fixed, last_affected) dos eventos em ordem. Devolve também o
    introduced da última faixa aberta (sem fechamento) e se ficou alguma aberta.
    """
    pairs: list[tuple[Any, Any, Any]] = []
    introduced: Any = None
    open_ = False
    for event in events if isinstance(events, list) else ():
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            introduced, open_ = event.get("introduced"), True
        elif "fixed" in event and open_:
            pairs.append((introduced, event.get("fixed"), None))
            open_ = False
        elif "last_affected" in event and open_:
            pairs.append((introduced, None, event.get("last_affected")))
            open_ = False
    return pairs, introduced, open_


def _is_github_repo(url: Any) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return None
    if parsed.netloc.lower() not in ("github.com", "www.github.com"):
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    return f"https://github.com/{parts[0]}/{parts[1]}"


def _add(out: list[dict], skipped: Counter, range_type: str, intro, fixed, last, source: str) -> None:
    if isinstance(intro, str) and ZERO_VERSION_RE.match(intro.strip()):
        intro = None
    try:
        item = vd.make_range(range_type, intro, fixed, last, source)
    except (ValueError, TypeError):
        skipped["erro|item invalido"] += 1
        return
    if item["fixed"] is None and item["last_affected"] is None:
        skipped["faixa sem fixed/last_affected"] += 1
        return
    if item["fixed"] is not None and item["fixed"] == item["introduced"]:
        skipped["erro|faixa vazia"] += 1
        return
    out.append(item)


def parse_osv_record(rec: Any) -> OsvRecord:
    result = OsvRecord()
    try:
        _parse(rec, result)
    except Exception as exc:  # o parser nunca derruba o pipeline
        result.ranges.clear()
        result.github_repos.clear()
        result.wordpress.clear()
        result.skipped[f"erro|{type(exc).__name__}"] += 1
    return result


def _parse(rec: Any, result: OsvRecord) -> None:
    if not isinstance(rec, dict):
        result.skipped["registro nao e objeto"] += 1
        return
    rid = str(rec.get("id") or "").strip()
    result.id = rid
    if rid.upper().startswith("MAL-"):
        result.skipped["MAL"] += 1
        return
    if rec.get("withdrawn"):
        result.skipped["withdrawn"] += 1
        return
    result.cve_ids = _cve_ids(rec)
    if not result.cve_ids:
        result.skipped["sem CVE"] += 1
        return

    converted = rid.upper().startswith("CVE-")  # convertido do CVE List pelo osv.dev
    source = SOURCE_GIT if converted else source_for_id(rid)
    if not source:
        result.skipped["id sem prefixo"] += 1
        return

    repos: list[str] = []
    wordpress: list[tuple[str, str]] = []
    for aff in rec.get("affected") or ():
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
        ecosystem = str(pkg.get("ecosystem") or "").strip()
        eco_lower = ecosystem.lower()

        kind = WORDPRESS_KINDS.get(eco_lower)
        name = pkg.get("name")
        if kind and isinstance(name, str) and name.strip():
            entry = (kind, name.strip().lower())
            if entry not in wordpress:
                wordpress.append(entry)

        excluded = eco_lower.split(":", 1)[0] in EXCLUDED_ECOSYSTEMS
        db_specific = aff.get("database_specific") if isinstance(aff.get("database_specific"), dict) else {}
        for rng in aff.get("ranges") or ():
            if not isinstance(rng, dict):
                continue
            rtype = rng.get("type")
            if rtype == "GIT":
                url = _is_github_repo(rng.get("repo"))
                if url and url not in repos:
                    repos.append(url)
                if excluded:
                    result.skipped[f"ecossistema excluido|{ecosystem}"] += 1
                    continue
                pairs, _, _ = _event_pairs(rng.get("events"))
                git_source = SOURCE_GIT if converted else source
                for intro, fixed, last in pairs:
                    _add(result.ranges, result.skipped, "GIT", intro, fixed, last, git_source)
                if converted:
                    extra = rng.get("database_specific") if isinstance(rng.get("database_specific"), dict) else {}
                    for ev in extra.get("extracted_events") or ():
                        if not isinstance(ev, dict):
                            continue
                        if ev.get("source") == "CPE_RANGE":
                            result.skipped["extracted_events|CPE_RANGE (vem da NVD)"] += 1
                        else:
                            result.skipped[f"extracted_events|{ev.get('source')}"] += 1
                continue
            if rtype not in ("SEMVER", "ECOSYSTEM"):
                result.skipped[f"range_type|{rtype}"] += 1
                continue
            if converted:
                result.skipped["convertido do CVE List (nao-GIT)"] += 1
                continue
            if excluded:
                result.skipped[f"ecossistema excluido|{ecosystem}"] += 1
                continue
            pairs, intro_open, still_open = _event_pairs(rng.get("events"))
            for intro, fixed, last in pairs:
                _add(result.ranges, result.skipped, rtype, intro, fixed, last, source)
            if still_open:
                known = db_specific.get("last_known_affected_version_range")
                match = LAST_KNOWN_LE_RE.match(known) if isinstance(known, str) else None
                if match:
                    _add(result.ranges, result.skipped, rtype, intro_open, None, match.group(1), source)
                else:
                    result.skipped["faixa aberta"] += 1

    result.github_repos = repos
    result.wordpress = wordpress
    result.ranges = vd.merge_ranges(result.ranges)


def _priority(source: str) -> int:
    if source == SOURCE_GIT:
        return 4
    if source == SOURCE_BITNAMI:
        return 2
    if source == SOURCE_GHSA:
        return 1
    return 0  # base nativa do ecossistema (PYSEC, GO, RUSTSEC, DRUPAL, EEF…)


def _norm_key_version(value: str | None) -> str | None:
    # Go marca módulos sem go.mod como "4.2.2+incompatible": é a mesma versão 4.2.2.
    if value is not None and value.endswith("+incompatible"):
        return value[: -len("+incompatible")]
    return value


def _key(item: dict) -> tuple:
    intro = item["introduced"]
    if intro is not None and ZERO_VERSION_RE.match(intro):
        intro = None  # "0.0.0" do CVE List == null do OSV
    return (
        _norm_key_version(intro),
        _norm_key_version(item["fixed"]),
        _norm_key_version(item["last_affected"]),
    )


def _valid(items: Iterable[dict] | None) -> list[dict]:
    out = []
    for item in items or ():
        try:
            out.append(vd.coerce_range(item))
        except (ValueError, TypeError):
            continue
    return out


def select_osv_ranges(osv_items: Iterable[dict] | None, other_items: Iterable[dict] | None) -> list[dict]:
    """Itens do OSV a gravar num CVE, dados os itens que ele já tem de outras fontes."""
    others = _valid(other_items)
    # A NVD é reserva (Fase 3): faixa do OSV igual a uma nvd é gravada mesmo assim, e o
    # passo nvd-versions tira os itens nvd quando o CVE ganha faixa de outra fonte.
    other_keys = {_key(i) for i in others if i["source"] not in vd.NVD_SOURCES}
    best: dict[tuple, dict] = {}
    for item in sorted(_valid(osv_items), key=lambda i: (_priority(i["source"]), i["source"], i["range_type"])):
        key = _key(item)
        if key in other_keys or key in best:
            continue
        best[key] = item
    chosen = list(best.values())

    # nvd não conta: o hash da tag (osv-git) vale mais para a comparação que o "até X" da NVD.
    other_versions = any(
        i["range_type"] != "GIT" and i["source"] not in vd.NVD_SOURCES for i in others
    )
    package = [i for i in chosen if i["range_type"] != "GIT"]
    git = [i for i in chosen if i["range_type"] == "GIT"]
    if other_versions or package:
        git = []
    return vd.merge_ranges(package, git)


# --- autoteste ---------------------------------------------------------------


def _r(range_type, introduced, fixed, last_affected, source):
    return {"range_type": range_type, "introduced": introduced, "fixed": fixed,
            "last_affected": last_affected, "source": source}


def _selftest() -> None:
    parse = parse_osv_record

    # GHSA com vários pares e GIT de pacote (PYSEC-2020-159, reduzido).
    pysec = parse({
        "id": "PYSEC-2020-159", "aliases": ["CVE-2020-26214", "GHSA-5hmm-x8q8-w5jh"],
        "affected": [{
            "package": {"name": "alerta-server", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "GIT", "repo": "https://github.com/alerta/alerta",
                 "events": [{"introduced": "0"}, {"fixed": "2bfa31779a4c9df2fa68fa4d0c5c909698c5ef65"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.5.7"},
                                                  {"introduced": "8.0.0"}, {"fixed": "8.1.0"}]},
            ],
            "versions": ["3.1.2", "4.0.0"],
        }],
    })
    assert pysec.cve_ids == ["CVE-2020-26214"], pysec.cve_ids
    assert pysec.github_repos == ["https://github.com/alerta/alerta"], pysec.github_repos
    assert _r("ECOSYSTEM", None, "7.5.7", None, "osv-pysec") in pysec.ranges, pysec.ranges
    assert _r("ECOSYSTEM", "8.0.0", "8.1.0", None, "osv-pysec") in pysec.ranges
    assert _r("GIT", None, "2bfa31779a4c9df2fa68fa4d0c5c909698c5ef65", None, "osv-pysec") in pysec.ranges
    # Com faixa de versão, o GIT do mesmo registro fica de fora (reserva).
    sel = select_osv_ranges(pysec.ranges, [])
    assert all(i["range_type"] != "GIT" for i in sel) and len(sel) == 2, sel

    # O mesmo par em GHSA e PYSEC fica uma vez, com a base nativa.
    ghsa = parse({
        "id": "GHSA-5hmm-x8q8-w5jh", "aliases": ["CVE-2020-26214"],
        "affected": [{"package": {"name": "alerta-server", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.5.7"}]}]}],
    })
    sel = select_osv_ranges(pysec.ranges + ghsa.ranges, [])
    assert [i["source"] for i in sel if i["fixed"] == "7.5.7"] == ["osv-pysec"], sel

    # Faixa igual à do CVE List não é repetida (mesmo com range_type diferente).
    sel = select_osv_ranges(ghsa.ranges, [_r("custom", None, "7.5.7", None, "cvelist")])
    assert sel == [], sel

    # GO: faixa aberta com last_known "<= X" vira last_affected; "< X" não vira nada.
    go = parse({
        "id": "GO-2024-0001", "aliases": ["CVE-2024-0001"],
        "affected": [
            {"package": {"name": "example.com/a", "ecosystem": "Go"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}]}],
             "database_specific": {"last_known_affected_version_range": "<= 1.4.2"}},
            {"package": {"name": "example.com/b", "ecosystem": "Go"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
             "database_specific": {"last_known_affected_version_range": "< 2.0.0"}},
            {"package": {"name": "example.com/c", "ecosystem": "Go"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"limit": "3.0.0"}]}]},
        ],
    })
    assert go.ranges == [_r("SEMVER", "1.2.0", None, "1.4.2", "osv-go")], go.ranges
    assert go.skipped["faixa aberta"] == 2, go.skipped

    # Registro convertido do CVE List (GIT): hashes como osv-git; CPE_RANGE (é a NVD),
    # AFFECTED_FIELD e CPE_STRING ignorados.
    conv = parse({
        "id": "CVE-2020-28912",
        "affected": [{
            "ranges": [{
                "type": "GIT", "repo": "https://github.com/mariadb/server",
                "events": [{"introduced": "0"}, {"fixed": "e55bb16b04c6d10f1544feda6800706df6438226"},
                           {"introduced": "9664240c948a92c22ccda0e1f5a420eb776ddcb1"},
                           {"fixed": "6d3792a9a2e30201ffbdc977e370e96825b24f3b"}],
                "database_specific": {"extracted_events": [
                    {"source": "CPE_RANGE", "range": [{"introduced": "0"}, {"fixed": "10.1.48"}]},
                    {"source": "CPE_RANGE", "range": [{"introduced": "10.2.0"}, {"fixed": "10.2.35"}]},
                    {"source": "AFFECTED_FIELD", "range": [{"introduced": "0"}, {"fixed": "9.9"}]},
                    {"source": "CPE_STRING", "range": [{"introduced": "12.0.5"}, {"last_affected": "12.0.5"}]},
                ]},
            }],
        }],
    })
    assert conv.cve_ids == ["CVE-2020-28912"]
    assert conv.github_repos == ["https://github.com/mariadb/server"]
    assert all(i["source"] == "osv-git" for i in conv.ranges) and len(conv.ranges) == 2, conv.ranges
    assert conv.skipped["extracted_events|CPE_RANGE (vem da NVD)"] == 2, conv.skipped
    # Com faixa do CVE List: o GIT sai (reserva). Com faixa da NVD: o GIT fica.
    assert select_osv_ranges(conv.ranges, [_r("custom", None, "10.1.49", None, "cvelist")]) == []
    assert select_osv_ranges(conv.ranges, [_r("custom", None, "10.1.49", None, "nvd")]) == conv.ranges
    # Com faixa de pacote OSV: o GIT sai.
    sel = select_osv_ranges(conv.ranges + ghsa.ranges, [])
    assert [i["source"] for i in sel] == ["osv-ghsa"], sel
    # Faixa de pacote igual a uma nvd é gravada (a nvd é reserva e sai no passo dela).
    nvd_same = [dict(i, range_type="custom", source="nvd") for i in ghsa.ranges]
    assert select_osv_ranges(ghsa.ranges, nvd_same) == ghsa.ranges
    # Só hashes: GIT entra como reserva; com GIT do CVE List, idem.
    only_git = [i for i in conv.ranges if i["range_type"] == "GIT"]
    assert len(select_osv_ranges(only_git, [])) == 2
    assert len(select_osv_ranges(only_git, [_r("GIT", None, "abc1234", None, "cvelist")])) == 2

    # Convertido com faixa ECOSYSTEM (WordPress): faixa ignorada, plugin/tema/core.
    wp = parse({
        "id": "CVE-2025-30947",
        "affected": [
            {"package": {"name": "Cool-Fade-Popup", "ecosystem": "WordPress:Plugin"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "10.1"}]}]},
            {"package": {"name": "astra", "ecosystem": "WordPress:Theme"}},
            {"package": {"name": "wordpress", "ecosystem": "WordPress:Core"}},
        ],
    })
    assert wp.ranges == [] and wp.skipped["convertido do CVE List (nao-GIT)"] == 1, wp
    assert wp.wordpress == [("plugins", "cool-fade-popup"), ("themes", "astra")], wp.wordpress

    # Bitnami: fonte osv-bit, perde para GHSA na mesma faixa.
    bit = parse({
        "id": "BIT-magento-2021-28584", "aliases": ["CVE-2021-28584", "GHSA-7gpv-xrjr-f5h4"],
        "affected": [{"package": {"name": "magento", "ecosystem": "Bitnami"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.3.6"}]}]}],
    })
    gh2 = parse({
        "id": "GHSA-7gpv-xrjr-f5h4", "aliases": ["CVE-2021-28584"],
        "affected": [{"package": {"name": "magento/community-edition", "ecosystem": "Packagist"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.3.6"}]}]}],
    })
    sel = select_osv_ranges(bit.ranges + gh2.ranges, [])
    assert [i["source"] for i in sel] == ["osv-ghsa"], sel

    # Ignorados: MAL, withdrawn, sem CVE, Android, distro, repo fora do GitHub.
    assert parse({"id": "MAL-2024-1", "aliases": ["CVE-2024-1111"]}).cve_ids == []
    assert parse({"id": "GHSA-a", "aliases": ["CVE-2024-1111"], "withdrawn": "2024"}).ranges == []
    assert parse({"id": "GHSA-b", "aliases": ["GHSA-c"]}).skipped["sem CVE"] == 1
    android = parse({
        "id": "ASB-A-1", "aliases": ["CVE-2023-21133"],
        "affected": [{"package": {"name": "Kernel", "ecosystem": "Android"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "13:0"}, {"fixed": "13:2023-08-01"}]}]},
                     {"package": {"name": "x", "ecosystem": "Debian:12"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-1"}]}]}],
    })
    assert android.ranges == [], android.ranges
    kernel = parse({
        "id": "CVE-2024-22222",
        "affected": [{"ranges": [{"type": "GIT", "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
                                   "events": [{"introduced": "0"}, {"fixed": "abcdef1234567"}]}]}],
    })
    assert kernel.github_repos == [] and len(kernel.ranges) == 1
    assert _is_github_repo("https://github.com/o/r.git") == "https://github.com/o/r.git"
    assert _is_github_repo("https://github.com/o") is None
    assert _is_github_repo("https://gitlab.com/o/r") is None

    # Dados quebrados não derrubam.
    for bad in (None, [], "x", {"id": 3}, {"id": "GHSA-x", "aliases": "CVE-2024-1"},
                {"id": "GHSA-x", "aliases": ["CVE-2024-11111"], "affected": "x"},
                {"id": "GHSA-x", "aliases": ["CVE-2024-11111"], "affected": [{"ranges": [{"type": "SEMVER", "events": "x"}]}]},
                {"id": "GHSA-x", "aliases": ["CVE-2024-11111"], "affected": [{"package": "x", "ranges": [None, 3]}]}):
        out = parse(bad)
        assert out.ranges == [], (bad, out)
    # Faixa vazia (fixed == introduced) é descartada.
    empty = parse({"id": "GHSA-e", "aliases": ["CVE-2024-11111"],
                   "affected": [{"package": {"name": "p", "ecosystem": "npm"},
                                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0"}]}]}]})
    assert empty.ranges == [] and empty.skipped["erro|faixa vazia"] == 1
    # RustSec: 0.0.0-0 é "desde o início"; igual ao "0.0.0" do CVE List.
    rs = parse({"id": "RUSTSEC-2025-0015", "aliases": ["CVE-2025-53604"],
                "affected": [{"package": {"name": "x", "ecosystem": "crates.io"},
                              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "0.10.3"}]}]}]})
    assert rs.ranges == [_r("SEMVER", None, "0.10.3", None, "osv-rustsec")], rs.ranges
    assert select_osv_ranges(rs.ranges, [_r("SEMVER", "0.0.0", "0.10.3", None, "cvelist")]) == []
    assert select_osv_ranges([_r("SEMVER", None, "4.2.2+incompatible", None, "osv-go")],
                             [_r("custom", None, "4.2.2", None, "cvelist-github-text")]) == []
    assert ZERO_VERSION_RE.match("v0.0") and not ZERO_VERSION_RE.match("0.0.1") and not ZERO_VERSION_RE.match("10")
    assert source_for_id("RUSTSEC-2021-0001") == "osv-rustsec"
    assert source_for_id("semhifen") is None
    assert select_osv_ranges([{"bad": 1}], None) == []

    print("osv_versions selftest: PASS")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        print(__doc__)
