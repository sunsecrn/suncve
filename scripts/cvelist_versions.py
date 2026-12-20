#!/usr/bin/env python3
"""
Leitura das versões afetadas/corrigidas de um registro do CVE List V5 (Fase 1).

Função pura, sem banco:

    parse_cvelist_version_ranges(cve_json) -> (itens, nao_reconhecidos)

`itens` são itens de `list_version_ranges` (construídos por version_data.make_range)
e `nao_reconhecidos` é um Counter de assinaturas das entradas de `versions[]` que
não casaram com nenhuma regra. O parser nunca levanta exceção por dado ruim.

Fontes (`source`):
  - cvelist              bloco containers.cna
  - cvelist-github-text  operadores em texto no campo `version` (CNA do GitHub)
  - cvelist-adp          containers.adp[] da CISA-ADP, só se a CNA não gerou itens

Pré-filtros (antes das regras):
  - status "unknown";
  - versionType de pacote de distro (rpm, deb, dpkg) ou versão com formato de distro
    (^\\d+:, .el9, +deb, ubuntu, .fc39, .amzn);
  - item de affected[] cujo *produto* é uma distro (Red Hat Enterprise Linux,
    Oracle Linux, Amazon Linux, Ubuntu, Debian, Fedora, SUSE Linux, openSUSE).
    O filtro é pelo produto, não pelo fornecedor: Oracle, Amazon e Red Hat também
    publicam software próprio.

Regras para status "affected":
  A  `version` com operadores (">= a, < b", "< b", "<= b")  -> introduced/fixed/last_affected
     (source cvelist-github-text). "= X" sozinho é versão exata: ignorado. O formato
     da Siemens ("All versions >= V2.3 and < V6.30.016") segue a mesma regra, com
     source cvelist.
  B  lessThan concreto          -> introduced=version (se concreto), fixed=lessThan
  C  lessThanOrEqual concreto   -> introduced=version (se concreto), last_affected=lessThanOrEqual
     B/C + changes[{at, status: unaffected}] -> fixed = menor `at`
  D  lessThan/lessThanOrEqual em texto livre com exatamente uma versão e sem termos
     de "para cima" (later, after, newer, above, onwards, +, >=...) -> como B/C.
     Exceção: no lessThan, "X or later" (Dell) é a correção X. Texto com
     qualificador (Service Pack, SP2, Rollup, Update, Hotfix, Build, beta...) é
     rejeitado: "3.3 Service Pack 1" não é a 3.3.
  B/C com version == lessThan ("X até < X", Chrome) vale como "< X".
  E  versionType git: hashes; mesmas regras B/C com range_type GIT. Só entram se o CVE
     não tiver nenhum item não-GIT com fixed/last_affected (GIT como reserva).
     versionType git com tags/versões (nenhum hash) vira custom.
  Ignorados (sem item): versão exata sem lessThan*, lista de versões em texto,
  limite superior curinga ("*", "5.10.*") num status affected.

Regras para status "unaffected":
  H  version X + lessThanOrEqual "Y.*"         -> introduced=Y, fixed=X (correção da linha Y)
  I  version vazia ("0") + lessThan X          -> só usado na junção I+J
  J  version X + lessThanOrEqual/lessThan "*"  -> fixed=X
  K  versão concreta sem lessThan*             -> fixed=X, só se o mesmo affected[] tem
     uma faixa afetada (B/C) e X não é <= ao last_affected dela
  Junções no mesmo affected[]:
    - uma C sem fixed + uma K -> um item (last_affected + fixed);
    - uma I + uma J           -> {introduced: I, fixed: J}, range_type da entrada I.
  Nunca se deduz a corrigida somando 1.

Pós-processamento: faixa vazia na fonte (fixed igual a introduced) é descartada; com
fixed igual a last_affected ("<= X corrigido em X") fica só last_affected (o lado
seguro: X afetada); itens sem fixed e sem last_affected são descartados; entre itens
com o mesmo range_type/fixed/last_affected, sai o que tem introduced nulo ou prefixo
de linha do introduced de outro (ex.: H "5.10" perde para B "5.10.241").

`defaultStatus` é ignorado: só entradas explícitas de versions[] contam.

Autoteste sem rede: python scripts/cvelist_versions.py --selftest
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import version_data as vd  # noqa: E402

SOURCE_CNA = "cvelist"
SOURCE_GITHUB_TEXT = "cvelist-github-text"
SOURCE_ADP = "cvelist-adp"
ADP_ALLOWED = frozenset({"CISA-ADP"})

DISTRO_VERSION_TYPES = frozenset({"rpm", "deb", "dpkg"})
DISTRO_VERSION_RE = re.compile(r"^\d+:|\.el\d|\+deb|ubuntu|\.fc\d|\.amzn", re.IGNORECASE)
DISTRO_PRODUCT_RE = re.compile(
    r"red hat enterprise linux|\brhel\b|oracle linux|amazon linux|\bubuntu\b|\bdebian\b"
    r"|\bfedora\b|suse linux|\bsles\b|opensuse",
    re.IGNORECASE,
)

# Versão "simples": um token, começa com dígito (aceita "v1.2", "V1.1").
SIMPLE_VERSION_RE = re.compile(r"^[vV]?\d[0-9A-Za-z.\-+_~]*$")
NUMERIC_VERSION_RE = re.compile(r"^\d+(?:\.\d+)*$")
TEXT_VERSION_RE = re.compile(r"\d+(?:\.\d+)+[0-9A-Za-z.\-]*")
UPWARD_TEXT_RE = re.compile(
    r"\b(?:later|after|newer|above|onwards?|greater|higher|since)\b|\+|>", re.IGNORECASE
)
OPERATOR_PART_RE = re.compile(r"^(>=|<=|<|=)\s*(\S+)$")
# Siemens: "All versions < V4.1.4", "All versions >= V2.3 and < V6.30.016".
ALL_VERSIONS_RE = re.compile(r"^all versions\s*", re.IGNORECASE)
# Dell e outros no lessThan: "5.1.0.0-2798105 or later" = a correção é a 5.1.0.0-2798105.
OR_LATER_SUFFIX_RE = re.compile(r"\s+(?:or|and)\s+(?:later|newer|above|higher)\.?\s*$", re.IGNORECASE)
HASH_RE = re.compile(r"[0-9a-fA-F]{7,64}")
# Qualificadores que mudam a versão ("3.3 Service Pack 1" não é a 3.3): texto livre
# com eles não passa pela regra D.
TEXT_QUALIFIER_RE = re.compile(
    r"\b(?:sp\s*\d+|service\s*pack|rollup|update|patch|hot\s*fix|fix\s*pack|cumulative"
    r"|cu\s*\d+|build|beta|alpha|rc\s*\d*|preview|release\s+candidate)\b",
    re.IGNORECASE,
)
LINE_WILDCARD_RE = re.compile(r"^(.+?)\.\*$")


def _range_type(version_type: Any) -> str:
    vt = str(version_type or "").strip().lower()
    if vt in ("semver", "semvar"):
        return "SEMVER"
    if vt == "git":
        return "GIT"
    if vt in ("maven", "python"):
        return "ECOSYSTEM"
    return "custom"


def _text(value: Any) -> str | None:
    """String sem espaços nas pontas, ou None quando ausente/vazia."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _is_wildcard(value: str | None) -> bool:
    return value is not None and (value == "*" or value.endswith(".*"))


def _concrete(value: str | None, git: bool = False) -> str | None:
    """Versão utilizável como limite (sem vazio, curinga ou texto livre)."""
    norm = vd.normalize_version(value)
    if norm is None or "*" in norm:
        return None
    if git:
        return norm if _is_hash(norm) else None
    return norm if SIMPLE_VERSION_RE.match(norm) else None


def _value_class(value: Any) -> str:
    text = _text(value)
    if text is None:
        return "ausente"
    if vd.normalize_version(text) is None:
        return "vazio"
    if _is_wildcard(text):
        return "curinga"
    if _is_hash(text):
        return "hash"
    if SIMPLE_VERSION_RE.match(text):
        return "versao"
    return "texto"


def _signature(entry: dict) -> str:
    fields = [f for f in ("version", "lessThan", "lessThanOrEqual", "changes") if f in entry]
    classes = [
        _value_class(entry.get(f)) for f in ("version", "lessThan", "lessThanOrEqual") if f in entry
    ]
    return f"{entry.get('status')}|{'+'.join(fields)}|{','.join(classes)}"


def _version_key(value: str | None) -> tuple[int, ...] | None:
    if value and NUMERIC_VERSION_RE.match(value):
        return tuple(int(p) for p in value.split("."))
    return None


def _le(a: str | None, b: str | None) -> bool:
    """a <= b quando as duas são numéricas; False quando não dá para comparar."""
    ka, kb = _version_key(a), _version_key(b)
    return ka is not None and kb is not None and ka <= kb


def _is_hash(value: str | None) -> bool:
    return bool(value and HASH_RE.fullmatch(value) and not NUMERIC_VERSION_RE.match(value))


def _single_text_version(value: str | None, upper_is_fix: bool = False) -> str | None:
    """
    Regra D: a única versão distinta de um texto livre (ou None). No lessThan
    (upper_is_fix), "X or later" quer dizer "corrigido a partir de X" e é aceito;
    nos demais campos, e para outros termos de "para cima", o texto é rejeitado.
    """
    if not value:
        return None
    if upper_is_fix:
        value = OR_LATER_SUFFIX_RE.sub("", value)
    if UPWARD_TEXT_RE.search(value) or TEXT_QUALIFIER_RE.search(value):
        return None
    found = {m.group(0).rstrip(".-") for m in TEXT_VERSION_RE.finditer(value)}
    return found.pop() if len(found) == 1 else None


def _min_unaffected_change(entry: dict) -> str | None:
    ats = [
        _concrete(_text(c.get("at")))
        for c in entry.get("changes") or []
        if isinstance(c, dict) and c.get("status") == "unaffected"
    ]
    ats = [a for a in ats if a]
    if not ats:
        return None
    comparable = [a for a in ats if _version_key(a) is not None]
    return min(comparable, key=_version_key) if comparable else ats[0]


def _parse_operator_text(version: str) -> dict | None:
    """Regra A. Devolve {introduced, fixed, last_affected}, {} para versão exata, ou None."""
    bounds: dict[str, str | None] = {"introduced": None, "fixed": None, "last_affected": None}
    exact = False
    for part in version.split(","):
        m = OPERATOR_PART_RE.match(part.strip())
        if not m:
            return None
        op, value = m.groups()
        if op == ">=":
            bounds["introduced"] = value
        elif op == "<":
            bounds["fixed"] = value
        elif op == "<=":
            bounds["last_affected"] = value
        else:
            exact = True
    if bounds["fixed"] is None and bounds["last_affected"] is None:
        return {} if exact or bounds["introduced"] else None
    return bounds


class _Block:
    """Itens gerados por um item de affected[] e as peças para as junções."""

    def __init__(self) -> None:
        self.items: list[dict] = []
        self.affected_ranges: list[dict] = []  # B/C deste bloco (candidatos à junção C+K)
        self.unaffected_i: list[tuple[str, str]] = []  # (introduced, range_type)
        self.unaffected_j: list[tuple[str, str]] = []  # (fixed, range_type)
        self.unaffected_k: list[tuple[str, str]] = []  # (fixed, range_type)


def _parse_affected_block(affected: dict, source: str, unknown: Counter) -> list[dict]:
    block = _Block()
    for entry in affected.get("versions") or []:
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        version_type = str(entry.get("versionType") or "").strip().lower()
        version = _text(entry.get("version"))
        less_than = _text(entry.get("lessThan"))
        less_equal = _text(entry.get("lessThanOrEqual"))

        if status not in ("affected", "unaffected"):
            continue  # "unknown" e lixo
        if version_type in DISTRO_VERSION_TYPES or any(
            v and DISTRO_VERSION_RE.search(v) for v in (version, less_than, less_equal)
        ):
            continue

        range_type = _range_type(version_type)
        git = range_type == "GIT"
        if git and not any(_is_hash(v) for v in (version, less_than, less_equal)):
            range_type, git = "custom", False  # "git" com tags/versões, não commits
        handled = (
            _affected_entry(entry, version, less_than, less_equal, range_type, git, source, block)
            if status == "affected"
            else _unaffected_entry(version, less_than, less_equal, range_type, git, source, block)
        )
        if not handled:
            unknown[_signature(entry)] += 1

    # Junção C + K: uma faixa C sem fixed e uma única K.
    open_c = [r for r in block.affected_ranges if r["last_affected"] and not r["fixed"]]
    pending_k = list(block.unaffected_k)
    if len(open_c) == 1 and len(pending_k) == 1:
        fixed, _ = pending_k[0]
        if not _le(fixed, open_c[0]["last_affected"]):
            open_c[0]["fixed"] = fixed
            pending_k = []
    if block.affected_ranges:
        last_bounds = [r["last_affected"] for r in block.affected_ranges if r["last_affected"]]
        for fixed, range_type in pending_k:
            if not any(_le(fixed, bound) for bound in last_bounds):
                block.items.append(_item(range_type, None, fixed, None, source))
    elif pending_k:
        unknown["unaffected|version|versao (K sem faixa afetada)"] += len(pending_k)

    # Junção I + J (linha principal): uma I e uma J.
    if len(block.unaffected_i) == 1 and len(block.unaffected_j) == 1:
        introduced, range_type = block.unaffected_i[0]
        fixed, _ = block.unaffected_j[0]
        if not _le(fixed, introduced):
            block.items.append(_item(range_type, introduced, fixed, None, source))
    else:
        for fixed, range_type in block.unaffected_j:
            block.items.append(_item(range_type, None, fixed, None, source))

    block.items.extend(block.affected_ranges)
    return block.items


def _item(range_type: str, introduced, fixed, last_affected, source: str) -> dict:
    return {
        "range_type": range_type,
        "introduced": introduced,
        "fixed": fixed,
        "last_affected": last_affected,
        "source": source,
    }


def _affected_entry(entry, version, less_than, less_equal, range_type, git, source, block) -> bool:
    # A: operadores em texto no campo version (CNA do GitHub; também o
    # "All versions < X" da Siemens, gravado como cvelist).
    if version and not less_than and not less_equal and re.search(r"[<>=]", version):
        text, text_source = version, SOURCE_GITHUB_TEXT
        prefix = ALL_VERSIONS_RE.match(version)
        if prefix:
            text = re.sub(r"\s+and\s+", ",", version[prefix.end():], flags=re.IGNORECASE)
            text_source = SOURCE_CNA
        bounds = _parse_operator_text(text)
        if bounds is None:
            return False
        if bounds:
            block.items.append(
                _item(
                    range_type,
                    bounds["introduced"],
                    bounds["fixed"],
                    bounds["last_affected"],
                    text_source if source == SOURCE_CNA else source,
                )
            )
        return True

    upper = less_than or less_equal
    if not upper:
        return True  # versão exata ou lista em texto: ignorado de propósito
    if _is_wildcard(upper) or vd.normalize_version(upper) is None:
        return True  # afetado sem correção conhecida: nada a gravar

    limit = _concrete(upper, git) or (
        None if git else _single_text_version(upper, upper_is_fix=bool(less_than))
    )
    if limit is None:
        return False
    introduced = _concrete(version, git)
    if less_than and introduced == limit:
        introduced = None  # "X até < X" (Chrome): faixa vazia; vale como "< X"
    fixed = limit if less_than else None
    last_affected = limit if not less_than else None
    change = _min_unaffected_change(entry)
    if change:
        fixed = change
    block.affected_ranges.append(_item(range_type, introduced, fixed, last_affected, source))
    return True


def _unaffected_entry(version, less_than, less_equal, range_type, git, source, block) -> bool:
    concrete = _concrete(version, git)
    # I: "0" até < X não afetado -> X é onde o bug entrou.
    if vd.normalize_version(version) is None and less_than and not less_equal:
        start = _concrete(less_than, git)
        if start:
            block.unaffected_i.append((start, range_type))
            return True
        return False
    if concrete is None:
        return False
    # H: X até "Y.*" não afetado -> correção da linha Y.
    if less_equal and LINE_WILDCARD_RE.match(less_equal) and not less_than:
        line = LINE_WILDCARD_RE.match(less_equal).group(1)
        block.items.append(_item(range_type, line, concrete, None, source))
        return True
    # J: X até "*" não afetado.
    if (less_equal == "*" and not less_than) or (less_than == "*" and not less_equal):
        block.unaffected_j.append((concrete, range_type))
        return True
    # K: versão concreta sem limite.
    if not less_than and not less_equal:
        block.unaffected_k.append((concrete, range_type))
        return True
    return False


def _drop_subsumed(items: list[dict]) -> list[dict]:
    """Remove itens cujo introduced é nulo ou prefixo de linha de outro com o mesmo limite."""

    def covers(general: str | None, specific: str | None) -> bool:
        if specific is None:
            return False
        return general is None or (specific != general and specific.startswith(general + "."))

    kept = []
    for a in items:
        key = (a["range_type"], a["fixed"], a["last_affected"])
        if any(
            b is not a
            and (b["range_type"], b["fixed"], b["last_affected"]) == key
            and covers(a["introduced"], b["introduced"])
            for b in items
        ):
            continue
        kept.append(a)
    return kept


def _parse_container(container: dict, source: str, unknown: Counter) -> list[dict]:
    items: list[dict] = []
    for affected in container.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        if DISTRO_PRODUCT_RE.search(str(affected.get("product") or "")):
            continue
        items.extend(_parse_affected_block(affected, source, unknown))
    return items


def parse_cvelist_version_ranges(cve_json: dict) -> tuple[list[dict], Counter]:
    """Itens de list_version_ranges de um registro do CVE List V5 e os não reconhecidos."""
    unknown: Counter = Counter()
    try:
        containers = (cve_json or {}).get("containers") or {}
        raw = _parse_container(containers.get("cna") or {}, SOURCE_CNA, unknown)
        if not _finalize(raw, Counter()):
            for adp in containers.get("adp") or []:
                short = ((adp or {}).get("providerMetadata") or {}).get("shortName")
                if short in ADP_ALLOWED:
                    raw.extend(_parse_container(adp, SOURCE_ADP, unknown))
        return _finalize(raw, unknown), unknown
    except Exception as e:  # dado inesperado nunca derruba o pipeline
        unknown[f"erro|{type(e).__name__}"] += 1
        return [], unknown


def _finalize(raw: list[dict], unknown: Counter) -> list[dict]:
    built = []
    for item in raw:
        fixed = item["fixed"]
        if fixed is not None and fixed == item["introduced"]:
            unknown["erro|faixa vazia"] += 1  # ">= X, < X" na fonte
            continue
        if fixed is not None and fixed == item["last_affected"]:
            # "<= X" corrigido em X (Patchstack): fica o lado seguro, X afetada.
            unknown["aviso|fixed igual a last_affected"] += 1
            item = {**item, "fixed": None}
        try:
            built.append(
                vd.make_range(
                    item["range_type"],
                    item["introduced"],
                    item["fixed"],
                    item["last_affected"],
                    item["source"],
                )
            )
        except ValueError:
            unknown["erro|validacao"] += 1
    built = [i for i in built if i["fixed"] is not None or i["last_affected"] is not None]
    if any(i["range_type"] != "GIT" for i in built):
        built = [i for i in built if i["range_type"] != "GIT"]
    return vd.merge_ranges(_drop_subsumed(vd.merge_ranges(built)))


# --------------------------------------------------------------------------- autoteste


def _cve(cna_affected: list, adp: list | None = None) -> dict:
    return {"containers": {"cna": {"affected": cna_affected}, "adp": adp or []}}


def _r(range_type, introduced, fixed, last_affected, source=SOURCE_CNA) -> dict:
    return vd.make_range(range_type, introduced, fixed, last_affected, source)


def _selftest() -> None:
    parse = parse_cvelist_version_ranges

    # Microsoft (CVE-2022-30158): B, com duplicado.
    ms = _cve(
        [
            {"vendor": "Microsoft", "product": "SharePoint 2019",
             "versions": [{"version": "16.0.0", "lessThan": "16.0.10387.20008", "versionType": "custom", "status": "affected"}]},
            {"vendor": "Microsoft", "product": "SharePoint Foundation 2013",
             "versions": [{"version": "15.0.0", "lessThan": "15.0.5459.1001", "versionType": "custom", "status": "affected"}]},
            {"vendor": "Microsoft", "product": "SharePoint Server 2013",
             "versions": [{"version": "15.0.0", "lessThan": "15.0.5459.1001", "versionType": "custom", "status": "affected"}]},
        ]
    )
    items, unknown = parse(ms)
    assert items == vd.merge_ranges(
        [_r("custom", "16.0.0", "16.0.10387.20008", None), _r("custom", "15.0.0", "15.0.5459.1001", None)]
    ), items
    assert not unknown

    # Red Hat / GnuTLS (CVE-2024-0567): upstream sem vendor; RHEL rpm e ADP da Siemens fora.
    gnutls = _cve(
        [
            {"packageName": "gnutls", "defaultStatus": "unaffected",
             "versions": [{"status": "affected", "version": "3.8.0", "lessThan": "3.8.3", "versionType": "semver"}]},
            {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "packageName": "gnutls",
             "versions": [{"version": "0:3.7.6-23.el9_3.3", "lessThan": "*", "versionType": "rpm", "status": "unaffected"}]},
            {"vendor": "Red Hat", "product": "RHODF-4.15-RHEL-9", "packageName": "odf4/x",
             "versions": [{"version": "v4.15.0-37", "lessThan": "*", "versionType": "rpm", "status": "unaffected"}]},
        ],
        adp=[{"providerMetadata": {"shortName": "siemens-SADP"},
              "affected": [{"vendor": "Siemens", "product": "SIMATIC",
                            "versions": [{"status": "affected", "version": "0", "lessThan": "V1.1", "versionType": "custom"}]}]}],
    )
    items, unknown = parse(gnutls)
    assert items == [_r("SEMVER", "3.8.0", "3.8.3", None)], items
    assert not unknown, unknown

    # Patchstack (CVE-2024-29935): C + changes.
    patch = _cve([{"vendor": "SinaExtra", "product": "Sina", "versions": [
        {"changes": [{"at": "3.5.1", "status": "unaffected"}], "lessThanOrEqual": "3.5.0",
         "status": "affected", "version": "n/a", "versionType": "custom"}]}])
    assert parse(patch)[0] == [_r("custom", None, "3.5.1", "3.5.0")]

    # B + changes: fixed = menor `at`.
    b_changes = _cve([{"versions": [
        {"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "semver",
         "changes": [{"at": "1.10.2", "status": "unaffected"}, {"at": "1.9.5", "status": "unaffected"}]}]}])
    assert parse(b_changes)[0] == [_r("SEMVER", "1.0", "1.9.5", None)]

    # VulnCheck / rsync (CVE-2026-70462): junção C + K, sem somar 1.
    rsync = _cve([{"vendor": "RsyncProject", "product": "rsync", "versions": [
        {"status": "affected", "version": "3.1.0", "lessThanOrEqual": "3.4.4", "versionType": "semver"},
        {"status": "unaffected", "version": "3.5.0", "versionType": "semver"}]}])
    assert parse(rsync)[0] == [_r("SEMVER", "3.1.0", "3.5.0", "3.4.4")]

    # K sem faixa afetada no bloco: não vira "corrigida".
    k_alone = _cve([{"versions": [
        {"status": "affected", "version": "2.1"},
        {"status": "unaffected", "version": "1.0", "versionType": "semver"}]}])
    items, unknown = parse(k_alone)
    assert items == [] and sum(unknown.values()) == 1, (items, unknown)
    # K abaixo do last_affected: descartada.
    k_low = _cve([{"versions": [
        {"status": "affected", "version": "2.0", "lessThanOrEqual": "2.4", "versionType": "semver"},
        {"status": "unaffected", "version": "1.0", "versionType": "semver"},
        {"status": "unaffected", "version": "1.5", "versionType": "semver"}]}])
    assert parse(k_low)[0] == [_r("SEMVER", "2.0", None, "2.4")], parse(k_low)

    # GitHub_M (CVE-2026-71476): regra A.
    gh = _cve([{"vendor": "nrwl", "product": "nx", "versions": [
        {"version": ">= 20.8.0, < 22.7.7", "status": "affected"},
        {"version": ">= 23.0.0, < 23.0.2", "status": "affected"},
        {"version": "<= 1.4.0", "status": "affected"},
        {"version": "= 9.9.9", "status": "affected"}]}])
    assert parse(gh)[0] == vd.merge_ranges([
        _r("custom", "20.8.0", "22.7.7", None, SOURCE_GITHUB_TEXT),
        _r("custom", "23.0.0", "23.0.2", None, SOURCE_GITHUB_TEXT),
        _r("custom", None, None, "1.4.0", SOURCE_GITHUB_TEXT),
    ]), parse(gh)

    # Linux (CVE-2026-64360): GIT como reserva, H com linha, junção I + J, sem duplicados.
    linux = _cve([
        {"vendor": "Linux", "product": "Linux", "defaultStatus": "unaffected", "versions": [
            {"version": "67ecc81f6492275c9c54280532f558483c99c90e", "lessThan": "34684a04777358b2b40ac729e54c8e45359e46b3", "status": "affected", "versionType": "git"},
            {"version": "e7d2dc2421e821e4045775e6dc226378328de6f6", "status": "affected", "versionType": "git"},
            {"version": "5.10.241", "lessThan": "5.10.261", "status": "affected", "versionType": "semver"},
            {"version": "6.16.2", "lessThan": "6.17", "status": "affected", "versionType": "semver"}]},
        {"vendor": "Linux", "product": "Linux", "defaultStatus": "affected", "versions": [
            {"version": "6.17", "status": "affected"},
            {"version": "0", "lessThan": "6.17", "status": "unaffected", "versionType": "semver"},
            {"version": "5.10.261", "lessThanOrEqual": "5.10.*", "status": "unaffected", "versionType": "semver"},
            {"version": "6.18.39", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"},
            {"version": "7.2", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"}]},
    ])
    items, unknown = parse(linux)
    assert items == vd.merge_ranges([
        _r("SEMVER", "5.10.241", "5.10.261", None),
        _r("SEMVER", "6.16.2", "6.17", None),
        _r("SEMVER", "6.18", "6.18.39", None),
        _r("SEMVER", "6.17", "7.2", None),
    ]), items
    assert not unknown, unknown
    # Sem semver, as faixas GIT ficam.
    linux_git = _cve([{"versions": [
        {"version": "67ecc81f6492", "lessThan": "34684a047773", "status": "affected", "versionType": "git"}]}])
    assert parse(linux_git)[0] == [_r("GIT", "67ecc81f6492", "34684a047773", None)]

    # J sozinho (NLnet Labs): fixed=X.
    nlnet = _cve([{"versions": [{"version": "0.15.2", "lessThan": "*", "status": "unaffected", "versionType": "semver"}]}])
    assert parse(nlnet)[0] == [_r("SEMVER", None, "0.15.2", None)]

    # D: texto livre com uma versão. "X or later" no lessThan (Dell) é a correção X;
    # no lessThanOrEqual, "or later", várias versões ou nenhuma são rejeitados.
    d = _cve([{"versions": [
        {"version": "0", "lessThan": "LTS 2.303.2", "status": "affected"},
        {"version": "0", "lessThanOrEqual": "iOS 13.2 and iPadOS 13.2", "status": "affected"},
        {"version": "N/A", "lessThan": "5.1.0.0-2798105 or later", "status": "affected", "versionType": "semver"},
        {"version": "0", "lessThanOrEqual": "4.8.0 or later", "status": "affected"},
        {"version": "0", "lessThan": "after 4.9.0", "status": "affected"},
        {"version": "0", "lessThan": "2.2, 2.2.1 and 3.2.1", "status": "affected"},
        {"version": "0", "lessThan": "publication", "status": "affected"}]}])
    items, unknown = parse(d)
    assert items == vd.merge_ranges([
        _r("custom", None, "2.303.2", None),
        _r("custom", None, None, "13.2"),
        _r("SEMVER", None, "5.1.0.0-2798105", None),
    ]), items
    assert sum(unknown.values()) == 4, unknown

    # Chrome: version == lessThan vale como "< X"; ABB: qualificador no texto é rejeitado.
    chrome = _cve([{"versions": [
        {"status": "affected", "version": "151.0.7922.72", "lessThan": "151.0.7922.72", "versionType": "custom"},
        {"status": "affected", "version": "21.06.11.0", "lessThanOrEqual": "21.06.11.0", "versionType": "custom"}]}])
    assert parse(chrome)[0] == vd.merge_ranges([
        _r("custom", None, "151.0.7922.72", None), _r("custom", "21.06.11.0", None, "21.06.11.0")]), parse(chrome)
    abb = _cve([{"versions": [
        {"status": "affected", "version": "unspecified", "lessThan": "3.3 Service Pack 1", "versionType": "custom"},
        {"status": "affected", "version": "unspecified", "lessThan": "2.1 SP2 Rollup 2", "versionType": "custom"},
        {"status": "affected", "version": "unspecified", "lessThan": "2.2", "versionType": "custom"}]}])
    items, unknown = parse(abb)
    assert items == [_r("custom", None, "2.2", None)] and sum(unknown.values()) == 2, (items, unknown)

    # Contradições na fonte: faixa vazia sai; "<= X corrigido em X" fica só com X afetada.
    bad = _cve([{"versions": [
        {"version": ">= 4.2.6, < 4.2.6", "status": "affected"},
        {"version": "0", "lessThanOrEqual": "1.9.9.5.2", "status": "affected", "versionType": "custom",
         "changes": [{"at": "1.9.9.5.2", "status": "unaffected"}]}]}])
    items, unknown = parse(bad)
    assert items == [_r("custom", None, None, "1.9.9.5.2")], items
    assert unknown["erro|faixa vazia"] == 1 and unknown["aviso|fixed igual a last_affected"] == 1, unknown

    # Siemens: operadores em texto com prefixo "All versions".
    siemens = _cve([{"vendor": "Siemens", "product": "SCALANCE", "versions": [
        {"version": "All versions < V4.1.4", "status": "affected"},
        {"version": "All versions >= V2.3 and < V6.30.016", "status": "affected"},
        {"version": "All versions", "status": "affected"}]}])
    items, unknown = parse(siemens)
    assert items == vd.merge_ranges([
        _r("custom", None, "V4.1.4", None),
        _r("custom", "V2.3", "V6.30.016", None),
    ]), items
    assert not unknown, unknown

    # versionType git com tags (sem hash) vira custom.
    git_tags = _cve([{"versions": [
        {"version": "0", "lessThan": "2.6.0", "status": "affected", "versionType": "git"},
        {"version": "7.4.0", "lessThan": "7.4.23", "status": "affected", "versionType": "git"}]}])
    assert parse(git_tags)[0] == vd.merge_ranges([
        _r("custom", None, "2.6.0", None), _r("custom", "7.4.0", "7.4.23", None)]), parse(git_tags)

    # Pré-filtros e vazios.
    filtered = _cve([
        {"vendor": "Oracle", "product": "Oracle Linux 8", "versions": [
            {"version": "1.0", "lessThan": "1.2", "status": "affected"}]},
        {"vendor": "Oracle", "product": "MySQL Server", "versions": [
            {"version": "8.0.0", "lessThanOrEqual": "8.0.36", "status": "affected"},
            {"version": "1.0", "lessThan": "1.1", "status": "unknown"},
            {"version": "-", "lessThan": "2.4.1+deb12u1", "status": "affected"},
            {"version": "all", "lessThan": "*", "status": "affected"}]}])
    items, unknown = parse(filtered)
    assert items == [_r("custom", "8.0.0", None, "8.0.36")], items
    assert not unknown, unknown

    # ADP da CISA só quando a CNA não gerou nada.
    cisa = [{"providerMetadata": {"shortName": "CISA-ADP"}, "affected": [{"versions": [
        {"version": "0", "lessThan": "2.0", "status": "affected", "versionType": "custom"}]}]}]
    assert parse(_cve([], cisa))[0] == [_r("custom", None, "2.0", None, SOURCE_ADP)]
    assert parse(_cve(rsync["containers"]["cna"]["affected"], cisa))[0] == parse(rsync)[0]

    # Dado quebrado não levanta exceção.
    items, unknown = parse({"containers": {"cna": {"affected": [{"versions": [None, 1, {"status": "affected", "version": {"x": 1}, "lessThan": ["a"]}]}]}}})
    assert items == []
    assert parse(None)[0] == [] and parse({})[0] == []

    print("[OK] cvelist_versions selftest passou")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        print(__doc__)
