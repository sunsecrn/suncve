#!/usr/bin/env python3
"""
Leitura das faixas de versão da NVD para a Fase 3.

Fonte: espelho público da NVD no GitHub (fkie-cad/nvd-json-data-feeds), com um
arquivo por ano (`CVE-YYYY.json.xz`, carga completa) e um com o que mudou nos
últimos 8 dias (`CVE-modified.json.xz`, dia a dia). Cada arquivo tem um `.meta`
com o sha256 do JSON descompactado.

Funções:

    parse_nvd_record(rec) -> NvdRecord          (pura, nunca levanta exceção)
    select_nvd_ranges(nvd_items, other_items)   (pura)
    NvdFeed(path, expected_sha256)               (leitura do .json.xz em streaming)

Regras de leitura (só `configurations`, os CPEs):
  - vulnStatus "Rejected": nenhum item (o CVE perde os itens nvd que tinha).
  - Só cpeMatch com vulnerable: true, em nós sem negate. CPE não vulnerável
    ("roda em Windows", o hardware de um firmware) fica de fora.
  - part "h" (hardware) e as próprias distribuições Linux (debian_linux,
    ubuntu_linux, fedora, enterprise_linux…) ficam de fora. Softwares dessas
    empresas (debian:dpkg, opensuse:libsolv…) e o kernel ficam.
  - versionStartIncluding -> introduced; versionEndExcluding -> fixed;
    versionEndIncluding -> last_affected. versionStartExcluding sozinho vira
    introduced null ("desconhecido").
  - Versão exata sem faixa, "*" sem faixa e faixa só com início não geram item.
  - range_type "custom", source "nvd". Faixas iguais de produtos diferentes
    viram um item só.

Seleção (select_nvd_ranges): a NVD é reserva. Só entra em CVE sem nenhuma faixa
de versão não-GIT de outra fonte.

Autoteste sem rede: python scripts/nvd_versions.py --selftest
"""

from __future__ import annotations

import codecs
import hashlib
import json
import lzma
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))
import version_data as vd  # noqa: E402

SOURCE_NVD = "nvd"
RANGE_TYPE = "custom"

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Campos do CPE 2.3 separados por ":" não escapado ("\:" faz parte do valor).
CPE_SPLIT_RE = re.compile(r"(?<!\\):")

# As próprias distribuições Linux (vendor:product). Os softwares dessas empresas
# (debian:dpkg, opensuse:libsolv, fedoraproject:sssd…) não entram aqui.
DISTRO_PRODUCTS = frozenset(
    {
        "debian:debian_linux",
        "canonical:ubuntu_linux",
        "fedoraproject:fedora",
        "opensuse:leap",
        "opensuse:opensuse",
        "opensuse:tumbleweed",
        "oracle:linux",
        "redhat:linux",
    }
)
DISTRO_PRODUCT_PREFIXES = (
    "redhat:enterprise_linux",
    "suse:linux_enterprise",
    "suse:suse_linux_enterprise",
    "amazon:linux",
    "amazon:amazon_linux",
)

ANY_VERSION = frozenset({"*", "-", ""})


@dataclass
class NvdRecord:
    cve_id: str | None = None
    rejected: bool = False
    ranges: list[dict] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)


def is_distro(vendor: str, product: str) -> bool:
    key = f"{vendor}:{product}".lower()
    return key in DISTRO_PRODUCTS or key.startswith(DISTRO_PRODUCT_PREFIXES)


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    text = str(value).strip()
    return text or None


def parse_nvd_record(rec: Any) -> NvdRecord:
    """Itens nvd de um registro da NVD (formato da API 2.0 / fkie-cad)."""
    result = NvdRecord()
    try:
        _parse(rec, result)
    except Exception as exc:  # dado inesperado: nunca derruba o passo
        result.ranges = []
        result.skipped[f"erro|{type(exc).__name__}"] += 1
    return result


def _parse(rec: Any, result: NvdRecord) -> None:
    if not isinstance(rec, dict):
        result.skipped["registro invalido"] += 1
        return
    cve_id = _text(rec.get("id"))
    if not cve_id or not CVE_ID_RE.match(cve_id):
        result.skipped["id invalido"] += 1
        return
    result.cve_id = cve_id
    if str(rec.get("vulnStatus") or "").strip().lower() == "rejected":
        result.rejected = True
        result.skipped["rejeitada"] += 1
        return

    items: list[dict] = []
    for config in rec.get("configurations") or ():
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or ():
            if not isinstance(node, dict):
                continue
            if node.get("negate"):
                result.skipped["no negado"] += 1
                continue
            for match in node.get("cpeMatch") or ():
                _parse_match(match, items, result.skipped)
    result.ranges = vd.merge_ranges(items)


def _parse_match(match: Any, items: list[dict], skipped: Counter) -> None:
    if not isinstance(match, dict):
        skipped["cpeMatch invalido"] += 1
        return
    if match.get("vulnerable") is not True:
        skipped["nao vulneravel"] += 1
        return
    fields = CPE_SPLIT_RE.split(str(match.get("criteria") or ""))
    if len(fields) < 6 or fields[0] != "cpe" or fields[1] != "2.3":
        skipped["cpe invalido"] += 1
        return
    part, vendor, product, version = fields[2], fields[3], fields[4], fields[5]
    if part == "h":
        skipped["hardware"] += 1
        return
    if is_distro(vendor, product):
        skipped["distro"] += 1
        return

    start_inc = _text(match.get("versionStartIncluding"))
    start_exc = _text(match.get("versionStartExcluding"))
    end_exc = _text(match.get("versionEndExcluding"))
    end_inc = _text(match.get("versionEndIncluding"))
    if not end_exc and not end_inc:
        if start_inc or start_exc:
            skipped["faixa so com inicio"] += 1
        elif version in ANY_VERSION:
            skipped["todas as versoes"] += 1
        else:
            skipped["versao exata"] += 1
        return
    if start_exc and not start_inc:
        skipped["inicio exclusivo (vira null)"] += 1
    try:
        item = vd.make_range(RANGE_TYPE, start_inc, end_exc, end_inc, SOURCE_NVD)
    except ValueError:
        skipped["versao invalida"] += 1
        return
    if item["fixed"] is None and item["last_affected"] is None:
        skipped["sem fixed nem last_affected"] += 1
        return
    if item["fixed"] is not None and item["fixed"] == item["introduced"]:
        skipped["faixa vazia"] += 1
        return
    items.append(item)


def _valid(items: Iterable[dict] | None) -> list[dict]:
    out = []
    for item in items or ():
        try:
            out.append(vd.coerce_range(item))
        except (ValueError, TypeError):
            continue
    return out


def has_other_versions(other_items: Iterable[dict] | None) -> bool:
    """O CVE tem faixa de versão não-GIT de alguma fonte que não é a NVD?"""
    return any(
        i["range_type"] != "GIT" and i["source"] not in vd.NVD_SOURCES
        for i in _valid(other_items)
    )


def select_nvd_ranges(
    nvd_items: Iterable[dict] | None, other_items: Iterable[dict] | None
) -> list[dict]:
    """Itens nvd a gravar num CVE (reserva: só se não houver faixa de outra fonte)."""
    if has_other_versions(other_items):
        return []
    return vd.merge_ranges([i for i in _valid(nvd_items) if i["source"] in vd.NVD_SOURCES])


# --- leitura do arquivo -------------------------------------------------------


class NvdFeed:
    """
    Lê um `.json.xz` do fkie-cad em streaming (sem carregar o JSON inteiro).

        feed = NvdFeed(path, expected_sha256)
        for rec in feed:        # registros de cve_items
            ...
        feed.header             # {"timestamp", "cve_count", "feed_name", ...}

    No fim da iteração confere o sha256 do JSON descompactado (quando informado)
    e o cve_count do cabeçalho; divergência levanta ValueError.
    """

    CHUNK = 1 << 20

    def __init__(self, path: Path | str, expected_sha256: str | None = None):
        self.path = Path(path)
        self.expected_sha256 = (expected_sha256 or "").strip().lower() or None
        self.header: dict = {}
        self.count = 0

    @staticmethod
    def read_header(path: Path | str) -> dict:
        """Só o cabeçalho (lê até achar cve_items)."""
        feed = NvdFeed(path)
        for _ in feed:
            break
        return feed.header

    def __iter__(self) -> Iterator[dict]:
        digest = hashlib.sha256()
        decoder = codecs.getincrementaldecoder("utf-8")()
        json_decoder = json.JSONDecoder()
        with lzma.open(self.path, "rb") as fh:

            def more() -> str | None:
                raw = fh.read(self.CHUNK)
                if not raw:
                    tail = decoder.decode(b"", final=True)
                    return tail or None
                digest.update(raw)
                return decoder.decode(raw)

            buf = ""
            while True:
                at = buf.find('"cve_items"')
                bracket = buf.find("[", at) if at >= 0 else -1
                if bracket >= 0:
                    self.header = self._parse_header(buf[:at])
                    buf = buf[bracket + 1 :]
                    break
                chunk = more()
                if chunk is None:
                    raise ValueError(f"{self.path.name}: cve_items não encontrado")
                buf += chunk

            pos = 0
            eof = False
            while True:
                while True:
                    while pos < len(buf) and buf[pos] in " \t\r\n,":
                        pos += 1
                    if pos < len(buf) and buf[pos] == "]":
                        break
                    if pos < len(buf):
                        try:
                            obj, end = json_decoder.raw_decode(buf, pos)
                            break
                        except json.JSONDecodeError:
                            if eof:
                                raise
                    elif eof:
                        raise ValueError(f"{self.path.name}: arquivo truncado")
                    chunk = more()
                    if chunk is None:
                        eof = True
                        chunk = ""
                    buf = buf[pos:] + chunk
                    pos = 0
                if pos < len(buf) and buf[pos] == "]":
                    break
                self.count += 1
                yield obj
                pos = end
                if pos > self.CHUNK:
                    buf = buf[pos:]
                    pos = 0
            while more() is not None:  # resto do arquivo, para o sha256
                pass

        expected_count = self.header.get("cve_count")
        if isinstance(expected_count, int) and expected_count != self.count:
            raise ValueError(
                f"{self.path.name}: {self.count} registros, cabeçalho diz {expected_count}"
            )
        if self.expected_sha256 and digest.hexdigest() != self.expected_sha256:
            raise ValueError(f"{self.path.name}: sha256 não confere com o .meta")

    @staticmethod
    def _parse_header(prefix: str) -> dict:
        text = prefix.rstrip().rstrip(",").rstrip()
        try:
            header = json.loads(text + "}")
            return header if isinstance(header, dict) else {}
        except json.JSONDecodeError:
            return {}


def parse_meta(text: str) -> dict:
    """Campos do .meta do fkie-cad (lastModifiedDate, size, xzSize, sha256)."""
    out = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            out[key.strip()] = value.strip()
    return out


# --- autoteste ---------------------------------------------------------------


def _m(criteria, vulnerable=True, **versions):
    return {"vulnerable": vulnerable, "criteria": criteria, **versions}


def _rec(cve_id, *nodes, status="Analyzed"):
    return {
        "id": cve_id,
        "vulnStatus": status,
        "configurations": [{"nodes": list(nodes)}],
    }


def _node(*matches, negate=False, operator="OR"):
    return {"operator": operator, "negate": negate, "cpeMatch": list(matches)}


def _r(introduced, fixed, last_affected, source=SOURCE_NVD, range_type=RANGE_TYPE):
    return {"range_type": range_type, "introduced": introduced, "fixed": fixed,
            "last_affected": last_affected, "source": source}


def _selftest() -> None:
    import os
    import tempfile

    parse = parse_nvd_record
    A = "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"

    # Início/fim, EndIncluding, StartExcluding sozinho.
    rec = parse(_rec(
        "CVE-2021-44228",
        _node(
            _m(A, versionStartIncluding="2.0.1", versionEndExcluding="2.3.1"),
            _m(A, versionStartIncluding="2.13.0", versionEndExcluding="2.15.0"),
            _m(A, versionEndIncluding="1.2.17"),
            _m(A, versionStartExcluding="2.4", versionEndExcluding="2.12.2"),
        ),
    ))
    assert rec.cve_id == "CVE-2021-44228" and not rec.rejected
    assert _r("2.0.1", "2.3.1", None) in rec.ranges, rec.ranges
    assert _r("2.13.0", "2.15.0", None) in rec.ranges
    assert _r(None, None, "1.2.17") in rec.ranges
    assert _r(None, "2.12.2", None) in rec.ranges
    assert rec.skipped["inicio exclusivo (vira null)"] == 1, rec.skipped
    assert len(rec.ranges) == 4

    # Versão exata, "*" sem faixa, só início, não vulnerável, nó negado, sem fim útil.
    rec = parse(_rec(
        "CVE-2020-0001",
        _node(
            _m("cpe:2.3:a:acme:tool:1.2.3:*:*:*:*:*:*:*"),
            _m("cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*"),
            _m("cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*", versionStartIncluding="3.0"),
            _m("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", vulnerable=False),
            _m("cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*", versionEndExcluding="*"),
            _m("cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*",
               versionStartIncluding="4.0", versionEndExcluding="4.0"),
        ),
        _node(_m(A, versionEndExcluding="9.9"), negate=True),
    ))
    assert rec.ranges == [], rec.ranges
    for reason in ("versao exata", "todas as versoes", "faixa so com inicio",
                   "nao vulneravel", "sem fixed nem last_affected", "faixa vazia", "no negado"):
        assert rec.skipped[reason] == 1, (reason, rec.skipped)

    # Hardware, distro x software da distro, kernel, AND firmware + hardware (Siemens).
    rec = parse({
        "id": "CVE-2022-0002",
        "vulnStatus": "Modified",
        "configurations": [
            {"operator": "AND", "nodes": [
                _node(_m("cpe:2.3:o:siemens:6bk1602-0aa12-0tp0_firmware:*:*:*:*:*:*:*:*",
                         versionEndExcluding="2.7.0")),
                _node(_m("cpe:2.3:h:siemens:6bk1602-0aa12-0tp0:-:*:*:*:*:*:*:*", vulnerable=False)),
            ]},
            {"nodes": [_node(
                _m("cpe:2.3:h:netgear:r7000:*:*:*:*:*:*:*:*", versionEndExcluding="1.0"),
                _m("cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*", versionEndExcluding="12"),
                _m("cpe:2.3:o:redhat:enterprise_linux_server:*:*:*:*:*:*:*:*",
                   versionEndExcluding="8"),
                _m("cpe:2.3:a:debian:dpkg:*:*:*:*:*:*:*:*", versionEndExcluding="1.21.8"),
                _m("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                   versionStartIncluding="5.10", versionEndExcluding="5.10.150"),
            )]},
        ],
    })
    assert rec.skipped["hardware"] == 1 and rec.skipped["distro"] == 2, rec.skipped
    assert rec.ranges == vd.merge_ranges([
        _r(None, "2.7.0", None), _r(None, "1.21.8", None), _r("5.10", "5.10.150", None),
    ]), rec.ranges

    # CPE com ":" escapado no produto; faixas iguais de produtos diferentes viram uma.
    rec = parse(_rec(
        "CVE-2024-0001",
        _node(
            _m(r"cpe:2.3:a:purestorage:purity\:fa:*:*:*:*:*:*:*:*",
               versionStartIncluding="6.3.0", versionEndIncluding="6.3.14"),
            _m("cpe:2.3:a:purestorage:purity\\/\\/fb:*:*:*:*:*:*:*:*",
               versionStartIncluding="6.3.0", versionEndIncluding="6.3.14"),
        ),
    ))
    assert rec.ranges == [_r("6.3.0", None, "6.3.14")], rec.ranges

    # Rejected e dados quebrados nunca levantam.
    rej = parse(_rec("CVE-2023-9999", _node(_m(A, versionEndExcluding="1.0")), status="Rejected"))
    assert rej.rejected and rej.ranges == [] and rej.cve_id == "CVE-2023-9999"
    for bad in (None, [], "x", {"id": "CVE-1"}, {"id": "CVE-2023-1234", "configurations": "x"},
                {"id": "CVE-2023-1234", "configurations": [{"nodes": [{"cpeMatch": [1, None]}]}]},
                {"id": "CVE-2023-1234", "configurations": [{"nodes": [_node(
                    _m("cpe:2.3:a"), _m(None), {"vulnerable": True})]}]}):
        out = parse(bad)
        assert out.ranges == [], bad
    assert parse({"id": "CVE-2023-1234", "configurations": [{"nodes": [{"cpeMatch": [1]}]}]}).cve_id \
        == "CVE-2023-1234"

    # Reserva.
    nvd = [_r(None, "2.15.0", None)]
    assert select_nvd_ranges(nvd, []) == nvd
    assert select_nvd_ranges(nvd, [_r(None, "2.15.0", None, "cvelist", "SEMVER")]) == []
    assert select_nvd_ranges(nvd, [_r(None, "abc1234", None, "osv-git", "GIT")]) == nvd
    assert select_nvd_ranges(nvd, [_r(None, "9", None, "nvd")]) == nvd  # nvd antigo não bloqueia
    assert select_nvd_ranges(nvd, [{"lixo": 1}]) == nvd
    assert has_other_versions([_r(None, "1", None, "osv-ghsa", "ECOSYSTEM")])
    assert not has_other_versions([_r(None, "1", None, "nvd")])

    # Leitor do .xz: cabeçalho, registros, sha256 e cve_count.
    feed_doc = {
        "timestamp": "2026-12-20T01:00:15+00:00", "cve_count": 2, "feed_name": "CVE-2024",
        "source": "fkie-cad/nvd-json-data-feeds",
        "cve_items": [
            _rec("CVE-2024-1111", _node(_m(A, versionEndExcluding="1.0"))),
            {"id": "CVE-2024-2222", "vulnStatus": "Rejected", "descriptions": [{"value": "]} ,"}]},
        ],
    }
    raw = json.dumps(feed_doc, indent=2).encode()
    sha = hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "CVE-2024.json.xz")
        with lzma.open(path, "wb") as fh:
            fh.write(raw)
        NvdFeed.CHUNK, chunk = 7, NvdFeed.CHUNK  # força leitura em pedaços pequenos
        try:
            feed = NvdFeed(path, sha)
            ids = [r["id"] for r in feed]
            assert ids == ["CVE-2024-1111", "CVE-2024-2222"], ids
            assert feed.header["timestamp"] == "2026-12-20T01:00:15+00:00", feed.header
            assert NvdFeed.read_header(path)["cve_count"] == 2
            try:
                list(NvdFeed(path, "0" * 64))
                raise AssertionError("sha256 errado aceito")
            except ValueError:
                pass
            with lzma.open(path, "wb") as fh:
                fh.write(raw.replace(b'"cve_count": 2', b'"cve_count": 3'))
            try:
                list(NvdFeed(path))
                raise AssertionError("cve_count errado aceito")
            except ValueError:
                pass
            with lzma.open(path, "wb") as fh:
                fh.write(raw[: len(raw) // 2])
            try:
                list(NvdFeed(path))
                raise AssertionError("arquivo truncado aceito")
            except ValueError:
                pass
        finally:
            NvdFeed.CHUNK = chunk
    meta = parse_meta("lastModifiedDate:2026-12-18T20:18:39+00:00\nsize:1\nsha256:ABC\n")
    assert meta["sha256"] == "ABC" and meta["lastModifiedDate"].startswith("2026-12-18T20")

    print("nvd_versions selftest: OK")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        print(__doc__)
