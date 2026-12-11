"""Algoritma-baglam-bilinçli semantik parametre isimlendirici -- Karadul v1.10.0 M2 T4

Ghidra'nin otomatik parametre isimlerini (param_N, src_N, dest_N) algoritma
tespiti sonuclarina dayanarak anlamli muhendislik isimlerine donusturur.

Yedi katmanli strateji (oncelik sirasina gore, conf tavani):
  Strateji -1: SigDB Params Passthrough    (conf 0.95)  -- v1.10.0 M2 T4: FLIRT/sig DB'den orijinal param isimleri (sig_match.params)
  Strateji  0: API_PARAM_DB Static Lookup  (conf 0.92)  -- v1.7.2: bilinen kutuphane fonksiyonlarinin dokumentasyon param isimleri
  Strateji  1: Algorithm Template Matching (conf 0.85)  -- Tespit edilen algoritmaya gore sablon
  Strateji  2: Call Graph Propagation      (conf 0.75)  -- Caller'daki isimli arg callee'ye yayilir
  Strateji  3: Struct Field Context        (conf 0.70)  -- Module 1 struct tespitinden isim
  Strateji  4: Type + Usage Heuristic      (conf 0.60)  -- Tip ve kullanim oruntusunden isim
  Strateji  5: Call-Context Naming         (conf 0.65)  -- v1.7.2: Fonksiyonun cagirdigi API'lerden parametre ismi cikarimi

Strateji -1 ve 0 ayni fonksiyonun farkli bilgi kaynaklarindan uretilir;
`sig_match.params` (sig DB payload'i) varsa o oncelik alir, yoksa API_PARAM_DB
statik tabloya dusulur. NameMerger cakisma durumunda en yuksek conf kazanir.

CVariableNamer'dan (c_namer.py) farkli olarak, bu modul fonksiyonun *ne yaptigini*
(algoritma tespiti) bilir ve parametre isimlerini buna gore secer.

Kullanim:
    from karadul.reconstruction.engineering.semantic_namer import SemanticParameterNamer
    from karadul.config import Config

    namer = SemanticParameterNamer(Config())
    result = namer.rename(
        decompiled_dir=Path("workspace/reconstruction/named_c"),
        functions_json=Path("workspace/static/ghidra_functions.json"),
        call_graph_json=Path("workspace/static/ghidra_call_graph.json"),
        output_dir=Path("workspace/reconstruction/semantic_named"),
        algorithm_matches=[...],
    )
"""

from __future__ import annotations

import bisect
import functools
import json
import logging
import math
import re
import shutil
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from karadul.core.paket_koku import havuz_baslatici  # P0: işçi kök denetimi

from karadul.config import CPU_PERF_CORES, Config, MinConfidencePresets
from karadul.core import yerel_ad_olcumu as _yerel_ad
from karadul.reconstruction import name_validity as _name_validity

logger = logging.getLogger(__name__)


def _has_rename_chain(names: list[Any]) -> bool:
    """Bir rename'in yeni adı, aynı fonksiyondaki BAŞKA bir rename'in eski adı mı?"""
    originals = {sn.original_name for sn in names}
    return any(
        sn.semantic_name in originals and sn.semantic_name != sn.original_name
        for sn in names
    )


def _unique_placeholder(index: int, *texts: str) -> str:
    """Verilen metinlerin hiçbirinde geçmeyen ara ad (zincirli rename için)."""
    serial = 0
    while True:
        placeholder = f"__karadul_rename_{index}_{serial}__"
        if not any(placeholder in text for text in texts):
            return placeholder
        serial += 1


def _replace_whole_word(text: str, old: str, new: str) -> str:
    """str.replace gibi hizli ama sadece tam kelime eslesir (word boundary).

    re.sub(r'\\b...\\b') buyuk dosyalarda catastrophic backtracking yapar.
    Bu fonksiyon O(n) garanti eder.
    """
    old_len = len(old)
    if not old_len:
        return text
    result: list[str] = []
    start = 0
    while True:
        idx = text.find(old, start)
        if idx == -1:
            result.append(text[start:])
            break
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            result.append(text[start : idx + old_len])
            start = idx + old_len
            continue
        end = idx + old_len
        if end < len(text) and (text[end].isalnum() or text[end] == "_"):
            result.append(text[start : idx + old_len])
            start = idx + old_len
            continue
        result.append(text[start:idx])
        result.append(new)
        start = end
    return "".join(result)


# ---------------------------------------------------------------------------
# Veri yapilari
# ---------------------------------------------------------------------------

@dataclass
class ParamTemplate:
    """Algoritma sablon parametresi."""
    position: int
    name: str
    type_hint: str       # "int *", "double *", "long", "int", "double", "void *"
    comment: str


@dataclass
class TypeUsagePattern:
    """Tip + kullanim oruntusunden isim onerisi."""
    c_type: str              # "double *", "int", "long" vb.
    loop_depth: int | None = None       # None = herhangi
    index_pattern: str | None = None    # "sequential", "2d_linear", "random"
    usage_pattern: str | None = None    # "comparison", "increment", "return_value", "single_read"
    name: str = ""
    domain_prefix: dict[str, str] | None = None   # domain -> onek
    confidence: float = 0.60


@dataclass
class SemanticName:
    """Semantik olarak kurtarilmis parametre veya degisken adi."""
    original_name: str          # "param_1", "src_2", "dest_3"
    semantic_name: str          # "K_global", "u_displacement"
    function_name: str          # "FUN_00401000" veya "newton_raphson_solve"
    confidence: float           # 0.0 - 1.0
    source: str                 # "algorithm_template" | "call_graph_propagation" | "type_heuristic" | "struct_context"
    reason: str                 # Insan-okunur aciklama
    domain: str                 # "structural", "fluid", "generic" vb.
    # P05c: kanıtsız genel ad (tip sezgisi). Koda yazılmaz; ad kapısı köken kaydının
    # ``candidates`` listesine aday olarak yazar (K-2: susturma değil, aday kaydı).
    candidate_only: bool = False


@dataclass
class SemanticNamingResult:
    """Semantik parametre isimlendirme tam sonucu."""
    success: bool
    names: list[SemanticName] = field(default_factory=list)
    total_renamed: int = 0
    by_source: dict[str, int] = field(default_factory=dict)
    by_domain: dict[str, int] = field(default_factory=dict)
    output_files: list[Path] = field(default_factory=list)
    naming_map: dict[str, dict[str, str]] = field(default_factory=dict)  # func -> {old: new}
    errors: list[str] = field(default_factory=list)
    # Ad kapısının köken kaydı (``SemanticParameterNamer.provenance_section``; MUH-11):
    # eşik, kabul edilen her ad (kanal, güven, gerekçe, önerilen ad), ret nedeni sayaçları.
    provenance: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Ghidra otomatik isim tanima (c_namer.py ile uyumlu)
# ---------------------------------------------------------------------------

_GHIDRA_AUTO_PARAM = re.compile(r"^param_\d+$")
_GHIDRA_AUTO_SRC = re.compile(r"^src_\d+$")
_GHIDRA_AUTO_DEST = re.compile(r"^dest_\d+$")
_GHIDRA_AUTO_LOCAL = re.compile(r"^local_[0-9a-fA-F]+$")
_GHIDRA_AUTO_VAR = re.compile(r"^[a-z]Var\d+$")
_GHIDRA_AUTO_IN = re.compile(r"^in_\w+$")

# CVariableNamer tarafindan atanmis dusuk-kaliteli genel isimler
# Bunlari da yeniden isimlendirmek istiyoruz (sadece algoritma sablonu varsa)
_GENERIC_NAMER_NAMES = re.compile(
    r"^(buffer|data|ptr|value|result|arg|output|input|size|count|len|flag)(_\d+)?$"
)


def _is_auto_or_generic_name(name: str) -> bool:
    """Isim Ghidra otomatik veya dusuk-kaliteli genel isim mi."""
    return bool(
        _GHIDRA_AUTO_PARAM.match(name)
        or _GHIDRA_AUTO_SRC.match(name)
        or _GHIDRA_AUTO_DEST.match(name)
        or _GHIDRA_AUTO_LOCAL.match(name)
        or _GHIDRA_AUTO_VAR.match(name)
        or _GHIDRA_AUTO_IN.match(name)
    )


def _is_ghidra_auto_name(name: str) -> bool:
    """Saf Ghidra otomatik isim mi (generic namer ciktisi dahil degil)."""
    return _is_auto_or_generic_name(name)


def _sanitize_c_name(name: str) -> str:
    """Adı C tanımlayıcısı biçimine getir; kurulamıyorsa boş dizgi döner (MUH-01).

    Tanımlayıcı dışı karakterler ``_`` olur, ``_`` öbekleri teke iner, baştaki ve sondaki ``_``
    atılır. Sonuç boşsa ya da rakamla başlıyorsa (``0xffffffffffffffff``, ``10``) boş dizgi
    döner: sabit bir ad değildir ve önüne ``_`` eklenerek "düzeltilmez". Boş ad ad kapısında
    (``invalid_c_identifier``) reddedilir; eskiden ``unnamed`` gibi anlamsız bir ad dönüyordu.
    """
    name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    if not name or name[0].isdigit():
        return ""
    return name


# ---------------------------------------------------------------------------
# Ad kapısı (MUH-01, MUH-11): koda yazılan her parametre adı buradan geçer
# ---------------------------------------------------------------------------

# Ghidra'nın kendi ürettiği ad biçimleri: parametreye verilen böyle bir ad küresel bir veri
# (``DAT_00130770``), başka bir fonksiyon ya da Ghidra'nın yerel değişkeni okunuyormuş gibi
# gösterir. Adresli önekli biçimlerde son parça en az 4 onaltılık hanedir.
_GHIDRA_GENERATED_NAME = re.compile(
    r"^(?:(?:DAT|PTR|FUN|LAB|SUB|EXT|OFF|UNK|switchD|caseD|thunk_FUN|PTR_FUN|s|u)"
    r"_(?:\w*_)?[0-9a-fA-F]{4,}"
    r"|local_[0-9a-fA-F]+|param_\d+|src_\d+|dest_\d+|[a-z]{1,2}Var\d+"
    r"|[a-z]{1,3}Stack_[0-9a-fA-F]+|in_\w+|extraout_\w+|unaff_\w+)$"
)

# Kapının ret nedenleri (köken kaydına bu yazımla girer). Ad geçerliliği nedenleri
# ``name_validity.REJECT_REASONS``'tan gelir (yerel ad kuralı: 1-3).
GATE_BELOW_THRESHOLD = "below_min_confidence"
GATE_GHIDRA_NAME = "ghidra_generated_name"
# P05c: tip sezgisinin kanıtsız genel adı (``count`` / ``enabled`` / ``value`` / ``byte_buffer``
# …); koda yazılmaz, köken kaydının ``candidates`` listesine aday olarak girer.
GATE_NO_EVIDENCE = "generic_name_without_evidence"
GATE_REJECT_REASONS = (
    GATE_BELOW_THRESHOLD,
    GATE_NO_EVIDENCE,
    _name_validity.REASON_NOT_IDENTIFIER,
    _name_validity.REASON_KEYWORD,
    _name_validity.REASON_TYPE_NAME,
    GATE_GHIDRA_NAME,
)

# Köken kaydındaki bölümün adı ve şeması (``naming_provenance.json`` içinde ayrı bölüm)
PARAM_PROVENANCE_SECTION = "semantic_params"
PARAM_PROVENANCE_SCHEMA_VERSION = 2  # 2 (P05c): ``candidates`` (kanıtsız genel ad adayları)

# R1-K (yalnız ``analysis.yerel_ad_esigi = a14``): yayılımın kaynağı çağıranın R2 önerisiyse
# R1 öneri kaydına eklenen köken alanı (çağıran, argümanın Ghidra adı, kaynak önerinin adı,
# kanalı, uzlaşma sınıfı ve varsa rakip adı).
R1K_KOKEN_ALANI = "kaynak_oneri"
# R1-K2 K2a (yalnız ``a14``): köken kaydının ``semantic_params`` bölümünde R2 önerisi olan
# parametrede düşen R1 adaylarının kanal başına sayısı.
R1K2_R2_ONCELIGI_ALANI = "r2_onceligi"
#: B2I2: c_namer'ın b2a / b2b öneri kaydında kuralı taşıyan alan (``_b2i_r2_oneriler`` süzgeci).
B2I_KURAL_ALANI = "b2i_kural"


def _r1k_gerekce_eki(kaynak: dict[str, Any] | None) -> str:
    """R1-K: yayılımın gerekçesine kaynak önerinin eki (kaynak yoksa boş: gerekçe eskisi gibi)."""
    if kaynak is None:
        return ""
    return f" (R2 suggestion '{kaynak.get('ad')}', channel {kaynak.get('kanal')})"


def _r1k_koken_kaydi(var: tuple[str, str, str], kaynak: dict[str, Any], gerekce: str) -> dict[str, Any]:
    """R1-K: öneriden yayılan adın köken kaydı (``R1K_KOKEN_ALANI``; ``gerekce`` eşleme içindir)."""
    koken: dict[str, Any] = {"cagiran": var[1], "ghidra_adi": var[2], "ad": kaynak.get("ad"),
                             "kanal": kaynak.get("kanal"), "sinif": kaynak.get("sinif"),
                             "gerekce": gerekce}
    if kaynak.get("rakip_ad"):
        koken["rakip_ad"] = kaynak.get("rakip_ad")
    return koken

# Dizgi, karakter sabiti ve yorum: tanımlayıcı sayımında örtülür
_NON_CODE_RE = re.compile(
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|//[^\n]*"
    r"|/\*.*?\*/",
    re.DOTALL,
)
_IDENTIFIER_RE = re.compile(r"\b[A-Za-z_]\w*\b")
_PLAIN_IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")


def _gate_name_reason(name: str) -> str | None:
    """Adın sözcüğüne bakan ret nedeni (eşik dışı kurallar); ad verilebilirse ``None``."""
    reason = _name_validity.lexical_reject_reason(name, local=True)
    if reason is not None:
        return reason
    if _GHIDRA_GENERATED_NAME.match(name):
        return GATE_GHIDRA_NAME
    return None


def _code_identifiers(code: str) -> set[str]:
    """Koddaki tanımlayıcılar (dizgi, karakter sabiti ve yorumlar örtülü)."""
    return set(_IDENTIFIER_RE.findall(_NON_CODE_RE.sub(" ", code)))


def _split_call_args(code: str, open_idx: int) -> list[str] | None:
    """``code[open_idx] == '('`` olan çağrının argümanları (ayraç dengeli, üst düzey virgülle).

    Dizgi ve karakter sabitlerinin içindeki ayraç ve virgül sayılmaz. Kapanmayan çağrıda ``None``.
    Eskiden ``\\(([^)]*)\\)`` ilk ``)``'de kesiyordu: ``(uint64_t)x`` argümanı ``(uint64_t``
    oluyor, iç içe çağrıda konumlar kayıyordu (MUH-01).
    """
    depth = 0
    args: list[str] = []
    start = open_idx + 1
    i = open_idx
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in "\"'":
            j = i + 1
            while j < n and code[j] != ch:
                j += 2 if code[j] == "\\" else 1
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                last = code[start:i].strip()
                if last or args:
                    args.append(last)
                return args
        elif ch == "," and depth == 1:
            args.append(code[start:i].strip())
            start = i + 1
        i += 1
    return None


@functools.lru_cache(maxsize=256)
def _masked_code(code: str) -> str:
    """Dizgi, karakter sabiti ve yorumlar aynı uzunlukta boşlukla örtülü kod (önbellekli)."""
    return _NON_CODE_RE.sub(
        lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0)), code,
    )


# Dizgideki çağrı metninin (P05b K3a) argümanı: makro / sabit ad vermez
_ALL_CAPS_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")          # NULL, OBJ_STRING
_NON_VARIABLE_WORDS = frozenset({"NULL", "nullptr", "true", "false", "TRUE", "FALSE"})


def _source_text_variable(arg: str) -> bool:
    """Dizgideki çağrı metninin argümanı kaynak koddaki bir değişken adı mı (P05b K3a)."""
    return bool(
        _PLAIN_IDENTIFIER_RE.fullmatch(arg)
        and arg not in _NON_VARIABLE_WORDS
        and not _ALL_CAPS_RE.match(arg)
    )


_LOCAL_DECL_RE = re.compile(
    r"^[ \t]+(?P<type>(?:(?:const|unsigned|signed|struct|union|enum)\s+)*[A-Za-z_]\w*)"
    r"(?:\s*\*+\s*|\s+)(?P<var>[A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*)*;[ \t]*$",
    re.MULTILINE,
)
_DECL_NOT_TYPE = frozenset({
    "return", "goto", "case", "else", "do", "break", "continue", "typedef", "sizeof",
})


def _declared_variables(code: str) -> set[str]:
    """Fonksiyonun kendi değişkenleri: imzadaki parametre adları ve satır başı yerel bildirimler."""
    names: set[str] = set()
    sig = _FUNC_SIG_RE.search(code)
    if sig:
        names.update(p["name"] for p in _params_from_signature(sig))
        body = code[sig.end():]
    else:
        body = code
    for m in _LOCAL_DECL_RE.finditer(_NON_CODE_RE.sub(" ", body)):
        if m.group("type").split()[0] not in _DECL_NOT_TYPE:
            names.add(m.group("var"))
    return names


# ---------------------------------------------------------------------------
# Fonksiyon imza parser (C kodundan)
# ---------------------------------------------------------------------------

# Parametre listesi bir düzey iç içe ayraca izin verir: işlev göstericili parametre
# (``void (*cb)(int)``) fonksiyonu düşürmez (P05b K1).
#
# Dönüş tipi (P05c K3): herhangi bir tanımlayıcı (niteleyicilerle: ``const`` / ``volatile`` /
# ``unsigned`` / ``signed`` / ``struct`` / ``union`` / ``enum``) ve işaretçi. Eski desen sabit
# bir tip listesi + ``\w+ *`` biçimiydi: ``uint64_t`` / ``int32_t`` / ``__off_t`` / ``uint8_t``
# dönüşlü fonksiyonlar adlandırıcıya hiç girmiyordu (5 ikilinin girdisinde 4 343 dosyanın 465'i).
# Fonksiyon adı ve dönüş tipi C deyim sözcüğü olamaz (``else if (x) {`` imza değildir).
_FUNC_SIG_RE = re.compile(
    r"^(?:(?:const|volatile|unsigned|signed|struct|union|enum)\s+)*"
    r"(?!(?:return|else|if|while|for|switch|do|case|goto|sizeof|typedef)\b)"
    r"[A-Za-z_]\w*(?:\s*\*+\s*|\s+)"
    r"(?!(?:if|while|for|switch|return|sizeof)\b)"
    r"(\w+)\s*\(((?:[^()]|\([^()]*\))*)\)\s*\{",
    re.MULTILINE,
)

# Parametre bildirimi (P05b K1). Eski ``_PARAM_PARSE_RE`` tip ile ad arasında boşluk istiyordu:
# Ghidra ``double *param_1`` yazar, desen tutmuyor, yedek ``rsplit`` tipi ``double`` okuyordu.
# Gerçek koşularda ``ghidra_functions.json``'da ``params`` olmadığı için BÜTÜN işaretçi
# parametreleri taban tip sayılıyordu (``char *`` → ``bool`` şablonu → ``enabled``).
# Ayraçlı bildirici: işlev göstericisi ``void (*cb)(int)`` ya da dizi göstericisi
# ``uint8_t (*p) [16]`` (Ghidra yazar)
_PARAM_PAREN_DECL_RE = re.compile(
    r"^(?P<base>.*?)\(\s*(?P<stars>\*+)\s*(?P<name>[A-Za-z_]\w*)\s*\)\s*"
    r"(?P<suffix>\(.*\)|(?:\[[^\]]*\]\s*)+)$",
    re.DOTALL,
)
_PARAM_NAME_RE = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*(?P<arr>(?:\[[^\]]*\]\s*)*)$")
_TYPE_QUALIFIERS = frozenset({"const", "volatile", "restrict", "__restrict", "__restrict__"})


def _normalize_type(type_text: str) -> str:
    """Tip metnini eşleşme biçimine getir: niteleyiciler atılır, ``*`` öbeği ``T *`` / ``T **``."""
    stars = type_text.count("*")
    words = [w for w in type_text.replace("*", " ").split() if w not in _TYPE_QUALIFIERS]
    base = " ".join(words)
    if not stars:
        return base
    return f"{base} {'*' * stars}" if base else "*" * stars


def _parse_param_decl(raw: str) -> tuple[str, str] | None:
    """Tek parametre bildirimi → ``(ad, tip)``; parametre değilse ``None`` (P05b K1).

    ``double *param_1`` → ``("param_1", "double *")``; ``const char **argv`` →
    ``("argv", "char **")``; ``char buf[16]`` → ``("buf", "char *")`` (dizi parametresi
    işaretçiye iner); ``void (*cb)(int)`` → ``("cb", "code *")`` (Ghidra'nın yazımı);
    ``uint8_t (*p) [16]`` (dizi göstericisi) → ``("p", "uint8_t **")``.
    ``void``, ``...`` ve yalnız ad (tipsiz) bildirim parametre değildir.
    """
    text = " ".join(raw.split())
    if not text or text in ("void", "..."):
        return None
    fp = _PARAM_PAREN_DECL_RE.match(text)
    if fp:
        if fp.group("suffix").startswith("("):
            return fp.group("name"), "code *"
        base = fp.group("base").strip()
        if not base:
            return None
        return fp.group("name"), _normalize_type(f"{base} {fp.group('stars')}*")
    m = _PARAM_NAME_RE.search(text)
    if not m:
        return None
    type_text = text[:m.start()].strip()
    if not type_text or not re.search(r"[A-Za-z_]", type_text):
        return None
    if m.group("arr"):
        type_text += " *"
    return m.group("name"), _normalize_type(type_text)


def _params_from_signature(sig_match: re.Match[str]) -> list[dict[str, Any]]:
    """``_FUNC_SIG_RE`` eşleşmesindeki parametreler (ayraç dengeli bölünür; konum = sıra)."""
    param_str = sig_match.group(2).strip()
    if not param_str or param_str == "void":
        return []
    args = _split_call_args(f"({param_str})", 0) or []
    params: list[dict[str, Any]] = []
    for i, raw in enumerate(args):
        parsed = _parse_param_decl(raw)
        if parsed is None:
            continue
        params.append({"name": parsed[0], "type": parsed[1], "position": i})
    return params


# ---------------------------------------------------------------------------
# Strateji 1: Algoritma Parametre Sablonlari (30+ algoritma)
# ---------------------------------------------------------------------------

ALGORITHM_PARAM_TEMPLATES: dict[str, list[ParamTemplate]] = {
    # === FEA / Yapisal Mekanik ===

    "Newton-Raphson": [
        ParamTemplate(0, "iter_count",      "int *",    "iteration counter"),
        ParamTemplate(1, "num_equations",    "int *",    "number of equations / DOFs"),
        ParamTemplate(2, "K_global",         "double *", "global stiffness matrix"),
        ParamTemplate(3, "u_displacement",   "double *", "displacement vector"),
        ParamTemplate(4, "f_load",           "double *", "external load vector"),
        ParamTemplate(5, "residual",         "double *", "residual force vector"),
        ParamTemplate(6, "tolerance",        "double",   "convergence tolerance"),
        ParamTemplate(7, "max_iter",         "int",      "maximum iterations"),
    ],

    "Gauss Quadrature": [
        ParamTemplate(0, "K_element",        "double *", "element stiffness output matrix"),
        ParamTemplate(1, "node_coords",      "double *", "nodal coordinates"),
        ParamTemplate(2, "material_props",   "double *", "material properties (E, nu)"),
        ParamTemplate(3, "num_gauss_pts",    "int",      "number of integration points"),
        ParamTemplate(4, "xi_coords",        "double *", "natural coordinates (xi)"),
        ParamTemplate(5, "weights",          "double *", "quadrature weights"),
        ParamTemplate(6, "elem_type",        "int",      "element type flag"),
    ],

    "LU Decomposition": [
        ParamTemplate(0, "A_matrix",         "double *", "input matrix (overwritten with L and U)"),
        ParamTemplate(1, "n_size",           "int",      "matrix dimension"),
        ParamTemplate(2, "pivot_indices",    "int *",    "pivot permutation vector"),
        ParamTemplate(3, "info",             "int *",    "return status (0 = success)"),
    ],

    "Conjugate Gradient": [
        ParamTemplate(0, "A_matrix",         "double *", "coefficient matrix (SPD)"),
        ParamTemplate(1, "b_rhs",            "double *", "right-hand side vector"),
        ParamTemplate(2, "x_solution",       "double *", "solution vector (initial guess, overwritten)"),
        ParamTemplate(3, "n_size",           "int",      "system dimension"),
        ParamTemplate(4, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(5, "tolerance",        "double",   "convergence tolerance"),
        ParamTemplate(6, "precond",          "double *", "preconditioner (optional, may be NULL)"),
    ],

    "Cholesky": [
        ParamTemplate(0, "A_matrix",         "double *", "SPD matrix (overwritten with L)"),
        ParamTemplate(1, "n_size",           "int",      "matrix dimension"),
        ParamTemplate(2, "info",             "int *",    "return status"),
    ],

    "QR Decomposition": [
        ParamTemplate(0, "A_matrix",         "double *", "input matrix (m x n)"),
        ParamTemplate(1, "m_rows",           "int",      "number of rows"),
        ParamTemplate(2, "n_cols",           "int",      "number of columns"),
        ParamTemplate(3, "Q_matrix",         "double *", "orthogonal factor Q"),
        ParamTemplate(4, "R_matrix",         "double *", "upper triangular factor R"),
        ParamTemplate(5, "tau_reflectors",   "double *", "Householder reflectors"),
    ],

    "FEA Assembly": [
        ParamTemplate(0, "K_global",         "double *", "global stiffness matrix"),
        ParamTemplate(1, "elements",         "void *",   "element array / connectivity"),
        ParamTemplate(2, "num_elements",     "int",      "total number of elements"),
        ParamTemplate(3, "num_dof",          "int",      "total degrees of freedom"),
        ParamTemplate(4, "node_coords",      "double *", "nodal coordinate array"),
        ParamTemplate(5, "material",         "double *", "material property array"),
    ],

    "Shape Function": [
        ParamTemplate(0, "N_shape",          "double *", "shape function values at point"),
        ParamTemplate(1, "dNdxi",            "double *", "shape function derivatives wrt xi"),
        ParamTemplate(2, "dNdeta",           "double *", "shape function derivatives wrt eta"),
        ParamTemplate(3, "xi",               "double",   "natural coordinate xi"),
        ParamTemplate(4, "eta",              "double",   "natural coordinate eta"),
        ParamTemplate(5, "npe",              "int",      "nodes per element"),
    ],

    "Forward Elimination": [
        ParamTemplate(0, "A_augmented",      "double *", "augmented matrix [A|b]"),
        ParamTemplate(1, "n_size",           "int",      "system size"),
        ParamTemplate(2, "pivot_row",        "int *",    "pivot row index"),
    ],

    "Back Substitution": [
        ParamTemplate(0, "U_upper",          "double *", "upper triangular matrix"),
        ParamTemplate(1, "x_solution",       "double *", "solution vector (output)"),
        ParamTemplate(2, "b_rhs",            "double *", "right-hand side"),
        ParamTemplate(3, "n_size",           "int",      "system size"),
    ],

    "Gauss Elimination": [
        ParamTemplate(0, "A_matrix",         "double *", "coefficient matrix (overwritten)"),
        ParamTemplate(1, "b_rhs",            "double *", "right-hand side (overwritten)"),
        ParamTemplate(2, "n_size",           "int",      "system size"),
        ParamTemplate(3, "x_solution",       "double *", "solution vector"),
    ],

    "Gauss-Seidel": [
        ParamTemplate(0, "A_matrix",         "double *", "coefficient matrix"),
        ParamTemplate(1, "b_rhs",            "double *", "right-hand side"),
        ParamTemplate(2, "x_solution",       "double *", "solution vector (initial guess, overwritten)"),
        ParamTemplate(3, "n_size",           "int",      "system size"),
        ParamTemplate(4, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(5, "tolerance",        "double",   "convergence tolerance"),
    ],

    "Jacobi Iteration": [
        ParamTemplate(0, "A_matrix",         "double *", "coefficient matrix"),
        ParamTemplate(1, "b_rhs",            "double *", "right-hand side"),
        ParamTemplate(2, "x_solution",       "double *", "solution vector"),
        ParamTemplate(3, "n_size",           "int",      "system size"),
        ParamTemplate(4, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(5, "tolerance",        "double",   "convergence tolerance"),
    ],

    "Eigenvalue (Power Method)": [
        ParamTemplate(0, "A_matrix",         "double *", "input matrix"),
        ParamTemplate(1, "eigenvector",      "double *", "dominant eigenvector (output)"),
        ParamTemplate(2, "n_size",           "int",      "matrix dimension"),
        ParamTemplate(3, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(4, "tolerance",        "double",   "convergence tolerance"),
        ParamTemplate(5, "eigenvalue",       "double *", "dominant eigenvalue (output)"),
    ],

    "Sparse CSR": [
        ParamTemplate(0, "values",           "double *", "non-zero values array"),
        ParamTemplate(1, "col_indices",      "int *",    "column index array"),
        ParamTemplate(2, "row_ptr",          "int *",    "row pointer array"),
        ParamTemplate(3, "n_rows",           "int",      "number of rows"),
        ParamTemplate(4, "nnz",              "int",      "number of non-zeros"),
    ],

    "Thomas Algorithm": [
        ParamTemplate(0, "a_lower",          "double *", "lower diagonal"),
        ParamTemplate(1, "b_main",           "double *", "main diagonal"),
        ParamTemplate(2, "c_upper",          "double *", "upper diagonal"),
        ParamTemplate(3, "d_rhs",            "double *", "right-hand side"),
        ParamTemplate(4, "x_solution",       "double *", "solution vector"),
        ParamTemplate(5, "n_size",           "int",      "system size"),
    ],

    # === CFD / Akiskanlar Dinamigi ===

    "k-epsilon": [
        ParamTemplate(0, "k_turb",           "double *", "turbulent kinetic energy field"),
        ParamTemplate(1, "epsilon",          "double *", "dissipation rate field"),
        ParamTemplate(2, "nu_t",             "double *", "eddy viscosity field"),
        ParamTemplate(3, "u_velocity",       "double *", "velocity field"),
        ParamTemplate(4, "mesh_volumes",     "double *", "cell volumes"),
        ParamTemplate(5, "n_cells",          "int",      "number of cells"),
        ParamTemplate(6, "dt",               "double",   "time step"),
    ],

    "SST k-omega": [
        ParamTemplate(0, "k_turb",           "double *", "turbulent kinetic energy"),
        ParamTemplate(1, "omega",            "double *", "specific dissipation rate"),
        ParamTemplate(2, "nu_t",             "double *", "eddy viscosity"),
        ParamTemplate(3, "u_velocity",       "double *", "velocity field"),
        ParamTemplate(4, "wall_dist",        "double *", "wall distance"),
        ParamTemplate(5, "n_cells",          "int",      "number of cells"),
    ],

    "Spalart-Allmaras": [
        ParamTemplate(0, "nu_tilde",         "double *", "modified eddy viscosity"),
        ParamTemplate(1, "nu_t",             "double *", "turbulent viscosity (output)"),
        ParamTemplate(2, "u_velocity",       "double *", "velocity field"),
        ParamTemplate(3, "wall_dist",        "double *", "distance to nearest wall"),
        ParamTemplate(4, "n_cells",          "int",      "number of cells"),
    ],

    "SIMPLE Algorithm": [
        ParamTemplate(0, "u_velocity",       "double *", "x-velocity field"),
        ParamTemplate(1, "v_velocity",       "double *", "y-velocity field"),
        ParamTemplate(2, "pressure",         "double *", "pressure field"),
        ParamTemplate(3, "p_correction",     "double *", "pressure correction"),
        ParamTemplate(4, "n_cells",          "int",      "number of cells"),
        ParamTemplate(5, "relaxation",       "double",   "under-relaxation factor"),
    ],

    "Finite Difference": [
        ParamTemplate(0, "field",            "double *", "solution field (overwritten)"),
        ParamTemplate(1, "nx",               "int",      "grid points in x"),
        ParamTemplate(2, "ny",               "int",      "grid points in y"),
        ParamTemplate(3, "dx",               "double",   "grid spacing x"),
        ParamTemplate(4, "dy",               "double",   "grid spacing y"),
        ParamTemplate(5, "dt",               "double",   "time step"),
        ParamTemplate(6, "alpha",            "double",   "diffusion coefficient"),
    ],

    "Finite Volume": [
        ParamTemplate(0, "phi_field",        "double *", "transported scalar field"),
        ParamTemplate(1, "flux",             "double *", "face fluxes"),
        ParamTemplate(2, "source",           "double *", "source term"),
        ParamTemplate(3, "volumes",          "double *", "cell volumes"),
        ParamTemplate(4, "n_cells",          "int",      "number of cells"),
        ParamTemplate(5, "dt",               "double",   "time step"),
    ],

    # === Zaman Integrasyonu ===

    "Runge-Kutta 4": [
        ParamTemplate(0, "y_state",          "double *", "state vector"),
        ParamTemplate(1, "dydt_func",        "void *",   "derivative function pointer"),
        ParamTemplate(2, "t_current",        "double",   "current time"),
        ParamTemplate(3, "dt",               "double",   "time step"),
        ParamTemplate(4, "n_vars",           "int",      "number of state variables"),
        ParamTemplate(5, "k1_work",          "double *", "RK4 stage 1 workspace"),
        ParamTemplate(6, "k2_work",          "double *", "RK4 stage 2 workspace"),
        ParamTemplate(7, "k3_work",          "double *", "RK4 stage 3 workspace"),
        ParamTemplate(8, "k4_work",          "double *", "RK4 stage 4 workspace"),
    ],

    "Newmark-Beta": [
        ParamTemplate(0, "M_mass",           "double *", "mass matrix"),
        ParamTemplate(1, "C_damp",           "double *", "damping matrix"),
        ParamTemplate(2, "K_stiff",          "double *", "stiffness matrix"),
        ParamTemplate(3, "u_disp",           "double *", "displacement vector"),
        ParamTemplate(4, "v_vel",            "double *", "velocity vector"),
        ParamTemplate(5, "a_accel",          "double *", "acceleration vector"),
        ParamTemplate(6, "f_ext",            "double *", "external force vector"),
        ParamTemplate(7, "dt",               "double",   "time step"),
        ParamTemplate(8, "beta",             "double",   "Newmark beta parameter"),
        ParamTemplate(9, "gamma",            "double",   "Newmark gamma parameter"),
    ],

    # === Sinyal Isleme (DSP) ===

    "FFT": [
        ParamTemplate(0, "x_real",           "double *", "real part of input signal"),
        ParamTemplate(1, "x_imag",           "double *", "imaginary part of input signal"),
        ParamTemplate(2, "N_fft",            "int",      "FFT size (power of 2)"),
        ParamTemplate(3, "twiddle_re",       "double *", "twiddle factor real parts"),
        ParamTemplate(4, "twiddle_im",       "double *", "twiddle factor imaginary parts"),
        ParamTemplate(5, "is_inverse",       "int",      "1 for IFFT, 0 for FFT"),
    ],

    "Convolution": [
        ParamTemplate(0, "signal",           "double *", "input signal"),
        ParamTemplate(1, "kernel",           "double *", "convolution kernel / filter"),
        ParamTemplate(2, "output",           "double *", "output signal"),
        ParamTemplate(3, "signal_len",       "int",      "signal length"),
        ParamTemplate(4, "kernel_len",       "int",      "kernel length"),
    ],

    "FIR Filter": [
        ParamTemplate(0, "input_signal",     "double *", "input samples"),
        ParamTemplate(1, "coefficients",     "double *", "filter coefficients"),
        ParamTemplate(2, "output_signal",    "double *", "filtered output"),
        ParamTemplate(3, "n_samples",        "int",      "number of input samples"),
        ParamTemplate(4, "n_taps",           "int",      "number of filter taps"),
        ParamTemplate(5, "delay_line",       "double *", "delay line state"),
    ],

    # === Optimizasyon ===

    "Gradient Descent": [
        ParamTemplate(0, "params",           "double *", "parameter vector (updated in place)"),
        ParamTemplate(1, "gradient",         "double *", "gradient vector"),
        ParamTemplate(2, "n_params",         "int",      "number of parameters"),
        ParamTemplate(3, "learning_rate",    "double",   "step size / learning rate"),
        ParamTemplate(4, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(5, "tolerance",        "double",   "gradient norm tolerance"),
    ],

    "BFGS": [
        ParamTemplate(0, "x_current",        "double *", "current point"),
        ParamTemplate(1, "gradient",         "double *", "gradient at current point"),
        ParamTemplate(2, "H_inverse",        "double *", "inverse Hessian approximation"),
        ParamTemplate(3, "n_vars",           "int",      "number of variables"),
        ParamTemplate(4, "func_val",         "double *", "function value"),
        ParamTemplate(5, "tolerance",        "double",   "convergence tolerance"),
    ],

    "Bisection Method": [
        ParamTemplate(0, "a_lower",          "double *", "lower bound"),
        ParamTemplate(1, "b_upper",          "double *", "upper bound"),
        ParamTemplate(2, "tolerance",        "double",   "tolerance"),
        ParamTemplate(3, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(4, "root",             "double *", "computed root (output)"),
    ],

    "Secant Method": [
        ParamTemplate(0, "x0",               "double *", "first initial guess"),
        ParamTemplate(1, "x1",               "double *", "second initial guess"),
        ParamTemplate(2, "tolerance",        "double",   "convergence tolerance"),
        ParamTemplate(3, "max_iter",         "int",      "maximum iterations"),
        ParamTemplate(4, "root",             "double *", "computed root (output)"),
    ],

    "Simpson Integration": [
        ParamTemplate(0, "f_values",         "double *", "function values at nodes"),
        ParamTemplate(1, "a_start",          "double",   "interval start"),
        ParamTemplate(2, "b_end",            "double",   "interval end"),
        ParamTemplate(3, "n_intervals",      "int",      "number of sub-intervals (even)"),
        ParamTemplate(4, "result",           "double *", "integral result (output)"),
    ],

    # === Makine Ogrenimi ===

    "Softmax": [
        ParamTemplate(0, "logits",           "double *", "input logits"),
        ParamTemplate(1, "output_probs",     "double *", "output probabilities"),
        ParamTemplate(2, "n_classes",        "int",      "number of classes"),
        ParamTemplate(3, "batch_size",       "int",      "batch size"),
    ],

    "Batch Normalization": [
        ParamTemplate(0, "input_data",       "double *", "input activations"),
        ParamTemplate(1, "output_data",      "double *", "normalized output"),
        ParamTemplate(2, "gamma",            "double *", "scale parameter"),
        ParamTemplate(3, "beta",             "double *", "shift parameter"),
        ParamTemplate(4, "running_mean",     "double *", "running mean"),
        ParamTemplate(5, "running_var",      "double *", "running variance"),
        ParamTemplate(6, "n_features",       "int",      "number of features / channels"),
        ParamTemplate(7, "epsilon",          "double",   "numerical stability epsilon"),
    ],

    "Attention": [
        ParamTemplate(0, "Q_query",          "double *", "query matrix"),
        ParamTemplate(1, "K_key",            "double *", "key matrix"),
        ParamTemplate(2, "V_value",          "double *", "value matrix"),
        ParamTemplate(3, "output",           "double *", "attention output"),
        ParamTemplate(4, "n_heads",          "int",      "number of attention heads"),
        ParamTemplate(5, "seq_len",          "int",      "sequence length"),
        ParamTemplate(6, "d_model",          "int",      "model dimension"),
        ParamTemplate(7, "scale_factor",     "double",   "1 / sqrt(d_k)"),
    ],

    "Matrix Multiply": [
        ParamTemplate(0, "A_matrix",         "double *", "left matrix (m x k)"),
        ParamTemplate(1, "B_matrix",         "double *", "right matrix (k x n)"),
        ParamTemplate(2, "C_result",         "double *", "result matrix (m x n)"),
        ParamTemplate(3, "m_rows",           "int",      "rows of A / C"),
        ParamTemplate(4, "n_cols",           "int",      "columns of B / C"),
        ParamTemplate(5, "k_inner",          "int",      "inner dimension (cols A / rows B)"),
        ParamTemplate(6, "alpha",            "double",   "scalar multiplier"),
        ParamTemplate(7, "beta",             "double",   "scalar for C accumulation"),
    ],

    "Cross Product": [
        ParamTemplate(0, "a_vec",            "double *", "first 3D vector"),
        ParamTemplate(1, "b_vec",            "double *", "second 3D vector"),
        ParamTemplate(2, "result",           "double *", "cross product result"),
    ],

    "Dot Product": [
        ParamTemplate(0, "a_vec",            "double *", "first vector"),
        ParamTemplate(1, "b_vec",            "double *", "second vector"),
        ParamTemplate(2, "n_size",           "int",      "vector length"),
        ParamTemplate(3, "result",           "double *", "dot product result"),
    ],

    # === Monte Carlo ===

    "Monte Carlo": [
        ParamTemplate(0, "samples",          "double *", "sample output array"),
        ParamTemplate(1, "n_samples",        "int",      "number of samples"),
        ParamTemplate(2, "rng_state",        "void *",   "random number generator state"),
        ParamTemplate(3, "params",           "double *", "distribution parameters"),
        ParamTemplate(4, "result",           "double *", "Monte Carlo estimate"),
    ],

    # === Finans ===

    "Black-Scholes": [
        ParamTemplate(0, "S_spot",           "double",   "spot price"),
        ParamTemplate(1, "K_strike",         "double",   "strike price"),
        ParamTemplate(2, "r_rate",           "double",   "risk-free rate"),
        ParamTemplate(3, "sigma_vol",        "double",   "volatility"),
        ParamTemplate(4, "T_maturity",       "double",   "time to maturity"),
        ParamTemplate(5, "price_out",        "double *", "option price (output)"),
        ParamTemplate(6, "is_call",          "int",      "1 = call, 0 = put"),
    ],

    "Binomial Tree": [
        ParamTemplate(0, "S_spot",           "double",   "spot price"),
        ParamTemplate(1, "K_strike",         "double",   "strike price"),
        ParamTemplate(2, "r_rate",           "double",   "risk-free rate"),
        ParamTemplate(3, "sigma_vol",        "double",   "volatility"),
        ParamTemplate(4, "T_maturity",       "double",   "time to maturity"),
        ParamTemplate(5, "n_steps",          "int",      "number of time steps"),
        ParamTemplate(6, "price_out",        "double *", "option price (output)"),
    ],

    # === Kriptografi (mevcut c_algorithm_id ile uyumlu) ===

    "AES": [
        ParamTemplate(0, "plaintext",        "unsigned char *", "input plaintext"),
        ParamTemplate(1, "ciphertext",       "unsigned char *", "output ciphertext"),
        ParamTemplate(2, "key",              "unsigned char *", "encryption key"),
        ParamTemplate(3, "key_len",          "int",             "key length (16/24/32)"),
        ParamTemplate(4, "iv",               "unsigned char *", "initialization vector"),
        ParamTemplate(5, "round_keys",       "unsigned char *", "expanded round keys"),
    ],

    "SHA-256": [
        ParamTemplate(0, "message",          "unsigned char *", "input message"),
        ParamTemplate(1, "msg_len",          "size_t",          "message length in bytes"),
        ParamTemplate(2, "digest",           "unsigned char *", "output hash (32 bytes)"),
        ParamTemplate(3, "state",            "unsigned int *",  "hash state (8 x uint32)"),
    ],

    "RSA": [
        ParamTemplate(0, "message",          "unsigned char *", "input message / plaintext"),
        ParamTemplate(1, "signature",        "unsigned char *", "output signature / ciphertext"),
        ParamTemplate(2, "n_modulus",        "void *",          "RSA modulus N"),
        ParamTemplate(3, "exponent",         "void *",          "public or private exponent"),
        ParamTemplate(4, "msg_len",          "int",             "message length"),
    ],
}


# ---------------------------------------------------------------------------
# Algoritma isim normalizasyonu -- tespit isimlerini sablon anahtarlarina esle
# ---------------------------------------------------------------------------

# Tespit edilen algoritma isimleri (analyzer.py ciktisi) her zaman sablon
# anahtarlariyla birebir eslesmiyor. Bu haritalama toleransi saglar.
_ALGO_NAME_NORMALIZE: dict[str, str] = {
    # Newton-Raphson varyasyonlari
    "newton-raphson": "Newton-Raphson",
    "newton_raphson": "Newton-Raphson",
    "newton raphson": "Newton-Raphson",
    "newton": "Newton-Raphson",
    "nr_iteration": "Newton-Raphson",
    # Gauss quadrature
    "gauss quadrature": "Gauss Quadrature",
    "gauss_quadrature": "Gauss Quadrature",
    "gaussian quadrature": "Gauss Quadrature",
    "numerical_integration": "Gauss Quadrature",
    # LU
    "lu decomposition": "LU Decomposition",
    "lu_decomposition": "LU Decomposition",
    "lu factorization": "LU Decomposition",
    "lu_factorization": "LU Decomposition",
    # CG
    "conjugate gradient": "Conjugate Gradient",
    "conjugate_gradient": "Conjugate Gradient",
    "cg_solver": "Conjugate Gradient",
    "pcg": "Conjugate Gradient",
    # Cholesky
    "cholesky": "Cholesky",
    "cholesky decomposition": "Cholesky",
    "cholesky_decomposition": "Cholesky",
    # QR
    "qr decomposition": "QR Decomposition",
    "qr_decomposition": "QR Decomposition",
    "qr factorization": "QR Decomposition",
    "householder qr": "QR Decomposition",
    # FEA Assembly
    "fea assembly": "FEA Assembly",
    "fea_assembly": "FEA Assembly",
    "stiffness assembly": "FEA Assembly",
    "global_assembly": "FEA Assembly",
    "assembly": "FEA Assembly",
    # Shape functions
    "shape function": "Shape Function",
    "shape_function": "Shape Function",
    "isoparametric": "Shape Function",
    # Back/Forward sub
    "forward elimination": "Forward Elimination",
    "forward_elimination": "Forward Elimination",
    "back substitution": "Back Substitution",
    "back_substitution": "Back Substitution",
    "backward_substitution": "Back Substitution",
    # Gauss elimination
    "gauss elimination": "Gauss Elimination",
    "gauss_elimination": "Gauss Elimination",
    "gaussian elimination": "Gauss Elimination",
    # Gauss-Seidel
    "gauss-seidel": "Gauss-Seidel",
    "gauss_seidel": "Gauss-Seidel",
    # Jacobi
    "jacobi": "Jacobi Iteration",
    "jacobi iteration": "Jacobi Iteration",
    "jacobi_iteration": "Jacobi Iteration",
    # Eigenvalue
    "eigenvalue": "Eigenvalue (Power Method)",
    "power method": "Eigenvalue (Power Method)",
    "power_method": "Eigenvalue (Power Method)",
    "eigenvalue_power": "Eigenvalue (Power Method)",
    # Sparse
    "sparse csr": "Sparse CSR",
    "sparse_csr": "Sparse CSR",
    "csr_matrix": "Sparse CSR",
    "sparse_matrix": "Sparse CSR",
    # Thomas
    "thomas algorithm": "Thomas Algorithm",
    "thomas_algorithm": "Thomas Algorithm",
    "tridiagonal": "Thomas Algorithm",
    "tridiagonal_solver": "Thomas Algorithm",
    # CFD turbulence
    "k-epsilon": "k-epsilon",
    "k_epsilon": "k-epsilon",
    "sst k-omega": "SST k-omega",
    "sst_k_omega": "SST k-omega",
    "k-omega sst": "SST k-omega",
    "spalart-allmaras": "Spalart-Allmaras",
    "spalart_allmaras": "Spalart-Allmaras",
    # CFD solvers
    "simple": "SIMPLE Algorithm",
    "simple algorithm": "SIMPLE Algorithm",
    "simple_algorithm": "SIMPLE Algorithm",
    "finite difference": "Finite Difference",
    "finite_difference": "Finite Difference",
    "fdm": "Finite Difference",
    "finite volume": "Finite Volume",
    "finite_volume": "Finite Volume",
    "fvm": "Finite Volume",
    # Time integration
    "runge-kutta": "Runge-Kutta 4",
    "runge_kutta": "Runge-Kutta 4",
    "rk4": "Runge-Kutta 4",
    "runge-kutta 4": "Runge-Kutta 4",
    "newmark-beta": "Newmark-Beta",
    "newmark_beta": "Newmark-Beta",
    "newmark": "Newmark-Beta",
    # DSP
    "fft": "FFT",
    "fast fourier transform": "FFT",
    "cooley-tukey": "FFT",
    "convolution": "Convolution",
    "fir filter": "FIR Filter",
    "fir_filter": "FIR Filter",
    # Optimization
    "gradient descent": "Gradient Descent",
    "gradient_descent": "Gradient Descent",
    "sgd": "Gradient Descent",
    "bfgs": "BFGS",
    "l-bfgs": "BFGS",
    "bisection": "Bisection Method",
    "bisection method": "Bisection Method",
    "secant": "Secant Method",
    "secant method": "Secant Method",
    "simpson": "Simpson Integration",
    "simpson integration": "Simpson Integration",
    "simpson_rule": "Simpson Integration",
    # ML
    "softmax": "Softmax",
    "batch normalization": "Batch Normalization",
    "batch_norm": "Batch Normalization",
    "batchnorm": "Batch Normalization",
    "attention": "Attention",
    "self_attention": "Attention",
    "scaled_dot_product": "Attention",
    "matrix multiply": "Matrix Multiply",
    "matrix_multiply": "Matrix Multiply",
    "matmul": "Matrix Multiply",
    "gemm": "Matrix Multiply",
    "cross product": "Cross Product",
    "cross_product": "Cross Product",
    "dot product": "Dot Product",
    "dot_product": "Dot Product",
    # Monte Carlo
    "monte carlo": "Monte Carlo",
    "monte_carlo": "Monte Carlo",
    "mc_simulation": "Monte Carlo",
    # Finans
    "black-scholes": "Black-Scholes",
    "black_scholes": "Black-Scholes",
    "binomial tree": "Binomial Tree",
    "binomial_tree": "Binomial Tree",
    "crr_tree": "Binomial Tree",
    # Kripto
    "aes": "AES",
    "aes-128": "AES",
    "aes-192": "AES",
    "aes-256": "AES",
    "aes-256-cbc": "AES",
    "sha-256": "SHA-256",
    "sha256": "SHA-256",
    "sha-2": "SHA-256",
    "rsa": "RSA",
    "rsa-2048": "RSA",
    "rsa-4096": "RSA",
}


def _normalize_algo_name(raw_name: str) -> str | None:
    """Tespit edilen algoritma ismini sablon anahtarina normalize et."""
    key = raw_name.strip().lower()
    # Direkt esleme
    if key in _ALGO_NAME_NORMALIZE:
        return _ALGO_NAME_NORMALIZE[key]
    # Tire/alt cizgi/bosluk toleransi
    for sep in ["-", "_", " "]:
        alt = key.replace("-", sep).replace("_", sep).replace(" ", sep)
        if alt in _ALGO_NAME_NORMALIZE:
            return _ALGO_NAME_NORMALIZE[alt]
    # Baslik harfi ile dene (orijinal isim zaten sablon anahtari olabilir)
    if raw_name in ALGORITHM_PARAM_TEMPLATES:
        return raw_name
    return None


# ---------------------------------------------------------------------------
# Strateji 2: Caller isim ipuclari
# ---------------------------------------------------------------------------

CALLER_NAME_HINTS: dict[str, dict[int, str]] = {
    # FEA
    "assemble_stiffness":    {0: "K_global", 1: "elements", 2: "num_elements"},
    "assemble_global":       {0: "K_global", 1: "elements", 2: "num_elements", 3: "num_dof"},
    "assemble_mass":         {0: "M_mass", 1: "elements", 2: "num_elements"},
    "compute_element_stiffness": {0: "K_element", 1: "node_coords", 2: "material_props"},
    "solve_system":          {0: "A_matrix", 1: "b_rhs", 2: "x_solution"},
    "solve_linear":          {0: "A_matrix", 1: "b_rhs", 2: "x_solution", 3: "n_size"},
    "compute_residual":      {0: "R_out", 1: "K_matrix", 2: "u_vec", 3: "f_ext"},
    "apply_bc":              {0: "K_global", 1: "f_load", 2: "bc_nodes", 3: "bc_values"},
    "apply_boundary":        {0: "K_global", 1: "f_load", 2: "bc_nodes", 3: "bc_values"},
    "compute_stress":        {0: "stress_out", 1: "strain", 2: "D_material"},
    "compute_strain":        {0: "strain_out", 1: "B_matrix", 2: "u_displacement"},
    # CFD
    "compute_flux":          {0: "flux_out", 1: "u_left", 2: "u_right", 3: "normal"},
    "update_pressure":       {0: "p_new", 1: "p_old", 2: "div_u", 3: "dt"},
    "compute_gradient":      {0: "grad_out", 1: "phi_field", 2: "mesh"},
    "compute_divergence":    {0: "div_out", 1: "u_velocity", 2: "mesh"},
    "apply_viscosity":       {0: "rhs", 1: "u_velocity", 2: "nu", 3: "mesh"},
    # Linear algebra
    "matvec":                {0: "A_matrix", 1: "x_vec", 2: "y_result", 3: "n_size"},
    "matmul":                {0: "A_matrix", 1: "B_matrix", 2: "C_result"},
    "transpose":             {0: "A_matrix", 1: "AT_result", 2: "m_rows", 3: "n_cols"},
    "compute_norm":          {0: "vec", 1: "n_size"},
    "dot_product":           {0: "a_vec", 1: "b_vec", 2: "n_size"},
    "scale_vector":          {0: "vec", 1: "alpha", 2: "n_size"},
    "axpy":                  {0: "y_vec", 1: "alpha", 2: "x_vec", 3: "n_size"},
    # ML
    "forward_pass":          {0: "input_data", 1: "weights", 2: "output", 3: "batch_size"},
    "backward_pass":         {0: "grad_output", 1: "weights", 2: "grad_input", 3: "grad_weights"},
    "update_weights":        {0: "weights", 1: "gradients", 2: "learning_rate", 3: "n_params"},
    "compute_loss":          {0: "predictions", 1: "targets", 2: "n_samples"},
    # DSP
    "apply_filter":          {0: "signal", 1: "coefficients", 2: "output", 3: "n_samples"},
    "window_function":       {0: "data", 1: "window", 2: "n_points"},
    # Finans
    "price_option":          {0: "S_spot", 1: "K_strike", 2: "r_rate", 3: "sigma_vol", 4: "T_maturity"},
    "compute_greeks":        {0: "delta", 1: "gamma", 2: "vega", 3: "theta"},
    # Generic
    "init_array":            {0: "array", 1: "value", 2: "n_size"},
    "copy_array":            {0: "dest", 1: "src", 2: "n_size"},
    "zero_array":            {0: "array", 1: "n_size"},
    "print_matrix":          {0: "matrix", 1: "rows", 2: "cols"},
    "read_input":            {0: "filename", 1: "data_out", 2: "n_size"},
    "write_output":          {0: "filename", 1: "data_in", 2: "n_size"},
}

# Ad belirteçleri: ``_`` ve küçük → büyük harf geçişinde bölünür (P05b K4)
_NAME_TOKEN_RE = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


def _name_tokens(name: str) -> tuple[str, ...]:
    """Adın küçük harf belirteçleri: ``my_assembleGlobal`` → ``("my", "assemble", "global")``."""
    out: list[str] = []
    for part in name.strip("_").split("_"):
        out.extend(t.lower() for t in _NAME_TOKEN_RE.findall(part))
    return tuple(out)


_CALLER_HINT_TOKENS: dict[str, tuple[str, ...]] = {
    hint: _name_tokens(hint) for hint in CALLER_NAME_HINTS
}


def _caller_matches_hint(caller: str, hint_name: str) -> bool:
    """İpucu adının belirteç dizisi çağıranın belirteç dizisinde ardışık geçiyor mu (P05b K4).

    ``my_assemble_global_v2`` ↔ ``assemble_global`` evet; ``g`` ↔ ``assemble_global`` hayır
    (eski iki yönlü alt dizgi kuralı evet diyordu); ``matvecmul`` ↔ ``matvec`` hayır.
    """
    hint = _CALLER_HINT_TOKENS.get(hint_name) or _name_tokens(hint_name)
    tokens = _name_tokens(caller)
    n = len(hint)
    if not n or n > len(tokens):
        return False
    return any(tokens[i:i + n] == hint for i in range(len(tokens) - n + 1))


# ---------------------------------------------------------------------------
# Strateji 4: Tip + Kullanim oruntu sablonlari
# ---------------------------------------------------------------------------

TYPE_USAGE_PATTERNS: list[TypeUsagePattern] = [
    # double * erisimleri
    TypeUsagePattern(
        c_type="double *", loop_depth=3, name="matrix",
        domain_prefix={"structural": "K_", "fluid": "A_", "generic": "M_"},
        confidence=0.50,
    ),
    TypeUsagePattern(
        c_type="double *", loop_depth=2, name="matrix",
        domain_prefix={"structural": "K_", "fluid": "A_", "generic": "M_"},
        confidence=0.45,
    ),
    TypeUsagePattern(
        c_type="double *", loop_depth=1, index_pattern="sequential", name="vector",
        domain_prefix={"structural": "u_", "fluid": "phi_", "generic": "v_"},
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="double *", usage_pattern="single_read", name="scalar_ref",
        confidence=0.50,
    ),
    # int * veya int erisimleri
    TypeUsagePattern(
        c_type="int", usage_pattern="comparison", name="count",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="int", usage_pattern="loop_bound", name="n_size",
        confidence=0.60,
    ),
    TypeUsagePattern(
        c_type="int *", usage_pattern="increment", name="counter",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="int *", loop_depth=1, name="index_array",
        confidence=0.50,
    ),
    # long -- Ghidra icinde sik pointer alias
    TypeUsagePattern(
        c_type="long", usage_pattern="array_base", name="data_ptr",
        confidence=0.50,
    ),
    TypeUsagePattern(
        c_type="long", usage_pattern="offset_access", name="struct_ptr",
        confidence=0.55,
    ),
    # void * -- opak pointer
    TypeUsagePattern(
        c_type="void *", name="context",
        confidence=0.40,
    ),
    # size_t
    TypeUsagePattern(
        c_type="size_t", usage_pattern="comparison", name="buffer_size",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="size_t", usage_pattern="loop_bound", name="count",
        confidence=0.60,
    ),
    # char *
    TypeUsagePattern(
        c_type="char *", name="str",
        confidence=0.50,
    ),
    TypeUsagePattern(
        c_type="unsigned char *", name="byte_buffer",
        confidence=0.45,
    ),

    # ---------------------------------------------------------------
    # v1.7.2: Enhanced type-based heuristics for common C patterns
    # ---------------------------------------------------------------

    # char * -- finer context
    TypeUsagePattern(
        c_type="char *", usage_pattern="single_read", name="text",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="char *", usage_pattern="comparison", name="name",
        confidence=0.55,
    ),

    # int -- common patterns
    TypeUsagePattern(
        c_type="int", usage_pattern="return_value", name="status",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="int", usage_pattern="increment", name="counter",
        confidence=0.55,
    ),
    TypeUsagePattern(
        c_type="int", usage_pattern="general", name="value",
        confidence=0.45,
    ),

    # long -- Ghidra pointer alias (very common)
    TypeUsagePattern(
        c_type="long", usage_pattern="general", name="handle",
        confidence=0.45,
    ),

    # void * -- opaque pointer refined
    TypeUsagePattern(
        c_type="void *", usage_pattern="single_read", name="userdata",
        confidence=0.45,
    ),
    TypeUsagePattern(
        c_type="void *", usage_pattern="offset_access", name="ctx",
        confidence=0.55,
    ),

    # unsigned int / uint -- often flags or bitmask
    TypeUsagePattern(
        c_type="uint", usage_pattern="comparison", name="flags",
        confidence=0.50,
    ),
    TypeUsagePattern(
        c_type="uint", name="value",
        confidence=0.40,
    ),

    # bool
    TypeUsagePattern(
        c_type="bool", name="enabled",
        confidence=0.50,
    ),

    # double (scalar, not pointer)
    TypeUsagePattern(
        c_type="double", usage_pattern="comparison", name="threshold",
        confidence=0.50,
    ),
    TypeUsagePattern(
        c_type="double", name="scalar",
        confidence=0.40,
    ),

    # float (scalar)
    TypeUsagePattern(
        c_type="float", name="factor",
        confidence=0.40,
    ),
]


# ---------------------------------------------------------------------------
# v1.7.2: First-parameter heuristics for method-like functions
# ---------------------------------------------------------------------------
# If a function's first parameter is long/void* with struct-like offset access,
# it is likely 'self' or 'ctx' (OOP pattern in C).
# This is checked separately in _infer_from_type_and_usage.

_FIRST_PARAM_SELF_TYPES: set[str] = {
    "long", "void *", "undefined8", "ulong",
}


# ---------------------------------------------------------------------------
# Tip uyumluluk -- Ghidra ciktisindaki tipler her zaman ideal degil
# ---------------------------------------------------------------------------

# Genis uyumluluk gruplari: Ghidra tipi -> potansiyel gercek tip
_TYPE_COMPAT_GROUPS: dict[str, set[str]] = {
    "double *":   {"double *", "float *", "long *", "undefined8 *", "void *", "long"},
    "float *":    {"float *", "double *", "undefined4 *", "void *"},
    "int *":      {"int *", "uint *", "undefined4 *", "void *", "long *"},
    "int":        {"int", "uint", "long", "ulong", "undefined4", "size_t", "ssize_t"},
    "long":       {"long", "ulong", "int", "uint", "undefined8", "size_t", "void *"},
    "double":     {"double", "float", "undefined8"},
    "float":      {"float", "double", "undefined4"},                            # v1.7.2
    "void *":     {"void *", "long", "undefined8 *", "undefined8", "char *", "int *", "double *"},
    "unsigned char *": {"unsigned char *", "uchar *", "char *", "void *", "undefined *"},
    "size_t":     {"size_t", "int", "uint", "long", "ulong"},
    "uint":       {"uint", "int", "unsigned int", "undefined4", "ulong"},       # v1.7.2
    "bool":       {"bool", "int", "uint", "undefined1", "byte", "char"},        # v1.7.2
    "char *":     {"char *", "unsigned char *", "void *", "undefined *"},        # v1.7.2
}


# Ghidra'nın işaretçiyi gösterebildiği tamsayı tipleri (işaretçi istisnası)
_GHIDRA_POINTER_INTS = frozenset({"long", "ulong", "undefined8"})


def _types_compatible(template_type: str, actual_type: str) -> bool:
    """Sablon tipi ile gercek tip uyumlu mu.

    Ghidra'nın işaretçi istisnası tek yönlüdür (P05b K1): tamsayı tipli (``long`` / ``ulong`` /
    ``undefined8``) parametre işaretçi şablonu alabilir (kanıt şartı ``_pointer_template_evidence``).
    Bildirilen tipi gerçek işaretçi olan parametre skaler şablon ALMAZ: eski "şablon ``long``,
    gerçek tip işaretçi → uyumlu" istisnası kalktı (işaretçi tipi okunmadığı için gerçek
    koşularda ölüydü; okununca ``FILE *`` → ``handle`` gibi kanıtsız ad üretirdi).
    """
    t_norm = _normalize_type(template_type)
    a_norm = _normalize_type(actual_type)
    if t_norm == a_norm:
        return True
    # Pointer olup olmadigi
    t_is_ptr = "*" in t_norm
    a_is_ptr = "*" in a_norm
    if t_is_ptr != a_is_ptr:
        # Ghidra bazen pointer'i 'long' olarak gosterir (kanıt şartı ayrıca aranır)
        if a_norm in _GHIDRA_POINTER_INTS and t_is_ptr:
            return True
        return False
    # Uyumluluk grubu kontrolu
    compat_set = _TYPE_COMPAT_GROUPS.get(t_norm, set())
    return a_norm in compat_set


# ---------------------------------------------------------------------------
# Kod analiz yardimcilari
# ---------------------------------------------------------------------------

# Dongü derinligi hesaplama
_FOR_LOOP_RE = re.compile(r"\bfor\s*\(")
_WHILE_LOOP_RE = re.compile(r"\bwhile\s*\(")

# Dizi erisim oruntuleri
_2D_INDEX_RE = re.compile(r"\[[\w]+\s*\*\s*[\w]+\s*\+\s*[\w]+\]")   # arr[i*n + j]
_SEQ_INDEX_RE = re.compile(r"\[[\w]+\]")                               # arr[i]
_COMPARISON_RE = re.compile(r"[<>=!]=?\s*(?:param_\d+|src_\d+|dest_\d+)\b|\b(?:param_\d+|src_\d+|dest_\d+)\s*[<>=!]=?")
_INCREMENT_RE = re.compile(r"\b(?:param_\d+|src_\d+|dest_\d+)\s*(?:\+\+|--|\+=|\-=)")
_LOOP_BOUND_RE = re.compile(r"for\s*\([^;]*;\s*\w+\s*<\s*(?:param_\d+|src_\d+|dest_\d+)")
_OFFSET_ACCESS_RE = re.compile(r"\*\s*\([^)]*\)\s*\(\s*(?:param_\d+|src_\d+|dest_\d+)\s*\+\s*0x")
_ARRAY_BASE_RE = re.compile(r"\*\s*\(\s*[^)]*\s*\*\s*\)\s*(?:param_\d+|src_\d+|dest_\d+)")
_RETURN_RE = re.compile(r"\breturn\s+(?:param_\d+|src_\d+|dest_\d+)\b")


def _mask_non_code(code: str) -> str:
    """Dizgi, karakter sabiti ve yorumları aynı uzunlukta boşlukla ört (konumlar korunur)."""
    return _NON_CODE_RE.sub(
        lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0)), code,
    )


_LOOP_HEAD_BEFORE_PAREN_RE = re.compile(r"\b(?:for|while)\s*$")
_DO_BEFORE_BRACE_RE = re.compile(r"\bdo\s*$")
_BRACE_RE = re.compile(r"[{}]")


def _brace_opens_loop(masked: str, brace_idx: int) -> bool:
    """``masked[brace_idx]`` ``{``'sı bir ``for`` / ``while`` / ``do`` gövdesini mi açıyor.

    ``{``'dan önceki ilk boşluk dışı karakter ``)`` ise eşi olan ``(`` geriye doğru bulunur ve
    önündeki sözcük ``for`` / ``while`` mı diye bakılır; değilse önündeki sözcük ``do`` mu.
    ``if`` / ``switch`` / ``else`` blokları ve fonksiyon gövdesi döngü değildir.
    """
    j = brace_idx - 1
    while j >= 0 and masked[j].isspace():
        j -= 1
    if j < 0:
        return False
    if masked[j] == ")":
        depth = 0
        while j >= 0:
            ch = masked[j]
            if ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    break
            j -= 1
        if j < 0:
            return False
        return bool(_LOOP_HEAD_BEFORE_PAREN_RE.search(masked, max(0, j - 16), j))
    return bool(_DO_BEFORE_BRACE_RE.search(masked, max(0, j - 16), j + 1))


@functools.lru_cache(maxsize=64)
def _loop_depth_profile(code: str) -> tuple[str, tuple[int, ...], tuple[int, ...]]:
    """Örtülü kod; her ``{`` / ``}``'nin konumu ve o karakterden sonraki döngü iç içeliği."""
    masked = _mask_non_code(code)
    positions: list[int] = []
    depths: list[int] = []
    stack: list[bool] = []
    depth = 0
    for m in _BRACE_RE.finditer(masked):
        if m.group(0) == "{":
            is_loop = _brace_opens_loop(masked, m.start())
            stack.append(is_loop)
            if is_loop:
                depth += 1
        elif stack and stack.pop():
            depth -= 1
        positions.append(m.start())
        depths.append(depth)
    return masked, tuple(positions), tuple(depths)


def _get_loop_depth_for_param(code: str, param_name: str) -> int:
    """Parametrenin geçtiği en derin DÖNGÜ iç içeliği (MUH-02).

    Yalnız ``for`` / ``while`` / ``do`` gövdeleri sayılır; ``if`` / ``switch`` blokları ve
    fonksiyon gövdesi sayılmaz. Ad tam sözcük olarak aranır (``param_1`` ``param_10``'da
    bulunmaz); dizgi ve yorumlar örtülür. Döngü başlığındaki kullanım (``i < param_2``)
    döngünün dışındaki derinlikte sayılır. Ayraçsız tek deyimli döngü gövdesi sayılmaz
    (Ghidra döngü gövdelerini ayraçla yazar).

    Eskiden satırdaki ``{`` / ``}`` toplanıyordu: gövde 1, gövdedeki her ``if`` bloğu 2
    sayılıyor, ``if`` içinde geçen tamsayı parametre "derinlik 2 ⇒ matris" kuralıyla
    ``M_matrix`` alıyordu (coreutils'te 78 ad).
    """
    masked, positions, depths = _loop_depth_profile(code)
    best = 0
    for m in re.finditer(rf"\b{re.escape(param_name)}\b", masked):
        k = bisect.bisect_left(positions, m.start())
        if k and depths[k - 1] > best:
            best = depths[k - 1]
    return best


# ``double *`` şablonları (matris, vektör, skaler başvuru) için kayan noktalı erişim kanıtı
_FLOAT_POINTER_TYPES = frozenset({"double *", "float *"})


@functools.lru_cache(maxsize=4096)
def _float_access_pattern(param_name: str) -> re.Pattern[str]:
    p = re.escape(param_name)
    return re.compile(
        rf"\(\s*(?:double|float)\s*\*\s*\)\s*\(*\s*(?:\(\s*\w+\s*\**\s*\)\s*)?{p}\b"
    )


def _has_float_access(code: str, param_name: str, param_type: str) -> bool:
    """Parametre kayan noktalı öğe gösteriyor mu (MUH-02).

    Tip ``double *`` / ``float *`` ise evet. Değilse (Ghidra işaretçiyi ``long`` / ``ulong`` /
    ``undefined8`` gösterebilir) parametre üstünde ``(double *)`` / ``(float *)`` cast'i
    görülmeli: ``*(double *)(param_1 + 8)``. Dizgi ve yorumlar örtülür.
    """
    if " ".join(param_type.replace("*", " * ").split()) in _FLOAT_POINTER_TYPES:
        return True
    masked = _loop_depth_profile(code)[0]
    return bool(_float_access_pattern(param_name).search(masked))


# ---------------------------------------------------------------------------
# P05b K2: işaretçi şablonuna kanıt
# ---------------------------------------------------------------------------
# ``char *`` şablonları (``str`` / ``text`` / ``name``) Ghidra'nın işaretçi istisnasıyla tamsayı
# parametrelere (cat ``rpl_fcntl``'in ``ulong param_3``'ü) ve ``void *`` parametrelere kanıtsız
# düşüyordu. Dizgi kanıtı: bildirilen ``char *`` tipi (Ghidra'nın tip çıkarımı dizgi işlevinin
# prototipinden yayılır) ya da koddaki kanıt (aşağıda).

# Dizgi işlevi → dizgi argümanının konumları (C / POSIX prototipleri). ``_`` önekli Mach-O biçimi
# aynı konumları kullanır; ``__X_chk`` sürümlerinde biçim dizgisi bayrak / uzunluk argümanları
# yüzünden kayar.
_STRING_ARG_FUNCS: dict[str, tuple[int, ...]] = {
    "strlen": (0,), "strnlen": (0,), "strcmp": (0, 1), "strncmp": (0, 1),
    "strcasecmp": (0, 1), "strncasecmp": (0, 1), "strcoll": (0, 1), "strverscmp": (0, 1),
    "strcpy": (0, 1), "strncpy": (0, 1), "stpcpy": (0, 1), "stpncpy": (0, 1),
    "strcat": (0, 1), "strncat": (0, 1), "strlcpy": (0, 1), "strlcat": (0, 1),
    "strchr": (0,), "strrchr": (0,), "strchrnul": (0,), "strstr": (0, 1),
    "strcasestr": (0, 1), "strspn": (0, 1), "strcspn": (0, 1), "strpbrk": (0, 1),
    "strtok": (0, 1), "strtok_r": (0, 1), "strsep": (1,), "strdup": (0,), "strndup": (0,),
    "strtol": (0,), "strtoul": (0,), "strtoll": (0,), "strtoull": (0,), "strtoimax": (0,),
    "strtoumax": (0,), "strtod": (0,), "strtof": (0,), "strtold": (0,),
    "atoi": (0,), "atol": (0,), "atoll": (0,), "atof": (0,),
    "puts": (0,), "fputs": (0,), "fputs_unlocked": (0,), "perror": (0,),
    "getenv": (0,), "secure_getenv": (0,), "setenv": (0, 1), "unsetenv": (0,), "putenv": (0,),
    "fopen": (0, 1), "freopen": (0, 1), "fdopen": (1,), "popen": (0, 1), "open": (0,),
    "openat": (1,), "creat": (0,), "access": (0,), "faccessat": (1,), "stat": (0,),
    "lstat": (0,), "unlink": (0,), "unlinkat": (1,), "remove": (0,), "rename": (0, 1),
    "mkdir": (0,), "rmdir": (0,), "chdir": (0,), "opendir": (0,), "realpath": (0,),
    "dlopen": (0,), "dlsym": (1,), "system": (0,), "execv": (0,), "execvp": (0,),
    "printf": (0,), "fprintf": (1,), "dprintf": (1,), "sprintf": (1,), "snprintf": (2,),
    "vprintf": (0,), "vfprintf": (1,), "vsprintf": (1,), "vsnprintf": (2,), "asprintf": (1,),
    "sscanf": (0, 1), "fscanf": (1,), "scanf": (0,),
    "__printf_chk": (1,), "__fprintf_chk": (2,), "__dprintf_chk": (2,),
    "__sprintf_chk": (3,), "__snprintf_chk": (4,), "__vfprintf_chk": (2,),
    "__vsnprintf_chk": (4,), "__asprintf_chk": (2,), "__strcpy_chk": (0, 1),
    "__stpcpy_chk": (0, 1), "__strcat_chk": (0, 1), "__strncpy_chk": (0, 1),
    "__strncat_chk": (0, 1), "__isoc99_sscanf": (0, 1),
    "gettext": (0,), "dgettext": (1,), "dcgettext": (1,), "ngettext": (0, 1),
}
_CALL_NAME_RE = re.compile(r"\b(\w+)\s*\(")
_LEADING_POINTER_CAST_RE = re.compile(
    r"^\(\s*(?:const\s+)?(?:(?:unsigned|signed)\s+)?\w+\s*\*+\s*\)\s*",
)
# İşaretçi istisnasıyla gelen şablonun öğe erişimi kanıtı: cast tipleri (``None`` = herhangi)
_ELEMENT_CAST_TYPES: dict[str, tuple[str, ...] | None] = {
    "unsigned char *": ("byte", "uchar", "uint8_t", "unsigned char", "undefined1"),
    "int *": ("int", "uint", "int32_t", "uint32_t", "undefined4"),
    "void *": None,
}


def _mask_for_string_evidence(code: str) -> str:
    """Yorum örtülür; dizgi sabiti boş dizgiye iner (içindeki metin çağrı sayılmaz); karakter
    sabiti kalır (karşılaştırma kanıtı)."""
    def _sub(m: re.Match[str]) -> str:
        text = m.group(0)
        if text[0] == "'":
            return text
        if text[0] == '"':
            return '""'
        return " "
    return _NON_CODE_RE.sub(_sub, code)


@functools.lru_cache(maxsize=4096)
def _has_string_evidence(code: str, param_name: str) -> bool:
    """Parametre dizgi gösteriyor mu (P05b K2; koddaki kanıt).

    (E1) çıplak ya da tek cast'li olarak bir dizgi işlevinin dizgi konumunda argüman
    (``_STRING_ARG_FUNCS``); (E2) ``*(char *)`` ile erişim; (E3) ``*p`` / ``p[i]`` bir karakter
    sabitiyle (``'x'``) karşılaştırılıyor. Dizgi sabitinin ve yorumun içindeki metin sayılmaz.
    """
    if param_name not in code:
        return False
    masked = _mask_for_string_evidence(code)
    for m in _CALL_NAME_RE.finditer(masked):
        fname = m.group(1)
        positions = _STRING_ARG_FUNCS.get(fname)
        if positions is None and fname.startswith("_"):
            positions = _STRING_ARG_FUNCS.get(fname[1:])
        if not positions:
            continue
        args = _split_call_args(masked, m.end() - 1)
        if not args:
            continue
        for k in positions:
            if k < len(args) and _LEADING_POINTER_CAST_RE.sub("", args[k]).strip() == param_name:
                return True
    p = re.escape(param_name)
    if re.search(rf"\*\s*\(\s*(?:const\s+)?char\s*\*\s*\)\s*\(?\s*{p}\b", masked):
        return True
    if re.search(rf"(?:\*\s*{p}\b|\b{p}\s*\[[^\]]*\])\s*[!=]=\s*'", masked):
        return True
    return False


@functools.lru_cache(maxsize=4096)
def _cast_access_pattern(param_name: str, elem_types: tuple[str, ...] | None) -> re.Pattern[str]:
    p = re.escape(param_name)
    if elem_types is None:
        t = r"[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*"
    else:
        t = "(?:" + "|".join(r"\s+".join(map(re.escape, e.split())) for e in elem_types) + ")"
    return re.compile(
        rf"\*\s*\(\s*(?:const\s+)?{t}\s*\*\s*\)\s*\(*\s*(?:\(\s*\w+\s*\**\s*\)\s*)?{p}\b"
    )


def _pointer_template_evidence(
    template_type: str, param_type: str, code: str, param_name: str, float_ok: bool,
) -> bool:
    """İşaretçi şablonu bu parametreye kanıtla uygulanabilir mi (P05b K2).

    - Skaler şablon: bu kurala girmez (``True``).
    - ``double *`` / ``float *``: kayan noktalı erişim kanıtı (P05, ``float_ok``).
    - ``char *`` (``str`` / ``text`` / ``name``): bildirilen ``char *`` ya da koddaki dizgi kanıtı
      (``_has_string_evidence``); ``void *`` / ``unsigned char *`` bildirimi yetmez.
    - Öbür işaretçi şablonları bildirilen işaretçi tipine uyumluysa kanıt sayılır; Ghidra'nın
      işaretçi istisnasıyla tamsayı parametreye geliyorsa öğe erişimi kanıtı gerekir
      (``_ELEMENT_CAST_TYPES``: ``*(int *)(p + …)``, ``*(byte *)p`` …).
    """
    t = _normalize_type(template_type)
    if "*" not in t:
        return True
    if t in _FLOAT_POINTER_TYPES:
        return float_ok
    a = _normalize_type(param_type)
    if t == "char *":
        return a == "char *" or _has_string_evidence(code, param_name)
    if "*" in a:
        return True
    if t not in _ELEMENT_CAST_TYPES:
        return False
    masked = _loop_depth_profile(code)[0]
    return bool(_cast_access_pattern(param_name, _ELEMENT_CAST_TYPES[t]).search(masked))


# ---------------------------------------------------------------------------
# P05c: kanıtsız genel adlar (skaler şablonlar ve ``void *`` ailesi)
# ---------------------------------------------------------------------------
# Tip sezgisinin genel adları (``count``, ``enabled``, ``value``, ``byte_buffer``, ``context`` …)
# yalnız tip uyumuna bakıyordu: DWARF'lı 22 ikilide 3 600'ü aşkın hükümlü adın 20'si doğruydu
# (P05b; kanalın tabanı ~%6). Ön kayıt ``P05c_on_kayit.md`` §4: her şablon adı ya bir kanıt
# türüne bağlanır ya da aday kaydına iner (koda yazılmaz; köken kaydında aday olarak durur).

# Boyut / adet argümanının konumları (0 tabanlı). ``_`` önekli Mach-O ve ``__X_chk`` biçimleri
# aynı konumları kullanır (``__memcpy_chk`` / ``__read_chk`` ilk argümanları değişmez).
_SIZE_ARG_FUNCS: dict[str, tuple[int, ...]] = {
    "memcpy": (2,), "memmove": (2,), "memset": (2,), "memcmp": (2,),
    "strncpy": (2,), "strncmp": (2,), "strncat": (2,), "strndup": (1,),
    "malloc": (0,), "calloc": (0, 1), "realloc": (1,),
    "read": (2,), "write": (2,), "send": (2,), "recv": (2,),
    "fread": (1, 2), "fwrite": (1, 2), "snprintf": (1,), "vsnprintf": (1,), "qsort": (1,),
}
# Bayt tamponu argümanının konumları
_BUFFER_ARG_FUNCS: dict[str, tuple[int, ...]] = {
    "memcpy": (0, 1), "memmove": (0, 1), "memset": (0,), "memchr": (0,), "memcmp": (0, 1),
    "read": (1,), "recv": (1,), "write": (1,), "send": (1,), "fread": (0,), "fwrite": (0,),
}
_BYTE_POINTER_TYPES = frozenset({
    "unsigned char *", "uchar *", "byte *", "uint8_t *", "undefined1 *",
})
_BOOL_TYPES = frozenset({"bool", "_Bool"})

# Şablon adı → kanıt türü (ön kayıt §4). ``None``: tanımlı kanıt türü yok → ad aday kaydına
# iner. Kanıtlı şablon da yalnız ``_GENERIC_NAME_KEPT``'teyse (G ölçümünde eşiği geçti) koda
# yazılır. Kapsam dışı şablonlar (``self``, ``ctx``, ``struct_ptr``, ``index_array``,
# ``data_ptr``, ``str`` ailesi, matris / vektör) bu tabloda yok.
_GENERIC_NAME_EVIDENCE: dict[str, str | None] = {
    "count": "count", "n_size": "count", "buffer_size": "count", "counter": "count",
    "enabled": "bool",
    "flags": "flags",
    "value": None, "status": None, "threshold": None, "scalar": None, "factor": None,
    "handle": None,
    "byte_buffer": "bytes",
    "context": "callback", "userdata": "callback",
}


# Daraltılmış kuralı G'de (ön kayıt §4: kesinlik ≥ %6 ve en az 1 doğru) eşiği geçen şablon
# adları. Öbürleri kanıt olsa da koda yazılmaz; aday kaydında kanıtın varlığı yazılır.
_GENERIC_NAME_KEPT: frozenset[str] = frozenset({"flags"})

GATE_REASON_NO_EVIDENCE = "kanıt yok (aday)"
GATE_REASON_RULE_BELOW = "kanıt var, kural ölçümde eşiğin altında (aday)"


def _generic_name_gate(
    template_name: str, param_type: str, code: str, param_name: str,
) -> str | None:
    """Genel şablon adı koda yazılabilir mi (P05c). ``None``: yazılabilir (kapsam dışı ya da
    ölçümle tutan kural + kanıt); değilse aday kaydının gerekçesi."""
    evidence = _generic_name_evidence(template_name, param_type, code, param_name)
    if evidence is None:
        return None
    if not evidence:
        return GATE_REASON_NO_EVIDENCE
    if template_name not in _GENERIC_NAME_KEPT:
        return GATE_REASON_RULE_BELOW
    return None


def _generic_candidate(
    param_name: str, name: str, func_name: str, conf: float, reason: str, domain: str,
) -> SemanticName:
    """Kanıtsız genel şablon adı: koda yazılmayan aday (ad kapısı köken kaydına yazar)."""
    return SemanticName(
        original_name=param_name,
        semantic_name=_sanitize_c_name(name),
        function_name=func_name,
        confidence=round(conf, 3),
        source="type_heuristic",
        reason=reason,
        domain=domain,
        candidate_only=True,
    )


def _known_call_arg(
    masked: str, param_name: str, table: dict[str, tuple[int, ...]],
) -> bool:
    """Parametre, ``table``'daki bir işlevin listelenen konumunda çıplak ya da tek cast'le
    argüman mı (``_`` önekli Mach-O ve ``__X_chk`` biçimleri dahil)."""
    for m in _CALL_NAME_RE.finditer(masked):
        fname = m.group(1)
        positions = table.get(fname)
        if positions is None and fname.startswith("_"):
            base = fname.lstrip("_")
            if base.endswith("_chk"):
                base = base[:-4]
            positions = table.get(base)
        if not positions:
            continue
        args = _split_call_args(masked, m.end() - 1)
        if not args:
            continue
        for k in positions:
            if k < len(args) and _LEADING_POINTER_CAST_RE.sub(
                "", _LEADING_SCALAR_CAST_RE.sub("", args[k].strip()),
            ).strip() == param_name:
                return True
    return False


_LEADING_SCALAR_CAST_RE = re.compile(
    r"^\(\s*(?:const\s+)?(?:(?:unsigned|signed)\s+)?\w+\s*\)\s*",
)
_LOOP_HEAD_RE = re.compile(r"\b(?:for|while)\s*\(")
_COMPARE_OP_RE = re.compile(r"[<>]=?|[!=]=")


def _loop_condition_uses(masked: str, param_name: str) -> bool:
    """Parametre bir ``for`` / ``while`` başlığının koşulunda karşılaştırılıyor mu."""
    word = re.compile(rf"\b{re.escape(param_name)}\b")
    for m in _LOOP_HEAD_RE.finditer(masked):
        args = _split_call_args(masked, m.end() - 1)
        if args is None:
            continue
        head = ",".join(args)
        if m.group(0).startswith("for"):
            parts = head.split(";")
            head = parts[1] if len(parts) == 3 else ""
        if word.search(head) and _COMPARE_OP_RE.search(head):
            return True
    return False


_TRUTH_USE_RE_CACHE: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {}


def _truth_value_only(masked: str, param_name: str) -> bool:
    """Parametrenin gövdedeki her kullanımı doğruluk sınaması mı (en az bir kullanım).

    ``masked``: yorumlar örtülü, dizgiler boş, karakter sabitleri yerinde
    (``_mask_for_string_evidence``; ``p != '\\0'`` sınaması görünsün)."""
    pats = _TRUTH_USE_RE_CACHE.get(param_name)
    if pats is None:
        p = re.escape(param_name)
        word = re.compile(rf"\b{p}\b")
        truth = re.compile(
            rf"(?:\bif\s*\(\s*!?\s*{p}\s*\)"
            rf"|\b{p}\s*[!=]=\s*(?:(?:\(\w+\)\s*)?0\b|false\b|true\b|'\\0')"
            rf"|(?:&&|\|\|)\s*!?\s*{p}\b(?!\s*(?:[-+*/%&|^<>=!]|\[|\())"
            rf"|\b{p}\s*(?:&&|\|\||\?)"
            rf"|!\s*{p}\b(?!\s*(?:[-+*/%&|^<>=]|\[|\()))"
        )
        pats = (word, truth)
        _TRUTH_USE_RE_CACHE[param_name] = pats
    word, truth = pats
    body_start = masked.find("{")
    body = masked[body_start:] if body_start >= 0 else masked
    total = len(word.findall(body))
    if total == 0:
        return False
    truth_spans: set[int] = set()
    for m in truth.finditer(body):
        w = word.search(body, m.start(), m.end())
        if w:
            truth_spans.add(w.start())
    return len(truth_spans) == total


def _indirect_call_arg(masked: str, param_name: str) -> bool:
    """Parametre işlev göstericisiyle yapılan bir çağrının argümanı mı (geri çağrı verisi)."""
    p = re.escape(param_name)
    for m in re.finditer(r"\(\s*\*+[^()]*(?:\([^()]*\)[^()]*)*\)\s*\(", masked):
        args = _split_call_args(masked, m.end() - 1)
        if not args:
            continue
        for a in args:
            a = _LEADING_POINTER_CAST_RE.sub("", a.strip()).strip()
            if re.fullmatch(p, a):
                return True
    return False


@functools.lru_cache(maxsize=8192)
def _generic_name_evidence(
    template_name: str, param_type: str, code: str, param_name: str,
) -> bool | None:
    """Genel şablon adının kanıtı (P05c). ``None``: şablon bu kuralın kapsamında değil."""
    if template_name not in _GENERIC_NAME_EVIDENCE:
        return None
    kind = _GENERIC_NAME_EVIDENCE[template_name]
    if kind is None:
        return False
    a = _normalize_type(param_type)
    masked = _loop_depth_profile(code)[0]
    if kind == "count":
        if template_name == "counter" and _usage_patterns(param_name)[4].search(masked):
            return True
        return (_loop_condition_uses(masked, param_name)
                or _known_call_arg(masked, param_name, _SIZE_ARG_FUNCS))
    if kind == "bool":
        return a in _BOOL_TYPES or _truth_value_only(_mask_for_string_evidence(code), param_name)
    if kind == "flags":
        p = re.escape(param_name)
        return bool(re.search(rf"\b{p}\s*&(?!&)|[^&]&\s*{p}\b", masked))
    if kind == "bytes":
        if a in _BYTE_POINTER_TYPES:
            return True
        if _cast_access_pattern(param_name, _ELEMENT_CAST_TYPES["unsigned char *"]).search(masked):
            return True
        return _known_call_arg(masked, param_name, _BUFFER_ARG_FUNCS)
    if kind == "callback":
        return _indirect_call_arg(masked, param_name)
    return False


# v1.8.0: _MAX_USAGE_BODY esigi KALDIRILDI.  Tum regex pattern'leri
# satir-bazli calistiriliyor.  Hicbir fonksiyon atlanmaz.


# v1.6.4: Pre-compiled regex cache -- param_name basina derlenen pattern setini
# lru_cache ile sakla.  Python'un dahili re cache'i 512 giris ile sinirli;
# 12K+ fonksiyon * ~3 param = binlerce unique param_name cache'i tasirir.
# Bu factory her benzersiz param_name icin 9 patterni BIR KERE derler.

@functools.lru_cache(maxsize=4096)
def _usage_patterns(param_name: str) -> tuple[
    re.Pattern[str],  # loop_bound
    re.Pattern[str],  # offset_access
    re.Pattern[str],  # array_base
    re.Pattern[str],  # comparison
    re.Pattern[str],  # increment
    re.Pattern[str],  # return_value
    re.Pattern[str],  # word_count (\b...\b)
]:
    """param_name icin _detect_usage_pattern regex'lerini derle ve cache'le."""
    p = re.escape(param_name)
    return (
        re.compile(rf"for\s*\([^;]*;\s*\w+\s*<\s*{p}"),
        re.compile(rf"\*\s*\([^)]*\)\s*\(\s*{p}\s*\+\s*0x"),
        re.compile(rf"\*\s*\(\s*[^)]*\s*\*\s*\)\s*{p}"),
        re.compile(rf"[<>=!]=?\s*{p}\b|{p}\s*[<>=!]=?"),
        re.compile(rf"{p}\s*(?:\+\+|--|\+=|\-=)"),
        re.compile(rf"\breturn\s+{p}\b"),
        re.compile(rf"\b{p}\b"),
    )


@functools.lru_cache(maxsize=4096)
def _index_patterns(param_name: str) -> tuple[
    re.Pattern[str],  # 2d_linear
    re.Pattern[str],  # sequential
]:
    """param_name icin _detect_index_pattern regex'lerini derle ve cache'le."""
    p = re.escape(param_name)
    return (
        re.compile(rf"{p}\s*\[[\w]+\s*\*\s*[\w]+\s*\+\s*[\w]+\]"),
        re.compile(rf"{p}\s*\[[\w]+\]"),
    )


def _line_search_any(pattern: re.Pattern[str], code: str) -> bool:
    """Satir-bazli regex arama.  code'u splitlines ile parcalayip
    herhangi bir satirda eslesen varsa True doner.  O(n) safe."""
    for line in code.splitlines():
        if pattern.search(line):
            return True
    return False


def _detect_usage_pattern(code: str, param_name: str) -> str:
    """Parametrenin kod icindeki kullanim oruntusunu tespit et.

    v1.8.0: Boyut siniri kaldirildi.  Tum regex'ler satir bazli calisir.
    """
    # Str.find ile hizli on-filtre: param adi yoksa "general" don.
    if param_name not in code:
        return "general"

    # v1.6.4 pre-compiled regex + v1.8.0 satir bazli arama
    (loop_bound_re, offset_re, array_re, cmp_re,
     inc_re, ret_re, word_re) = _usage_patterns(param_name)
    if _line_search_any(loop_bound_re, code):
        return "loop_bound"
    if _line_search_any(offset_re, code):
        return "offset_access"
    if _line_search_any(array_re, code):
        return "array_base"
    if _line_search_any(cmp_re, code):
        return "comparison"
    if _line_search_any(inc_re, code):
        return "increment"
    if _line_search_any(ret_re, code):
        return "return_value"
    # word_re \b...\b -- O(n) safe, findall on full code is fine
    count = len(word_re.findall(code))
    if count <= 2:
        return "single_read"
    return "general"


def _detect_index_pattern(code: str, param_name: str) -> str:
    """Parametrenin dizi erisim oruntusunu tespit et."""
    if param_name not in code:
        return "none"
    # v1.6.4: pre-compiled regex, v1.8.0: satir bazli arama
    linear_re, seq_re = _index_patterns(param_name)
    if _line_search_any(linear_re, code):
        return "2d_linear"
    if _line_search_any(seq_re, code):
        return "sequential"
    return "none"


# ---------------------------------------------------------------------------
# Paralel worker state & fonksiyonlari (ProcessPoolExecutor icin)
# ---------------------------------------------------------------------------
# ProcessPoolExecutor her worker icin ayri bir Python process baslatir.
# Worker process'ler buyuk read-only verileri (func_codes, call_graph, vb.)
# sadece initializer'da bir kez alir ve module-global'de tutar.
# Her is biriminde (chunk) sadece fonksiyon isim listesi gonderilir.

_W_FUNC_CODES: dict[str, str] = {}
_W_FUNCTIONS: dict[str, dict[str, Any]] = {}
_W_FUNC_ALGORITHMS: dict[str, list] = {}
_W_FUNC_DOMAINS: dict[str, str] = {}
_W_SIG_MATCHES: dict[str, Any] = {}
_W_API_PARAM_DB: Any = None
_W_ENRICHED_STRUCTS: list | None = None
_W_REVERSE_GRAPH: dict[str, list[str]] = {}
# v1.10.0 M2 T4: sig DB params koprusu flag'leri
_W_SIG_PARAMS_ENABLED: bool = True
_W_SIG_PARAMS_WEIGHT: float = 0.95


def _worker_init(
    func_codes: dict[str, str],
    functions: dict[str, dict[str, Any]],
    func_algorithms: dict[str, list],
    func_domains: dict[str, str],
    sig_matches: dict[str, Any],
    enriched_structs: list | None,
    reverse_graph: dict[str, list[str]],
    sig_params_enabled: bool = True,
    sig_params_weight: float = 0.95,
) -> None:
    """ProcessPoolExecutor worker initializer -- buyuk verileri global'e ata."""
    global _W_FUNC_CODES, _W_FUNCTIONS, _W_FUNC_ALGORITHMS
    global _W_FUNC_DOMAINS, _W_SIG_MATCHES, _W_API_PARAM_DB
    global _W_ENRICHED_STRUCTS, _W_REVERSE_GRAPH
    global _W_SIG_PARAMS_ENABLED, _W_SIG_PARAMS_WEIGHT

    _W_FUNC_CODES = func_codes
    _W_FUNCTIONS = functions
    _W_FUNC_ALGORITHMS = func_algorithms
    _W_FUNC_DOMAINS = func_domains
    _W_SIG_MATCHES = sig_matches
    _W_ENRICHED_STRUCTS = enriched_structs
    _W_REVERSE_GRAPH = reverse_graph
    _W_SIG_PARAMS_ENABLED = bool(sig_params_enabled)
    _W_SIG_PARAMS_WEIGHT = float(sig_params_weight)

    # API param DB her worker'da lazy-load (pickle-safe olmayabilir)
    try:
        from karadul.reconstruction.api_param_db import APIParamDB
        _W_API_PARAM_DB = APIParamDB()
    except ImportError:
        _W_API_PARAM_DB = None


def _worker_process_chunk(func_names: list[str]) -> list[SemanticName]:
    """Worker: Bir fonksiyon chunk'i icin bagimsiz stratejileri (0,1,3,4,5) uygula.

    NOT: Strateji 2 (Call Graph Propagation) ordering-dependent oldugundan
    burada UYGULANMAZ -- ana process'te sequential yapilir.

    Returns:
        Tum chunk icin SemanticName listesi (cakisma cozumlenmemis).
    """
    all_candidates: list[SemanticName] = []

    for func_name in func_names:
        func_code = _W_FUNC_CODES.get(func_name)
        if not func_code:
            continue

        params = _worker_get_params(func_name)
        if not params:
            continue

        candidates: list[SemanticName] = []

        # Strateji 0: Signature-based naming (sig_db_params -> API_PARAM_DB).
        # v1.10.0 M2 T4: API_PARAM_DB None olsa bile sig_match.params ile ad
        # uretebiliriz; guard'i gevsettik.
        if func_name in _W_SIG_MATCHES:
            candidates.extend(
                _worker_apply_signature_based(func_name, params)
            )

        # Strateji 1: Algoritma sablonu
        algos = _W_FUNC_ALGORITHMS.get(func_name, [])
        if algos:
            candidates.extend(
                _worker_apply_algorithm_templates(func_name, params, func_code, algos)
            )

        # Strateji 3: Struct field context
        if _W_ENRICHED_STRUCTS:
            candidates.extend(
                _worker_name_from_struct_context(func_name, params, func_code)
            )

        # Strateji 4: Type + usage heuristic
        domain = _W_FUNC_DOMAINS.get(func_name, "generic")
        candidates.extend(
            _worker_infer_from_type_and_usage(func_name, params, func_code, domain)
        )

        # Strateji 5: Call-context naming
        if _W_API_PARAM_DB is not None:
            candidates.extend(
                _worker_infer_from_call_context(func_name, params, func_code, domain)
            )

        all_candidates.extend(candidates)

    return all_candidates


def _worker_get_params(func_name: str) -> list[dict[str, Any]]:
    """Worker: Fonksiyon parametrelerini dondur (JSON'dan veya koddan parse)."""
    func_info = _W_FUNCTIONS.get(func_name)
    if func_info and func_info.get("params"):
        return func_info["params"]

    code = _W_FUNC_CODES.get(func_name, "")
    if not code:
        return []

    sig_match = _FUNC_SIG_RE.search(code)
    if not sig_match:
        return []
    # P05b K1: dizisel yolla aynı ayrıştırıcı (işaretçi derinliği korunur)
    return _params_from_signature(sig_match)


def _worker_apply_signature_based(
    func_name: str,
    params: list[dict],
) -> list[SemanticName]:
    """Worker versiyonu: Strateji 0 -- Signature-based naming.

    Oncelik:
      1. sig_match.params (v1.10.0 M2 T4, conf 0.95, source=sig_db_params)
      2. API_PARAM_DB statik lookup (v1.7.2, conf 0.92, source=signature_based)
    """
    results: list[SemanticName] = []
    sig_match = _W_SIG_MATCHES.get(func_name)
    if sig_match is None:
        return results

    matched_name = getattr(sig_match, "matched_name", "")
    sig_confidence = getattr(sig_match, "confidence", 0.0)
    library = getattr(sig_match, "library", "")
    if not matched_name:
        return results

    domain = _W_FUNC_DOMAINS.get(func_name, "generic")

    # v1.10.0 M2 T4: Once sig DB payload params'ini dene
    sig_db_params = getattr(sig_match, "params", None)
    if _W_SIG_PARAMS_ENABLED and sig_db_params:
        sd = _names_from_sig_db_params_worker(
            func_name=func_name,
            matched_name=matched_name,
            library=library,
            sig_confidence=sig_confidence,
            sig_db_params=sig_db_params,
            params=params,
            domain=domain,
            base_conf=_W_SIG_PARAMS_WEIGHT,
        )
        if sd:
            return sd
        # Fallback'e dus

    # Fallback: API_PARAM_DB
    if _W_API_PARAM_DB is None:
        return results

    known_params = _W_API_PARAM_DB.get_param_names(matched_name)
    if known_params is None and matched_name.startswith("_"):
        known_params = _W_API_PARAM_DB.get_param_names(matched_name[1:])
    if known_params is None and not matched_name.startswith("_"):
        known_params = _W_API_PARAM_DB.get_param_names(f"_{matched_name}")
    if not known_params:
        return results

    base_conf = 0.92  # _BASE_CONFIDENCE["signature_based"]

    for param in params:
        param_name = param.get("name", "")
        param_pos = param.get("position", -1)
        if param_pos < 0 or param_pos >= len(known_params):
            continue
        if not _is_auto_or_generic_name(param_name):
            continue

        known_name = known_params[param_pos]
        if not known_name:
            continue

        conf = base_conf * max(0.5, min(1.0, sig_confidence))
        conf = min(0.98, conf)

        results.append(SemanticName(
            original_name=param_name,
            semantic_name=_sanitize_c_name(known_name),
            function_name=func_name,
            confidence=round(conf, 3),
            source="signature_based",
            reason=f"Signature match: {func_name} = {matched_name} ({library}), param[{param_pos}] = '{known_name}'",
            domain=domain,
        ))
    return results


def _names_from_sig_db_params_worker(
    *,
    func_name: str,
    matched_name: str,
    library: str,
    sig_confidence: float,
    sig_db_params: list[dict],
    params: list[dict],
    domain: str,
    base_conf: float,
) -> list[SemanticName]:
    """Worker versiyonu: sig_match.params -> SemanticName listesi.

    Sequential ``_names_from_sig_db_params`` ile davranissal birebir. Modul
    seviyesinde tekrar yazilmasinin sebebi: worker process'lerde self baglam
    olmadigi icin saf fonksiyon olmali.
    """
    out: list[SemanticName] = []
    by_index: dict[int, str] = {}
    for seq, sp in enumerate(sig_db_params):
        if not isinstance(sp, dict):
            continue
        idx = sp.get("index")
        name = sp.get("name", "")
        if not isinstance(name, str) or not name:
            continue
        if isinstance(idx, int) and idx >= 0:
            by_index[idx] = name
        else:
            by_index[seq] = name
    if not by_index:
        return out

    for param in params:
        param_name = param.get("name", "")
        param_pos = param.get("position", -1)
        if param_pos < 0 or param_pos not in by_index:
            continue
        if not _is_auto_or_generic_name(param_name):
            continue
        known_name = by_index[param_pos]
        if not known_name:
            continue

        conf = base_conf * max(0.5, min(1.0, sig_confidence))
        conf = min(0.98, conf)

        out.append(SemanticName(
            original_name=param_name,
            semantic_name=_sanitize_c_name(known_name),
            function_name=func_name,
            confidence=round(conf, 3),
            source="sig_db_params",
            reason=(
                f"SigDB params: {func_name} = {matched_name} ({library}), "
                f"param[{param_pos}] = '{known_name}'"
            ),
            domain=domain,
        ))
    return out


def _worker_apply_algorithm_templates(
    func_name: str,
    params: list[dict],
    func_code: str,
    algorithms: list,
) -> list[SemanticName]:
    """Worker versiyonu: Strateji 1 -- Algoritma sablonu."""
    results: list[SemanticName] = []
    best_confidence = 0.0
    best_template_name: str | None = None

    sorted_algos = sorted(algorithms, key=lambda a: a.confidence, reverse=True)
    for algo in sorted_algos:
        normalized = _normalize_algo_name(algo.name)
        if normalized is None:
            continue
        if normalized not in ALGORITHM_PARAM_TEMPLATES:
            continue
        if algo.confidence > best_confidence:
            best_confidence = algo.confidence
            best_template_name = normalized

    if best_template_name is None:
        return results

    template = ALGORITHM_PARAM_TEMPLATES[best_template_name]
    domain = _W_FUNC_DOMAINS.get(func_name, "generic")

    for tmpl in template:
        if tmpl.position >= len(params):
            continue
        param = params[tmpl.position]
        param_name = param.get("name", "")
        param_type = param.get("type", "")

        if not _is_auto_or_generic_name(param_name):
            continue

        type_match = _types_compatible(tmpl.type_hint, param_type)
        conf = 0.85  # _BASE_CONFIDENCE["algorithm_template"]
        if type_match:
            conf *= min(1.0, best_confidence + 0.15)
        else:
            conf *= 0.70
        conf = min(0.98, conf)

        results.append(SemanticName(
            original_name=param_name,
            semantic_name=_sanitize_c_name(tmpl.name),
            function_name=func_name,
            confidence=round(conf, 3),
            source="algorithm_template",
            reason=f"Algorithm '{best_template_name}' template, position {tmpl.position}: {tmpl.comment}",
            domain=domain,
        ))
    return results


def _worker_name_from_struct_context(
    func_name: str,
    params: list[dict],
    func_code: str,
) -> list[SemanticName]:
    """Worker versiyonu: Strateji 3 -- Struct field context."""
    results: list[SemanticName] = []
    domain = _W_FUNC_DOMAINS.get(func_name, "generic")

    for param in params:
        param_name = param.get("name", "")
        param_type = param.get("type", "")
        if not _is_auto_or_generic_name(param_name):
            continue

        for es in _W_ENRICHED_STRUCTS:  # type: ignore[union-attr]
            struct_name = getattr(es, "name", "")
            raw_name = getattr(es, "raw_name", "")
            src_funcs = getattr(es, "source_functions", [])
            struct_conf = getattr(es, "confidence", 0.5)
            struct_domain = getattr(es, "domain", None)

            type_matches = (
                struct_name.lower() in param_type.lower()
                or raw_name.lower() in param_type.lower()
            )
            func_matches = func_name in src_funcs

            if type_matches or func_matches:
                p = re.escape(param_name)
                has_offset = bool(re.search(rf"\*\s*\([^)]*\)\s*\(\s*{p}\s*\+", func_code))
                if not has_offset and not type_matches:
                    continue

                suggested = _struct_name_to_param(struct_name)
                if not suggested:
                    continue

                conf = 0.70 * min(1.0, struct_conf + 0.1)  # _BASE_CONFIDENCE["struct_context"]
                conf = min(0.98, conf)

                results.append(SemanticName(
                    original_name=param_name,
                    semantic_name=_sanitize_c_name(suggested),
                    function_name=func_name,
                    confidence=round(conf, 3),
                    source="struct_context",
                    reason=f"Struct '{struct_name}' identified in function context",
                    domain=struct_domain or domain,
                ))
                break
    return results


def _struct_name_to_param(struct_name: str) -> str:
    """Struct ismini parametre ismine donustur (module-level copy for workers)."""
    if not struct_name:
        return ""
    parts = re.findall(r"[A-Z][a-z]*|[a-z]+|[A-Z]+(?=[A-Z][a-z]|$)", struct_name)
    if not parts:
        return struct_name.lower()
    abbreviations = {
        "element": "elem", "context": "ctx", "information": "info",
        "structure": "struct", "configuration": "cfg", "parameter": "param",
        "coordinates": "coords", "properties": "props", "material": "mat",
        "boundary": "bc", "condition": "cond", "conditions": "cond",
    }
    return "_".join(abbreviations.get(p.lower(), p.lower()) for p in parts)


def _worker_infer_from_type_and_usage(
    func_name: str,
    params: list[dict],
    func_code: str,
    domain: str,
) -> list[SemanticName]:
    """Worker versiyonu: Strateji 4 -- Type + usage heuristic."""
    results: list[SemanticName] = []
    if not domain:
        domain = "generic"

    for param in params:
        param_name = param.get("name", "")
        param_type = param.get("type", "")
        param_pos = param.get("position", -1)
        if not _is_auto_or_generic_name(param_name):
            continue

        # First-parameter self/ctx heuristic
        if param_pos == 0 and param_type in _FIRST_PARAM_SELF_TYPES:
            usage_check = _detect_usage_pattern(func_code, param_name)
            if usage_check == "offset_access":
                results.append(SemanticName(
                    original_name=param_name,
                    semantic_name="self",
                    function_name=func_name,
                    confidence=0.65,
                    source="type_heuristic",
                    reason=f"First param ({param_type}) with struct offset access -> method-like self/this",
                    domain=domain,
                ))
                continue

        best_name: str | None = None
        best_conf: float = 0.0
        best_reason: str = ""
        cand_name: str | None = None
        cand_conf: float = 0.0
        cand_reason: str = ""

        loop_depth = _get_loop_depth_for_param(func_code, param_name)
        usage = _detect_usage_pattern(func_code, param_name)
        idx_pattern = _detect_index_pattern(func_code, param_name)
        float_ok = _has_float_access(func_code, param_name, param_type)

        for tup in TYPE_USAGE_PATTERNS:
            if not _types_compatible(tup.c_type, param_type):
                continue
            # MUH-02 + P05b K2: işaretçi şablonu yalnız öğe kanıtıyla (kayan noktalı erişim,
            # dizgi kanıtı, istisna yolunda cast'li erişim)
            if not _pointer_template_evidence(
                tup.c_type, param_type, func_code, param_name, float_ok,
            ):
                continue
            if tup.loop_depth is not None:
                if tup.loop_depth == 3 and loop_depth < 3:
                    continue
                if tup.loop_depth == 2 and loop_depth < 2:
                    continue
                if tup.loop_depth == 1 and loop_depth < 1:
                    continue
            if tup.index_pattern is not None:
                if tup.index_pattern == "sequential" and idx_pattern != "sequential":
                    continue
                if tup.index_pattern == "2d_linear" and idx_pattern != "2d_linear":
                    continue
            if tup.usage_pattern is not None:
                if tup.usage_pattern != usage:
                    continue

            conf = tup.confidence
            suggested = tup.name
            if tup.domain_prefix and domain in tup.domain_prefix:
                suggested = tup.domain_prefix[domain] + tup.name
            elif tup.domain_prefix and "generic" in tup.domain_prefix:
                suggested = tup.domain_prefix["generic"] + tup.name

            # P05c: genel şablon adı yalnız ölçümle tutan kanıtlı kuralla; değilse aday
            gate = _generic_name_gate(tup.name, param_type, func_code, param_name)
            if gate is not None:
                if conf > cand_conf:
                    cand_conf, cand_name = conf, suggested
                    cand_reason = (
                        f"Type '{param_type}', loop depth {loop_depth}, "
                        f"usage '{usage}', index '{idx_pattern}'; P05c: {gate}"
                    )
                continue

            if conf > best_conf:
                best_conf = conf
                best_name = suggested
                best_reason = (
                    f"Type '{param_type}', loop depth {loop_depth}, "
                    f"usage '{usage}', index '{idx_pattern}'"
                )

        if best_name:
            # Context-based pointer override
            if "matrix" in best_name and "*" in param_type:
                best_name = _worker_context_override_for_pointer(func_code, best_name)

            results.append(SemanticName(
                original_name=param_name,
                semantic_name=_sanitize_c_name(best_name),
                function_name=func_name,
                confidence=round(best_conf, 3),
                source="type_heuristic",
                reason=best_reason,
                domain=domain,
            ))
        elif cand_name:
            results.append(_generic_candidate(
                param_name, cand_name, func_name, cand_conf, cand_reason, domain,
            ))
    return results


def _worker_context_override_for_pointer(func_code: str, default_name: str) -> str:
    """Worker versiyonu: pointer tipli parametreler icin context override."""
    code_lower = func_code.lower()
    if any(fn in code_lower for fn in ("memcpy", "memmove", "memset", "bzero")):
        return default_name.replace("matrix", "buffer")
    if any(fn in code_lower for fn in ("strlen", "strcmp", "strcpy", "strncpy")):
        return default_name.replace("matrix", "string")
    if any(fn in code_lower for fn in ("malloc", "calloc", "realloc")):
        return default_name.replace("matrix", "data")
    if any(fn in code_lower for fn in ("fread", "fwrite", "read(", "write(")):
        return default_name.replace("matrix", "io_buffer")
    return default_name


def _worker_infer_from_call_context(
    func_name: str,
    params: list[dict],
    func_code: str,
    domain: str,
) -> list[SemanticName]:
    """Worker versiyonu: Strateji 5 -- Call-context naming."""
    results: list[SemanticName] = []
    if _W_API_PARAM_DB is None or not func_code:
        return results
    if not domain:
        domain = "generic"

    generic_params: dict[str, dict] = {}
    for param in params:
        pname = param.get("name", "")
        if _is_auto_or_generic_name(pname):
            generic_params[pname] = param

    if not generic_params:
        return results

    renames = _W_API_PARAM_DB.propagate_params(func_code)
    base_conf = 0.65  # _BASE_CONFIDENCE["call_context"]

    for old_name, suggested_name in renames.items():
        if old_name not in generic_params:
            continue
        results.append(SemanticName(
            original_name=old_name,
            semantic_name=_sanitize_c_name(suggested_name),
            function_name=func_name,
            confidence=round(base_conf, 3),
            source="call_context",
            reason=f"API call context: param '{old_name}' passed as '{suggested_name}' to known API",
            domain=domain,
        ))
    return results


# Minimum fonksiyon sayisi -- bunun altinda paralel islem overhead yaratir
_MIN_FUNCS_FOR_PARALLEL = 500


# ---------------------------------------------------------------------------
# Ana sinif: SemanticParameterNamer
# ---------------------------------------------------------------------------

class SemanticParameterNamer:
    """Algoritma-baglam-bilinçli parametre ve degisken isimlendirici.

    CVariableNamer ve NameMerger sonrasinda ek bir isleme katmani olarak
    calisir. Yalnizca Ghidra otomatik isimlerini (param_N, local_XX) veya
    dusuk-confidence genel isimleri yeniden adlandirir.

    Dort isimlendirme stratejisi (oncelik sirasina gore):
    1. Algorithm Template Matching (conf 0.85) -- tespit edilen algoritmaya sablon uygula
    2. Call Graph Propagation    (conf 0.75) -- caller'dan callee'ye isim yay
    3. Struct Field Context      (conf 0.70) -- Module 1 struct bilgisinden isim
    4. Type+Usage Heuristic      (conf 0.60) -- tip ve kullanim oruntusunden isim

    Cakisma durumunda en yuksek confidence kazanir. Esit confidence'da
    oncelik sirasi: template > callgraph > struct > heuristic.
    """

    _STRATEGY_PRIORITY = {
        "sig_db_params": 6,          # v1.10.0 M2 T4: sig DB payload params (en yuksek)
        "signature_based": 5,        # v1.7.2: API_PARAM_DB statik lookup
        "algorithm_template": 4,
        "call_graph_propagation": 3,
        "struct_context": 2,
        "call_context": 1,           # v1.7.2: callee-based inference
        "type_heuristic": 0,
    }

    _BASE_CONFIDENCE = {
        "sig_db_params": 0.95,       # v1.10.0 M2 T4: sig DB payload params (tavan)
        "signature_based": 0.92,     # v1.7.2: API_PARAM_DB statik lookup
        "algorithm_template": 0.85,
        "call_graph_propagation": 0.75,
        "struct_context": 0.70,
        "call_context": 0.65,        # v1.7.2: API call context
        "type_heuristic": 0.60,
    }

    # Call graph propagasyonunda her hop icin confidence carpani
    _PROPAGATION_DECAY = 0.90
    _MAX_PROPAGATION_DEPTH = 3

    def __init__(self, config: Config) -> None:
        self._config = config
        # Dahili state -- her rename() cagrisinda sifirlanir
        self._functions: dict[str, dict[str, Any]] = {}     # name -> func info from JSON
        self._call_graph: dict[str, list[str]] = {}         # caller -> [callees]
        self._reverse_graph: dict[str, list[str]] = {}      # callee -> [callers]
        self._func_codes: dict[str, str] = {}               # func_name -> C code
        self._func_algorithms: dict[str, list] = {}         # func -> [AlgorithmMatch]
        self._func_domains: dict[str, str] = {}             # func -> domain string
        self._addr_to_name: dict[str, str] = {}             # address -> func name
        self._name_to_addr: dict[str, str] = {}             # func name -> address
        # v1.7.2: signature_db -> param naming
        self._sig_matches: dict[str, Any] = {}              # func_name -> SignatureMatch
        self._api_param_db: Any = None                      # Lazy-loaded APIParamDB
        # Ad kapısı (MUH-11): yerel ad eşiği ürünün ayarından (c_namer'ın yerel adlara
        # uyguladığı değerle aynı: ``min_confidence.c_namer_apply``).
        self._min_confidence = self._local_threshold(config)
        self._identifier_cache: dict[str, set[str]] = {}
        self._declared_cache: dict[str, set[str]] = {}
        self._gate_accepted: list[dict[str, Any]] = []
        self._gate_rejected: dict[str, dict[str, int]] = {}
        self._gate_unnamed: dict[str, int] = {}
        self._gate_candidates: list[dict[str, Any]] = []
        # R1-K (yalnız ``analysis.yerel_ad_esigi = a14``; ``rename`` doldurur, öbür kipte boş):
        # R2'nin öneri kaydı (dosya adı → Ghidra adı → kayıt), işlev → dosya adı ve yayılımın
        # öneriden aldığı adların kökeni ((işlev, parametre) → köken; ``_yerel_ad_kapisi`` okur).
        self._r1k_oneriler: dict[str, dict[str, dict[str, Any]]] = {}
        self._r1k_stem: dict[str, str] = {}
        self._r1k_koken: dict[tuple[str, str], dict[str, Any]] = {}
        # R1-K2 K2a (yalnız a14): R2 önerisi olan parametrede düşen R1 adayları, kanal → sayı.
        # Bayrak kapalıyken ``None`` (köken kaydına alan yazılmaz).
        self._r1k2_r2_onceligi: dict[str, int] | None = None
        # B2I2 (a14 kapalıyken c_namer'ın b2a / b2b kuralı açıksa; ``rename`` doldurur): R2'nin bu
        # kurallarla öneriye indirdiği parametreler (dosya adı → Ghidra adı → kayıt). R2 önceliği
        # kapısı tektir (``_r2_oncelikli``): a14'te ``_r1k_oneriler`` (bütün R2 önerileri, R1-K2
        # K2a), yoksa bu harita; ikisi aynı anda dolu olmaz. R1-K'nın yayılım kolu bunu okumaz.
        self._b2i_r2_oneriler: dict[str, dict[str, dict[str, Any]]] = {}

    @staticmethod
    def _local_threshold(config: Any) -> float:
        """Yerel (parametre) adın ürün eşiği: ``config.min_confidence.c_namer_apply``."""
        value = getattr(getattr(config, "min_confidence", None), "c_namer_apply", None)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            value = MinConfidencePresets().c_namer_apply
        return float(value)

    def _reset_gate(self) -> None:
        self._identifier_cache.clear()
        self._declared_cache.clear()
        self._gate_accepted = []
        self._gate_rejected = {}
        self._gate_unnamed = {}
        self._gate_candidates = []

    def _identifiers_in(self, func_name: str) -> set[str]:
        """Fonksiyonun girdi kodundaki tanımlayıcılar (dizgi ve yorum örtülü; önbellekli)."""
        if func_name not in self._identifier_cache:
            self._identifier_cache[func_name] = _code_identifiers(
                self._func_codes.get(func_name, ""),
            )
        return self._identifier_cache[func_name]

    def _declared_in(self, func_name: str) -> set[str]:
        """Fonksiyonun kendi değişkenleri (parametre + yerel bildirim; önbellekli)."""
        if func_name not in self._declared_cache:
            self._declared_cache[func_name] = _declared_variables(
                self._func_codes.get(func_name, ""),
            )
        return self._declared_cache[func_name]

    def _call_args(self, caller: str, callee: str) -> list[list[str]]:
        """``caller`` kodundaki her ``callee(...)`` çağrısının argüman listesi.

        Dizgi ve yorumlar örtülür (P05b K3): dizginin içindeki çağrı metni gerçek çağrı
        değildir; o metin ``_string_call_args`` ile ayrı kanıt türü olarak okunur.
        """
        code = self._func_codes.get(caller, "")
        if callee not in code:
            return []
        masked = _masked_code(code)
        out: list[list[str]] = []
        for m in re.finditer(rf"\b{re.escape(callee)}\s*\(", masked):
            args = _split_call_args(masked, m.end() - 1)
            if args is not None:
                out.append(args)
        return out

    def _string_call_args(self, caller: str, callee: str) -> list[list[str]]:
        """``caller``'ın dizgi sabitlerinin İÇİNDEKİ ``callee(...)`` çağrı metinlerinin argümanları.

        ``_serverAssert("lpRandomPairsUnique(lp, count, keys, vals, tuple_len) == count", …)``:
        derleyicinin yazdığı kaynak metin (``assert`` / hata iletisi); argümanlar kaynak koddaki
        adlardır (P05b K3a). Yorumların içi sayılmaz.
        """
        code = self._func_codes.get(caller, "")
        if callee not in code:
            return []
        pattern = re.compile(rf"\b{re.escape(callee)}\s*\(")
        out: list[list[str]] = []
        for lit in _NON_CODE_RE.finditer(code):
            text = lit.group(0)
            if not text.startswith('"') or callee not in text:
                continue
            body = text[1:-1]
            for m in pattern.finditer(body):
                args = _split_call_args(body, m.end() - 1)
                if args is not None:
                    out.append(args)
        return out

    def _yerel_ad_kapisi(
        self, resolved: list[SemanticName], yerel_a14: bool, oneri_ids: set[int],
        oneriler: dict[str, list[dict[str, Any]]], func_stem: dict[str, str],
    ) -> list[SemanticName]:
        """GK-AD4: koda yazılacak adlar. Bayrak kapalıyken ``resolved`` aynen döner.

        Bayrak a14'te her ad ``yerel_ad_olcumu.yazim_karari``'ndan geçer (tür Ghidra adından,
        satır R1 kanalınınki); ``oneri`` kararı alan ad koda girmez: öneri kaydı işlevin dosya
        adına (uzantısız) yazılır, köken kaydının ``accepted`` girdisine ``yazim`` alanı eklenir
        (``_resolve_conflicts`` her kazanan için bir girdi ekler; son ``len(resolved)`` girdi bunlar).
        """
        if not yerel_a14:
            return resolved
        kayitlar = self._gate_accepted[-len(resolved):] if resolved else []
        kod: list[SemanticName] = []
        for i, sn in enumerate(resolved):
            karar = _yerel_ad.yazim_karari(_yerel_ad.ad_turu(sn.original_name), sn.source)
            if i < len(kayitlar):
                kayitlar[i][_yerel_ad.YAZIM_ALANI] = karar["yazim"]
                kayitlar[i]["yazim_olcum_satiri"] = karar.get("olcum_satiri")
            if karar["yazim"] == _yerel_ad.YAZIM_KOD:
                kod.append(sn)
                continue
            oneri_ids.add(id(sn))
            kok = func_stem.get(sn.function_name, sn.function_name)
            kayit = _yerel_ad.oneri_kaydi(sn.original_name, sn.semantic_name, sn.source, karar)
            # R1-K: yayılımın kaynağı çağıranın R2 önerisiyse kayıt kökenini taşır.
            koken = self._r1k_koken.get((sn.function_name, sn.original_name))
            if koken is not None and sn.reason == koken["gerekce"]:
                kayit[R1K_KOKEN_ALANI] = {k: v for k, v in koken.items() if k != "gerekce"}
            oneriler.setdefault(kok, []).append(kayit)
        return kod

    def _kaynak_onerisi(self, caller: str, arg: str) -> tuple[str, dict[str, Any]] | None:
        """R1-K (a14): çağıranın Ghidra adlı argümanı için R2'nin öneri kaydındaki ad.

        Kayıt çağıranın dosya adıyla (``_r1k_stem``) ve argümanın Ghidra adıyla aranır. Kaydın
        adı (kazanan aday) çağıranın değişkeni kolunun koddaki ada uyguladığı süzgeçten geçer:
        düz tanımlayıcı, Ghidra / jenerik biçim değil, temizlenmiş hâli en az iki karakter.
        Kayıt yoksa, kaydın sınıfı ``celiski`` ise (R1-K2 K2b) ya da ad süzgeçten geçmezse
        ``None``.
        """
        if not self._r1k_oneriler:
            return None
        kayit = self._r1k_oneriler.get(self._r1k_stem.get(caller, caller), {}).get(arg)
        if not kayit:
            return None
        if kayit.get("sinif") == _yerel_ad.SINIF_CELISKI:
            # R1-K2 K2b: çelişkili R2 kaydı kaynak değil (R1-K §8: isabet %2,6, çelişkisiz %10,4);
            # çağıran döngüsü sonraki çağrıya / çağırana devam eder
            return None
        ad = str(kayit.get("ad") or "")
        if (
            not _PLAIN_IDENTIFIER_RE.fullmatch(ad)
            or _is_auto_or_generic_name(ad)
            or _GHIDRA_GENERATED_NAME.match(ad)
        ):
            return None
        clean = _sanitize_c_name(ad)
        if not clean or len(clean) < 2:
            return None
        return clean, kayit

    def _r2_oncelikli(self, func_name: str, adaylar: list[SemanticName]) -> list[SemanticName]:
        """R1-K2 K2a (a14) ve B2I2 (b2a / b2b): R2'nin öneri verdiği parametreye R1 aday üretmez.

        Parametre işlevin dosya adı (``_r1k_stem``) ve Ghidra adıyla R2 öneri haritasında aranır
        (kaydın sınıfı ve adı fark etmez). Düşen aday çakışma çözümüne, öneri kaydına, köken
        kaydına ve iki adımlı yayılımın ``known_names``'ine girmez (bayrak kapalıyken R2 adı
        koddaydı ve R1 o parametreye bakmıyordu: aynı durum). Düşen aday kanal başına sayılır.
        Harita a14'te ``_r1k_oneriler`` (bütün R2 önerileri), B2I2'de ``_b2i_r2_oneriler`` (yalnız
        b2a / b2b önerileri). Bayrak kapalıyken (harita boş) liste aynen döner.
        """
        harita = self._r1k_oneriler or self._b2i_r2_oneriler
        if not harita or not adaylar:
            return adaylar
        r2_kayitlari = harita.get(self._r1k_stem.get(func_name, func_name))
        if not r2_kayitlari:
            return adaylar
        kalan: list[SemanticName] = []
        for sn in adaylar:
            if sn.original_name in r2_kayitlari:
                if self._r1k2_r2_onceligi is not None:
                    self._r1k2_r2_onceligi[sn.source] = self._r1k2_r2_onceligi.get(sn.source, 0) + 1
                continue
            kalan.append(sn)
        return kalan

    def provenance_section(self) -> dict[str, Any]:
        """Son ``rename`` koşusunun köken kaydı bölümü (``naming_provenance.json``'a girer).

        ``accepted``: koda yazılan her ad (fonksiyon, eski ad, ad, önerilen ad, kanal, güven,
        gerekçe). ``rejected``: kanal → ret nedeni → aday sayısı (kapıdan geçemeyen adaylar;
        aynı parametrenin sonraki adayı denenir). ``unnamed``: hiçbir adayı geçemediği için
        adsız kalan parametre sayısı (kazananın kanalına göre). ``candidates`` (P05c): kanıtsız
        genel ad olduğu için koda yazılmayan adaylar (fonksiyon, parametre, aday ad, kanal, güven,
        gerekçe); Ghidra'nın adı kalır. ``r2_onceligi`` (R1-K2 K2a; yalnız ``a14``'te): R2 önerisi
        olan parametrede düşen R1 adayları, kanal → sayı.
        """
        bolum: dict[str, Any] = {
            "schema_version": PARAM_PROVENANCE_SCHEMA_VERSION,
            "producer": "semantic_namer",
            "min_confidence": self._min_confidence,
            "name_validity_definition_version": _name_validity.DEFINITION_VERSION,
            "reject_reasons": list(GATE_REJECT_REASONS),
            "accepted": list(self._gate_accepted),
            "rejected": {k: dict(v) for k, v in sorted(self._gate_rejected.items())},
            "unnamed": dict(sorted(self._gate_unnamed.items())),
            "candidates": list(self._gate_candidates),
        }
        if self._r1k2_r2_onceligi is not None:
            bolum[R1K2_R2_ONCELIGI_ALANI] = dict(sorted(self._r1k2_r2_onceligi.items()))
        return bolum

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def rename(
        self,
        decompiled_dir: Path,
        functions_json: Path,
        call_graph_json: Path,
        output_dir: Path,
        *,
        algorithm_matches: list | None = None,
        domain_report: Any | None = None,
        enriched_structs: list | None = None,
        signature_matches: list | None = None,  # v1.7.2: SignatureMatch list
    ) -> SemanticNamingResult:
        """Tum C dosyalarindaki parametreleri semantik olarak yeniden adlandir.

        Args:
            decompiled_dir: Girdi C dosyalarinin bulundugu dizin.
            functions_json: ghidra_functions.json yolu.
            call_graph_json: ghidra_call_graph.json yolu.
            output_dir: Cikti C dosyalarinin yazilacagi dizin.
            algorithm_matches: Tespit edilen algoritmalar (Step 1 ciktisi, opsiyonel).
            domain_report: Domain siniflandirma raporu (opsiyonel).
            enriched_structs: Module 1 struct tespiti (opsiyonel).
            signature_matches: v1.7.2 -- SignatureMatch listesi (signature_db ciktisi).

        Returns:
            SemanticNamingResult
        """
        errors: list[str] = []
        all_names: list[SemanticName] = []
        naming_map: dict[str, dict[str, str]] = {}
        self._reset_gate()
        # GK-AD4 (A-14, A-50): bayrak a14'te eşiği sağlamayan parametre adı koda yazılmaz,
        # öneriye iner. Öneriye inen ad yayılımın girdisinde (``all_names``) kalır: R1'in kendi
        # karar mantığı değişmez, yalnız adın yazıldığı yer değişir.
        yerel_a14 = (_yerel_ad.yerel_ad_esigi_kipi(self._config)
                     == _yerel_ad.YEREL_AD_ESIGI_A14)
        # B2I2 (B2I'nin yaması): c_namer'ın b2a / b2b kuralı açıkken (a14 kapalı) o kuralların
        # öneriye indirdiği parametrede R1 aday üretmez; yoksa R1 boşluğu doldurur (B2I ölçümü:
        # doğru → yanlış 18). a14'te R1-K2 K2a bütün R2 önerilerini zaten kapsar.
        from karadul.reconstruction.c_namer import B2I_YEREL_KURALLARI, b2i_kurallari
        b2i_r2 = (not yerel_a14) and bool(b2i_kurallari(self._config) & B2I_YEREL_KURALLARI)
        oneri_ids: set[int] = set()
        r1_oneriler: dict[str, list[dict[str, Any]]] = {}
        func_stem: dict[str, str] = {}

        # 1. Veri yukle
        try:
            self._load_functions(functions_json)
        except Exception as exc:
            errors.append(f"functions_json yuklenemedi: {exc}")
            return SemanticNamingResult(success=False, errors=errors)

        try:
            self._load_call_graph(call_graph_json)
        except Exception as exc:
            errors.append(f"call_graph_json yuklenemedi: {exc}")
            # Call graph olmadan da devam edebiliriz (strateji 2 atlanir)

        # 2. Algoritma eslesmelerini fonksiyon bazinda organize et
        self._func_algorithms.clear()
        if algorithm_matches:
            for match in algorithm_matches:
                fname = match.function_name
                if fname not in self._func_algorithms:
                    self._func_algorithms[fname] = []
                self._func_algorithms[fname].append(match)

        # 2b. v1.7.2: Signature eslesmelerini fonksiyon bazinda organize et
        self._sig_matches.clear()
        if signature_matches:
            for sm in signature_matches:
                orig = getattr(sm, "original_name", "")
                if orig:
                    self._sig_matches[orig] = sm

        # 2c. v1.7.2: APIParamDB lazy-load
        if self._api_param_db is None:
            try:
                from karadul.reconstruction.api_param_db import APIParamDB
                self._api_param_db = APIParamDB()
            except ImportError:
                logger.debug("APIParamDB import edilemedi, signature-based naming atlanir")

        # 3. Domain bilgisini fonksiyon bazinda kaydet
        self._func_domains.clear()
        if domain_report:
            for cls in getattr(domain_report, "classifications", []):
                self._func_domains[cls.function_name] = cls.primary_domain

        # 4. C dosyalarini oku
        self._func_codes.clear()
        c_files = sorted(decompiled_dir.glob("*.c"))
        if not c_files:
            errors.append(f"Decompiled dizininde C dosyasi bulunamadi: {decompiled_dir}")
            return SemanticNamingResult(success=False, errors=errors)

        for c_file in c_files:
            try:
                code = c_file.read_text(encoding="utf-8", errors="replace")
                onceki = set(self._func_codes) if (yerel_a14 or b2i_r2) else None
                self._extract_functions_from_code(code)
                if onceki is not None:
                    for fn in self._func_codes.keys() - onceki:
                        func_stem.setdefault(fn, c_file.stem)
            except Exception as exc:
                errors.append(f"{c_file.name} okunamadi: {exc}")

        # R1-K (a14): yayılımın "çağıranın değişkeni" kolu, Ghidra adlı argümanda çağıranın R2
        # önerisini kaynak alır (R2 adı koda yazmadığı için kodda kaynak yok). Öneri c_namer'ın
        # bütün yinelemelerinden, belge bloğunun kuralıyla okunur. Öbür kipte boş: kol eskisi gibi.
        self._r1k_koken = {}
        if yerel_a14:
            self._r1k_oneriler = _yerel_ad.r2_oneri_haritasi(output_dir.parent)
            self._r1k_stem = func_stem
            # R1-K2 K2a: R2 önerisi olan parametrede R1 adayı düşer (``_r2_oncelikli``).
            self._r1k2_r2_onceligi = {}
            self._b2i_r2_oneriler = {}
        elif b2i_r2:
            # B2I2: aynı kapı, yalnız ``b2i_kural`` taşıyan R2 önerileriyle; yayılım kolu kapalı.
            self._r1k_oneriler = {}
            self._r1k_stem = func_stem
            self._r1k2_r2_onceligi = {}
            self._b2i_r2_oneriler = {
                kok: h for kok, h in (
                    (kok, {g: r for g, r in v.items() if r.get(B2I_KURAL_ALANI)})
                    for kok, v in _yerel_ad.r2_oneri_haritasi(output_dir.parent).items())
                if h}
        else:
            self._r1k_oneriler = {}
            self._r1k_stem = {}
            self._r1k2_r2_onceligi = None
            self._b2i_r2_oneriler = {}

        # 5. Her fonksiyon icin stratejileri uygula (2 fazli paralel yaklasim)
        #
        # Faz 1: Bagimsiz stratejiler (0,1,3,4,5) -- paralel chunk'lar
        #   ProcessPoolExecutor ile fonksiyon chunk'larini paralel isle.
        #   Strateji 2 (Call Graph Propagation) ordering-dependent oldugundan
        #   burada UYGULANMAZ.
        #
        # Faz 2: Call Graph Propagation (Strateji 2) -- sequential
        #   Faz 1 sonuclarini kullanarak her fonksiyon icin propagasyon yap.

        func_names_list = list(self._func_codes.keys())
        total_funcs = len(func_names_list)
        use_parallel = total_funcs >= _MIN_FUNCS_FOR_PARALLEL

        # --- Faz 1: Bagimsiz stratejiler ---
        phase1_candidates: list[SemanticName] = []

        if use_parallel:
            n_workers = min(CPU_PERF_CORES, max(2, total_funcs // 500))
            chunk_size = math.ceil(total_funcs / n_workers)
            chunks = [
                func_names_list[i : i + chunk_size]
                for i in range(0, total_funcs, chunk_size)
            ]
            logger.info(
                "Semantic namer Faz 1: %d fonksiyon, %d worker, %d chunk_size",
                total_funcs, n_workers, chunk_size,
            )
            try:
                _br_cfg = getattr(self._config, "binary_reconstruction", None)
                _sp_enabled = (
                    getattr(_br_cfg, "sig_params_enabled", True)
                    if _br_cfg is not None else True
                )
                _sp_weight = (
                    getattr(_br_cfg, "sig_params_source_weight", 0.95)
                    if _br_cfg is not None else 0.95
                )
                with ProcessPoolExecutor(
                    max_workers=n_workers,
                    **havuz_baslatici(_worker_init, (
                        self._func_codes,
                        self._functions,
                        self._func_algorithms,
                        self._func_domains,
                        self._sig_matches,
                        enriched_structs,
                        self._reverse_graph,
                        _sp_enabled,
                        _sp_weight,
                    )),
                ) as pool:
                    for chunk_result in pool.map(_worker_process_chunk, chunks):
                        phase1_candidates.extend(chunk_result)
            except Exception as exc:
                # Paralel basarisiz olursa sequential fallback
                logger.warning(
                    "Paralel Faz 1 basarisiz (%s), sequential fallback", exc,
                )
                phase1_candidates = self._phase1_sequential(
                    func_names_list, enriched_structs,
                )
        else:
            # Az fonksiyon -- paralel overhead'e degmez
            phase1_candidates = self._phase1_sequential(
                func_names_list, enriched_structs,
            )

        # Faz 1 sonuclarini fonksiyon bazinda grupla
        phase1_by_func: dict[str, list[SemanticName]] = defaultdict(list)
        for sn in phase1_candidates:
            phase1_by_func[sn.function_name].append(sn)

        # --- Faz 2: Call Graph Propagation (Strateji 2) + cakisma cozumleme ---
        for func_name in func_names_list:
            params = self._get_function_params(func_name)
            if not params:
                # Faz 1'den gelen candidate'lari da cozumle (params olmadan da olabilir)
                faz1 = self._r2_oncelikli(func_name, phase1_by_func.get(func_name, []))
                if faz1:
                    resolved = self._resolve_conflicts(faz1)
                    if resolved:
                        all_names.extend(resolved)
                        kod_ = self._yerel_ad_kapisi(
                            resolved, yerel_a14, oneri_ids, r1_oneriler, func_stem)
                        func_map_: dict[str, str] = {}
                        for sn in kod_:
                            func_map_[sn.original_name] = sn.semantic_name
                        if func_map_:
                            naming_map[func_name] = func_map_
                continue

            # R1-K2 K2a (a14): R2 önerisi olan parametrenin R1 adayı düşer (bayrak kapalıyken aynen)
            candidates = list(self._r2_oncelikli(func_name, phase1_by_func.get(func_name, [])))

            # Strateji 2: Call graph propagasyonu (sequential -- ordering-dependent)
            if self._reverse_graph:
                known_so_far = self._build_known_names(all_names, candidates)
                candidates.extend(self._r2_oncelikli(
                    func_name, self._propagate_from_callers(func_name, params, known_so_far),
                ))

            # Cakisma cozumle
            resolved = self._resolve_conflicts(candidates)
            if resolved:
                all_names.extend(resolved)
                kod = self._yerel_ad_kapisi(
                    resolved, yerel_a14, oneri_ids, r1_oneriler, func_stem)
                func_map: dict[str, str] = {}
                for sn in kod:
                    func_map[sn.original_name] = sn.semantic_name
                if func_map:
                    naming_map[func_name] = func_map

        # GK-AD4: koda yalnız kapıdan geçen adlar yazılır (bayrak kapalıyken hepsi).
        if oneri_ids:
            all_names = [sn for sn in all_names if id(sn) not in oneri_ids]
        if yerel_a14:
            try:
                _yerel_ad.oneri_dosyasi_yaz(
                    output_dir.parent / _yerel_ad.ONERI_DOSYASI_R1, "semantic_namer",
                    r1_oneriler, (c.stem for c in c_files))
            except OSError as exc:
                errors.append(f"{_yerel_ad.ONERI_DOSYASI_R1} yazilamadi: {exc}")

        # 6. Isimleri C dosyalarina uygula ve kaydet
        output_dir.mkdir(parents=True, exist_ok=True)
        output_files: list[Path] = []

        for c_file in c_files:
            try:
                code = c_file.read_text(encoding="utf-8", errors="replace")

                # v1.8.0: Dosyadaki tum rename'leri tek cagriyla uygula.
                # _apply_names_to_code pre-computed span'ler kullanir,
                # sadece dosyada tanimli fonksiyonlara dokunur (call site degil).
                new_code = self._apply_names_to_code(code, all_names)
                modified = new_code != code
                if modified:
                    code = new_code

                out_path = output_dir / c_file.name
                if modified:
                    out_path.write_text(code, encoding="utf-8")
                else:
                    # Degisiklik yoksa olduğu gibi kopyala
                    shutil.copy2(c_file, out_path)
                output_files.append(out_path)
            except Exception as exc:
                errors.append(f"{c_file.name} yazılamadi: {exc}")

        # 7. param_naming_map.json kaydet
        map_path = output_dir.parent / "param_naming_map.json"
        try:
            # Her adın kanalı, güveni ve gerekçesi ``names`` altında (MUH-11); ``renames``
            # (eski → yeni) eski okuyucular için olduğu gibi kalır. Kapının eşiği ve ret
            # sayaçları ``gate`` altında.
            details: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
            for sn in all_names:
                details[sn.function_name][sn.original_name] = {
                    "name": sn.semantic_name,
                    "source": sn.source,
                    "confidence": sn.confidence,
                    "reason": sn.reason,
                }
            gate = self.provenance_section()
            map_data: dict[str, Any] = {
                "version": "1.7.2",  # v1.7.2
                "schema_version": 2,
                "total_renamed": len(all_names),
                "gate": {
                    k: gate[k] for k in (
                        "min_confidence", "name_validity_definition_version",
                        "rejected", "unnamed",
                    )
                },
                "functions": {},
            }
            for func_name, func_map in naming_map.items():
                map_data["functions"][func_name] = {
                    "renames": func_map,
                    "names": details.get(func_name, {}),
                    "domain": self._func_domains.get(func_name, "unknown"),
                }
            map_path.write_text(
                json.dumps(map_data, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:
            errors.append(f"param_naming_map.json yazilamadi: {exc}")

        # 8. Istatistikleri hesapla
        by_source: dict[str, int] = defaultdict(int)
        by_domain: dict[str, int] = defaultdict(int)
        for sn in all_names:
            by_source[sn.source] += 1
            by_domain[sn.domain] += 1

        return SemanticNamingResult(
            success=True,
            names=all_names,
            total_renamed=len(all_names),
            by_source=dict(by_source),
            by_domain=dict(by_domain),
            output_files=output_files,
            naming_map=naming_map,
            errors=errors,
            provenance=self.provenance_section(),
        )

    # ------------------------------------------------------------------
    # Veri yukleme
    # ------------------------------------------------------------------

    def _load_functions(self, path: Path) -> None:
        """ghidra_functions.json'u yukle."""
        if not path.exists():
            raise FileNotFoundError(f"Functions JSON bulunamadi: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        self._functions.clear()
        self._addr_to_name.clear()
        self._name_to_addr.clear()

        funcs = data if isinstance(data, list) else data.get("functions", [])
        for func in funcs:
            name = func.get("name", "")
            addr = func.get("address", "")
            if name:
                self._functions[name] = func
                if addr:
                    self._addr_to_name[addr] = name
                    self._name_to_addr[name] = addr

    def _load_call_graph(self, path: Path) -> None:
        """ghidra_call_graph.json'u yukle, caller->callee ve reverse graph olustur."""
        if not path.exists():
            logger.warning("Call graph dosyasi bulunamadi: %s", path)
            self._call_graph.clear()
            self._reverse_graph.clear()
            return

        data = json.loads(path.read_text(encoding="utf-8"))
        raw_nodes = data.get("nodes", {})
        edges = data.get("edges", [])

        # Adres -> isim haritasi
        addr_to_name: dict[str, str] = {}
        if isinstance(raw_nodes, dict):
            nodes = list(raw_nodes.values())
        elif isinstance(raw_nodes, list):
            nodes = raw_nodes
        else:
            nodes = []

        for node in nodes:
            if isinstance(node, str):
                continue
            addr = node.get("address", "")
            name = node.get("name", "")
            if addr and name:
                addr_to_name[addr] = name

        self._call_graph.clear()
        self._reverse_graph.clear()

        for edge in edges:
            src_addr = edge.get("from", "")
            dst_addr = edge.get("to", "")
            src_name = addr_to_name.get(src_addr, "")
            dst_name = addr_to_name.get(dst_addr, "")
            if src_name and dst_name:
                self._call_graph.setdefault(src_name, []).append(dst_name)
                self._reverse_graph.setdefault(dst_name, []).append(src_name)

        logger.info(
            "Semantic namer call graph: %d node, %d edge",
            len(addr_to_name), len(edges),
        )

    def _extract_functions_from_code(self, code: str) -> None:
        """C kodundan fonksiyon isimlerini ve govdelerini cikar."""
        # Fonksiyon baslangiclarini bul
        for match in _FUNC_SIG_RE.finditer(code):
            func_name = match.group(1)
            start = match.start()
            # Fonksiyon govdesi: { ile } eslestir
            brace_count = 0
            body_start = code.index("{", start)
            i = body_start
            while i < len(code):
                if code[i] == "{":
                    brace_count += 1
                elif code[i] == "}":
                    brace_count -= 1
                    if brace_count == 0:
                        self._func_codes[func_name] = code[start:i + 1]
                        break
                i += 1

    def _get_function_params(self, func_name: str) -> list[dict[str, Any]]:
        """Fonksiyonun parametrelerini dondur.

        Oncelik: functions_json'dan. Yoksa kod imzasindan parse et.
        """
        # JSON'dan
        func_info = self._functions.get(func_name)
        if func_info and func_info.get("params"):
            return func_info["params"]

        # Koddan parse et
        code = self._func_codes.get(func_name, "")
        if not code:
            return []

        sig_match = _FUNC_SIG_RE.search(code)
        if not sig_match:
            return []
        # P05b K1: işaretçi derinliği, niteleyici, dizi ve işlev göstericisi
        # (``_parse_param_decl``); paralel yolla aynı işlev
        return _params_from_signature(sig_match)

    # ------------------------------------------------------------------
    # v1.7.2 Strateji 0: Signature-Based Parameter Naming
    # ------------------------------------------------------------------

    def _apply_signature_based_naming(
        self,
        func_name: str,
        params: list[dict],
    ) -> list[SemanticName]:
        """Signature DB ile eslesen fonksiyonlarin bilinen param isimlerini kopyala.

        Iki bilgi kaynagi, oncelik sirasi:
          1. ``sig_match.params`` (v1.10.0 M2 T4) -- Sig DB payload'inda tasinan
             orijinal parametre isimleri. Source: ``sig_db_params``, conf 0.95.
             ``config.binary_reconstruction.sig_params_enabled`` ile kapatilabilir.
          2. ``APIParamDB`` statik lookup (v1.7.2) -- Kod-embedded dokumantasyon
             tablosundan bilinen API parametre isimleri. Source: ``signature_based``,
             conf 0.92. Sig DB payload'inda params yoksa (veya feature flag off)
             fallback olarak kullanilir.

        Ornek: FUN_00401000 -> signature_db ile "sqlite3_open" olarak tanimlandi.
        Sig DB payload'inda ``params=[{"name": "filename", ...}, {"name": "ppDb", ...}]``
        varsa 0.95 ile kullanilir. Yoksa APIParamDB'de sqlite3_open(filename, ppDb)
        bilgisine fallback.
        """
        results: list[SemanticName] = []
        sig_match = self._sig_matches.get(func_name)
        if sig_match is None:
            return results

        matched_name = getattr(sig_match, "matched_name", "")
        sig_confidence = getattr(sig_match, "confidence", 0.0)
        library = getattr(sig_match, "library", "")
        if not matched_name:
            return results

        domain = self._func_domains.get(func_name, "generic")

        # v1.10.0 M2 T4: Once sig DB payload params'ini dene (source: sig_db_params)
        br_cfg = getattr(self._config, "binary_reconstruction", None)
        sig_params_enabled = (
            getattr(br_cfg, "sig_params_enabled", True) if br_cfg is not None else True
        )
        sig_params_weight = (
            getattr(br_cfg, "sig_params_source_weight", 0.95) if br_cfg is not None else 0.95
        )
        sig_db_params = getattr(sig_match, "params", None)
        if sig_params_enabled and sig_db_params:
            results = self._names_from_sig_db_params(
                func_name=func_name,
                matched_name=matched_name,
                library=library,
                sig_confidence=sig_confidence,
                sig_db_params=sig_db_params,
                params=params,
                domain=domain,
                base_conf=sig_params_weight,
            )
            if results:
                logger.debug(
                    "SigDB params naming: %s -> %s: %d params renamed (conf=%.2f)",
                    func_name, matched_name, len(results), sig_params_weight,
                )
                return results
            # sig DB payload vardi ama hicbir isim uretilemedi (tum isimler
            # bos/generic esigini gecemedi) -> API_PARAM_DB'ye fallback

        # Fallback: APIParamDB statik lookup (v1.7.2, source: signature_based)
        if self._api_param_db is None:
            return results

        # APIParamDB'den bilinen parametre isimlerini al
        # Orijinal isimle ve underscore-prefix versiyonuyla dene
        known_params = self._api_param_db.get_param_names(matched_name)
        if known_params is None and matched_name.startswith("_"):
            known_params = self._api_param_db.get_param_names(matched_name[1:])
        if known_params is None and not matched_name.startswith("_"):
            known_params = self._api_param_db.get_param_names(f"_{matched_name}")
        if not known_params:
            return results

        base_conf = self._BASE_CONFIDENCE["signature_based"]

        for param in params:
            param_name = param.get("name", "")
            param_pos = param.get("position", -1)
            if param_pos < 0 or param_pos >= len(known_params):
                continue
            if not _is_auto_or_generic_name(param_name):
                continue

            known_name = known_params[param_pos]
            if not known_name:
                continue

            # Confidence: base * signature_db confidence (minimum 0.5)
            conf = base_conf * max(0.5, min(1.0, sig_confidence))
            conf = min(0.98, conf)

            results.append(SemanticName(
                original_name=param_name,
                semantic_name=_sanitize_c_name(known_name),
                function_name=func_name,
                confidence=round(conf, 3),
                source="signature_based",
                reason=f"Signature match: {func_name} = {matched_name} ({library}), param[{param_pos}] = '{known_name}'",
                domain=domain,
            ))

        if results:
            logger.debug(
                "Signature-based naming: %s -> %s: %d params renamed",
                func_name, matched_name, len(results),
            )

        return results

    def _names_from_sig_db_params(
        self,
        *,
        func_name: str,
        matched_name: str,
        library: str,
        sig_confidence: float,
        sig_db_params: list[dict],
        params: list[dict],
        domain: str,
        base_conf: float,
    ) -> list[SemanticName]:
        """v1.10.0 M2 T4: sig_match.params'i SemanticName listesine cevir.

        Sig DB payload formati: ``[{"name": str, "type": str, "index": int}, ...]``
        Ghidra parametre listesinin pozisyonu (``param["position"]``) sig DB
        payload'undaki ``index`` ile eslesir. Index yoksa liste sirasi varsayilir.
        """
        out: list[SemanticName] = []
        # index -> name haritasi kur (None/eksikse liste sirasi)
        by_index: dict[int, str] = {}
        for seq, sp in enumerate(sig_db_params):
            if not isinstance(sp, dict):
                continue
            idx = sp.get("index")
            name = sp.get("name", "")
            if not isinstance(name, str) or not name:
                continue
            if isinstance(idx, int) and idx >= 0:
                by_index[idx] = name
            else:
                by_index[seq] = name
        if not by_index:
            return out

        for param in params:
            param_name = param.get("name", "")
            param_pos = param.get("position", -1)
            if param_pos < 0 or param_pos not in by_index:
                continue
            if not _is_auto_or_generic_name(param_name):
                continue
            known_name = by_index[param_pos]
            if not known_name:
                continue

            conf = base_conf * max(0.5, min(1.0, sig_confidence))
            conf = min(0.98, conf)

            out.append(SemanticName(
                original_name=param_name,
                semantic_name=_sanitize_c_name(known_name),
                function_name=func_name,
                confidence=round(conf, 3),
                source="sig_db_params",
                reason=(
                    f"SigDB params: {func_name} = {matched_name} ({library}), "
                    f"param[{param_pos}] = '{known_name}'"
                ),
                domain=domain,
            ))
        return out

    # ------------------------------------------------------------------
    # Strateji 1: Algoritma Sablon Eslestirme
    # ------------------------------------------------------------------

    def _apply_algorithm_templates(
        self,
        func_name: str,
        params: list[dict],
        func_code: str,
        algorithms: list,
    ) -> list[SemanticName]:
        """Tespit edilen algoritmaya gore parametre sablonu uygula.

        Her AlgorithmMatch icin ALGORITHM_PARAM_TEMPLATES'dan eslesen sablonu
        bul, parametreleri pozisyon ve tip uyumuna gore esle.
        """
        results: list[SemanticName] = []
        best_confidence = 0.0
        best_template_name: str | None = None

        # En yuksek confidence'li algoritmadan baslayarak sablon ara
        sorted_algos = sorted(algorithms, key=lambda a: a.confidence, reverse=True)

        for algo in sorted_algos:
            normalized = _normalize_algo_name(algo.name)
            if normalized is None:
                continue
            if normalized not in ALGORITHM_PARAM_TEMPLATES:
                continue
            if algo.confidence > best_confidence:
                best_confidence = algo.confidence
                best_template_name = normalized

        if best_template_name is None:
            return results

        template = ALGORITHM_PARAM_TEMPLATES[best_template_name]
        domain = self._func_domains.get(func_name, "generic")

        for tmpl in template:
            if tmpl.position >= len(params):
                continue

            param = params[tmpl.position]
            param_name = param.get("name", "")
            param_type = param.get("type", "")

            # Sadece Ghidra otomatik isimlerini degistir
            if not _is_auto_or_generic_name(param_name):
                continue

            # Tip uyumluluğu: eslesmezse confidence duser ama yine de isimlendir
            type_match = _types_compatible(tmpl.type_hint, param_type)
            conf = self._BASE_CONFIDENCE["algorithm_template"]
            if type_match:
                conf *= min(1.0, best_confidence + 0.15)
            else:
                conf *= 0.70  # Tip uyumsuz: %30 ceza

            conf = min(0.98, conf)

            results.append(SemanticName(
                original_name=param_name,
                semantic_name=_sanitize_c_name(tmpl.name),
                function_name=func_name,
                confidence=round(conf, 3),
                source="algorithm_template",
                reason=f"Algorithm '{best_template_name}' template, position {tmpl.position}: {tmpl.comment}",
                domain=domain,
            ))

        return results

    # ------------------------------------------------------------------
    # Strateji 2: Call Graph Propagasyonu
    # ------------------------------------------------------------------

    def _propagate_from_callers(
        self,
        func_name: str,
        params: list[dict],
        known_names: dict[str, dict[str, str]],
    ) -> list[SemanticName]:
        """Çağıranlardaki kanıtı callee parametrelerine yay (Strateji 2; MUH-01, P05b K3).

        Kanıt türleri, katman sırasıyla (bir parametreye en üst katmanın adı önerilir):

        1. **Dizgideki çağrı metni** (``string_call``, güven 0,75; P05b K3a): çağıranın bir dizgi
           sabitinde ``callee(...)`` geçiyor (``assert`` / hata iletisi: derleyicinin yazdığı
           kaynak metin); argüman sayısı callee'nin parametre sayısına eşit, argüman düz
           tanımlayıcı, makro / sabit (tamamı büyük harf, ``NULL``, ``true``) değil. İlk görülen.
        2. **CALLER_NAME_HINTS** (0,75).
        3. **Çağıranın değişkeni** (0,675; MUH-01): argüman çağıranda bildirilmiş (parametre ya da
           yerel) düz tanımlayıcı. İlk görülen (çağıran sırası, sonra kod sırası).
        4. **İki adımlı** (0,6075): argüman çağıranın bu koşuda ad verilen parametresi.

        Gerçek çağrılar dizgi ve yorumlar örtülerek aranır (``_call_args``). Sabit, ifade, cast,
        adres alma, dereferans (``*x``) ve çağıranda bildirilmemiş ad (küresel, fonksiyon) ad
        vermez. P05b ön kaydındaki dereferans, adlı küresel / fonksiyon argümanı ve çağrı yeri
        oylaması kuralları ölçülüp kalma ölçütünü geçemedi (DWARF'a göre yanlış adı artırdılar;
        ``docs/arge/2026-11-18_onarim/P05b.md`` §3); ürüne alınmadı.
        """
        results: list[SemanticName] = []
        callers = self._reverse_graph.get(func_name, [])
        domain = self._func_domains.get(func_name, "generic")
        base = self._BASE_CONFIDENCE["call_graph_propagation"]
        decay = self._PROPAGATION_DECAY
        n_params = len(params)

        # Çağıran başına bir kez: gerçek çağrıların ve dizgideki çağrı metinlerinin argümanları
        caller_calls: list[tuple[str, list[list[str]], list[list[str]]]] = []
        for caller in callers:
            caller_code = self._func_codes.get(caller, "")
            if not caller_code or func_name not in caller_code:
                continue
            caller_calls.append((
                caller,
                self._call_args(caller, func_name),
                self._string_call_args(caller, func_name),
            ))

        for param in params:
            param_name = param.get("name", "")
            param_pos = param.get("position", -1)
            if param_pos < 0:
                continue
            if not _is_auto_or_generic_name(param_name):
                continue

            # (conf, ad, gerekçe) — katman sırasıyla; en yüksek güven, eşitlikte ilk katman
            options: list[tuple[float, str, str]] = []

            # 1) Dizgideki çağrı metni (kaynak koddaki ad)
            for caller, _calls, string_calls in caller_calls:
                found = next(
                    (args[param_pos] for args in string_calls
                     if len(args) == n_params and param_pos < len(args)
                     and _source_text_variable(args[param_pos])),
                    None,
                )
                if found:
                    options.append((
                        base, found,
                        f"Source text call in caller '{caller}' string: "
                        f"{func_name}(...) arg {param_pos} '{found}'",
                    ))
                    break

            # 2) CALLER_NAME_HINTS tablosundan dogrudan ipucu
            for hint_name, hint_map in CALLER_NAME_HINTS.items():
                if param_pos not in hint_map:
                    continue
                for caller in callers:
                    # P05b K4: tam belirteç eşleşmesi (eski iki yönlü alt dizgi kuralında kısa
                    # adlı çağıran ``g`` ``assembleglobal``'in alt dizgisi olduğu için ipucu alıyordu)
                    if _caller_matches_hint(caller, hint_name):
                        options.append((
                            base, hint_map[param_pos],
                            f"Caller hint: {caller} matches pattern '{hint_name}', arg {param_pos}",
                        ))
                        break

            # 3-4) Gerçek çağrıların argümanları (dizgi ve yorum örtülü)
            var: tuple[str, str, str] | None = None
            var_kaynak: dict[str, Any] | None = None
            hop2: tuple[str, str, str] | None = None
            for caller, calls, _strings in caller_calls:
                declared = self._declared_in(caller)
                caller_known = known_names.get(caller, {})
                for args in calls:
                    if param_pos >= len(args):
                        continue
                    arg = args[param_pos]
                    if (
                        var is None
                        and _PLAIN_IDENTIFIER_RE.fullmatch(arg)
                        and arg in declared
                        and not _is_auto_or_generic_name(arg)
                        and not _GHIDRA_GENERATED_NAME.match(arg)
                    ):
                        clean = _sanitize_c_name(arg)
                        if clean and len(clean) > 1:
                            var = (clean, caller, arg)
                    elif var is None and self._r1k_oneriler and arg in declared:
                        # R1-K (a14): Ghidra adlı argüman; kaynak çağıranın R2 önerisi
                        kaynak = self._kaynak_onerisi(caller, arg)
                        if kaynak is not None:
                            var, var_kaynak = (kaynak[0], caller, arg), kaynak[1]
                    if hop2 is None and arg in caller_known:
                        hop2 = (caller_known[arg], caller, arg)

            var_reason = ""
            if var is not None:
                var_reason = (
                    f"Propagated from caller '{var[1]}', arg '{var[2]}' at position {param_pos}"
                    + _r1k_gerekce_eki(var_kaynak)
                )
                options.append((base * decay, var[0], var_reason))
            if hop2 is not None:
                options.append((
                    base * decay ** 2, hop2[0],
                    f"Propagated (2-hop) from caller '{hop2[1]}': {hop2[2]} -> {hop2[0]}",
                ))

            if options:
                best_conf = max(o[0] for o in options)
                _c, best_name, best_reason = next(o for o in options if o[0] == best_conf)
                results.append(SemanticName(
                    original_name=param_name,
                    semantic_name=_sanitize_c_name(best_name),
                    function_name=func_name,
                    confidence=round(best_conf, 3),
                    source="call_graph_propagation",
                    reason=best_reason,
                    domain=domain,
                ))
                if var_kaynak is not None and best_reason == var_reason:
                    self._r1k_koken[(func_name, param_name)] = _r1k_koken_kaydi(
                        var, var_kaynak, best_reason)

        return results

    # ------------------------------------------------------------------
    # Strateji 3: Struct Field Context
    # ------------------------------------------------------------------

    def _name_from_struct_context(
        self,
        func_name: str,
        params: list[dict],
        enriched_structs: list,
    ) -> list[SemanticName]:
        """Module 1 struct tespitinden parametre ismi cikar.

        Eger bir parametre EnrichedStruct olarak tanimlanmissa, struct ismini
        parametre ismi olarak kullan.

        EnrichedStruct arayuzu (v1.1_plan.md'den):
            .name: str              -- "ElementData", "SolverContext"
            .raw_name: str          -- "recovered_struct_007"
            .source_functions: list[str]
            .algorithm_context: str | None
            .domain: str | None
            .confidence: float
        """
        results: list[SemanticName] = []
        domain = self._func_domains.get(func_name, "generic")

        # Struct isimlerini fonksiyon baglamindan esle
        # Her struct icin: eger bu fonksiyon struct'in source_functions'inda ise
        # veya struct tipi ile parametre tipi eslesiyor ise isimlendir
        struct_by_raw: dict[str, Any] = {}
        for es in enriched_structs:
            raw = getattr(es, "raw_name", "")
            if raw:
                struct_by_raw[raw] = es

        code = self._func_codes.get(func_name, "")
        for param in params:
            param_name = param.get("name", "")
            param_type = param.get("type", "")
            if not _is_auto_or_generic_name(param_name):
                continue

            # a) Parametre tipi struct ismiyle eslesiyor mu?
            for es in enriched_structs:
                struct_name = getattr(es, "name", "")
                raw_name = getattr(es, "raw_name", "")
                src_funcs = getattr(es, "source_functions", [])
                struct_conf = getattr(es, "confidence", 0.5)
                struct_domain = getattr(es, "domain", None)

                # Parametre tipi, struct_name ile eslesiyor mu
                type_matches = (
                    struct_name.lower() in param_type.lower()
                    or raw_name.lower() in param_type.lower()
                )
                # Fonksiyon, struct'in source_functions'inda mi
                func_matches = func_name in src_funcs

                if type_matches or func_matches:
                    # Offset erisim kontrolu: kodda param + 0xNN pattern'i var mi
                    p = re.escape(param_name)
                    has_offset = bool(re.search(rf"\*\s*\([^)]*\)\s*\(\s*{p}\s*\+", code))
                    if not has_offset and not type_matches:
                        continue

                    # Struct ismine gore parametre ismi olustur
                    # "ElementData" -> "elem_data"
                    suggested = self._struct_name_to_param(struct_name)
                    if not suggested:
                        continue

                    conf = self._BASE_CONFIDENCE["struct_context"] * min(1.0, struct_conf + 0.1)
                    conf = min(0.98, conf)

                    results.append(SemanticName(
                        original_name=param_name,
                        semantic_name=_sanitize_c_name(suggested),
                        function_name=func_name,
                        confidence=round(conf, 3),
                        source="struct_context",
                        reason=f"Struct '{struct_name}' identified in function context",
                        domain=struct_domain or domain,
                    ))
                    break  # Her param icin en fazla 1 struct eslesmesi

        return results

    @staticmethod
    def _struct_name_to_param(struct_name: str) -> str:
        """Struct ismini parametre ismine donustur.

        "ElementData"   -> "elem_data"
        "SolverContext"  -> "solver_ctx"
        "MeshInfo"       -> "mesh_info"
        """
        if not struct_name:
            return ""
        # CamelCase'i parcala
        parts = re.findall(r"[A-Z][a-z]*|[a-z]+|[A-Z]+(?=[A-Z][a-z]|$)", struct_name)
        if not parts:
            return struct_name.lower()

        # Kisaltmalar
        abbreviations = {
            "element": "elem",
            "context": "ctx",
            "information": "info",
            "structure": "struct",
            "configuration": "cfg",
            "parameter": "param",
            "coordinates": "coords",
            "properties": "props",
            "material": "mat",
            "boundary": "bc",
            "condition": "cond",
            "conditions": "cond",
        }

        result = []
        for part in parts:
            low = part.lower()
            result.append(abbreviations.get(low, low))

        return "_".join(result)

    # ------------------------------------------------------------------
    # Strateji 4: Type + Usage Heuristic
    # ------------------------------------------------------------------

    def _infer_from_type_and_usage(
        self,
        func_name: str,
        params: list[dict],
        func_code: str,
        domain: str | None,
    ) -> list[SemanticName]:
        """Parametre tipini ve kod icindeki kullanimini inceleyerek isim oner.

        Analiz ettigi sinyaller:
        - Parametre tipi (double *, int, long, ...)
        - Dongü derinligi (triple-nested = matris, single = vektor)
        - Dizi erisim oruntusu (arr[i*n+j] = 2D, arr[i] = 1D)
        - Karsilastirma kullanimi (if param < N = boyut/sayac)
        - Domain baglami (structural -> FEA terimleri, fluid -> CFD terimleri)
        - v1.7.2: First-param self/ctx detection for method-like functions
        """
        results: list[SemanticName] = []
        if not domain:
            domain = "generic"

        for param in params:
            param_name = param.get("name", "")
            param_type = param.get("type", "")
            param_pos = param.get("position", -1)
            if not _is_auto_or_generic_name(param_name):
                continue

            # v1.7.2: First-parameter self/ctx heuristic
            # If position 0, type is long/void*/undefined8, and has offset
            # access (*(type*)(param+0xNN)), it's likely 'self' or 'ctx'
            if param_pos == 0 and param_type in _FIRST_PARAM_SELF_TYPES:
                usage_check = _detect_usage_pattern(func_code, param_name)
                if usage_check == "offset_access":
                    results.append(SemanticName(
                        original_name=param_name,
                        semantic_name="self",
                        function_name=func_name,
                        confidence=0.65,
                        source="type_heuristic",
                        reason=f"First param ({param_type}) with struct offset access -> method-like self/this",
                        domain=domain,
                    ))
                    continue  # self found, skip TYPE_USAGE_PATTERNS for this param

            # Parametre icin en iyi pattern'i bul
            best_name: str | None = None
            best_conf: float = 0.0
            best_reason: str = ""
            cand_name: str | None = None
            cand_conf: float = 0.0
            cand_reason: str = ""

            # Kullanim analizleri
            loop_depth = _get_loop_depth_for_param(func_code, param_name)
            usage = _detect_usage_pattern(func_code, param_name)
            idx_pattern = _detect_index_pattern(func_code, param_name)
            float_ok = _has_float_access(func_code, param_name, param_type)

            for tup in TYPE_USAGE_PATTERNS:
                # Tip eslesmesi
                if not _types_compatible(tup.c_type, param_type):
                    continue
                # MUH-02 + P05b K2: işaretçi şablonu yalnız öğe kanıtıyla (kayan noktalı erişim,
                # dizgi kanıtı, istisna yolunda cast'li erişim)
                if not _pointer_template_evidence(
                    tup.c_type, param_type, func_code, param_name, float_ok,
                ):
                    continue

                # Dongü derinligi eslesmesi
                if tup.loop_depth is not None:
                    if tup.loop_depth == 3 and loop_depth < 3:
                        continue
                    if tup.loop_depth == 2 and loop_depth < 2:
                        continue
                    if tup.loop_depth == 1 and loop_depth < 1:
                        continue

                # Index pattern eslesmesi
                if tup.index_pattern is not None:
                    if tup.index_pattern == "sequential" and idx_pattern != "sequential":
                        continue
                    if tup.index_pattern == "2d_linear" and idx_pattern != "2d_linear":
                        continue

                # Kullanim oruntusu eslesmesi
                if tup.usage_pattern is not None:
                    if tup.usage_pattern != usage:
                        continue

                # Hepsi eslesti -- isim olustur
                conf = tup.confidence
                suggested = tup.name
                if tup.domain_prefix and domain in tup.domain_prefix:
                    suggested = tup.domain_prefix[domain] + tup.name
                elif tup.domain_prefix and "generic" in tup.domain_prefix:
                    suggested = tup.domain_prefix["generic"] + tup.name

                # Pozisyon-bazli suffix (1. double* = 'a', 2. double* = 'b' vb.)
                # Ayni isimde cakisma onleme _resolve_conflicts'te yapilir

                # P05c: genel şablon adı yalnız ölçümle tutan kanıtlı kuralla; değilse aday
                gate = _generic_name_gate(tup.name, param_type, func_code, param_name)
                if gate is not None:
                    if conf > cand_conf:
                        cand_conf, cand_name = conf, suggested
                        cand_reason = (
                            f"Type '{param_type}', loop depth {loop_depth}, "
                            f"usage '{usage}', index '{idx_pattern}'; P05c: {gate}"
                        )
                    continue

                if conf > best_conf:
                    best_conf = conf
                    best_name = suggested
                    best_reason = (
                        f"Type '{param_type}', loop depth {loop_depth}, "
                        f"usage '{usage}', index '{idx_pattern}'"
                    )

            if best_name:
                # v1.8.0: Context-based override -- "matrix" ismi pointer
                # tipli parametreler icin fonksiyondaki API cagrilarina gore
                # daha spesifik bir isimle degistirilir (buffer, string, vb.)
                if "matrix" in best_name and "*" in param_type:
                    best_name = self._context_override_for_pointer(
                        func_code, best_name,
                    )

                results.append(SemanticName(
                    original_name=param_name,
                    semantic_name=_sanitize_c_name(best_name),
                    function_name=func_name,
                    confidence=round(best_conf, 3),
                    source="type_heuristic",
                    reason=best_reason,
                    domain=domain,
                ))
            elif cand_name:
                results.append(_generic_candidate(
                    param_name, cand_name, func_name, cand_conf, cand_reason, domain,
                ))

        return results

    @staticmethod
    def _context_override_for_pointer(func_code: str, default_name: str) -> str:
        """Fonksiyon kodundaki API cagrilarina bakarak 'matrix' ismini daha spesifik bir isimle degistir.

        double* parametreler loop derinligine gore "matrix" ismi alir, ama
        fonksiyonda memcpy/strlen/malloc/fread gibi API'ler varsa bu pointer
        matrix degil buffer/string/data/io_buffer'dir.

        Args:
            func_code: Decompiled C kaynak kodu.
            default_name: Mevcut isim (orn. "M_matrix", "K_matrix").

        Returns:
            Override edilmis isim veya degismemis default_name.
        """
        code_lower = func_code.lower()
        if any(fn in code_lower for fn in ("memcpy", "memmove", "memset", "bzero")):
            return default_name.replace("matrix", "buffer")
        if any(fn in code_lower for fn in ("strlen", "strcmp", "strcpy", "strncpy")):
            return default_name.replace("matrix", "string")
        if any(fn in code_lower for fn in ("malloc", "calloc", "realloc")):
            return default_name.replace("matrix", "data")
        if any(fn in code_lower for fn in ("fread", "fwrite", "read(", "write(")):
            return default_name.replace("matrix", "io_buffer")
        return default_name

    # ------------------------------------------------------------------
    # v1.7.2 Strateji 5: Call-Context Naming
    # ------------------------------------------------------------------

    def _infer_from_call_context(
        self,
        func_name: str,
        params: list[dict],
        func_code: str,
        domain: str | None,
    ) -> list[SemanticName]:
        """Fonksiyonun cagirdigi bilinen API'lerden parametre ismi cikar.  # v1.7.2

        Ornek:
          void FUN_00401000(long param_1, long param_2, int param_3) {
              malloc(param_3);          // -> param_3 = size
              memcpy(local_x, param_1, param_2);  // -> param_1 = src
              send(sock, param_1, param_2, 0);     // -> param_1 = buf, param_2 = len
          }

        Bu strateji, fonksiyon body'sindeki bilinen API cagrilarini tarar ve
        arguman olarak gecirilen parametreleri API'nin bilinen param isimlerine
        gore isimlendirir.
        """
        results: list[SemanticName] = []
        if self._api_param_db is None or not func_code:
            return results
        if not domain:
            domain = "generic"

        # v1.8.0: APIParamDB.propagate_params [^)]* negated char class kullanir.
        # O(n) safe, boyut siniri yok.

        # Hangi parametreler hala generic?
        generic_params: dict[str, dict] = {}
        for param in params:
            pname = param.get("name", "")
            if _is_auto_or_generic_name(pname):
                generic_params[pname] = param

        if not generic_params:
            return results

        # APIParamDB'den bilinen tum API isimlerini al ve fonksiyon kodunda ara
        # Basit ama etkili: bilinen API cagrilarini regex ile bul
        # Performans: buyuk DB icin Aho-Corasick ideal ama burada APIParamDB
        # ~500 fonksiyon, regex yeterli.
        renames = self._api_param_db.propagate_params(func_code)

        base_conf = self._BASE_CONFIDENCE["call_context"]

        for old_name, suggested_name in renames.items():
            if old_name not in generic_params:
                continue

            # Eger ayni param birden fazla API'ye arguman olarak geciyorsa,
            # ilk eslesen kazanir (APIParamDB.propagate_params zaten bunu yapar)
            results.append(SemanticName(
                original_name=old_name,
                semantic_name=_sanitize_c_name(suggested_name),
                function_name=func_name,
                confidence=round(base_conf, 3),
                source="call_context",
                reason=f"API call context: param '{old_name}' passed as '{suggested_name}' to known API",
                domain=domain,
            ))

        return results

    # ------------------------------------------------------------------
    # Cakisma Cozumleme
    # ------------------------------------------------------------------

    def _resolve_conflicts(
        self,
        candidates: list[SemanticName],
    ) -> list[SemanticName]:
        """Her parametre için kapıdan geçen en iyi adayı seç (tek ad kapısı; MUH-01, MUH-11).

        Kurallar:
        1. Adaylar güvene göre (büyük → küçük), eşitlikte strateji önceliğine göre sıralanır.
        2. Sırayla her aday kapıdan geçirilir; ilk geçen kazanır. Kapı: ürün eşiği
           (``self._min_confidence``), ad geçerliliği (``name_validity`` yerel ad kuralı:
           tanımlayıcı, anahtar sözcük, tip adı), Ghidra'nın kendi ad biçimi
           (``DAT_…``, ``local_…``, ``uVar1`` …). Hiçbir aday geçemezse parametre adsız kalır.
        3. Çakışma: ad fonksiyonun girdi kodunda (dizgi ve yorum örtülü) zaten geçiyorsa ya da bu
           fonksiyonda başka bir parametreye verildiyse ``_2``, ``_3`` … eki alır
           (``name_validity.unique_name``; c_namer'ın yerel ad kuralı). Eskiden yalnız
           parametre adlarına bakılıyordu; gövdedeki aynı adlı yerel ile parametre tek ada
           çöküyordu.
        4. Kabul edilen her ad, ret nedenleri ve adsız kalan parametreler köken kaydına geçer
           (``provenance_section``).
        """
        if not candidates:
            return []

        # Parametreye gore grupla (fonksiyon_ismi + orijinal_isim -> adaylar)
        by_param: dict[tuple[str, str], list[SemanticName]] = defaultdict(list)
        for c in candidates:
            key = (c.function_name, c.original_name)
            by_param[key].append(c)

        winners: list[SemanticName] = []
        used_names: dict[str, set[str]] = {}

        for (func_name, orig_name), param_candidates in by_param.items():
            param_candidates.sort(
                key=lambda c: (
                    -c.confidence,
                    -self._STRATEGY_PRIORITY.get(c.source, 0),
                ),
            )
            if func_name not in used_names:
                used = set(self._identifiers_in(func_name))
                for p in self._get_function_params(func_name):
                    pname = p.get("name", "")
                    if pname and not _is_auto_or_generic_name(pname):
                        used.add(pname)
                used_names[func_name] = used
            winner: SemanticName | None = None
            final_name = ""
            for cand in param_candidates:
                if cand.candidate_only:
                    reason: str | None = GATE_NO_EVIDENCE
                    self._gate_candidates.append({
                        "function": func_name,
                        "param": orig_name,
                        "name": cand.semantic_name,
                        "source": cand.source,
                        "confidence": cand.confidence,
                        "reason": cand.reason,
                        "rejected": GATE_NO_EVIDENCE,
                    })
                elif cand.confidence < self._min_confidence:
                    reason = GATE_BELOW_THRESHOLD
                else:
                    reason = _gate_name_reason(cand.semantic_name)
                if reason is None:
                    final_name = _name_validity.unique_name(
                        cand.semantic_name, used_names[func_name],
                    )
                    # Ekli ad da kapıdan geçer: ``src`` → ``src_2`` Ghidra'nın ad biçimidir
                    reason = _gate_name_reason(final_name)
                if reason is None:
                    winner = cand
                    break
                per_source = self._gate_rejected.setdefault(cand.source, {})
                per_source[reason] = per_source.get(reason, 0) + 1
            if winner is None:
                top = param_candidates[0].source
                self._gate_unnamed[top] = self._gate_unnamed.get(top, 0) + 1
                continue

            proposed = winner.semantic_name
            used_names[func_name].add(final_name)
            winner.semantic_name = final_name
            winners.append(winner)
            record: dict[str, Any] = {
                "function": func_name,
                "param": orig_name,
                "name": final_name,
                "source": winner.source,
                "confidence": winner.confidence,
                "reason": winner.reason,
            }
            if final_name != proposed:
                record["proposed_name"] = proposed
            self._gate_accepted.append(record)

        return winners

    # ------------------------------------------------------------------
    # Kod Yeniden Yazma
    # ------------------------------------------------------------------

    @staticmethod
    def _find_all_function_spans(c_code: str) -> dict[str, tuple[int, int, int]]:
        """C kodundaki tum fonksiyon tanimlarinin span'lerini dondur.

        Returns:
            dict: func_name -> (def_start, body_open_brace, body_close_brace+1)
                  def_start: fonksiyon taniminin (return type) basladigi offset
                  body_open_brace: '{' offseti
                  body_close_brace+1: '}' + 1 offseti
        """
        spans: dict[str, tuple[int, int, int]] = {}
        for match in _FUNC_SIG_RE.finditer(c_code):
            func_name = match.group(1)
            def_start = match.start()
            # Brace matching: govde basini ve sonunu bul
            try:
                brace_start = c_code.index("{", match.end() - 1)
            except ValueError:
                continue
            brace_count = 0
            i = brace_start
            while i < len(c_code):
                if c_code[i] == "{":
                    brace_count += 1
                elif c_code[i] == "}":
                    brace_count -= 1
                    if brace_count == 0:
                        spans[func_name] = (def_start, brace_start, i + 1)
                        break
                i += 1
        return spans

    def _apply_names_to_code(
        self,
        c_code: str,
        names: list[SemanticName],
    ) -> str:
        """C kodundaki param_N isimlerini semantik isimlerle degistir.

        v1.8.0: Fonksiyon span'leri pre-computed, tek pass, bottom-to-top.

        Kurallar:
        - Fonksiyon imzasindaki parametre bildirimine yorum ekle:
          `double *K_global /* was: param_2 */`
        - Fonksiyon govdesindeki tum kullanimlari degistir.
        - Orijinal ismi inline yorum olarak koru (sadece ilk bildirim satirinda).
        """
        if not names:
            return c_code

        # 1. Pre-compute: tum fonksiyon span'lerini bul
        spans = self._find_all_function_spans(c_code)

        # 2. Rename'leri fonksiyon bazinda grupla
        names_by_func: dict[str, list[SemanticName]] = defaultdict(list)
        for sn in names:
            names_by_func[sn.function_name].append(sn)

        # 3. Fonksiyonlari bottom-to-top sirala (offset kaymalarini onlemek icin)
        #    En sondaki fonksiyonu once isleyerek, onceki offsetleri bozmuyoruz.
        func_order: list[tuple[str, tuple[int, int, int]]] = []
        for func_name, func_names_list in names_by_func.items():
            if func_name in spans:
                func_order.append((func_name, spans[func_name]))
            else:
                logger.debug(
                    "Semantic namer: fonksiyon span bulunamadi: %s", func_name
                )

        # def_start'a gore ters sirala (bottom-to-top)
        func_order.sort(key=lambda x: x[1][0], reverse=True)

        # 4. Her fonksiyon icin rename uygula
        for func_name, (def_start, body_open, body_close) in func_order:
            func_names_list = names_by_func[func_name]

            # Imza bolgesi: def_start .. body_open
            sig_region = c_code[def_start:body_open]
            # Govde bolgesi: body_open .. body_close
            body_region = c_code[body_open:body_close]

            # KISIT: rename'ler sırayla uygulanır. Bir parametrenin YENİ adı başka
            # bir parametrenin ESKİ adıysa (param_1 -> param_3, param_3 -> x)
            # ikinci adım birincinin ürettiği adı da değiştirir: imzada yorum
            # birikir ("x /* was: param_3 */ /* was: param_1 */"), gövdede iki
            # ayrı değişken tek ada çöker. Ölçüm: 117 ikilide 2 fonksiyon.
            # Zincir varsa her yeni ad önce benzersiz bir ara ada yazılır,
            # bütün rename'ler bittikten sonra gerçek adına çevrilir. Zincir
            # yoksa ara ad kullanılmaz; çıktı eskisiyle bayt bayt aynıdır.
            pending: list[tuple[str, str]] = []  # (ara ad, gerçek yeni ad)
            chained = _has_rename_chain(func_names_list)

            for index, sn in enumerate(func_names_list):
                orig = sn.original_name
                new = sn.semantic_name
                if chained:
                    final = new
                    new = _unique_placeholder(index, sig_region, body_region)
                    pending.append((new, final))

                # Imzadaki parametre bildirimini degistir (yorum ekleyerek)
                sig_pattern = re.compile(
                    rf"(\b\w[\w\s]*\*?\s*)\b{re.escape(orig)}\b"
                )
                new_sig = sig_pattern.sub(
                    rf"\g<1>{new} /* was: {orig} */",
                    sig_region,
                    count=1,
                )
                if new_sig != sig_region:
                    sig_region = new_sig

                # Govdedeki tum kullanimlari degistir
                new_body = _replace_whole_word(body_region, orig, new)
                # "was:" yorumlarindaki yanlislikla degismis isimleri geri al
                new_body = new_body.replace(f"was: {new}", f"was: {orig}")
                body_region = new_body

            for placeholder, final in pending:
                sig_region = sig_region.replace(placeholder, final)
                body_region = body_region.replace(placeholder, final)

            # Degisiklikleri c_code'a uygula (bottom-to-top: offset'ler bozulmaz)
            c_code = (
                c_code[:def_start]
                + sig_region
                + body_region
                + c_code[body_close:]
            )

        return c_code

    # ------------------------------------------------------------------
    # Yardimci
    # ------------------------------------------------------------------

    def _build_known_names(
        self,
        all_names: list[SemanticName],
        current_candidates: list[SemanticName],
    ) -> dict[str, dict[str, str]]:
        """Bilinen tum isimleri fonksiyon bazinda dondur (propagasyon icin)."""
        known: dict[str, dict[str, str]] = defaultdict(dict)
        for sn in all_names:
            known[sn.function_name][sn.original_name] = sn.semantic_name
        for sn in current_candidates:
            if sn.candidate_only:  # P05c: koda yazılmayan aday yayılmaz
                continue
            known[sn.function_name][sn.original_name] = sn.semantic_name
        return dict(known)

    def _phase1_sequential(
        self,
        func_names: list[str],
        enriched_structs: list | None,
    ) -> list[SemanticName]:
        """Faz 1 stratejilerini (0,1,3,4,5) sequential calistir.

        ProcessPoolExecutor basarisiz oldugunda veya fonksiyon sayisi
        _MIN_FUNCS_FOR_PARALLEL'in altinda oldugunda kullanilir.
        """
        all_candidates: list[SemanticName] = []

        for func_name in func_names:
            func_code = self._func_codes.get(func_name)
            if not func_code:
                continue

            params = self._get_function_params(func_name)
            if not params:
                continue

            candidates: list[SemanticName] = []

            # Strateji 0: Signature-based naming
            if func_name in self._sig_matches and self._api_param_db is not None:
                candidates.extend(
                    self._apply_signature_based_naming(func_name, params)
                )

            # Strateji 1: Algoritma sablonu
            algos = self._func_algorithms.get(func_name, [])
            if algos:
                candidates.extend(
                    self._apply_algorithm_templates(func_name, params, func_code, algos)
                )

            # Strateji 3: Struct field context
            if enriched_structs:
                candidates.extend(
                    self._name_from_struct_context(func_name, params, enriched_structs)
                )

            # Strateji 4: Type + usage heuristic
            domain = self._func_domains.get(func_name, "generic")
            candidates.extend(
                self._infer_from_type_and_usage(func_name, params, func_code, domain)
            )

            # Strateji 5: Call-context naming
            if self._api_param_db is not None:
                candidates.extend(
                    self._infer_from_call_context(func_name, params, func_code, domain)
                )

            all_candidates.extend(candidates)

        return all_candidates
