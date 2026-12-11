"""Ghidra Decompiled C Kodu Isimlendirme -- Karadul v1.0

FUN_xxx, param_N, local_XX, DAT_xxx gibi Ghidra otomatik isimlerini
6 katmanli strateji ile anlamli isimlere donusturur:

  Strateji 1: Symbol-Based     (conf 0.95)  -- Export/debug symbol'ler
  Strateji 2: String-Context   (conf 0.7-0.9) -- String literal'lerden isim
  Strateji 3: API-Call          (conf 0.6-0.8) -- Sistem API pattern'leri
  Strateji 4: Call-Graph        (conf 0.5-0.7) -- Graf pozisyonundan isim
  Strateji 5: Dataflow          (conf 0.3-0.5) -- Parametre kullanimindan isim
  Strateji 6: Type-Based        (conf 0.2-0.4) -- Tip bilgisinden isim
  Strateji 7: API-Param-Prop   (conf 0.6-0.8) -- API parametre propagasyonu
  Strateji 8: Reverse-Prop     (conf 0.75)    -- Callback isim propagasyonu
  Strateji 9: Local-Var-Naming (conf 0.25-0.55) -- Ghidra lokal degisken isimlendirme
  Strateji 10: Fortran-InStack (conf 0.80-0.85) -- ARM64 in_stack -> param_N + Fortran DB

Kullanim:
    from karadul.reconstruction.c_namer import CVariableNamer
    from karadul.config import Config

    namer = CVariableNamer(Config())
    result = namer.analyze_and_rename(
        decompiled_dir=Path("workspace/static/ghidra_output/decompiled"),
        functions_json=Path("workspace/static/ghidra_functions.json"),
        strings_json=Path("workspace/static/ghidra_strings.json"),
        call_graph_json=Path("workspace/static/ghidra_call_graph.json"),
        output_dir=Path("workspace/reconstruction/named_c"),
    )
    print(f"Renamed: {result.total_renamed}, High conf: {result.high_confidence}")
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from concurrent.futures import (
    BrokenExecutor,
    ProcessPoolExecutor,
    ThreadPoolExecutor,
    as_completed,
)
from dataclasses import dataclass, field
from pathlib import Path
from karadul.core.paket_koku import havuz_baslatici  # P0: işçi kök denetimi
from typing import Any

from karadul.config import CPU_PERF_CORES, Config
from karadul.core.naming_labels import (
    EXACT_NAME_PATTERN,
    LABEL_UNVERIFIED,
    STRATEGY_KS1,
    measured_channel_confidence,
    provenance_channel,
)
from karadul.core import yerel_ad_olcumu as _yerel_ad
from karadul.reconstruction import name_validity as _name_validity
from karadul.reconstruction.aho_replacer import AhoFinder, AhoReplacer
from karadul.reconstruction.tarif import alt_kanal as _alt_kanal
from karadul.reconstruction.tarif import baglama as _baglama
from karadul.reconstruction.c_namer_patterns import (
    COMBO_PATTERNS as _EXTENDED_COMBO_PATTERNS,
    SINGLE_API_HINTS as _EXTENDED_SINGLE_API_HINTS,
    STEAM_KEYWORDS as _STEAM_KEYWORDS,
    URL_HINTS as _URL_HINTS,
    ERROR_HINTS as _ERROR_HINTS,
    LOG_HINTS as _LOG_HINTS,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Regex guvenlik notu
# ---------------------------------------------------------------------------
# v1.8.0: _MAX_REGEX_BODY esigi KALDIRILDI.  Butun regex pattern'leri
# artik SATIR-BAZLI calistiriliyor: body.splitlines() ile parcalanip her
# satir (~100 char) uzerinde aranir.  Boylece 500KB body bile O(n) kalir
# ve HICBIR dosya atlanmaz (%100 kod islenebilirlik hedefi).

# ---------------------------------------------------------------------------
# Sonuc veri yapisi
# ---------------------------------------------------------------------------

@dataclass
class CNamingResult:
    """C kodu isimlendirme sonucu.

    Attributes:
        success: Islem basarili mi.
        output_files: Isimlendirilmis C dosyalari.
        naming_map: Eski ad -> yeni ad eslesmesi.
        total_renamed: Toplam yeniden adlandirilan sembol sayisi.
        by_strategy: Strateji -> yeniden adlandirma sayisi.
        high_confidence: >= 0.7 confidence ile isimlendirilen sayisi.
        medium_confidence: 0.4 - 0.7 arasi.
        low_confidence: < 0.4.
        errors: Hata mesajlari.
    """

    success: bool
    output_files: list[Path] = field(default_factory=list)
    naming_map: dict[str, str] = field(default_factory=dict)
    total_renamed: int = 0
    by_strategy: dict[str, int] = field(default_factory=dict)
    high_confidence: int = 0
    medium_confidence: int = 0
    low_confidence: int = 0
    errors: list[str] = field(default_factory=list)
    # FIX (2026-07-12): per-isim gercek confidence + strateji. NameMerger'in
    # flat 0.70 ile duzlemesini onler -> zayif yapisal isimler (helper_<adr>,
    # dispatcher_<adr>) gercek dusuk guveniyle merger'a girer, UNK esigi altinda
    # kalip FUN_xxx olarak birakilir (korroborasyon yoksa). old_name -> deger.
    confidence_map: dict[str, float] = field(default_factory=dict)
    strategy_map: dict[str, str] = field(default_factory=dict)
    # Plan v2.2 N1 adım 3: genel adların güven etiketi (old_name -> "kesin" |
    # "doğrulanmadı"; elle verilen ad burada yer almaz) ve susturma süzgecinin
    # attığı aday sayısı (alt kanal -> adet; süzgeç kapalıysa boş).
    label_map: dict[str, str] = field(default_factory=dict)
    silenced_counts: dict[str, int] = field(default_factory=dict)
    # Ad geçerliliği süzgecinin reddettiği ad sayısı (ret nedeni -> adet; aday ve ön ad
    # birlikte). Nedenler: ``name_validity.REJECT_REASONS``. Boş: hiçbir ad reddedilmedi.
    rejected_name_counts: dict[str, int] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Dahili veri yapilari
# ---------------------------------------------------------------------------

class _UsedNames:
    """İki kümenin birleşimine kopyasız ``in`` sınaması (yerel ad tekilleştirmesi, AD-08).

    ``name_validity.unique_name`` kullanılmış kümede yalnız üyelik sınar; her yerel anahtar için
    fonksiyonun yerel adları ile ikili genelindeki genel adların birleşimini kopyalamamak için.
    """

    __slots__ = ("_first", "_second")

    def __init__(self, first: set[str], second: set[str]) -> None:
        self._first = first
        self._second = second

    def __contains__(self, name: object) -> bool:
        return name in self._first or name in self._second


@dataclass
class _NamingCandidate:
    """Bir sembol icin tek bir isimlendirme onerisi."""

    old_name: str
    new_name: str
    confidence: float
    strategy: str
    reason: str = ""
    # Koken kaydi alanlari (naming_provenance.json). Ad secimine KATILMAZ;
    # yalniz kayda gecer. Bos = strateji bu bilgiyi doldurmuyor (bugun
    # yalniz string_context dolduruyor).
    #   evidence:        adayi doguran tam kanit (string_context: KIRPILMAMIS
    #                    kaynak dizgi; reason dizgiyi 60 karakterde keser)
    #   code_path:       strateji icindeki kod yolu ("aggressive" | "classic")
    #   rule:            o yolun hangi kurali (bkz. STRING_CONTEXT_RULES)
    #   evidence_origin: kanit nereden okundu ("string_ref": fonksiyonun
    #                    referans verdigi string tablosu; "body_literal":
    #                    decompile govdesindeki "..." literali)
    evidence: str = ""
    code_path: str = ""
    rule: str = ""
    evidence_origin: str = ""
    # Rol kanıtı (P12a / AD-02; yalnız ``api_param_reverse``): fonksiyonun hangi API'ye kaçıncı
    # argüman olarak verildiği ve onu veren çağıran. Ad DEĞİLDİR; köken kaydına gider.
    role_api: str = ""
    role_arg: int = -1
    role_caller: str = ""
    # B2I (B-2c; yalnız ``api_param``): değişkenin argüman olduğu HER bilinen API çağrısı, gövde
    # sırasıyla (çağrılan, argüman sırası 0'dan, o çağrı yerinin önerdiği ad). İlk öğe adı
    # doğuran çağrıdır. Ad seçimine katılmaz (``b2b`` kuralı açıkken tutarlılığı okunur).
    cagri_yerleri: tuple[tuple[str, int, str], ...] = ()


@dataclass
class _FunctionInfo:
    """Ghidra fonksiyon meta bilgisi (ghidra_functions.json'dan)."""

    name: str
    address: str
    size: int = 0
    params: list[dict[str, str]] = field(default_factory=list)
    return_type: str = ""
    calling_convention: str = ""
    # İthal fonksiyon mu (Ghidra ``is_thunk`` ya da ``is_external``). Yalnız ad geçerliliği
    # süzgeci okur (var olan fonksiyon adları); stratejiler kullanmaz.
    is_import: bool = False
    # GK-AD1: parametre üst verisi imza işlemesinden geçmiş bir koşudan mı (koşunun
    # ``ghidra_imza_isleme.json`` raporu var). Bayrak kapalı koşuda hep False: davranış aynı.
    imza_isleme: bool = False


#: GK-AD1: imza işleme geçişinin koşu raporu (``static/`` altında; bayrak kapalıyken YOK).
IMZA_ISLEME_RAPORU = "ghidra_imza_isleme.json"
#: GK-AD1: yüksek değişken dökümü (``static/ghidra_output/``; ``vars[].storage``).
YUKSEK_DEGISKEN_DOKUMU = ("ghidra_output", "pcode.jsonl")
#: GK-AD1: imza işlemesinden gelen parametrelerde ad yerine kanıt satırı yazan kanallar (A-14:
#: bayrak kapalıyken hiç ateşlenmeyen, ölçülmemiş dal = yeni kanal; ad için Wilson alt ≥ 0,909).
#: Ölçüm (GK-AD1, Debian 7 ikili, gevşek, EV2): ``type_based`` 30 / 2 023 (Wilson alt %1,0;
#: yanlışların hepsi tipten türeyen genel ad), ``dataflow`` parametre dalı 7 / 1 844 (Wilson alt
#: %0,2; aynı parametreleri bayrak kapalıyken adlandıran ``body_param`` %6,3).
IMZA_PARAM_KANIT_KANALLARI: frozenset[str] = frozenset({"type_based", "dataflow"})
#: Kanıt satırı adayının stratejisi (seçimden önce ad adaylarından ayrılır; ad yazmaz).
STRATEGY_IMZA_PARAM_KANIT = "imza_param_kanit"
#: ADK (S-2c AD): dönüş daraltma geçişinin raporunun ``static/`` altındaki yolu (yalnız
#: ``analysis.stack_chk_imzasi = acik_donus`` koşusunda var). Geçiş daraltılan işlevin parametre
#: tiplerini veritabanına işler: o işlevlerin parametre üst verisi de imza işlemesinden gelir.
#: Dosya adı ``karadul.ghidra.imza_isleme.DONUS_DARALTMA_RAPORU``'dur; içe aktarılmaz (paket
#: ``headless``'ı yükler); eşitliği ``tests/test_adk_islev_kapisi.py`` denetler.
DONUS_DARALTMA_YOLU = ("ghidra_output", "stack_chk_donus.json")
#: ADK: daraltılan işlevin ``neden``'i bu önekle başlar (``daralt``, ``daralt_govde``,
#: ``daralt_okuyansiz``, ``daralt_tutarsiz_kanit``); öbür nedenler daraltılmayan adaylardır.
DARALTMA_NEDEN_ONEKI = "daralt"
#: Yerel kimliğe giren depolama alanları (GK-AS3 ``ad_bagi_olc.KIMLIK_ALANLARI`` ile aynı tanım).
YEREL_KIMLIK_ALANLARI = ("register", "stack")
_DEPOLAMA = re.compile(r"^\((\w+),\s*(0x[0-9a-fA-F]+|-?\d+),\s*(\d+)\)$")


def _static_yolu(functions_json: Path, *parcalar: str) -> Path | None:
    """``ghidra_functions.json``'un yanındaki (ya da ``deobfuscated/`` → ``static/``) dosya."""
    try:
        ust = Path(functions_json).parent
    except TypeError:
        return None
    for kok in (ust, ust.parent / "static"):
        yol = kok.joinpath(*parcalar)
        if yol.is_file():
            return yol
    return None


def _yerel_kimlikler(dokum: Path | None) -> dict[str, dict[str, tuple[str, int]]]:
    """İşlev adı → {Ghidra adı → (alan, ofset)}; yüksek değişken dökümünden (GK-AS3 tanımı).

    Kimliğe yalnız ``YEREL_KIMLIK_ALANLARI`` girer; aynı (alan, ofset)'i paylaşan değişkenler
    (paylaşılan yazmaç) ve çözülemeyen depolama kimliksizdir (çakışma ekinde bugünkü sıra).
    """
    if dokum is None:
        return {}
    out: dict[str, dict[str, tuple[str, int]]] = {}
    try:
        with open(dokum, encoding="utf-8") as fh:
            for satir in fh:
                if '"vars"' not in satir:
                    continue
                try:
                    kayit = json.loads(satir)
                except ValueError:
                    continue
                ad = kayit.get("n")
                degiskenler = kayit.get("vars") or []
                if not ad or not degiskenler:
                    continue
                yerler: dict[str, tuple[str, int] | None] = {}
                sayac: dict[tuple[str, int], int] = {}
                for v in degiskenler:
                    m = _DEPOLAMA.match(str(v.get("storage") or ""))
                    yer = None
                    if m and m.group(1) in YEREL_KIMLIK_ALANLARI:
                        yer = (m.group(1), int(m.group(2), 0))
                        sayac[yer] = sayac.get(yer, 0) + 1
                    g = str(v.get("name") or "")
                    # aynı ad iki kez (iki depolama) → kimliksiz
                    yerler[g] = None if g in yerler else yer
                out[ad] = {g: y for g, y in yerler.items() if y is not None and sayac[y] == 1}
    except OSError:
        return {}
    return out


def _adres_anahtari(adres: Any) -> str:
    """ADK: adres karşılaştırma anahtarı (``0x`` öneki, büyük harf ve baştaki sıfırlar yok sayılır)."""
    s = str(adres or "").strip().lower()
    try:
        return format(int(s, 16), "x")
    except ValueError:
        return s


def _daraltilan_islevler(rapor: Path | None) -> frozenset[str]:
    """ADK: dönüş daraltma raporunda ``neden``'i ``daralt`` önekli işlevlerin adres anahtarları.

    Rapor yoksa, okunamıyorsa ya da biçimi beklenmedikse boş küme (kapı açılmaz: bugünkü davranış).
    """
    if rapor is None:
        return frozenset()
    try:
        veri = json.loads(Path(rapor).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Dönüş daraltma raporu okunamadı (%s): %s", rapor, exc)
        return frozenset()
    islevler = veri.get("islevler") if isinstance(veri, dict) else None
    out: set[str] = set()
    for x in islevler if isinstance(islevler, list) else []:
        if not isinstance(x, dict):
            continue
        if str(x.get("neden") or "").startswith(DARALTMA_NEDEN_ONEKI) and x.get("adres"):
            out.add(_adres_anahtari(x["adres"]))
    return frozenset(out)


@dataclass
class _StringRef:
    """Ghidra string referansi (ghidra_strings.json'dan)."""

    value: str
    address: str
    refs: list[str] = field(default_factory=list)  # fonksiyon adresleri


# ---------------------------------------------------------------------------
# Isim kokeni kaydi (naming_provenance.json)
# ---------------------------------------------------------------------------
# Plan v2.2 N0 (b): her yeniden adlandirmanin hangi stratejiden, hangi kod
# yolundan ve hangi kanitla geldigi kayda gecer. Kayit YALNIZ okur ve sayar:
# aday listelerini siralamaz ya da degistirmez, naming_map / used_new_names
# gibi karar yapilarina dokunmaz. naming_map.json, isimlendirilmis .c
# dosyalari ve CNamingResult kayit acik da kapali da bayt bayt aynidir.

NAMING_PROVENANCE_FILE = "naming_provenance.json"
NAMING_PROVENANCE_SCHEMA = "karadul.naming_provenance"
NAMING_PROVENANCE_SCHEMA_VERSION = 1

# Kazananin ardindaki adaylardan kayda gecen en cok sayi. Bir isimlendirme
# esigi DEGIL: ad secimini etkilemez, yalniz kayit boyutunu sinirlar
# (G9 is tanimi: "en cok 3 aday").
NAMING_PROVENANCE_MAX_RUNNERS_UP = 3

# P12a / AD-02: geri çağrı ROLÜ (``qsort`` → ``compare_func``, ``event_set`` → ``event_callback``)
# fonksiyon adı değildir. Geliştirme setinde (urun-yeni2) bu kanalın 85 adından 1'i doğruydu
# (aynı API'ye verilen her fonksiyon aynı rolü alıp ``_2``, ``_3`` … ekiyle ayrışıyordu). Rol,
# öğe kanıtı (rolün NEYİ karşılaştırdığı / hangi olayın geri çağrısı olduğu) olmadan ad olarak
# yazılmaz; köken kaydının ``role_evidence`` bölümüne kanıt satırı olarak gider. Öğe kanıtı
# kaynağı bugün tanımlı değil (P12a ön kaydı §4).
STRATEGY_API_PARAM_REVERSE = "api_param_reverse"

# string_context kanit etiketleri. Her string_context adayi tek bir kod
# yolundan (code_path) ve o yolun tek bir kuralindan (rule) gelir.
STRING_CONTEXT_CODE_PATHS = ("aggressive", "classic")
STRING_CONTEXT_RULES: dict[str, tuple[str, ...]] = {
    # _match_string_aggressive kurallari, denenme sirasiyla
    "aggressive": (
        "class_method", "func_paren", "src_path_pair", "src_path_single",
        "steam_keyword", "url_hint", "error_verb", "objc_selector",
        "assert_expr",
        # P13a / AD-09: Faz 1 çıkarıcısının dizgi kanalı önerisi (dışarıdan aday; ön ad değil)
        "phase1_extractor",
    ),
    # klasik anahtar kelime cikarimi (_extract_keywords_from_string)
    "classic": ("keywords",),
}
STRING_CONTEXT_EVIDENCE_ORIGINS = ("string_ref", "body_literal")

# Adaydan kayda tasinan kanit alanlari (bos olanlar yazilmaz).
_PROVENANCE_EVIDENCE_FIELDS = ("evidence", "code_path", "rule", "evidence_origin")

# B2I (gönderim ``docs/arge/2026-11-23_dalga1/gonderim/B2I.md``; ölçüm ``gerikurma/B2I.md``).
#: B-2c: ``api_param`` adayının köken kaydındaki çağrı yeri listesi alanı (öntanımda yazılır;
#: ad haritası ve ``.c`` çıktısı değişmez).
CAGRI_YERLERI_ALANI = "cagri_yerleri"
#: Ad kararını değiştiren kurallar (``binary_reconstruction.b2i_kurallari``; öntanım boş = kapalı):
#: ``b2a`` çelişkili ``api_param`` ↔ ``body_param`` değişkeninde ad koda girmez; ``b2b`` çağrı
#: yerleri farklı ad öneren ``api_param`` adı koda girmez; ``i1`` başka işlevde de geçen dizgi
#: ``oz_ad`` kanıtı sayılmaz; ``i3`` tanımı işlenmeyen işlevin adı yalnız başvurulara yazılmaz.
#: ``govde`` (B2I2) gövde ayırıcısında imzadan sonra ``;`` gelen eşleşme tanım sayılmaz.
B2I_KURALLARI: tuple[str, ...] = ("b2a", "b2b", "i1", "i3", "govde")
#: B2I2: gövde ayırıcısının tanım sınaması (``govde_olaylari``).
GOVDE_KURALI = "govde"
#: Ad kararını yerel anahtarda değiştiren kurallar (öneri satırına indirir).
B2I_YEREL_KURALLARI: frozenset[str] = frozenset({"b2a", "b2b"})
#: ``b2a``'nın çelişki çifti (GK-AD2 §9.1: ikisi de ≈ %10).
B2I_CELISKI_CIFTI: tuple[str, str] = ("api_param", "body_param")
#: ``i3``: tanımı bu koşuda işlenmeyen ama adı işlenen dosyalarda geçen işlevin eleme nedeni.
I3_ELEME_NEDENI = "i3_tanim_islenmiyor"
#: ``i1``: başka işlevde de geçen öz ad kanıtının eleme sayacı (köken kaydı ``b2i.i1``).
I1_ELEME_NEDENI = "i1_baska_islevde"


def b2i_kurallari(config: Any) -> frozenset[str]:
    """``binary_reconstruction.b2i_kurallari`` → açık kurallar; alan yoksa boş (hepsi kapalı).

    Liste / küme olmayan değer (sınama taklidi ``Mock`` ayarı) alan yokmuş gibi boş sayılır; dizgi
    ve bilinmeyen kural açık hata verir (sessizce kapalıya düşmez).
    """
    deger = getattr(getattr(config, "binary_reconstruction", None), "b2i_kurallari", ())
    if isinstance(deger, str):
        raise ValueError(
            f"binary_reconstruction.b2i_kurallari: liste bekleniyor, dizgi verildi {deger!r}")
    if not isinstance(deger, (list, tuple, set, frozenset)):
        return frozenset()
    bilinmeyen = sorted(str(k) for k in deger if k not in B2I_KURALLARI)
    if bilinmeyen:
        raise ValueError(
            f"binary_reconstruction.b2i_kurallari: bilinmeyen kural {bilinmeyen} "
            f"(geçerli: {B2I_KURALLARI})")
    return frozenset(deger)


def api_param_cagri_yerleri(
    body: str, call_re: re.Pattern | None, db: dict[str, list[str]], belirtecler: Any,
) -> dict[str, tuple[tuple[str, int, str], ...]]:
    """B-2c: belirteç başına, argüman olarak geçtiği HER bilinen API çağrısı (gövde sırasıyla).

    Ayrıştırma ``APIParamDB.propagate_params``'ınkiyle aynıdır (aynı desen, basit virgül bölmesi;
    argüman sırası parametre adı listesinin boyuyla sınırlı): ilk öğenin adı ``api_param``'ın
    yazdığı addır. ``call_re`` yoksa boş.
    """
    istenen = set(belirtecler)
    sonuc: dict[str, list[tuple[str, int, str]]] = {}
    if call_re is None or not istenen:
        return {}
    for m in call_re.finditer(body):
        api = m.group(1)
        adlar = db.get(api)
        if not adlar:
            continue
        args = [a.strip() for a in m.group(2).split(",")]
        for i, (arg, pname) in enumerate(zip(args, adlar)):
            if arg in istenen:
                sonuc.setdefault(arg, []).append((api, i, pname))
    return {k: tuple(v) for k, v in sonuc.items()}


def cagri_yerleri_tutarsiz(yerler: tuple[tuple[str, int, str], ...]) -> bool:
    """B-2b: birden çok çağrı yeri ve önerdikleri adlar farklı (GK-AD2 (k2t) ``coklu_tutarsiz``)."""
    return len(yerler) >= 2 and len({n for _a, _i, n in yerler}) > 1


def _string_evidence_origin(index: int, n_refs: int) -> str:
    """all_strings = strings + inline_strings icindeki indeksten kanit kaynagi.

    Ilk n_refs oge fonksiyonun referans verdigi string tablosundan
    (_string_refs_by_func), kalanlar decompile govdesindeki literallerden gelir.
    """
    if index < 0:
        return ""
    return "string_ref" if index < n_refs else "body_literal"


class _ProvenanceRecorder:
    """analyze_and_rename'in ad secim kararlarini kayda gecirir.

    Yalniz okur ve sayar. Kayit sirasinda beklenmedik bir hata olursa kayit
    bozuk sayilir (failed) ve dosya yazilmaz; ad secimi hicbir kosulda
    etkilenmez (her metot kendi hatasini yutar).
    """

    # Secim dongusunden ad almadan cikis nedenleri (kod sirasiyla)
    ELIMINATION_REASONS = (
        "below_min_confidence",      # en iyi aday bile min_confidence altinda
        "global_structural_filter",  # global ad + call_graph/callee_based/api_call
        "pre_named",                 # ad zaten pre_names'ten verildi
        # Plan v2.2 N1 adım 3 (ikisi de yalnız genel anahtarda; kurucunun
        # öntanımlısıyla hiç oluşmazlar):
        "all_candidates_silenced",       # bütün adayları susan alt kanaldan
        "below_global_min_confidence",   # en iyi aday ürün eşiğinin altında
        # Ad geçerliliği süzgeci (genel ve yerel anahtarda; geçersiz ad yoksa hiç oluşmaz):
        "all_candidates_invalid_name",   # bütün adayları geçersiz ya da çakışan ad
    )

    # Reddedilen adın kaynağı (``name_validity["rejected"][i]["source"]``)
    REJECTED_SOURCES = ("candidate", "pre_names")

    def __init__(self, min_confidence: float) -> None:
        self.min_confidence = min_confidence
        # Ad geçerliliği süzgeci: reddedilen her ad nedeniyle (kaynak -> neden -> adet ve
        # tek tek kayıt). Hiçbir ad reddedilmediyse sayaçlar ve liste boştur.
        self.name_validity: dict[str, Any] = {
            "definition_version": _name_validity.DEFINITION_VERSION,
            "rejected_counts": {source: {} for source in self.REJECTED_SOURCES},
            "rejected": [],
        }
        # Susturma süzgeci ve genel eşik (kapalıyken de kayda geçer: koşunun kol kimliği)
        self.silencing: dict[str, Any] = {
            "enabled": False, "definition_version": _alt_kanal.DEFINITION_VERSION,
            "silenced": [], "candidates_dropped": {},
        }
        self.global_min_confidence: float | None = None
        self.pre_names_dropped_duplicate = 0
        self.global_records: dict[str, dict[str, Any]] = {}
        self.per_function: dict[str, dict[str, dict[str, Any]]] = {}
        # neden -> kapsam ("global" | "local") -> kazanan adayin stratejisi -> anahtar adedi
        self.eliminated_keys: dict[str, dict[str, dict[str, int]]] = {
            reason: {} for reason in self.ELIMINATION_REASONS
        }
        # esik altinda elenen anahtarlarin TUM adaylari: kapsam -> strateji -> aday adedi
        self.below_min_candidates: dict[str, dict[str, int]] = {}
        # P12a / AD-02: ad olmayan rol kanıtları: anahtar -> [{role, api, arg_index, caller}]
        self.role_evidence: dict[str, list[dict[str, Any]]] = {}
        # GK-AD1: imza işlemesinden gelen parametrede ad yerine kanıt satırı (anahtar → kanıtlar);
        # None iken bölüm yazılmaz (bayrak kapalı koşunun kaydı aynı kalır).
        self.imza_param_kanit: dict[str, list[dict[str, Any]]] | None = None
        self.imza_param_kanit_ana_surec = 0
        # ADK: kapı dönüş daraltma raporundan açıldıysa kapının açıldığı işlev sayısı (None: bölüm yok).
        self.imza_param_kapi_daraltma: int | None = None
        # GK-AD4: bayrak ``a14``'te kip adı (bölüm yazılır); None iken bölüm yazılmaz.
        self.yerel_ad_esigi: str | None = None
        # B2I: açık kurallar ve sayaçları (kural → ad almayan anahtar / atılan aday); None iken bölüm
        # yazılmaz (kurallar kapalıyken kayıt aynı kalır).
        self.b2i: dict[str, Any] | None = None
        # P12b / AD-01: kebap dizgisinin fonksiyondaki rolü (ad değil): anahtar -> [{string, role,
        # api, arg_index, api_distinct_strings, emitters, function_kebab_strings}]
        self.string_roles: dict[str, list[dict[str, Any]]] = {}
        self.candidate_keys = 0
        self.pre_names_given = 0
        self.pre_names_applied = 0
        self.failed = False

    def _fail(self) -> None:
        if not self.failed:
            logger.debug("Isim kokeni kaydi bozuldu", exc_info=True)
        self.failed = True

    @staticmethod
    def _scope(key: str) -> str:
        # analyze_and_rename'deki ayrimla ayni: "fonksiyon::eski_ad" lokal
        return "local" if "::" in key else "global"

    @staticmethod
    def _candidate_entry(cand: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "new_name": str(cand.new_name),
            "strategy": str(cand.strategy),
            "confidence": float(cand.confidence),
        }
        for fld in _PROVENANCE_EVIDENCE_FIELDS:
            val = getattr(cand, fld, "")
            if val:
                entry[fld] = str(val)
        # B2I (B-2c): api_param'ın çağrı yerleri (çağrılan, argüman sırası, önerilen ad)
        yerler = getattr(cand, "cagri_yerleri", ())
        if yerler:
            entry[CAGRI_YERLERI_ALANI] = [[str(a), int(i), str(n)] for a, i, n in yerler]
        return entry

    def add_pre_name(
        self, old_name: str, raw_name: Any, new_name: str,
        strategy: str, confidence: float | None,
        label: str | None = None, meta: dict[str, Any] | None = None,
    ) -> None:
        """pre_names'ten (BinaryNameExtractor / kurtarma tohumu) gelen ad.

        ``confidence``: kanalın ölçülmüş kesinliği; ölçülmemiş kanalda ``None`` (JSON'da
        ``null``; uydurma sayı yazılmaz, AD-07).
        ``label``: güven etiketi (elle verilen adda ``None``; alan yazılmaz).
        ``meta``: geçerli künye (tür ve KS-1 kanıtı); yoksa ek alan yazılmaz.
        """
        try:
            rec: dict[str, Any] = {
                "key": old_name,
                "source": "pre_names",
                "new_name": new_name,
                "strategy": strategy,
                "confidence": None if confidence is None else float(confidence),
                "reason": "",
                "n_candidates": 0,
                "runners_up": [],
            }
            raw = str(raw_name)
            if raw != new_name:
                rec["proposed_name"] = raw
            if label is not None:
                rec["label"] = label
            if meta:
                if meta.get("kind"):
                    rec["pre_name_kind"] = str(meta["kind"])
                if isinstance(meta.get(STRATEGY_KS1), dict):
                    rec[STRATEGY_KS1] = meta[STRATEGY_KS1]
            self.global_records[old_name] = rec
            self.pre_names_applied += 1
        except Exception:
            self._fail()

    def add_rename(
        self, key: str, func_name: str, old_name: str, new_name: str,
        candidates: list[Any],
        label: str | None = None, sub_channel: str | None = None,
        yazim: dict[str, Any] | None = None,
    ) -> None:
        """Aday listesinden secilen ad. candidates guvene gore sirali olmali.

        ``label`` ve ``sub_channel`` yalnız genel adlarda verilir (yerel adlar
        etiket taşımaz). ``yazim`` (GK-AD4; yalnız bayrak ``a14``'te, yerel adda):
        ``yerel_ad_olcumu.yazim_karari`` sonucu; kayda ``yazim`` (``kod`` | ``oneri``) ve
        ``yazim_olcum_satiri`` alanları girer. Bayrak kapalıyken verilmez: kayıt aynı kalır.
        """
        try:
            best = candidates[0]
            rec = self._candidate_entry(best)
            rec["new_name"] = new_name
            if str(best.new_name) != new_name:
                # cakisma onleme son eki eklendi (foo -> foo_2)
                rec["proposed_name"] = str(best.new_name)
            rec["key"] = key
            rec["source"] = "candidate"
            rec["reason"] = str(getattr(best, "reason", ""))
            rec["n_candidates"] = len(candidates)
            rec["runners_up"] = [
                self._candidate_entry(c)
                for c in candidates[1:1 + NAMING_PROVENANCE_MAX_RUNNERS_UP]
            ]
            if yazim is not None:
                rec[_yerel_ad.YAZIM_ALANI] = str(yazim["yazim"])
                rec["yazim_olcum_satiri"] = yazim.get("olcum_satiri")
                if yazim.get("b2i_kural"):
                    rec["b2i_kural"] = str(yazim["b2i_kural"])
            if func_name:
                self.per_function.setdefault(func_name, {})[old_name] = rec
            else:
                if label is not None:
                    rec["label"] = label
                if sub_channel is not None:
                    rec["sub_channel"] = sub_channel
                self.global_records[old_name] = rec
        except Exception:
            self._fail()

    def count_eliminated(
        self, reason: str, key: str, candidates: list[Any],
        count_candidates: bool = False,
    ) -> None:
        """Ad almadan cikan anahtari say (adlari degil, sayilari)."""
        try:
            scope = self._scope(key)
            by_scope = self.eliminated_keys.setdefault(reason, {}).setdefault(scope, {})
            strategy = str(candidates[0].strategy)
            by_scope[strategy] = by_scope.get(strategy, 0) + 1
            if count_candidates:
                cand_scope = self.below_min_candidates.setdefault(scope, {})
                for cand in candidates:
                    s = str(cand.strategy)
                    cand_scope[s] = cand_scope.get(s, 0) + 1
        except Exception:
            self._fail()

    def _add_rejected(
        self, key: str, source: str, reason: str, entry: dict[str, Any],
        owner: dict[str, str] | None,
    ) -> None:
        counts = self.name_validity["rejected_counts"].setdefault(source, {})
        counts[reason] = counts.get(reason, 0) + 1
        rec: dict[str, Any] = {
            "key": key, "scope": self._scope(key), "source": source, "reason": reason,
        }
        rec.update(entry)
        if owner:
            # çakışmada adın sahibi olan fonksiyon (``existing_address``; ad ithal adının
            # ``_``'siz hâliyse sahibinin Ghidra adı ``existing_name``)
            rec.update(owner)
        self.name_validity["rejected"].append(rec)

    def add_rejected_candidate(
        self, key: str, cand: Any, reason: str, owner: dict[str, str] | None = None,
    ) -> None:
        """Ad geçerliliği süzgecinin attığı aday: önerdiği ad, stratejisi, güveni, kanıtı."""
        try:
            entry = self._candidate_entry(cand)
            entry["proposed_name"] = entry.pop("new_name")
            self._add_rejected(key, "candidate", reason, entry, owner)
        except Exception:
            self._fail()

    def add_rejected_pre_name(
        self, key: str, raw_name: Any, name: str, reason: str, strategy: str,
        kind: str | None = None, owner: dict[str, str] | None = None,
    ) -> None:
        """Ad geçerliliği süzgecinin reddettiği ön ad (``name``: temizlenmiş, reddedilen ad)."""
        try:
            entry: dict[str, Any] = {"proposed_name": name, "strategy": strategy}
            if str(raw_name) != name:
                entry["raw_name"] = str(raw_name)
            if kind:
                entry["pre_name_kind"] = str(kind)
            self._add_rejected(key, "pre_names", reason, entry, owner)
        except Exception:
            self._fail()

    def attach_pre_name_alternatives(
        self, all_candidates: dict[str, list[Any]],
    ) -> None:
        """pre_names kayitlarina o anahtarin sezgisel adaylarini ekle.

        Secim dongusunden sonra cagrilir; dongu her aday listesini yerinde
        siraladigi icin listeler guvene gore siralidir. Ad pre_names'ten
        geldiginden tum sezgisel adaylar kazananin ardindadir.
        """
        try:
            for old_name, rec in self.global_records.items():
                if rec.get("source") != "pre_names":
                    continue
                cands = all_candidates.get(old_name) or []
                rec["n_candidates"] = len(cands)
                rec["runners_up"] = [
                    self._candidate_entry(c)
                    for c in cands[:NAMING_PROVENANCE_MAX_RUNNERS_UP]
                ]
        except Exception:
            self._fail()

    def to_dict(self) -> dict[str, Any]:
        renamed_global = sum(
            1 for r in self.global_records.values() if r.get("source") == "candidate"
        )
        labels_global: dict[str, int] = {}
        for r in self.global_records.values():
            if r.get("label"):
                labels_global[r["label"]] = labels_global.get(r["label"], 0) + 1
        # GK-AD4: bayrak a14'te yerel kayıtların bir kısmı koda değil öneriye iner; "renamed_local"
        # yalnız koda yazılanları sayar. Bayrak kapalıyken hiçbir kayıtta ``yazim`` yok: sayı aynı.
        yazim_sayac: dict[str, int] = {}
        for m in self.per_function.values():
            for r in m.values():
                y = r.get(_yerel_ad.YAZIM_ALANI)
                if y is not None:
                    yazim_sayac[y] = yazim_sayac.get(y, 0) + 1
        out: dict[str, Any] = {
            "schema": NAMING_PROVENANCE_SCHEMA,
            "schema_version": NAMING_PROVENANCE_SCHEMA_VERSION,
            "min_confidence": float(self.min_confidence),
            "global_min_confidence": self.global_min_confidence,
            "max_runners_up": NAMING_PROVENANCE_MAX_RUNNERS_UP,
            "silencing": self.silencing,
            "name_validity": {
                "definition_version": self.name_validity["definition_version"],
                "rejected_counts": {
                    source: dict(sorted(counts.items()))
                    for source, counts in self.name_validity["rejected_counts"].items()
                },
                "rejected": self.name_validity["rejected"],
            },
            "summary": {
                "candidate_keys": self.candidate_keys,
                "renamed_global": renamed_global,
                "renamed_local": sum(len(m) for m in self.per_function.values())
                - yazim_sayac.get(_yerel_ad.YAZIM_ONERI, 0),
                "pre_names_given": self.pre_names_given,
                "pre_names_applied": self.pre_names_applied,
                "pre_names_dropped_duplicate": self.pre_names_dropped_duplicate,
                "labels_global": dict(sorted(labels_global.items())),
            },
            "global": self.global_records,
            "per_function": self.per_function,
            "eliminated_keys": self.eliminated_keys,
            "below_min_confidence_candidates": self.below_min_candidates,
            "role_evidence": self.role_evidence,
            "string_roles": self.string_roles,
            "string_role_version": _alt_kanal.STRING_ROLE_VERSION,
        }
        if self.imza_param_kanit is not None:
            out["imza_param_kanit"] = self.imza_param_kanit
            out["imza_param_kanit_ana_surec"] = self.imza_param_kanit_ana_surec
        if self.imza_param_kapi_daraltma is not None:
            out["imza_param_kapi_daraltma"] = self.imza_param_kapi_daraltma
        if self.yerel_ad_esigi is not None:
            out["yerel_ad_esigi"] = {
                "kip": self.yerel_ad_esigi, "kaynak": _yerel_ad.YEREL_AD_OLCUM_KAYNAGI,
                "yazim": dict(sorted(yazim_sayac.items())),
            }
        if self.b2i is not None:
            out["b2i"] = {"kurallar": sorted(self.b2i.get("kurallar") or ()),
                          "sayim": dict(sorted((self.b2i.get("sayim") or {}).items()))}
        return out

    def b2i_say(self, sayac: str, n: int = 1) -> None:
        """B2I sayacı (yalnız kurallar açıkken bölüm vardır)."""
        try:
            if self.b2i is not None:
                s = self.b2i.setdefault("sayim", {})
                s[sayac] = s.get(sayac, 0) + n
        except Exception:
            self._fail()


def _enclosing_call(body: str, token: str) -> tuple[str, int]:
    """``token``'ın tam bir argüman olarak geçtiği ilk çağrının adı ve argüman sırası (0'dan).

    Bulunamazsa ``("", -1)``. Belirtecin solundan geriye parantez derinliği sayılır: derinlik 0'da
    rastlanan ``(`` sarmalayan çağrıdır; aradaki derinlik-0 virgülleri argüman sırasını verir.
    ``;`` ``{`` ``}`` derinlik 0'da görülürse belirteç bir çağrının içinde değildir.
    """
    for m in re.finditer(r"\b" + re.escape(token) + r"\b", body):
        depth = 0
        commas = 0
        i = m.start() - 1
        while i >= 0:
            ch = body[i]
            if ch == ")" or ch == "]":
                depth += 1
            elif ch == "(" or ch == "[":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                commas += 1
            elif ch in ";{}" and depth == 0:
                i = -1
                break
            i -= 1
        if i < 0 or body[i] != "(":
            continue
        name = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", body[:i])
        if name:
            return name.group(1), commas
    return "", -1


# ---------------------------------------------------------------------------
# Ghidra otomatik isim pattern'leri
# ---------------------------------------------------------------------------

_GHIDRA_AUTO_FUNC = re.compile(r"^FUN_[0-9a-fA-F]+$")
_GHIDRA_AUTO_PARAM = re.compile(r"^param_\d+$")
_GHIDRA_AUTO_LOCAL = re.compile(r"^local_[0-9a-fA-F]+$")
_GHIDRA_AUTO_DAT = re.compile(r"^DAT_[0-9a-fA-F]+$")
_GHIDRA_AUTO_PTR = re.compile(r"^PTR_[0-9a-fA-F]+$")
_GHIDRA_AUTO_VAR = re.compile(r"^[a-z]Var\d+$")  # uVar1, iVar2, etc.
_GHIDRA_AUTO_STACK = re.compile(r"^Stack\[0x[0-9a-fA-F]+\]$")

# ObjC class pattern
_OBJC_CLASS = re.compile(r"_OBJC_CLASS_\$_(\w+)")
# C++ mangled names
_CPP_MANGLED = re.compile(r"^_Z[A-Z]")

# C kodu icinde fonksiyon cagrisi: ident(
_C_FUNC_CALL = re.compile(r"\b(\w+)\s*\(")
# Parametre kullanimi: fonksiyon(param_N)
_C_PARAM_USAGE = re.compile(r"\b(param_\d+)\b")
# Local kullanimi
_C_LOCAL_USAGE = re.compile(r"\b(local_[0-9a-fA-F]+)\b")
# DAT kullanimi
_C_DAT_USAGE = re.compile(r"\b(DAT_[0-9a-fA-F]+)\b")
# Ghidra auto var kullanimi
_C_AUTOVAR_USAGE = re.compile(r"\b([a-z]Var\d+)\b")

# String/char literal'leri brace sayimindan cikarmak icin (P1-10 fix)
_STR_LITERAL_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_CHAR_LITERAL_RE = re.compile(r"'(?:[^'\\]|\\.)*'")


def _count_braces(line: str) -> int:
    """String ve char literal'leri disindaki brace'leri say.

    Ghidra ciktisinda printf(\"{key: %d}\", val) gibi satirlarda
    string icindeki { } karakterleri brace sayimini bozuyordu (P1-10).
    """
    stripped = _STR_LITERAL_RE.sub('""', line)
    stripped = _CHAR_LITERAL_RE.sub("''", stripped)
    return stripped.count("{") - stripped.count("}")


# P12c: fonksiyon tanımının (imzanın) dengeli parantezle bulunması.
# Ghidra uzun imzayı satırlara böler (``bool FUN_x(BIO *param_1, … long param_5`` /
# ``,long param_6)``), parametrede iç parantez olabilir (``void (*param_2)(int)``) ve dönüş
# tipini ayrı satıra yazabilir. Eski desen ``ad\s*\([^)]*\)\s*\{?\s*$`` bunları tanımıyordu.
# Gövde çıkarıcı: kapanıştan sonra satırda yalnız ``{`` ya da boşluk (eski desenin kuyruğu).
_SIG_TAIL_DEF = re.compile(r"\s*\{?\s*$")
# İmza ayrıştırıcıları: kapanıştan sonra ``{`` ya da satır sonu (tek satırlık gövde dahil);
# ``;`` ile biten çağrı satırı tanım değildir.
_SIG_TAIL_PARAMS = re.compile(r"\s*(?:\{|$)")
# Parametre listesi en çok bu kadar satıra yayılır (Ghidra çıktısında 2-4 satır).
_SIG_MAX_LINES = 64
# Yorum / önişlemci satırı imza değildir (eski imza deseninin ``(?!\s*[/*#])`` koşulu).
_SIG_COMMENT_LINE = re.compile(r"\s*[/*#]")


def _balanced_signature(
    lines: list[str], i: int, col: int, tail_re: "re.Pattern[str]",
) -> tuple[int, str] | None:
    """``lines[i][col:]`` ``\\s*(`` ile başlıyorsa parametre listesini dengeli parantezle oku.

    Döner: (listenin kapandığı satırın indeksi, parantez içi metin) ya da None. Parantez
    içindeyken ``;`` ``{`` ``}`` görülürse (imzada bulunmaz; çağrı, kesik metin) ya da
    kapanıştan sonra satırın kalanı ``tail_re``'ye uymuyorsa (çağrı, koşul, ifade) tanım
    değildir → None. İmzada dizgi sabiti olmadığından sabit ayıklanmaz; dizgideki parantez
    taramayı ancak ``;`` / kuyruk koşuluyla reddedilecek bir satırda bulabilir.
    """
    m = re.match(r"\s*\(", lines[i][col:])
    if m is None:
        return None
    depth = 0
    inner: list[str] = []
    limit = min(len(lines), i + _SIG_MAX_LINES)
    j = i
    text = lines[i][col + m.end() - 1:]
    while j < limit:
        for k, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    if tail_re.match(text, k + 1) is None:
                        return None
                    inner.append(text[:k])
                    blob = "".join(inner)
                    return j, blob[1:]  # açılış parantezi hariç
            elif ch in ";{}":
                return None
        inner.append(text + "\n")
        j += 1
        if j < limit:
            text = lines[j]
    return None


def _govde_tanim_degil(lines: list[str], sig_end: int) -> bool:
    """B2I2 ``govde``: imza sonrası ``;`` ile başlıyorsa tanım değildir (çok satırlı çağrı).

    Kapanış parantezinden sonra satır boşsa ve sonraki boş olmayan satır ``;`` ile başlıyorsa
    eşleşme bir çağrı ifadesidir (Ghidra uzun çağrıyı böler: ``…,uStack_6c)`` / ``;``). Tanımda
    imzadan sonra ``{`` gelir. Kapanış satırında ``{`` varsa tanımdır (tek satırlık gövde).
    """
    if "{" in lines[sig_end]:
        return False
    for s in lines[sig_end + 1:]:
        if s.strip():
            return s.lstrip().startswith(";")
    return False


def govde_olaylari(
    content: str, finder: "AhoFinder | None", govde: bool = False,
) -> list[tuple[str, str, int, int]]:
    """C metninden işlev gövdeleri: (ad, gövde, imza satırı, imza sonu satırı), metin sırasıyla.

    Ad doğrulama (P12c): addan sonra dengeli parantezle kapanan parametre listesi ve satırın
    kalanında yalnız ``{`` / boşluk. Liste sonraki satırlarda kapanabilir (Ghidra uzun imzayı
    böler) ve iç parantez taşıyabilir (işlev işaretçisi parametresi). Gövde, imzanın ilk
    satırından parantez dengesi sıfıra inene (ve en az bir ``{`` görülene) dek sürer.

    ``govde`` (B2I2; ``binary_reconstruction.b2i_kurallari``'nda ``"govde"``, öntanım kapalı):
    ``_govde_tanim_degil`` tutan eşleşme tanım sayılmaz; satırdaki sonraki ad denenir. Kusur
    (B2I "I-3'ün kökü"): imzası bu koşunun ad listesinde olmayan (önceki yinelemede yeniden
    adlandırılmış) işlevin gövdesi taranırken, satır sonunda kapanan çok satırlı bir çağrı
    çağrılanın tanımı sanılıyordu; sahte gövde gerçeğinin üstüne de yazılabiliyordu.
    """
    lines = content.split("\n")
    olaylar: list[tuple[str, str, int, int]] = []
    current_func: str | None = None
    brace_depth = 0
    body_lines: list[str] = []
    bas = 0
    son = 0

    n_lines = len(lines)
    idx = 0
    while idx < n_lines:
        line = lines[idx]
        if current_func is None:
            if finder:
                # Satirdaki TUM fonksiyon isimlerini bul
                # (ayni isim birden fazla yerde olabilir, imza uyani ariyoruz)
                all_hits = finder.find_all_words(line)
                matched_func = None
                sig_end = idx
                for start_pos, name in all_hits:
                    res = _balanced_signature(
                        lines, idx, start_pos + len(name), _SIG_TAIL_DEF)
                    if res is not None and govde and _govde_tanim_degil(lines, res[0]):
                        res = None
                    if res is not None:
                        matched_func = name
                        sig_end = res[0]
                        break
                if matched_func:
                    current_func = matched_func
                    body_lines = lines[idx:sig_end + 1]
                    brace_depth = sum(_count_braces(s) for s in body_lines)
                    bas, son = idx, sig_end
                    idx = sig_end + 1
                    continue
        else:
            body_lines.append(line)
            brace_depth += _count_braces(line)

            if brace_depth <= 0 and "{" in "".join(body_lines):
                # Fonksiyon bitti
                olaylar.append((current_func, "\n".join(body_lines), bas, son))
                current_func = None
                body_lines = []
        idx += 1

    # Son fonksiyon kapanmamis olabilir
    if current_func and body_lines:
        olaylar.append((current_func, "\n".join(body_lines), bas, son))
    return olaylar


def _signature_params_blob(body: str, fname: str) -> str | None:
    """Gövdedeki ``fname`` tanımının parametre listesi (parantez içi), yoksa None.

    İmza satırı yorum / önişlemci satırı olmayan, ``fname`` adını sözcük sınırıyla taşıyan
    ve dengeli parantezle kapanıp ``{`` ya da satır sonuyla biten ilk satırdır. Dönüş tipi
    önceki satırda olabilir (gövde ad satırından başlar), ``undefined1  [16]`` gibi köşeli
    parantezli ya da ``std::sinif::`` nitelemeli olabilir, parametre listesi satırlara
    bölünmüş olabilir (P12c).
    """
    if not body or fname not in body:
        return None
    lines = body.split("\n")
    pat = re.compile(r"(?<![\w])" + re.escape(fname) + r"\s*\(")
    for i, line in enumerate(lines):
        if fname not in line or _SIG_COMMENT_LINE.match(line):
            continue
        for m in pat.finditer(line):
            res = _balanced_signature(lines, i, m.start() + len(fname), _SIG_TAIL_PARAMS)
            if res is not None:
                return res[1]
    return None


def pre_name_strategy(meta: dict[str, Any] | None) -> str:
    """Ön adın strateji adı: KS-1 künyeli ise ``ks1``, değilse ``binary_extract``."""
    kind = meta["kind"] if meta else None
    return STRATEGY_KS1 if kind == _baglama.KIND_KS1 else "binary_extract"


def measured_pre_name_confidence(meta: dict[str, Any] | None) -> float | None:
    """Ön adın güveni (P12a / AD-07): kanalının ölçülmüş kesinliğinin Wilson %95 alt sınırı
    (``naming_labels.MEASURED_PRE_NAME_PRECISION``); ölçülmemiş kanalda (künyesiz ön ad, Faz 1,
    elle) ``None`` — sayı uydurulmaz.

    ``meta``: anahtarın geçerli künyesi (``baglama.meta_for``). c_namer'ın ön ad yolu ve c_namer
    koşmadığında birleştiriciye giden ön adlar (P12c kalem 5) aynı kuralı buradan okur.
    """
    kind = meta["kind"] if meta else None
    return measured_channel_confidence(provenance_channel({
        "strategy": pre_name_strategy(meta), "pre_name_kind": kind,
        STRATEGY_KS1: (meta or {}).get(STRATEGY_KS1),
    }))


def _is_ghidra_auto_name(name: str) -> bool:
    """Verilen isim Ghidra'nin otomatik urettigi bir isim mi."""
    return bool(
        _GHIDRA_AUTO_FUNC.match(name)
        or _GHIDRA_AUTO_PARAM.match(name)
        or _GHIDRA_AUTO_LOCAL.match(name)
        or _GHIDRA_AUTO_DAT.match(name)
        or _GHIDRA_AUTO_PTR.match(name)
        or _GHIDRA_AUTO_VAR.match(name)
        or _GHIDRA_AUTO_STACK.match(name)
    )


# v1.10.0 H1: Fortran trailing-underscore heuristic'i libc/GCC ASM stub
# isimleri icin false positive verir. Conservative blacklist ile bunlar
# Fortran sayilmaz (gfortran callee hint yoksa).
_NON_FORTRAN_UNDERSCORE_NAMES: frozenset[str] = frozenset({
    "_memcpy_", "_memset_", "_memmove_", "_memcmp_",
    "_strcpy_", "_strncpy_", "_strcmp_", "_strncmp_",
    "_strlen_", "_strcat_", "_strncat_",
    "_gcc_personality_v0_",
    "_unwind_resume_", "_unwind_backtrace_",
    "_dl_runtime_resolve_", "_dl_fini_",
    "_init_", "_fini_",  # ELF init/fini sections
    "_start_", "_end_",
    "_exit_", "___exit_",
})

# _pthread_*_ ve __libc_*_ pattern'lerini ayri regex ile yakala.
_PTHREAD_UNDERSCORE_RE = re.compile(r"^_pthread_\w+_$")
_LIBC_UNDERSCORE_RE = re.compile(r"^__libc_\w+_$")


def _is_non_fortran_underscore_name(name: str) -> bool:
    """ASM stub/libc wrapper isimlerini Fortran detection'dan hariç tut.

    `name.startswith("_") and name.endswith("_")` heuristic'i
    Fortran name mangling icin iyi calisir AMA _memcpy_, _pthread_*_,
    _gcc_personality_v0_ gibi libc/GCC wrapper isimleri de bu pattern'e
    uyar. Bu fn conservative blacklist uygular -- emin isimleri eler.

    Args:
        name: Fonksiyon ismi (zaten startswith/endswith "_" garantili).

    Returns:
        True ise isim Fortran DEGIL, heuristic reddedilmeli.
    """
    lower = name.lower()
    if lower in _NON_FORTRAN_UNDERSCORE_NAMES:
        return True
    if _PTHREAD_UNDERSCORE_RE.match(lower):
        return True
    if _LIBC_UNDERSCORE_RE.match(lower):
        return True
    return False


def _sanitize_c_name(name: str, preserve_case: bool = False) -> str:
    """Onerilen ismi gecerli C identifier'a donustur.

    Args:
        name: Ham isim.
        preserve_case: True ise CamelCase korunur (Swift/ObjC isimleri icin).
    """
    # Bosluk ve ozel karakterleri alt cizgiye cevir
    name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
    # Basa rakam gelirse _ ekle
    if name and name[0].isdigit():
        name = "_" + name
    # Birden fazla alt cizgiyi teke indir
    name = re.sub(r"_+", "_", name)
    # Bas/son alt cizgiyi kaldir (C convention icin)
    name = name.strip("_")
    # Bos kaldiysa fallback
    if not name:
        name = "unnamed"
    return name if preserve_case else name.lower()


def _extract_keywords_from_string(s: str) -> list[str]:
    """String literal'den anlamli anahtar kelimeleri cikar.

    "Failed to open database connection" -> ["open", "database", "connection"]
    """
    # Kisa stringlerde kelime cikarma
    if len(s) < 3:
        return []

    # URL, path, format string parcalarina ayir
    # Sadece alfanumerik kelimeleri al
    words = re.findall(r"[a-zA-Z]{3,}", s)

    # Stopword filtresi
    stopwords = {
        "the", "and", "for", "not", "but", "has", "had", "was", "are",
        "can", "did", "does", "with", "from", "that", "this", "will",
        "you", "your", "all", "been", "have", "its", "may", "our",
        "too", "use", "way", "who", "how", "its", "let", "put",
        "say", "she", "his", "her", "him", "get", "got", "set",
        "try", "yes", "yet", "than", "into", "just", "also",
        "failed", "error", "success", "warning", "info", "debug",
        "true", "false", "null", "none", "invalid", "unknown",
        # Build system / path noise
        "opt", "usr", "lib", "bin", "var", "tmp", "etc",
        "build", "buildbot", "buildworker", "hotfix",
        "release", "client", "server", "public",
        "src", "include", "framework", "frameworks",
        "system", "library", "versions", "darwin",
    }

    filtered = [w.lower() for w in words if w.lower() not in stopwords]

    # En fazla 4 kelime (cok uzun isimlerden kacin)
    return filtered[:4]


def _extract_name_from_string_aggressive(s: str) -> tuple[str, float] | None:
    """String'den daha agresif sekilde fonksiyon ismi cikar.

    Geleneksel keyword extraction'a ek olarak:
    - Steam/Valve keyword'leri
    - URL path component'leri
    - Hata mesaji verb'leri
    - ClassName::MethodName pattern'leri
    - Dosya yolu component'leri (buildbot path'leri)

    Returns:
        (suggested_name, confidence) tuple veya None
    """
    match = _match_string_aggressive(s)
    if match is None:
        return None
    return (match[0], match[1])


def _match_string_aggressive(s: str) -> tuple[str, float, str] | None:
    """_extract_name_from_string_aggressive'in kurallari; eslesen kuralin adini da dondurur.

    Kural adlari STRING_CONTEXT_RULES["aggressive"] icindedir (koken kaydi).

    Returns:
        (suggested_name, confidence, rule) tuple veya None
    """
    if not s or len(s) < 3:
        return None

    # 1. ClassName::MethodName pattern (en yuksek confidence)
    # Ornek: "CSteamNetworkingSockets::GetDetailedConnectionStatus"
    class_method = re.match(r"^C?(\w{3,})::(\w{3,})", s)
    if class_method:
        cls_name = class_method.group(1)
        method = class_method.group(2)
        name = _sanitize_c_name(f"{cls_name}_{method}")
        if name and name != "unnamed":
            return (name, 0.85, "class_method")

    # 2. FuncName() pattern  -- log mesajlarinda
    func_paren = re.match(r"^(\w{3,})\s*\(\)", s)
    if func_paren:
        name = _sanitize_c_name(func_paren.group(1))
        if name and name != "unnamed":
            return (name, 0.80, "func_paren")

    # 3. Source path'i: .../src/xxx/yyy/zzz.cpp
    # Buildbot path'lerini de yakalayip son anlamli parcalarini cikar
    # Confidence yuksek (0.75) cunku dosya adi gercek kaynak kodunu gosterir
    src_match = re.search(r"/src/(.+?)\.(?:cpp|c|h|cc|mm)\b", s)
    if src_match:
        path_part = src_match.group(1)
        parts = [p for p in path_part.split("/") if p]
        # Son 2 parcayi al (modul + dosya adi)
        if len(parts) >= 2:
            module = parts[-2]
            filename = parts[-1]
            name = _sanitize_c_name(f"{module}_{filename}")
            if name and name != "unnamed" and len(name) > 4:
                return (name, 0.75, "src_path_pair")
        elif len(parts) == 1:
            name = _sanitize_c_name(parts[0])
            if name and name != "unnamed" and len(name) > 3:
                return (name, 0.65, "src_path_single")

    # 4. Steam/Valve keyword'leri
    for keyword, hint in _STEAM_KEYWORDS.items():
        if keyword in s:
            # Keyword yanindaki baska kelimeleri de ekle
            idx = s.find(keyword)
            context_words = re.findall(r"[a-zA-Z]{3,}", s[max(0, idx-30):idx+len(keyword)+30])
            extra = [w.lower() for w in context_words
                     if w.lower() != hint and len(w) >= 4
                     and w.lower() not in {"error", "failed", "warning", "debug", "info",
                                           "true", "false", "null", "none", "the", "and",
                                           "for", "not", "with", "from", "that", "this"}]
            if extra:
                name = _sanitize_c_name(f"{hint}_{extra[0]}")
            else:
                name = hint
            if name and name != "unnamed":
                return (name, 0.65, "steam_keyword")

    # 5. URL path component
    for url_re, prefix in _URL_HINTS:
        m = url_re.search(s)
        if m:
            component = m.group(1) if m.lastindex else prefix
            name = _sanitize_c_name(f"{prefix}_{component}" if component != prefix else prefix)
            if name and name != "unnamed":
                return (name, 0.60, "url_hint")

    # 6. Error message verb extraction: "Failed to initialize XXX"
    for err_re, _ in _ERROR_HINTS:
        m = err_re.search(s)
        if m:
            verb = m.group(1).lower()
            if len(verb) >= 3:
                # "Failed to connect" -> handle_connect_error
                name = _sanitize_c_name(f"handle_{verb}")
                if name and name != "unnamed":
                    return (name, 0.55, "error_verb")

    # 7. ObjC selector pattern: "handleGetURLEvent:withReplyEvent:"
    objc_sel = re.match(r"^([a-z]\w{3,}):(?:\w+:)*$", s)
    if objc_sel:
        name = _sanitize_c_name(objc_sel.group(1))
        if name and name != "unnamed":
            return (name, 0.70, "objc_selector")

    # 8. Assertion expression: "num > 0", "ptr != NULL"
    assert_match = re.match(r"^(\w+)\s*[!><=]+\s*\w+$", s)
    if assert_match:
        var_name = assert_match.group(1)
        if len(var_name) >= 3:
            return (_sanitize_c_name(f"assert_{var_name}"), 0.45, "assert_expr")

    return None


# ---------------------------------------------------------------------------
# API pattern tanimlari
# ---------------------------------------------------------------------------

# Her pattern: frozenset(api_calls) -> (fonksiyon_ismi, confidence)
# Birden fazla API'nin birlikte kullanimi belirli islemi gosterir

_API_COMBO_PATTERNS: list[tuple[frozenset[str], str, float]] = [
    # Network
    (frozenset({"socket", "connect", "send"}), "send_network_request", 0.8),
    (frozenset({"socket", "connect", "recv"}), "receive_network_data", 0.8),
    (frozenset({"socket", "bind", "listen", "accept"}), "start_server_socket", 0.8),
    (frozenset({"socket", "connect"}), "connect_socket", 0.75),
    (frozenset({"socket", "bind", "listen"}), "setup_listener", 0.75),
    (frozenset({"send", "recv"}), "network_io", 0.65),
    (frozenset({"getaddrinfo"}), "resolve_address", 0.7),
    (frozenset({"gethostbyname"}), "resolve_hostname", 0.7),
    (frozenset({"htons", "inet_addr"}), "prepare_sockaddr", 0.65),
    (frozenset({"select"}), "wait_for_io", 0.65),
    (frozenset({"poll"}), "poll_descriptors", 0.65),
    (frozenset({"epoll_create", "epoll_ctl"}), "setup_epoll", 0.7),

    # File I/O
    (frozenset({"fopen", "fread", "fclose"}), "read_file", 0.8),
    (frozenset({"fopen", "fwrite", "fclose"}), "write_file", 0.8),
    (frozenset({"fopen", "fgets", "fclose"}), "read_file_lines", 0.8),
    (frozenset({"fopen", "fprintf", "fclose"}), "write_formatted_file", 0.8),
    (frozenset({"open", "read", "close"}), "read_raw_file", 0.75),
    (frozenset({"open", "write", "close"}), "write_raw_file", 0.75),
    (frozenset({"fopen", "fseek", "ftell"}), "get_file_size", 0.7),
    (frozenset({"stat", "access"}), "check_file_access", 0.7),
    (frozenset({"opendir", "readdir", "closedir"}), "list_directory", 0.8),
    (frozenset({"mkdir"}), "create_directory", 0.7),
    (frozenset({"unlink"}), "delete_file", 0.7),
    (frozenset({"rename"}), "rename_file", 0.7),
    (frozenset({"mmap", "munmap"}), "map_file_memory", 0.75),

    # Memory
    (frozenset({"malloc", "memcpy", "free"}), "copy_buffer", 0.75),
    (frozenset({"malloc", "memset"}), "allocate_zeroed", 0.7),
    (frozenset({"calloc"}), "allocate_zeroed_array", 0.65),
    (frozenset({"realloc"}), "resize_buffer", 0.65),
    (frozenset({"malloc", "free"}), "manage_memory", 0.6),
    (frozenset({"mmap", "mprotect"}), "setup_memory_mapping", 0.7),

    # String
    (frozenset({"strlen", "strcpy"}), "copy_string", 0.7),
    (frozenset({"strlen", "strcat"}), "concat_string", 0.7),
    (frozenset({"strcmp"}), "compare_strings", 0.7),
    (frozenset({"strncmp"}), "compare_strings_n", 0.7),
    (frozenset({"strstr"}), "find_substring", 0.7),
    (frozenset({"strchr"}), "find_char_in_string", 0.7),
    (frozenset({"strtok"}), "tokenize_string", 0.7),
    (frozenset({"sprintf", "snprintf"}), "format_string", 0.65),
    (frozenset({"sscanf"}), "parse_formatted_string", 0.7),
    (frozenset({"atoi"}), "parse_integer", 0.7),
    (frozenset({"atof"}), "parse_float", 0.7),
    (frozenset({"strtol"}), "parse_long", 0.7),
    (frozenset({"strtoul"}), "parse_unsigned_long", 0.7),

    # Process
    (frozenset({"fork", "exec"}), "spawn_process", 0.8),
    (frozenset({"fork", "execve"}), "spawn_process", 0.8),
    (frozenset({"fork", "waitpid"}), "fork_and_wait", 0.8),
    (frozenset({"system"}), "run_shell_command", 0.7),
    (frozenset({"popen", "pclose"}), "run_piped_command", 0.75),
    (frozenset({"pipe", "fork"}), "setup_ipc_pipe", 0.75),
    (frozenset({"kill"}), "send_signal", 0.65),
    (frozenset({"signal", "sigaction"}), "setup_signal_handler", 0.7),
    (frozenset({"waitpid"}), "wait_for_child", 0.65),
    (frozenset({"exit", "_exit"}), "terminate_process", 0.65),

    # Thread
    (frozenset({"pthread_create"}), "create_thread", 0.75),
    (frozenset({"pthread_join"}), "join_thread", 0.7),
    (frozenset({"pthread_mutex_lock", "pthread_mutex_unlock"}), "synchronized_access", 0.7),
    (frozenset({"pthread_cond_wait", "pthread_cond_signal"}), "wait_for_condition", 0.7),
    (frozenset({"sem_wait", "sem_post"}), "semaphore_sync", 0.7),

    # Crypto / SSL
    (frozenset({"SSL_CTX_new", "SSL_new", "SSL_connect"}), "ssl_connect", 0.8),
    (frozenset({"SSL_read", "SSL_write"}), "ssl_io", 0.75),
    (frozenset({"EVP_EncryptInit", "EVP_EncryptUpdate", "EVP_EncryptFinal"}), "encrypt_data", 0.8),
    (frozenset({"EVP_DecryptInit", "EVP_DecryptUpdate", "EVP_DecryptFinal"}), "decrypt_data", 0.8),
    (frozenset({"EVP_DigestInit", "EVP_DigestUpdate", "EVP_DigestFinal"}), "compute_hash", 0.8),
    (frozenset({"MD5_Init", "MD5_Update", "MD5_Final"}), "compute_md5", 0.8),
    (frozenset({"SHA256_Init", "SHA256_Update", "SHA256_Final"}), "compute_sha256", 0.8),

    # ObjC / macOS
    (frozenset({"objc_msgSend", "objc_getClass"}), "objc_dispatch", 0.7),
    (frozenset({"CFRelease"}), "release_cf_object", 0.6),
    (frozenset({"dispatch_async"}), "dispatch_async_task", 0.7),
    (frozenset({"dispatch_sync"}), "dispatch_sync_task", 0.7),
    (frozenset({"NSLog"}), "log_message", 0.6),

    # Dynamic loading
    (frozenset({"dlopen", "dlsym"}), "load_dynamic_library", 0.8),
    (frozenset({"dlclose"}), "unload_library", 0.7),

    # Time
    (frozenset({"time", "localtime"}), "get_local_time", 0.7),
    (frozenset({"gettimeofday"}), "get_precise_time", 0.7),
    (frozenset({"clock_gettime"}), "get_clock_time", 0.7),
    (frozenset({"sleep", "usleep", "nanosleep"}), "delay_execution", 0.65),

    # Error
    (frozenset({"perror"}), "print_error", 0.65),
    (frozenset({"strerror"}), "get_error_string", 0.65),
    (frozenset({"errno"}), "check_error", 0.6),

    # I/O
    (frozenset({"printf"}), "print_output", 0.5),
    (frozenset({"puts"}), "print_line", 0.5),
    (frozenset({"scanf"}), "read_input", 0.6),
    (frozenset({"fgets"}), "read_line", 0.6),
    (frozenset({"getchar"}), "read_char", 0.6),
]

# Genisletilmis combo pattern'leri mevcut listeye merge et
# Mevcut set'teki frozenset key'lerini takip ederek cakismayanlari ekle
_existing_combos = {p[0] for p in _API_COMBO_PATTERNS}
for combo_set, name, conf in _EXTENDED_COMBO_PATTERNS:
    if combo_set not in _existing_combos:
        _API_COMBO_PATTERNS.append((combo_set, name, conf))
        _existing_combos.add(combo_set)

# Combo'lari eleman sayisina gore sirala (en spesifik once)
_API_COMBO_PATTERNS.sort(key=lambda x: len(x[0]), reverse=True)

# Tek API cagrisi -> (suggested prefix, confidence)
_SINGLE_API_HINTS: dict[str, tuple[str, float]] = {
    "malloc": ("alloc_", 0.5),
    "calloc": ("alloc_", 0.5),
    "free": ("cleanup_", 0.5),
    "realloc": ("resize_", 0.5),
    "memcpy": ("copy_", 0.5),
    "memset": ("init_", 0.5),
    "memmove": ("move_", 0.5),
    "printf": ("print_", 0.4),
    "fprintf": ("write_", 0.5),
    "sprintf": ("format_", 0.5),
    "snprintf": ("format_", 0.5),
    "fopen": ("open_", 0.5),
    "fclose": ("close_", 0.5),
    "fread": ("read_", 0.5),
    "fwrite": ("write_", 0.5),
    "socket": ("net_", 0.5),
    "connect": ("connect_", 0.5),
    "send": ("send_", 0.5),
    "recv": ("receive_", 0.5),
    "fork": ("spawn_", 0.5),
    "execve": ("exec_", 0.5),
    "pthread_create": ("thread_", 0.5),
    "objc_msgSend": ("objc_call_", 0.4),
    "dlopen": ("load_lib_", 0.6),
    "dlsym": ("resolve_sym_", 0.6),
    "SSL_connect": ("ssl_", 0.5),
    "SSL_read": ("ssl_read_", 0.5),
    "SSL_write": ("ssl_write_", 0.5),
}

# Genisletilmis single hint'leri merge et (mevcut key'leri ezmeden)
for api_name, hint in _EXTENDED_SINGLE_API_HINTS.items():
    if api_name not in _SINGLE_API_HINTS:
        _SINGLE_API_HINTS[api_name] = hint

# Parametre kullanim pattern'leri: regex -> (suggested_name, confidence)
_PARAM_USAGE_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    # String isleme
    (re.compile(r"strlen\s*\(\s*PARAM\s*\)"), "input_str", 0.45),
    (re.compile(r"strcpy\s*\([^,]+,\s*PARAM\s*\)"), "src_str", 0.45),
    (re.compile(r"strcpy\s*\(\s*PARAM\s*,"), "dst_str", 0.45),
    (re.compile(r"strcmp\s*\(\s*PARAM\s*,"), "str_a", 0.4),
    (re.compile(r"strcat\s*\(\s*PARAM\s*,"), "base_str", 0.4),
    (re.compile(r"strstr\s*\(\s*PARAM\s*,"), "haystack", 0.45),
    (re.compile(r"strstr\s*\([^,]+,\s*PARAM\s*\)"), "needle", 0.45),

    # Memory
    (re.compile(r"free\s*\(\s*PARAM\s*\)"), "buffer", 0.4),
    (re.compile(r"memcpy\s*\(\s*PARAM\s*,"), "dst_buf", 0.4),
    (re.compile(r"memcpy\s*\([^,]+,\s*PARAM\s*,"), "src_buf", 0.4),
    (re.compile(r"memset\s*\(\s*PARAM\s*,"), "target_buf", 0.4),
    (re.compile(r"realloc\s*\(\s*PARAM\s*,"), "old_buf", 0.4),

    # Aritmetik / pointer
    (re.compile(r"PARAM\s*\+\s*(?:0x)?[0-9a-fA-F]+"), "base_ptr", 0.35),
    (re.compile(r"\*\s*PARAM"), "ptr", 0.35),
    (re.compile(r"PARAM\s*\[\s*\w+\s*\]"), "array", 0.4),
    (re.compile(r"PARAM\s*->\s*\w+"), "obj_ptr", 0.4),

    # NULL check
    (re.compile(r"if\s*\(\s*PARAM\s*==\s*(?:NULL|0|0x0)\s*\)"), "optional_ptr", 0.35),
    (re.compile(r"if\s*\(\s*PARAM\s*!=\s*(?:NULL|0|0x0)\s*\)"), "optional_ptr", 0.35),
    (re.compile(r"if\s*\(\s*!\s*PARAM\s*\)"), "optional_ptr", 0.3),

    # Karsilastirma
    (re.compile(r"PARAM\s*[<>]=?\s*\d"), "count", 0.3),
    (re.compile(r"PARAM\s*==\s*\d"), "status", 0.3),
    (re.compile(r"PARAM\s*!=\s*-1"), "result", 0.3),

    # Dongu / index
    (re.compile(r"for\s*\([^;]*PARAM\s*=\s*0"), "index", 0.4),
    (re.compile(r"while\s*\(\s*PARAM\s*"), "condition", 0.3),

    # I/O
    (re.compile(r"printf\s*\([^,]+,\s*PARAM\s*\)"), "value", 0.3),
    (re.compile(r"write\s*\(\s*PARAM\s*,"), "fd", 0.45),
    (re.compile(r"read\s*\(\s*PARAM\s*,"), "fd", 0.45),
    (re.compile(r"fwrite\s*\([^,]+,[^,]+,[^,]+,\s*PARAM\s*\)"), "file_handle", 0.45),
    (re.compile(r"fread\s*\([^,]+,[^,]+,[^,]+,\s*PARAM\s*\)"), "file_handle", 0.45),

    # Socket
    (re.compile(r"(?:send|write)\s*\(\s*PARAM\s*,"), "socket_fd", 0.45),
    (re.compile(r"(?:recv|read)\s*\(\s*PARAM\s*,"), "socket_fd", 0.45),
    (re.compile(r"connect\s*\(\s*PARAM\s*,"), "socket_fd", 0.45),
    (re.compile(r"bind\s*\(\s*PARAM\s*,"), "socket_fd", 0.45),
    (re.compile(r"listen\s*\(\s*PARAM\s*,"), "socket_fd", 0.45),
    (re.compile(r"close\s*\(\s*PARAM\s*\)"), "fd", 0.4),
]

# Tip bazli isimlendirme: (type_pattern, suggested_name, confidence)
_TYPE_NAMING: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"^char\s*\*$"), "str", 0.3),
    (re.compile(r"^const\s+char\s*\*$"), "str", 0.35),
    (re.compile(r"^unsigned?\s*char\s*\*$"), "byte_buf", 0.3),
    (re.compile(r"^int$"), "result", 0.2),
    (re.compile(r"^unsigned\s+int$"), "value", 0.2),
    (re.compile(r"^long$"), "value", 0.2),
    (re.compile(r"^long\s+long$"), "value", 0.2),
    (re.compile(r"^unsigned\s+long$"), "size", 0.25),
    (re.compile(r"^size_t$"), "size", 0.35),
    (re.compile(r"^ssize_t$"), "bytes_count", 0.35),
    (re.compile(r"^void\s*\*$"), "data_ptr", 0.25),
    (re.compile(r"^bool$"), "flag", 0.25),
    (re.compile(r"^_Bool$"), "flag", 0.25),
    (re.compile(r"^float$"), "fval", 0.2),
    (re.compile(r"^double$"), "dval", 0.2),
    (re.compile(r"^FILE\s*\*$"), "file_handle", 0.4),
    (re.compile(r"^DIR\s*\*$"), "dir_handle", 0.4),
    (re.compile(r"^pthread_t$"), "thread", 0.4),
    (re.compile(r"^pthread_mutex_t\s*\*$"), "mutex", 0.4),
    (re.compile(r"^struct\s+sockaddr"), "addr", 0.35),
    (re.compile(r"^SSL\s*\*$"), "ssl_conn", 0.4),
    (re.compile(r"^SSL_CTX\s*\*$"), "ssl_ctx", 0.4),
    (re.compile(r"^EVP_MD_CTX\s*\*$"), "digest_ctx", 0.4),
    (re.compile(r"^EVP_CIPHER_CTX\s*\*$"), "cipher_ctx", 0.4),
    # Ghidra undefined tipler
    (re.compile(r"^undefined\d*$"), "raw_value", 0.2),
    (re.compile(r"^undefined8$"), "qword_val", 0.2),
    (re.compile(r"^undefined4$"), "dword_val", 0.2),
    (re.compile(r"^undefined2$"), "word_val", 0.2),
    (re.compile(r"^undefined1$"), "byte_val", 0.2),
    # Pointer tipler
    (re.compile(r"^long\s*\*$"), "long_array", 0.25),
    (re.compile(r"^int\s*\*$"), "int_array", 0.25),
]


# ---------------------------------------------------------------------------
# Lokal-değişken isimlendirme minimum confidence eşiği (2026-07-18)
# ---------------------------------------------------------------------------
# Strateji 9'un düşük-conf (0.20-0.30) tip/prefix fallback isimleri (val_XX,
# qword_XX, ptr_XX, uVar->val ...) GT geliştirici adlarıyla ASLA tutmaz ve
# okunabilirliğe katkısı yok (`val_38` ~ `local_38`, üstelik olmayan anlam ima
# eder). Ölçüm (2026-07-18, hashbench_O0/O2, DWARF GT): bunlar lokal precision'ı
# ~0 yapıyor ve variable F1'i dövüyor. Bu eşik SADECE lokal isimlere uygulanır
# (param/fonksiyon ETKİLENMEZ, ayrı stratejiler); altındaki öneri emit EDİLMEZ ->
# Ghidra placeholder (iVar1/local_38) korunur = FP değil.
#
# EŞİK SEÇİMİ 0.35 (principled: "gürültüyü kes, sinyali koru"):
#   - Layer 3 (prefix fallback: uVar->val 0.20, pcVar->str 0.30, *_ptr 0.25) ve
#     Layer 4 (typed local: local_XX->val_XX/qword_XX/ptr_XX 0.25-0.30) SAF
#     TİP-TAHMİNİ üretir (hiçbir usage pattern tutmayınca). Bunlar hem metrik-FP
#     hem okunabilirlik-faydasız (`val_38` ~ `local_38`) -> eşik ALTINDA, atılır.
#   - Layer 1/1.5/2 usage + domain pattern'leri (loop->i, malloc->buf, strlen->len,
#     log->log_val, a/b->ratio, x%y->remainder, counter... conf >=0.35) SOMUT
#     işleme dayalı, GÜVENİLİR ve okunabilirlik-POZİTİF -> KORUNUR.
# Eşik süpürmesi (hashbench O0/O2, DWARF GT): variable F1 O0 0.228->~0.28, O2
# 0.126->~0.22 (param SABİT 0.592/0.560, fix lokal-only). 0.50-0.55 metrikte biraz
# daha iyi (0.315/0.349) AMA kasıtlı domain-naming özelliğini öldürür (33 test) ve
# tek-binary'ye overfit. 0.35 = tip-fallback'i kesip okunabilir domain isimlerini
# korur (Berke vizyonu: F1 + okunabilirlik). Daha çok binary gelince env ile
# yeniden ayarlanabilir (KARADUL_LOCAL_MIN_CONF).
_LOCAL_MIN_CONF: float = float(os.environ.get("KARADUL_LOCAL_MIN_CONF", "0.35"))


# ---------------------------------------------------------------------------
# Local variable usage patterns (Strateji 9)
# ---------------------------------------------------------------------------
# Pattern, suggested_name, confidence
# PARAM placeholder will be replaced with the actual variable name

_LOCAL_VAR_USAGE_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    # --- Loop counters ---
    # for (x = 0; ...)  or  for (x = 1; ...)
    (re.compile(r"for\s*\([^;]*\bPARAM\s*=\s*[01]\s*;"), "i", 0.55),
    # Nested loop detection: already renamed an 'i', second loop var -> j
    # (handled in code logic, not pattern)

    # --- Return value capture ---
    # x = func_name(...) where func is known
    (re.compile(r"\bPARAM\s*=\s*_?malloc\s*\("), "buf", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?calloc\s*\("), "buf", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?realloc\s*\("), "buf", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?strdup\s*\("), "str_copy", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?fopen\s*\("), "fp", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?open\s*\("), "fd", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?socket\s*\("), "sock_fd", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?accept\s*\("), "client_fd", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?fork\s*\("), "pid", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?getpid\s*\("), "pid", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?strlen\s*\("), "len", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?sizeof\s*\("), "size", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?atoi\s*\("), "num", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?atol\s*\("), "num", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?strtol\s*\("), "num", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?strtoul\s*\("), "num", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?time\s*\("), "timestamp", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?getenv\s*\("), "env_val", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?strchr\s*\("), "pos", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?strstr\s*\("), "pos", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?strrchr\s*\("), "pos", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?mmap\s*\("), "mapped", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?dlopen\s*\("), "lib_handle", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?dlsym\s*\("), "sym_ptr", 0.55),
    (re.compile(r"\bPARAM\s*=\s*_?pthread_create\s*\("), "thread_ret", 0.50),
    # Generic function return capture (lower confidence)
    (re.compile(r"\bPARAM\s*=\s*\w+\s*\("), "ret", 0.30),

    # --- Error/status check patterns ---
    # if (x < 0) or if (x == -1) or if (x != 0) -> error code
    (re.compile(r"if\s*\(\s*PARAM\s*<\s*0\s*\)"), "err", 0.50),
    (re.compile(r"if\s*\(\s*PARAM\s*==\s*-1\s*\)"), "err", 0.50),
    (re.compile(r"if\s*\(\s*PARAM\s*!=\s*0\s*\)"), "status", 0.45),
    (re.compile(r"if\s*\(\s*PARAM\s*==\s*0\s*\)"), "status", 0.45),
    # perror / strerror usage
    (re.compile(r"perror\s*\([^)]*\).*\bPARAM\b"), "err", 0.45),

    # --- Array index patterns ---
    (re.compile(r"\w+\s*\[\s*PARAM\s*\]"), "idx", 0.50),
    (re.compile(r"\[\s*PARAM\s*\*"), "idx", 0.45),

    # --- Pointer arithmetic ---
    (re.compile(r"\*\s*\(\s*\w+\s*\+\s*PARAM\s*\)"), "offset", 0.45),
    (re.compile(r"PARAM\s*\+\s*(?:0x)?[0-9a-fA-F]+\b"), "offset", 0.40),

    # --- String operation patterns ---
    (re.compile(r"_?strlen\s*\(\s*PARAM\s*\)"), "str", 0.50),
    (re.compile(r"_?strcpy\s*\(\s*PARAM\s*,"), "dst_str", 0.50),
    (re.compile(r"_?strcpy\s*\([^,]+,\s*PARAM\s*\)"), "src_str", 0.50),
    (re.compile(r"_?strncpy\s*\(\s*PARAM\s*,"), "dst_str", 0.50),
    (re.compile(r"_?strcat\s*\(\s*PARAM\s*,"), "base_str", 0.45),
    (re.compile(r"_?strcmp\s*\(\s*PARAM\s*,"), "str_a", 0.45),
    (re.compile(r"_?strcmp\s*\([^,]+,\s*PARAM\s*\)"), "str_b", 0.45),
    (re.compile(r"_?sprintf\s*\(\s*PARAM\s*,"), "out_buf", 0.50),
    (re.compile(r"_?snprintf\s*\(\s*PARAM\s*,"), "out_buf", 0.50),

    # --- Memory operation patterns ---
    (re.compile(r"_?free\s*\(\s*PARAM\s*\)"), "buf", 0.45),
    (re.compile(r"_?memcpy\s*\(\s*PARAM\s*,"), "dst_buf", 0.45),
    (re.compile(r"_?memcpy\s*\([^,]+,\s*PARAM\s*,"), "src_buf", 0.45),
    (re.compile(r"_?memset\s*\(\s*PARAM\s*,"), "buf", 0.45),
    (re.compile(r"_?memcmp\s*\(\s*PARAM\s*,"), "buf_a", 0.45),

    # --- I/O patterns ---
    (re.compile(r"_?write\s*\(\s*PARAM\s*,"), "fd", 0.50),
    (re.compile(r"_?read\s*\(\s*PARAM\s*,"), "fd", 0.50),
    (re.compile(r"_?fwrite\s*\([^,]+,[^,]+,[^,]+,\s*PARAM\s*\)"), "fp", 0.50),
    (re.compile(r"_?fread\s*\([^,]+,[^,]+,[^,]+,\s*PARAM\s*\)"), "fp", 0.50),
    (re.compile(r"_?fclose\s*\(\s*PARAM\s*\)"), "fp", 0.50),
    (re.compile(r"_?close\s*\(\s*PARAM\s*\)"), "fd", 0.45),
    (re.compile(r"_?send\s*\(\s*PARAM\s*,"), "sock_fd", 0.50),
    (re.compile(r"_?recv\s*\(\s*PARAM\s*,"), "sock_fd", 0.50),
    (re.compile(r"_?connect\s*\(\s*PARAM\s*,"), "sock_fd", 0.50),
    (re.compile(r"_?bind\s*\(\s*PARAM\s*,"), "sock_fd", 0.50),

    # --- Boolean/flag patterns ---
    (re.compile(r"if\s*\(\s*PARAM\s*\)"), "flag", 0.35),
    (re.compile(r"if\s*\(\s*!\s*PARAM\s*\)"), "flag", 0.35),
    (re.compile(r"while\s*\(\s*PARAM\s*\)"), "done", 0.40),
    (re.compile(r"while\s*\(\s*!\s*PARAM\s*\)"), "running", 0.40),

    # --- Return value assignment then return ---
    (re.compile(r"return\s+PARAM\s*;"), "result", 0.40),

    # ===================================================================
    # v1.9.0: Domain-specific local variable naming patterns
    # ===================================================================

    # --- Accumulator patterns ---
    # sum += val;  or  sum = sum + val;
    (re.compile(r"\bPARAM\s*\+="), "accumulator", 0.50),
    (re.compile(r"\bPARAM\s*=\s*PARAM\s*\+\s*[^\s;]"), "accumulator", 0.50),
    # product *= val;  or  product = product * val;
    (re.compile(r"\bPARAM\s*\*="), "product", 0.50),
    (re.compile(r"\bPARAM\s*=\s*PARAM\s*\*\s*[^\s;]"), "product", 0.50),
    # count++;  or  count = count + 1;  or  count += 1;
    (re.compile(r"\bPARAM\s*\+\+"), "counter", 0.50),
    (re.compile(r"\+\+\s*PARAM\b"), "counter", 0.50),
    (re.compile(r"\bPARAM\s*=\s*PARAM\s*\+\s*1\s*;"), "counter", 0.50),
    # var -= val;  or  var = var - val; (decrement accumulator)
    (re.compile(r"\bPARAM\s*-="), "decrement", 0.45),
    (re.compile(r"\bPARAM\s*--"), "counter", 0.50),
    (re.compile(r"--\s*PARAM\b"), "counter", 0.50),
    # Bitwise accumulator: var |= val;  var &= val;  var ^= val;
    (re.compile(r"\bPARAM\s*\|="), "flags", 0.45),
    (re.compile(r"\bPARAM\s*&="), "mask", 0.45),
    (re.compile(r"\bPARAM\s*\^="), "toggle", 0.45),

    # --- Array stride detection ---
    # var[i*3+0], var[i*3+1], var[i*3+2]  -> coordinate/vector access
    (re.compile(r"\bPARAM\s*\[\s*\w+\s*\*\s*3\s*\+\s*[012]\s*\]"), "coord_array", 0.50),
    # var[i*4+j] -> matrix/RGBA component
    (re.compile(r"\bPARAM\s*\[\s*\w+\s*\*\s*4\s*\+\s*\w+\s*\]"), "rgba_array", 0.45),
    # var[i*6+j] -> tensor/matrix component (6 = symmetric 3x3)
    (re.compile(r"\bPARAM\s*\[\s*\w+\s*\*\s*6\s*\+\s*\w+\s*\]"), "tensor_array", 0.45),
    # var[i*N+j] general strided access (N is any digit 2-9)
    (re.compile(r"\bPARAM\s*\[\s*\w+\s*\*\s*[2-9]\s*\+\s*\w+\s*\]"), "strided_array", 0.40),
    # var[i*N] where N > 1 (general stride)
    (re.compile(r"\bPARAM\s*\[\s*\w+\s*\*\s*[2-9]\d*\s*\]"), "strided_array", 0.40),

    # --- Comparison target patterns ---
    # if (var > something) or if (var >= something) where something is not 0
    (re.compile(r"if\s*\([^)]*\bPARAM\s*>\s*[1-9]"), "threshold_val", 0.40),
    (re.compile(r"if\s*\([^)]*\bPARAM\s*>=\s*[1-9]"), "threshold_val", 0.40),
    # if (var < limit) break;  -> bound check
    (re.compile(r"if\s*\([^)]*\bPARAM\s*<\s*\w+\s*\)\s*break"), "bound_check", 0.45),
    (re.compile(r"if\s*\([^)]*\bPARAM\s*>=\s*\w+\s*\)\s*break"), "bound_check", 0.45),
    # if (var == 0) return (early return on zero/null -> status)
    (re.compile(r"if\s*\(\s*PARAM\s*==\s*0\s*\)\s*return"), "status", 0.45),
    # if (var == NULL) or if (var == (void *)0x0)
    (re.compile(r"if\s*\(\s*PARAM\s*==\s*(?:NULL|0x0|\(\s*void\s*\*\s*\)\s*0x0)\s*\)"), "nullable_ptr", 0.45),
    (re.compile(r"if\s*\(\s*PARAM\s*!=\s*(?:NULL|0x0|\(\s*void\s*\*\s*\)\s*0x0)\s*\)"), "nullable_ptr", 0.45),
    # switch (var) -> selector/discriminant
    (re.compile(r"switch\s*\(\s*PARAM\s*\)"), "selector", 0.45),

    # --- Pointer chain patterns ---
    # ptr = *(long *)(base + 0xNN);  -> field dereference
    (re.compile(r"\bPARAM\s*=\s*\*\s*\([^)]*\*\s*\)\s*\(\s*\w+\s*\+\s*0x[0-9a-fA-F]+\s*\)"), "field_ptr", 0.45),
    # ptr = *(type *)ptr;  -> linked list traversal (self-referential deref)
    (re.compile(r"\bPARAM\s*=\s*\*\s*\([^)]*\*\s*\)\s*PARAM\s*;"), "current_node", 0.50),
    # ptr = *(type *)(ptr + 0xNN);  -> linked list next pointer
    (re.compile(r"\bPARAM\s*=\s*\*\s*\([^)]*\*\s*\)\s*\(\s*PARAM\s*\+\s*0x[0-9a-fA-F]+\s*\)"), "next_ptr", 0.50),
    # ptr->field pattern: *(type *)(ptr + offset)  used as lvalue (write through ptr)
    (re.compile(r"\*\s*\([^)]*\*\s*\)\s*\(\s*PARAM\s*\+\s*0x[0-9a-fA-F]+\s*\)\s*="), "obj_ptr", 0.45),

    # --- Math operation patterns ---
    # var = sqrt(...)  -> magnitude or distance
    (re.compile(r"\bPARAM\s*=\s*_?sqrt\s*\("), "magnitude", 0.50),
    (re.compile(r"\bPARAM\s*=\s*_?sqrtf?\s*\("), "magnitude", 0.50),
    # var = exp(...)  -> exponential value
    (re.compile(r"\bPARAM\s*=\s*_?exp\s*\("), "exp_val", 0.45),
    (re.compile(r"\bPARAM\s*=\s*_?expf?\s*\("), "exp_val", 0.45),
    # var = log(...)  -> logarithmic value
    (re.compile(r"\bPARAM\s*=\s*_?log[2f]?\s*\("), "log_val", 0.45),
    # var = sin/cos/tan(...)  -> trigonometric value
    (re.compile(r"\bPARAM\s*=\s*_?sinf?\s*\("), "sin_val", 0.45),
    (re.compile(r"\bPARAM\s*=\s*_?cosf?\s*\("), "cos_val", 0.45),
    (re.compile(r"\bPARAM\s*=\s*_?tanf?\s*\("), "tan_val", 0.45),
    # var = atan2(...)  -> angle
    (re.compile(r"\bPARAM\s*=\s*_?atan2f?\s*\("), "angle", 0.50),
    # var = abs/fabs(...)  -> absolute value
    (re.compile(r"\bPARAM\s*=\s*_?f?abs\s*\("), "abs_val", 0.45),
    # var = pow(...)  -> power result
    (re.compile(r"\bPARAM\s*=\s*_?powf?\s*\("), "power_val", 0.45),
    # var = floor/ceil/round(...)  -> rounded value
    (re.compile(r"\bPARAM\s*=\s*_?floorf?\s*\("), "floor_val", 0.45),
    (re.compile(r"\bPARAM\s*=\s*_?ceilf?\s*\("), "ceil_val", 0.45),
    (re.compile(r"\bPARAM\s*=\s*_?roundf?\s*\("), "rounded", 0.45),
    # var = a / b;  (division -> ratio)
    (re.compile(r"\bPARAM\s*=\s*\w+\s*/\s*\w+\s*;"), "ratio", 0.35),
    # var = a % b;  (modulo -> remainder)
    (re.compile(r"\bPARAM\s*=\s*\w+\s*%\s*\w+\s*;"), "remainder", 0.40),

    # --- Conditional assignment patterns ---
    # var = (a < b) ? a : b;  -> min_val
    (re.compile(r"\bPARAM\s*=\s*\([^)]+<[^)]+\)\s*\?\s*\w+\s*:\s*\w+\s*;"), "min_val", 0.50),
    # var = (a > b) ? a : b;  -> max_val
    (re.compile(r"\bPARAM\s*=\s*\([^)]+>[^)]+\)\s*\?\s*\w+\s*:\s*\w+\s*;"), "max_val", 0.50),
    # var = (cond) ? a : b;  -> general ternary selection
    (re.compile(r"\bPARAM\s*=\s*[^;]*\?\s*\w+\s*:\s*\w+\s*;"), "selected", 0.35),

    # --- Shift operation patterns ---
    # var = val >> N  or  var = val << N  -> shifted value / bit extraction
    (re.compile(r"\bPARAM\s*=\s*\w+\s*>>\s*\d+\s*;"), "shifted", 0.40),
    (re.compile(r"\bPARAM\s*=\s*\w+\s*<<\s*\d+\s*;"), "shifted", 0.40),
    (re.compile(r"\bPARAM\s*=\s*\w+\s*&\s*0x[0-9a-fA-F]+\s*;"), "masked", 0.40),
    (re.compile(r"\bPARAM\s*>>="), "shifted", 0.40),
    (re.compile(r"\bPARAM\s*<<="), "shifted", 0.40),

    # --- Cast patterns (Ghidra-specific) ---
    # var = (type)expr;  where var is assigned a cast value
    (re.compile(r"\bPARAM\s*=\s*\(float\)"), "fval", 0.35),
    (re.compile(r"\bPARAM\s*=\s*\(double\)"), "dval", 0.35),
    (re.compile(r"\bPARAM\s*=\s*\(int\)"), "ival", 0.35),
    (re.compile(r"\bPARAM\s*=\s*\(uint\)"), "uval", 0.35),
    (re.compile(r"\bPARAM\s*=\s*\(long\)"), "lval", 0.35),
    (re.compile(r"\bPARAM\s*=\s*\(char\s*\*\)"), "str", 0.35),
]

# Ghidra auto-var prefix -> fallback name (when no usage pattern matches)
# These are low-confidence (0.25) fallbacks that are still better than uVar1/iVar2
_GHIDRA_PREFIX_FALLBACK: dict[str, tuple[str, float]] = {
    # Format: prefix letter -> (suggested_name, confidence)
    "u": ("val", 0.25),       # uVar -> unsigned value
    "i": ("ret", 0.25),       # iVar -> int, often return value
    "l": ("lval", 0.25),      # lVar -> long value
    "b": ("flag", 0.25),      # bVar -> bool
    "c": ("ch", 0.25),        # cVar -> char
    "s": ("sval", 0.25),      # sVar -> short
    "f": ("fval", 0.25),      # fVar -> float
    "d": ("dval", 0.25),      # dVar -> double
    "p": ("ptr", 0.25),       # pVar / pcVar / plVar -> pointer
    "a": ("arr", 0.25),       # aVar -> array
}

# v1.9.0: Return value semantic naming - functions to skip (already handled
# by specific patterns in _LOCAL_VAR_USAGE_PATTERNS with better names)
_RET_SEMANTIC_SKIP: frozenset[str] = frozenset({
    # Already handled as specific patterns (malloc->buf, strlen->len, etc.)
    "malloc", "calloc", "realloc", "free", "strdup",
    "fopen", "open", "socket", "accept", "fork", "getpid",
    "strlen", "sizeof", "atoi", "atol", "strtol", "strtoul",
    "time", "getenv", "strchr", "strstr", "strrchr",
    "mmap", "dlopen", "dlsym", "pthread_create",
    # C keywords / casts that look like function calls
    "if", "while", "for", "switch", "return", "sizeof",
    # Math functions (already have specific patterns)
    "sqrt", "sqrtf", "exp", "expf", "log", "logf", "log2", "log2f",
    "sin", "sinf", "cos", "cosf", "tan", "tanf",
    "atan2", "atan2f", "fabs", "fabsf", "abs",
    "pow", "powf", "floor", "floorf", "ceil", "ceilf",
    "round", "roundf",
})

# Regex for extracting local variable type declarations from C code body
# Matches: "  type_spec var_name;" at start of function
# Examples:
#   uint uVar1;
#   char *pcVar5;
#   undefined8 local_78;
#   bool bVar1;
#   int iVar2;
#   long lVar3;
# Multi-letter prefix auto-var pattern (pcVar5, plVar3, ppvVar7, etc.)
_GHIDRA_AUTO_VAR_WIDE = re.compile(r"^[a-z]{1,4}Var\d+$")
# Finder regex for multi-letter prefix auto-vars in body text
_C_AUTOVAR_USAGE_WIDE = re.compile(r"\b([a-z]{1,4}Var\d+)\b")

# Matches two forms:
#   "  uint uVar1;"          -> type="uint", var="uVar1"
#   "  char *pcVar5;"        -> type="char *", var="pcVar5"  (pointer star before var)
#   "  undefined8 local_78;" -> type="undefined8", var="local_78"
_LOCAL_DECL_RE = re.compile(
    r"^\s+"                          # leading whitespace
    r"((?:(?:const|unsigned|signed|long|short|struct|enum|union|volatile)\s+)*"  # type qualifiers
    r"(?:undefined[1248]?|uint|int|char|long|short|bool|_Bool|float|double|void|size_t|ssize_t|"
    r"FILE|DIR|SSL|SSL_CTX|pthread_t|pthread_mutex_t|EVP_MD_CTX|EVP_CIPHER_CTX|"
    r"\w+_t)"                        # base type
    r"(?:\s*\*+\s*|\s+))"           # pointer stars (with optional spaces) OR mandatory space
    r"([a-z]{1,4}Var\d+|local_[0-9a-fA-F]+)"  # Ghidra auto-var name (1-4 char prefix)
    r"\s*;",                          # semicolon
    re.MULTILINE,
)


# ---------------------------------------------------------------------------
# Gövde-tabanlı parametre isimlendirme (Strateji 11)
# ---------------------------------------------------------------------------
# KISIT / KÖK SEBEP (2026-07-16): Bu binary'lerde (ARM64 stripped Mach-O)
# Ghidra `ghidra_functions.json`'a params=[] yazıyor — parametre metadata'sı
# üretmiyor. Sonuç: `func_info.params` BOŞ → _strategy_dataflow ve
# _strategy_type_based'in parametre döngüsü HİÇ ateşlenmiyor (boş liste üstünde
# döner). `param_N` isimleri yalnızca decompiled C GÖVDESİNDE (imza satırı +
# kullanım) yaşıyor. Bu strateji param_N'i GÖVDEDEN okuyup KULLANIM ŞEKLİNDEN
# isim çıkarır. Domain'den bağımsızdır (kripto/CFD/hangi alan olursa).
# LEAKAGE YOK: kural kaynak (DWARF) adından değil, makine kodundaki kullanım
# desenlerinden türer.

# İmzadan parametre bloğunu çıkarmak için: "<ret> <fname>(<params>)"
# (fname regex'e dışarıdan escape edilip gömülür).

# param_N'in sabit-offset struct alanı erişimi (ctx/state sinyali):
#   *param            -> offset 0
#   param[0x10]       -> sabit indeks
#   param + 0x18      -> sabit offset (parantezli veya değil)
#   param->field      -> ok erişimi
def _param_fixed_offsets(body: str, esc: str) -> set[str]:
    """param'ın eriştiği AYRIK sabit-offset kümesi. >=3 ayrık offset = struct/
    context pointer'ı güçlü kanıtı (tek/iki alan tesadüfi olabilir)."""
    offsets: set[str] = set()
    if re.search(r"\*\s*" + esc + r"\b", body):
        offsets.add("0")
    for m in re.finditer(esc + r"\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", body):
        offsets.add(m.group(1))
    # `param + 0xNN` (memcpy(param+0x1c,..) veya *(T*)(param+0x18) — ikisini de yakalar)
    for m in re.finditer(esc + r"\s*\+\s*(0x[0-9a-fA-F]+|\d+)\b", body):
        offsets.add(m.group(1))
    if re.search(esc + r"\s*->", body):
        offsets.add("arrow")
    return offsets


# Cephe 1b — yön (WRITE/READ) tespiti. `_param_fixed_offsets` bir offset'e
# ERİŞİLDİĞİNİ sayar ama STORE (lvalue) mü LOAD (rvalue) mu ayırmaz. Bir çıktı-
# tamponuna (`*(T*)(param+off) = digest`) baskın YAZMA yapılıyorsa bile "≥3 offset
# → ctx" kuralına takılır (belgelenmiş resbuf→ctx / output→ctx FP kök sebebi).
# Aşağıdaki iki helper offset erişimini yönüne göre ayırır: bir deref'in hemen
# sağında (boşlukları atlayarak) `=` var ve `==` DEĞİLSE STORE (write), aksi
# halde LOAD (read). Cephe 1c (disambiguation) için de yön metadata'sı üretir.
_PTR_CAST_RE = r"\*\s*\([^()]*\)\s*"  # *(T *)  — cast, iç içe parantez yok


def _param_offset_directions(body: str, esc: str) -> tuple[set[str], set[str]]:
    """param'ın sabit-offset erişimlerini (writes, reads) offset kümesi olarak ayır.

    WRITE = deref/index/arrow'un hemen sağında düz atama (`=`, `==` değil).
    READ  = diğer tüm bağlamlar (koşul, RHS, alt-ifade, fonksiyon argümanı).
    `memcpy(param, ..)` (dst=arg0) → yazma; `memcpy(dst, param, ..)` (src=arg1)
    → okuma sinyali de dahildir (offset yerine sentetik "mem" etiketiyle).

    Yalnız yön kararına yardımcı; isim üretmez. `_param_fixed_offsets` ile aynı
    offset alfabesini (0 / sayı / arrow) kullanır ki iki sayım karşılaştırılabilsin.
    """
    writes: set[str] = set()
    reads: set[str] = set()
    # (regex, offset-kaynağı) — 0: offset "0", "arrow": ok erişimi, 1: grup(1)
    access_res: list[tuple[re.Pattern[str], object]] = [
        # *(T *)(param + off)  — cast'li offset deref
        (re.compile(_PTR_CAST_RE + r"\(\s*" + esc + r"\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)"), 1),
        # *(T *)param  — cast'li offset 0
        (re.compile(_PTR_CAST_RE + esc + r"\b"), 0),
        # param[idx]  — sabit indeks
        (re.compile(esc + r"\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]"), 1),
        # *param  — çıplak offset 0
        (re.compile(r"\*\s*" + esc + r"\b"), 0),
        # param->field  — ok erişimi
        (re.compile(esc + r"\s*->\s*[A-Za-z_]\w*"), "arrow"),
    ]
    for rx, grp in access_res:
        for m in rx.finditer(body):
            if grp == 0:
                off = "0"
            elif grp == "arrow":
                off = "arrow"
            else:
                off = m.group(1)
            tail = body[m.end():m.end() + 3].lstrip()
            if tail.startswith("=") and not tail.startswith("=="):
                writes.add(off)
            else:
                reads.add(off)
    # mem-kopya: param dst (arg0) → yazma, param src (arg1) → okuma
    if re.search(_MEMFUNC + r"\s*\(\s*" + esc + r"\b", body) or \
            re.search(_MEMFUNC + r"\s*\(\s*" + esc + r"\s*\+", body):
        writes.add("mem")
    if re.search(_MEMFUNC + r"\s*\([^,;]*,\s*" + esc + r"\b", body):
        reads.add("mem")
    return writes, reads


def _param_has_computed_write(body: str, esc: str) -> bool:
    """param'a yapılan store'lardan en az biri SABİT-OLMAYAN (hesaplanmış) değer mi?

    Ayırt edici (kök gözlem): `*_init_ctx` bir struct'a SABİT başlangıç değerleri
    yazar (`*param_1 = 0x67452301`) — bu bir CTX başlatmadır, çıktı tamponu değil
    (GT = ctx). Gerçek çıktı tamponu HESAPLANMIŞ değer yazar (`*(uint*)(buf+4) =
    uVar2`). Bu ayrım, saf-yazma init-ctx'i yanlışlıkla output sanıp silmeyi
    (regresyon) önler: 2a yalnız hesaplanmış-yazma varsa ateşlenir.
    """
    store_res = [
        _PTR_CAST_RE + r"\(\s*" + esc + r"\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)\s*=(?!=)\s*([^;]+);",
        _PTR_CAST_RE + esc + r"\s*=(?!=)\s*([^;]+);",
        esc + r"\s*\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*\]\s*=(?!=)\s*([^;]+);",
        r"\*\s*" + esc + r"\s*=(?!=)\s*([^;]+);",
        esc + r"\s*->\s*\w+\s*=(?!=)\s*([^;]+);",
    ]
    for pat in store_res:
        for m in re.finditer(pat, body):
            rhs = m.group(1).strip()
            if not re.fullmatch(r"0x[0-9a-fA-F]+|\d+", rhs):
                return True  # değişken/ifade = hesaplanmış çıktı
    return False


def _param_write_offsets(body: str, esc: str) -> set[str]:
    """param'a YAZILAN (lvalue store) ayrık offset kümesi (çıktı-tamponu sinyali)."""
    return _param_offset_directions(body, esc)[0]


def _param_read_offsets(body: str, esc: str) -> set[str]:
    """param'dan OKUNAN (rvalue load) ayrık offset kümesi (girdi/state sinyali)."""
    return _param_offset_directions(body, esc)[1]


def _split_top_level_commas(blob: str) -> list[str]:
    """Virgülle böl AMA parantez/köşeli/süslü içindeki virgülleri sayma
    (fonksiyon-pointer parametreleri `void (*)(int,int)` bölünmesin)."""
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in blob:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def _param_is_iterated(body: str, esc: str) -> bool:
    """param DEĞİŞKEN indeks/offset ile geziliyor mu (veri tamponu sinyali):
    param[i] veya param + i (i sabit değil)."""
    return bool(
        re.search(esc + r"\s*\[\s*[A-Za-z_]", body)
        or re.search(esc + r"\s*\+\s*[A-Za-z_]", body)
    )


_MEMFUNC = (r"(?:memcpy|memmove|memset|memcmp|strcpy|strncpy|strcat"
            r"|memcpy_chk|memmove_chk|memset_chk)")


def _param_is_buffer_scalar(body: str, esc: str) -> bool:
    """Scalar (ulong/long) param aslında veri-pointer'ı mı: GERÇEK deref
    (*(T*)param / *param) VEYA bir mem/str kopya fonksiyonunda POINTER
    pozisyonunda (arg0/arg1 = dst/src) geçiyor.

    KISIT/OVERFIT KORUMASI (2026-07-16):
      - `a + b` düz aritmetiğini KAPSAMAZ (add(a,b)'nin 'a'sını buf sanma tuzağı).
      - mem-fonksiyonun BOYUT arg'ını (arg2+) KAPSAMAZ (len'i buf sanma tuzağı) —
        yalnız ilk iki argümanı (dst/src) pointer sayarız. Boyut param'ı zaten
        _param_has_size_usage ile len'e gider (bu fonksiyondan ÖNCE denenir)."""
    if re.search(r"\*\s*\([^)]*\)\s*\(?\s*" + esc + r"\b", body):  # *(T *)param / *(T*)(param+..)
        return True
    if re.search(r"\*\s*" + esc + r"\b", body):                    # *param
        return True
    if re.search(_MEMFUNC + r"\s*\(\s*" + esc + r"\b", body):      # memfunc(param, ...) = dst
        return True
    if re.search(_MEMFUNC + r"\s*\([^,;]*,\s*" + esc + r"\b", body):  # memfunc(x, param, ...) = src
        return True
    return False


def _param_has_size_usage(body: str, esc: str) -> bool:
    """param bir uzunluk/sayaç gibi kullanılıyor mu (scalar için):
    döngü sınırı (< param / param <), boyut aritmetiği (param/4, (uint)param,
    param>>0x20 — 64-bit boyutun üst yarısı), azaltma (param--), blok maskesi
    (param & 0x..c0). Klasik `n--` / `for i<n` sezgisi."""
    return bool(
        re.search(r"[<>]=?\s*" + esc + r"\b", body)          # X <= param
        or re.search(r"\b" + esc + r"\s*[<>]=?", body)        # param < X
        or re.search(r"\b" + esc + r"\s*/\s*\d", body)        # param / 4
        or re.search(r"\(\s*uint\s*\)\s*" + esc + r"\b", body)  # (uint)param (64->32 boyut)
        or re.search(r"\b" + esc + r"\s*>>\s*0x", body)       # param >> 0x20
        or re.search(r"\b" + esc + r"\s*--", body)            # param--
        or re.search(r"--\s*" + esc + r"\b", body)            # --param
        or re.search(r"\b" + esc + r"\s*&\s*0x[0-9a-fA-F]*c0\b", body)  # param & 0x..c0 (blok)
    )


def _classify_body_param(body: str, pname: str, is_ptr: bool
                         ) -> tuple[str, float, str] | None:
    """param_N'in KULLANIMINDAN (name, confidence, reason) çıkar. None = sinyal yok.

    Öncelik (domain-bağımsız, savunulabilir):
      pointer + >=3 ayrık sabit offset  -> ctx  (struct/context state pointer'ı)
      pointer + iterasyon / >=1 offset   -> buf  (veri tamponu)
      scalar  + >=3 ayrık sabit offset   -> ctx  (long/ulong struct tabanı)
      scalar  + boyut/döngü kullanımı     -> len  (uzunluk/sayaç)
      scalar  + iterasyon                 -> buf
    Ölçüm eşleşmesi: ctx≡{context,state}, buf≡{buffer,data,bytes}, len≡{length,
    size,count,num} (tests/benchmark/metrics.py SEMANTIC_EQUIV) — jenerik ad
    yeterli, tam kaynak adı gerekmez.
    """
    esc = re.escape(pname)
    offsets = _param_fixed_offsets(body, esc)
    iterated = _param_is_iterated(body, esc)
    if is_ptr:
        if len(offsets) >= 3:
            # Cephe 1b — Katman 2a (yön kapısı, YALNIZ pointer param):
            # ≥3 offset "ctx" demek için gerekli ama YETERLİ DEĞİL. Offset'e
            # baskın YAZMA yapılıyorsa (writes>=2 AND reads<=1) bu bir ÇIKTI
            # tamponudur, state ctx'i DEĞİL → yanlış "ctx" üretmektense param_N
            # bırak (None). Belgelenmiş output→ctx FP'lerini siler; precision'ı
            # korur (missing < wrong). `out` ETİKETİ ÜRETMEZ (o Katman 2b, kapsam
            # dışı). Karışık kullanım (hem yaz hem oku = inout state) → eski ctx
            # davranışı (güvenli varsayılan). Scalar'da output çıkarımı YAPILMAZ
            # (çok gürültülü — bu dal yalnız is_ptr).
            writes = _param_write_offsets(body, esc)
            reads = _param_read_offsets(body, esc)
            # Baskın yazma + HESAPLANMIŞ değer = çıktı tamponu → ctx DEME.
            # Sabit-init (`*_init_ctx` struct başlatma) baskın-yazma AMA sabit
            # değer → GERÇEK ctx (GT), silme (regresyon koruması).
            if (len(writes) >= 2 and len(reads) <= 1
                    and _param_has_computed_write(body, esc)):
                return None  # baskın hesaplanmış yazma → çıktı tamponu
            return ("ctx", 0.42, f"pointer struct erişimi ({len(offsets)} ayrık offset)")
        if iterated or len(offsets) >= 1:
            return ("buf", 0.38, "pointer veri tamponu (iterasyon/deref)")
        return None
    # scalar: boyut (len) önce — mem-fonksiyon boyut arg'ı buf'a kaçmasın.
    # NOT: scalar için `param + var` (düz aritmetik, ör. add(a,b)) buf SAYILMAZ;
    # yalnız gerçek deref / mem-kopya arg'ı buf olur (overfit koruması).
    if len(offsets) >= 3:
        return ("ctx", 0.40, f"scalar struct tabanı ({len(offsets)} ayrık offset)")
    if _param_has_size_usage(body, esc):
        return ("len", 0.42, "boyut/döngü aritmetiği")
    if _param_is_buffer_scalar(body, esc):
        return ("buf", 0.35, "scalar veri-pointer (deref/mem-kopya)")
    return None


# ---------------------------------------------------------------------------
# Cephe 1b — Alg 1 (pass-through miras) yardımcıları — module-level
# ---------------------------------------------------------------------------

# Miras için minimum KAYNAK (callee param) güveni. 0.40 altı sinyaller gürültülü
# (scalar buf 0.35 vb.) → zayıf kaynak zayıf miras = hata yayılımı. Tasarım §6.2.
_PASSTHROUGH_MIN_SOURCE_CONF = 0.40
# Miras sönümlemesi: her hop conf × bu (uzak komşu = daha az güven; min_confidence
# tabanı 4-5 hop'ta doğal ölüm sağlar → sonsuz zincir precision katili olamaz).
_PASSTHROUGH_DAMPING = 0.85
# Transitif zincir için fixed-point üst sınırı (fixture'da en derin zincir 3 hop).
_PASSTHROUGH_MAX_ROUNDS = 5


def _extract_sig_params(body: str, fname: str) -> list[tuple[str, bool]] | None:
    """Fonksiyon gövdesindeki imzadan (pozisyon sırasıyla) [(param_adı, is_ptr)]
    çıkar. Variadic (`...`) veya ayrıştırılamaz imza → None (pozisyon güvensiz).

    `_strategy_body_param_naming`'in imza-çıkarma mantığıyla aynı çıpayı kullanır
    (fonksiyon adına bağlı, docstring/@param yorumlarını atlar). P12c: imza dengeli
    parantezle okunur (`_signature_params_blob`); dönüş tipi önceki satırda, köşeli parantezli
    (`undefined1  [16]`) ya da `ns::` nitelemeli imzalar da ayrıştırılır.
    """
    raw = _signature_params_blob(body, fname)
    if raw is None:
        return None
    blob = raw.strip()
    if not blob or blob == "void":
        return []
    if "..." in blob:
        return None  # variadic → pozisyon kayması riski, propagasyona kapalı
    params: list[tuple[str, bool]] = []
    for part in _split_top_level_commas(blob):
        part = part.strip()
        if not part:
            continue
        toks = re.findall(r"[A-Za-z_]\w*", part.replace("*", " "))
        if not toks:
            return None  # ayrıştırılamayan parça → tüm imzaya güvenme
        params.append((toks[-1], "*" in part))
    return params


def _build_param_alias(body: str) -> dict[str, str]:
    """Caller gövdesinde `local_X = param_N;` copy-propagation alias'ı kur.

    O0 codegen her param'ı stack'e döküp reload eder (`local_18 = param_1;`),
    çağrı argümanı doğrudan param_N değil local kopyasıdır. Bu harita argümanı
    param'a geri çözer. GUARD: local_X birden fazla kez atanıyorsa (yeniden-
    kullanılan slot) alias'a GÜVENME (tasarım §6.2 #4).
    """
    alias: dict[str, str] = {}
    # RHS TAM olarak param_N olmalı (deyim `;` ile bitmeli). `local = param + 4`,
    # `local = param->f`, `local = param == 0` SAF KOPYA DEĞİLDİR — local param'ın
    # kendisi değil türevidir; bunları alias sayarsak yanlış miras yayılır
    # (precision katili). Cast'li kopya (`local = (ulong)param`) zaten `=` sonrası
    # `(` geldiği için eşleşmez → alias kurulmaz (güvenli-atla).
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*(param_\d+)\s*;", body):
        lhs, rhs = m.group(1), m.group(2)
        if lhs == rhs or _GHIDRA_AUTO_PARAM.match(lhs):
            continue
        # lhs kaç kez atanıyor? (tek düz atama = güvenilir alias)
        n = len(re.findall(r"\b" + re.escape(lhs) + r"\s*=(?!=)", body))
        if n == 1:
            alias[lhs] = rhs
    return alias


# ---------------------------------------------------------------------------
# HZ-7a: düzenli ifade deseni önbelleği ve satır ön süzgeci (çıktıyı değiştirmez)
# ---------------------------------------------------------------------------
# `_strategy_dataflow` ve `_strategy_local_var_naming` her (değişken, desen) çifti için
# şablondaki ``PARAM``'ı ``re.escape(ad)`` ile değiştirip yeniden derliyordu: seri profilde
# 3,68 M derleme, yeniden kurmanın %50,5'i (HIZ BULGULAR §3). ``re``'nin kendi önbelleği
# (512 girdi) bu kadar farklı desenle taştığı için sabit desenler bile yeniden derleniyordu.
# Aynı şablon metni + aynı ad her zaman aynı desen metnini verir; derlenmiş ifade süreç
# içinde saklanınca sonuç değişmez. Anahtar şablonun METNİ ve ad: iki listenin sıra
# numaraları çakışır, ``id`` ise nesne ölünce yeniden kullanılabilir. Sözlük süreç
# başınadır (işçi süreçleri kendi sözlüğünü kurar). Girdi sayısı ``perf.desen_onbellegi_
# ust_sinir``'a varınca sözlük temizlenir: sonuç değişmez, yalnız yeniden derlenir.
# Derlenemeyen desen de "derlenemedi" olarak saklanır ve her istekte aynı ``re.error``
# yeniden yükseltilir (çağıranın bugünkü hata yolu aynen işler).
_OZEL_DESEN_ONBELLEGI: dict[tuple[str, str], Any] = {}
_OZEL_DESEN_SAYAC: dict[str, int] = {"isabet": 0, "derleme": 0, "hata": 0, "temizleme": 0}
# Şablon metni -> satır ön süzgeci uygulanabilir mi (``_ozel_desen_suzgec_uygun``).
_OZEL_DESEN_SUZGEC: dict[str, bool] = {}
# ``PARAM``'ın yerine konan iki karakterlik işaret (şablon metinlerinde geçmez). İki karakter:
# karakter sınıfı (``[PARAM]``) ya da adın son karakterine uygulanan niceleyici (``PARAM?``)
# çifti ayırır; ayrılmış çift zorunlu konum sayılmaz.
_OZEL_DESEN_ISARET = "\ue000\ue001"
_OZEL_DESEN_DERLENEMEDI = "derlenemedi"


def _ozel_desen(kalip: "re.Pattern[str] | str", ad: str, ust_sinir: int) -> "re.Pattern[str]":
    """Şablondaki ``PARAM``'ı ``re.escape(ad)`` ile değiştirilmiş derlenmiş desen (önbellekli).

    Bugünkü ``re.compile(kalip.pattern.replace("PARAM", re.escape(ad)))`` ile aynı desen
    metni derlenir (şablonun bayrakları o çağrıda da kullanılmıyordu). Derlenemezse aynı
    ileti / desen / konumla ``re.error`` yükselir; hata da önbelleğe girer.
    """
    kalip_metni = kalip if isinstance(kalip, str) else kalip.pattern
    anahtar = (kalip_metni, ad)
    sonuc = _OZEL_DESEN_ONBELLEGI.get(anahtar)
    if sonuc is None:
        if len(_OZEL_DESEN_ONBELLEGI) >= ust_sinir:
            _OZEL_DESEN_ONBELLEGI.clear()
            _OZEL_DESEN_SAYAC["temizleme"] += 1
        try:
            sonuc = re.compile(kalip_metni.replace("PARAM", re.escape(ad)))
            _OZEL_DESEN_SAYAC["derleme"] += 1
        except re.error as hata:
            sonuc = (_OZEL_DESEN_DERLENEMEDI, hata.msg, hata.pattern, hata.pos)
            _OZEL_DESEN_SAYAC["hata"] += 1
        _OZEL_DESEN_ONBELLEGI[anahtar] = sonuc
    else:
        _OZEL_DESEN_SAYAC["isabet"] += 1
    if type(sonuc) is tuple:
        raise re.error(sonuc[1], sonuc[2], sonuc[3])
    return sonuc


def _ozel_desen_suzgec_uygun(kalip: "re.Pattern[str] | str") -> bool:
    """Satır ön süzgeci bu şablonda doğru mu: ``PARAM`` tam bir kez ve zorunlu konumda.

    Koşul sağlanırsa desenin her eşleşmesi ``re.escape(ad)``'ın eşlediği metni, yani adın
    kendisini içerir; adı içermeyen satır eşleşemez ve atlanabilir. Zorunlu konum: dizinin
    üst düzeyi ya da içinden geçilen grup / atomik grup / en az bir kez yinelenen öğe
    (seçenek, ileri / geri bakış, koşullu grup, en az sıfır kez yinelenen öğe ve karakter
    sınıfı zorunlu sayılmaz). Büyük / küçük harf duyarsız şablonda uygulanmaz. Koşulu
    sağlamayan şablon süzgeçsiz aranır. Sonuç şablon metni başına bir kez hesaplanır.
    """
    kalip_metni = kalip if isinstance(kalip, str) else kalip.pattern
    uygun = _OZEL_DESEN_SUZGEC.get(kalip_metni)
    if uygun is None:
        uygun = _param_zorunlu_tek(kalip_metni)
        _OZEL_DESEN_SUZGEC[kalip_metni] = uygun
    return uygun


def _param_zorunlu_tek(kalip_metni: str) -> bool:
    if kalip_metni.count("PARAM") != 1 or any(c in kalip_metni for c in _OZEL_DESEN_ISARET):
        return False
    import re._constants as _rc
    import re._parser as _rp

    try:
        agac = _rp.parse(kalip_metni.replace("PARAM", _OZEL_DESEN_ISARET))
    except (re.error, RecursionError, OverflowError, ValueError):
        return False
    if agac.state.flags & re.IGNORECASE:
        return False
    ilk, ikinci = (ord(c) for c in _OZEL_DESEN_ISARET)

    def _zorunlu(dizi: Any) -> bool:
        ogeler = list(dizi)
        for i, (op, av) in enumerate(ogeler):
            if op == _rc.LITERAL:
                # İşaretin iki karakteri aynı dizide art arda, iki ayrı LITERAL olmalı.
                if av == ilk and i + 1 < len(ogeler) and ogeler[i + 1] == (_rc.LITERAL, ikinci):
                    return True
            elif op == _rc.SUBPATTERN:
                _grup, ekle, _sil, alt = av
                if not (ekle & re.IGNORECASE) and _zorunlu(alt):
                    return True
            elif op == _rc.ATOMIC_GROUP:
                if _zorunlu(av):
                    return True
            elif op in (_rc.MAX_REPEAT, _rc.MIN_REPEAT, _rc.POSSESSIVE_REPEAT):
                en_az, _en_cok, alt = av
                if en_az >= 1 and _zorunlu(alt):
                    return True
        return False

    return _zorunlu(agac.data)


def _ozel_desen_ust_siniri(config: Any) -> int:
    """``perf.desen_onbellegi_ust_sinir`` (geçersizse alanın öntanımı)."""
    from karadul.config import PerfConfig

    deger = getattr(getattr(config, "perf", None), "desen_onbellegi_ust_sinir", None)
    if isinstance(deger, bool) or not isinstance(deger, int):
        return PerfConfig.desen_onbellegi_ust_sinir
    return deger


# ---------------------------------------------------------------------------
# ProcessPoolExecutor worker fonksiyonlari -- module-level (pickle edilebilir)
# ---------------------------------------------------------------------------

# Her worker process'te global olarak tutulan CVariableNamer instance'i.
# _init_heuristic_worker tarafindan doldurulur (initializer pattern).
_worker_namer: "CVariableNamer | None" = None


def _init_heuristic_worker(
    config: "Config",
    min_confidence: float,
    func_bodies: dict[str, str],
    string_refs_by_func: dict[str, list[str]],
    callee_names: dict[str, set[str]],
    caller_names: dict[str, set[str]],
    call_graph_in: dict[str, int],
    call_graph_out: dict[str, int],
    functions: dict[str, "_FunctionInfo"],
    func_by_name: dict[str, "_FunctionInfo"],
    strings: list["_StringRef"],
    silenced_subchannels: frozenset[str] = frozenset(),
) -> None:
    """Her worker process'te bir kez calisir, read-only state'i kurar.

    CVariableNamer instance'i __new__ ile olusturulur (overhead yok),
    read-only alanlar set edilir.  Her worker kendi candidates dict'ini
    tutar -- shared state YOK, sonuclar ana process'e donduruluyor.
    ``silenced_subchannels``: ana sürecin susan alt kanalları (P12d: string_context
    stratejisi okur; aday listesi işçide süzülmez, süzgeç ana süreçte).
    """
    global _worker_namer
    namer = CVariableNamer.__new__(CVariableNamer)
    namer._config = config
    namer._min_confidence = min_confidence
    namer._func_bodies = func_bodies
    namer._string_refs_by_func = string_refs_by_func
    namer._callee_names = callee_names
    namer._caller_names = caller_names
    namer._call_graph_in = call_graph_in
    namer._call_graph_out = call_graph_out
    namer._functions = functions
    namer._func_by_name = func_by_name
    namer._strings = strings
    namer._silenced_subchannels = frozenset(silenced_subchannels)
    namer._candidates = {}
    namer._candidates_lock = threading.Lock()
    _worker_namer = namer


def _run_heuristics_worker(
    func_info: "_FunctionInfo",
) -> "tuple[str | None, dict[str, list[_NamingCandidate]]]":
    """Tek bir fonksiyon icin heuristik stratejileri calistir (process-safe).

    ProcessPoolExecutor icin module-level fonksiyon.  Global _worker_namer
    uzerinde stratejileri calistirir, sonra biriken candidates dict'ini
    dondurur.

    Returns:
        (error_name_or_none, {key: [NamingCandidate, ...]})
        Hata yoksa error_name None.
    """
    assert _worker_namer is not None, "_init_heuristic_worker cagirilmadi"
    namer = _worker_namer
    # Her cagri oncesi candidates temizle -- tek fonksiyon isleniyor
    namer._candidates.clear()
    try:
        namer._strategy_symbol(func_info)
        namer._strategy_string_context(func_info)
        namer._strategy_api_call(func_info)
        namer._strategy_call_graph(func_info)
        namer._strategy_dataflow(func_info)
        namer._strategy_type_based(func_info)
        namer._strategy_api_param_propagation(func_info)
        namer._strategy_body_param_naming(func_info)
        namer._strategy_fortran_in_stack(func_info)
        namer._strategy_local_var_naming(func_info)
        # candidates'i kopyala ve dondur (clear oncesi)
        result = dict(namer._candidates)
        return (None, result)
    except Exception as exc:
        result = dict(namer._candidates)
        return (func_info.name, result)


# ---------------------------------------------------------------------------
# Ana sinif
# ---------------------------------------------------------------------------

class CVariableNamer:
    """Ghidra decompiled C kodundaki otomatik isimleri anlamli isimlere ceviren sinif.

    9 heuristik + 1 ML strateji kullanir (symbol, string-context, api-call,
    call-graph, dataflow, type-based, api-param, local-var-naming,
    llm4decompile). Her strateji bir confidence degeri dondurur,
    en yuksek confidence'li isim secilir.

    Args:
        config: Merkezi konfigurasyon (Config).
        min_confidence: Bu esik altindaki oneriler uygulanmaz. Varsayilan 0.15.
        record_provenance: Isim kokeni kaydini (naming_provenance.json)
            naming_map.json'un yanina yaz. Ad secimini etkilemez; kapatmak
            yalniz bu dosyayi uretmemek demektir. Varsayilan acik.
        silenced_subchannels: Genel adlarda adayı atılacak ``string_context``
            alt kanalları (``tarif.alt_kanal`` adları). Öntanımlı boş: süzgeç
            kapalı, davranış değişmez. Kümeyi hat verir; kullanıcı ayarı değil.
        global_min_confidence: Genel adlara (FUN_, DAT_ ...) uygulanan ürün
            eşiği; en iyi adayı bunun altında kalan anahtar ad almaz. Öntanımlı
            ``None``: uygulanmaz. Yerel adlar (parametre, yerel değişken)
            etkilenmez.
    """

    # v1.5.5: Global prefix'ler -- bu prefix'li isimler TUM dosyalarda ayni
    # sekilde rename edilir (scope-independent). Fonksiyon-lokal degiskenler
    # (param_N, local_XX, iVar1 vb.) ise fonksiyon bazli scope'lanir.
    _GLOBAL_PREFIXES = ("DAT_", "FUN_", "PTR_", "switchD_", "caseD_", "thunk_")

    def __init__(
        self,
        config: Config,
        min_confidence: float = 0.15,
        record_provenance: bool = True,
        *,
        silenced_subchannels: frozenset[str] | None = None,
        global_min_confidence: float | None = None,
    ) -> None:
        self._config = config
        self._min_confidence = min_confidence
        self._record_provenance = record_provenance
        self._silenced_subchannels: frozenset[str] = frozenset(silenced_subchannels or ())
        unknown = self._silenced_subchannels - set(_alt_kanal.SUBCHANNEL_NAMES)
        if unknown:
            raise ValueError(f"bilinmeyen alt kanal: {sorted(unknown)}")
        self._global_min_confidence = global_min_confidence
        # GK-AD4: yerel / parametre adı kapısı (``analysis.yerel_ad_esigi``; öntanım kapalı).
        self._yerel_ad_kipi = _yerel_ad.yerel_ad_esigi_kipi(config)
        # B2I: ad kararını değiştiren kurallar (``binary_reconstruction.b2i_kurallari``; öntanım boş).
        self._b2i: frozenset[str] = b2i_kurallari(config)

        # Dahili state -- analyze_and_rename sirasinda doldurulan
        self._functions: dict[str, _FunctionInfo] = {}     # address -> info
        self._func_by_name: dict[str, _FunctionInfo] = {}  # name -> info
        self._strings: list[_StringRef] = []
        self._string_refs_by_func: dict[str, list[str]] = {}  # func_addr -> [string_values]
        self._call_graph_in: dict[str, int] = {}   # address -> in_degree
        self._call_graph_out: dict[str, int] = {}  # address -> out_degree
        self._callee_names: dict[str, set[str]] = {}  # func_addr -> {callee_names}
        self._caller_names: dict[str, set[str]] = {}  # func_addr -> {caller_names}

        # C kodunun fonksiyon body'lerini tutar: func_name -> body_text
        self._func_bodies: dict[str, str] = {}

        # Sonuc: tum naming candidate'lar
        self._candidates: dict[str, list[_NamingCandidate]] = {}  # old_name -> [candidates]

        # Thread-safe erisim icin lock (_candidates dict'e concurrent yazim)
        self._candidates_lock = threading.Lock()

    @staticmethod
    def _string_sub_channel(cand: _NamingCandidate) -> str | None:
        """``string_context`` adayının alt kanalı (ürün sınıflayıcısı); öbür stratejilerde None.

        Sınıflanan dört alan köken kaydına yazılanlarla aynıdır; ad, çakışma ekinden
        önceki addır (N0b'nin sınıfladığı alanlar).
        """
        if cand.strategy != _alt_kanal.STRATEGY:
            return None
        return _alt_kanal.classify(
            evidence=cand.evidence or "", name=cand.new_name or "",
            code_path=cand.code_path or "", evidence_origin=cand.evidence_origin or "",
        )

    def _silence_candidates(
        self, silenced: frozenset[str], prov: _ProvenanceRecorder | None,
    ) -> dict[str, int]:
        """Genel anahtarlarda, alt kanalı ``silenced`` içinde olan string_context adaylarını at.

        Yerel anahtarlar (``fonksiyon::ad``) ve öbür stratejilerin adayları dokunulmadan kalır.
        Bütün adayları atılan anahtar ``all_candidates_silenced`` diye sayılır. Dönen sözlük:
        alt kanal → atılan aday sayısı.
        """
        dropped: dict[str, int] = {}
        for key in sorted(self._candidates):
            if "::" in key:
                continue
            cands = self._candidates[key]
            if not cands:
                continue
            kept: list[_NamingCandidate] = []
            for cand in cands:
                sub = self._string_sub_channel(cand)
                if sub is not None and sub in silenced:
                    dropped[sub] = dropped.get(sub, 0) + 1
                else:
                    kept.append(cand)
            if not kept and prov is not None:
                ordered = sorted(cands, key=lambda c: c.confidence, reverse=True)
                prov.count_eliminated("all_candidates_silenced", key, ordered)
            self._candidates[key] = kept
        return dropped

    @staticmethod
    def _yerel_ad_yazimi(old_name: str, candidates: list[_NamingCandidate]) -> dict[str, Any]:
        """GK-AD4: yerel adın kararı (``yerel_ad_olcumu.yazim_karari``) ve öneri kaydı.

        ``candidates`` güvene göre sıralı (kazanan önce). Sınıf strateji başına en güvenli
        adaylardan (GK-AD2 ile aynı); çelişkide rakip, kazanandan farklı ad veren ilk stratejidir.
        """
        kanallar = _yerel_ad.aday_kanallari((c.strategy, c.new_name) for c in candidates)
        sinif, uzlasan = _yerel_ad.uzlasma_sinifi(kanallar)
        best = candidates[0]
        tur = _yerel_ad.ad_turu(old_name)
        karar = _yerel_ad.yazim_karari(tur, str(best.strategy), sinif, uzlasan)
        rakip = None
        if sinif == _yerel_ad.SINIF_CELISKI:
            rakip = next(((s, a) for s, a in kanallar[1:] if a != str(best.new_name)), None)
        karar["oneri"] = _yerel_ad.oneri_kaydi(
            old_name, str(best.new_name), str(best.strategy), karar, rakip, sinif)
        return karar

    def _b2i_yerel_kurali(self, candidates: list[_NamingCandidate]) -> str | None:
        """B2I: yerel adı öneriye indiren kural (``b2a`` önce) ya da None. ``candidates`` güvene göre
        sıralı (kazanan önce); kanallar strateji başına en güvenli aday (GK-AD2 ile aynı)."""
        kanallar = dict(_yerel_ad.aday_kanallari((c.strategy, c.new_name) for c in candidates))
        a, b = B2I_CELISKI_CIFTI
        if "b2a" in self._b2i and a in kanallar and b in kanallar and kanallar[a] != kanallar[b]:
            return "b2a"
        best = candidates[0]
        if ("b2b" in self._b2i and best.strategy == "api_param"
                and cagri_yerleri_tutarsiz(best.cagri_yerleri)):
            return "b2b"
        return None

    @staticmethod
    def _b2i_yazimi(old_name: str, candidates: list[_NamingCandidate], kural: str) -> dict[str, Any]:
        """B2I: öneriye inen yerel adın kararı ve öneri kaydı (GK-AD4 öneri düzeni + ``b2i_kural``)."""
        kanallar = _yerel_ad.aday_kanallari((c.strategy, c.new_name) for c in candidates)
        sinif, _uzlasan = _yerel_ad.uzlasma_sinifi(kanallar)
        best = candidates[0]
        karar: dict[str, Any] = {"yazim": _yerel_ad.YAZIM_ONERI, "olcum_satiri": f"b2i:{kural}",
                                 "b2i_kural": kural}
        kazanan_ad = str(best.new_name)
        rakip = None
        if sinif == _yerel_ad.SINIF_CELISKI:
            rakip = next(((s, a) for s, a in kanallar[1:] if kazanan_ad != a), None)
        oneri = _yerel_ad.oneri_kaydi(old_name, kazanan_ad, str(best.strategy), karar,
                                      rakip, sinif)
        oneri["b2i_kural"] = kural
        if kural == "b2b":
            oneri[CAGRI_YERLERI_ALANI] = [[a, i, n] for a, i, n in best.cagri_yerleri]
        karar["oneri"] = oneri
        return karar

    def _i1_ele(self) -> int:
        """B2I i1: genel anahtarlarda, kanıt dizgisi adlandırılan işlevden BAŞKA bir işlevde de
        geçen ``oz_ad`` adaylarını at; atılan aday sayısı döner.

        Dizginin geçtiği işlevler: dizgi dökümündeki başvuranlar (``_string_refs_by_func``; anahtar
        adres ya da ad) ∪ gövdelerinde ``"S"`` literali taşıyan işlevler (``_func_bodies``; strateji
        gövde literallerini aynı desenle okur). Yerel anahtarlar ve öbür alt kanallar dokunulmaz.
        """
        def _oz_kanit(c: _NamingCandidate) -> str | None:
            if c.evidence and self._string_sub_channel(c) == _alt_kanal.SUB_OWN_NAME:
                return c.evidence
            return None

        yerler: dict[str, set[str]] = {}
        for key, cands in self._candidates.items():
            if self._is_local_name_key(key):
                continue
            for c in cands:
                s = _oz_kanit(c)
                if s is not None:
                    yerler.setdefault(s, set())
        if not yerler:
            return 0
        for ref, degerler in self._string_refs_by_func.items():
            info = self._functions.get(ref)
            ad = info.name if info is not None else ref
            for v in degerler:
                if v in yerler:
                    yerler[v].add(ad)
        for fname, body in self._func_bodies.items():
            for lit in re.findall(r'"([^"]{3,80})"', body):
                if lit in yerler:
                    yerler[lit].add(fname)
        atilan = 0
        for key in sorted(self._candidates):
            if self._is_local_name_key(key):
                continue
            islev = key.split("::", 1)[0]
            kept: list[_NamingCandidate] = []
            for c in self._candidates[key]:
                s = _oz_kanit(c)
                if s is not None and yerler.get(s, set()) - {islev}:
                    atilan += 1
                else:
                    kept.append(c)
            self._candidates[key] = kept
        return atilan

    @staticmethod
    def _is_local_name_key(key: str) -> bool:
        """Aday anahtarı yerel bir ad mı (parametre, yerel değişken).

        Genel anahtar (``FUN_…``, ``DAT_…``) ve kendi adını değiştiren fonksiyon
        (``ad::ad``; C++ / ObjC simgesi) ikili kapsamlıdır.
        """
        if "::" not in key:
            return False
        func_name, old_name = key.split("::", 1)
        return func_name != old_name

    def _reject_invalid_names(
        self, existing_functions: dict[str, str], prov: _ProvenanceRecorder | None,
        names_by_address: dict[int, str] | None = None,
    ) -> dict[str, int]:
        """Adı geçerli olmayan adayları at (kurallar ve listeler: ``name_validity``).

        Her kapsamda: C tanımlayıcısı olmayan ad, C anahtar sözcüğü, tip adı. Yalnız ikili
        kapsamlı anahtarda: ikilide başka bir fonksiyonun adı (``existing_functions``).
        Liste sırası korunur; kalan adayların seçimi değişmez ve anahtar sıradaki geçerli
        adayıyla yarışır. Bütün adayları atılan anahtar ``all_candidates_invalid_name`` diye
        sayılır. Dönen sözlük: ret nedeni → atılan aday sayısı.
        """
        rejected: dict[str, int] = {}
        for key in sorted(self._candidates):
            cands = self._candidates[key]
            if not cands:
                continue
            local = self._is_local_name_key(key)
            old_name = key.split("::", 1)[1] if "::" in key else key
            own_name = self._own_function_name(old_name, names_by_address or {})
            kept: list[_NamingCandidate] = []
            for cand in cands:
                reason = _name_validity.reject_reason(
                    cand.new_name, local=local,
                    existing_functions=existing_functions, own_name=own_name,
                )
                if reason is None:
                    kept.append(cand)
                    continue
                rejected[reason] = rejected.get(reason, 0) + 1
                if prov is not None:
                    prov.add_rejected_candidate(
                        key, cand, reason,
                        self._collision_owner(cand.new_name, reason, existing_functions))
            if len(kept) == len(cands):
                continue
            if not kept and prov is not None:
                ordered = sorted(cands, key=lambda c: c.confidence, reverse=True)
                prov.count_eliminated("all_candidates_invalid_name", key, ordered)
            self._candidates[key] = kept
        return rejected

    def _existing_function_names(self) -> dict[str, str]:
        """İkilide var olan fonksiyon adları (ad → sahibinin Ghidra adı), ``ghidra_functions.json``
        sırasıyla. İthal fonksiyonun ``_``'siz adı da girer (``name_validity``)."""
        infos = list(self._functions.values()) + list(self._func_by_name.values())
        return _name_validity.existing_function_names(
            (info.name, getattr(info, "is_import", False)) for info in infos)

    def _function_names_by_address(self) -> dict[int, str]:
        """Adres (tam sayı) → Ghidra fonksiyon adı. Onaltılık okunamayan adres atlanır."""
        names: dict[int, str] = {}
        for address, info in self._functions.items():
            try:
                names.setdefault(int(address, 16), info.name)
            except (TypeError, ValueError):
                continue
        return names

    def _own_function_name(self, key: str, names_by_address: dict[int, str]) -> str:
        """Anahtarın gösterdiği fonksiyonun Ghidra adı; bulunamazsa anahtarın kendisi.

        Ön ad anahtarı adresten kurulmuş bir yer tutucu olabilir (``FUN_<adres>``) ve o
        adresteki fonksiyonun Ghidra'da gerçek bir adı bulunabilir (htop: ``FUN_001322e4``
        anahtarına ``full_write`` ön adı; o adresteki fonksiyon zaten ``full_write``). Ad o
        fonksiyonun kendi adıysa çakışma değildir.
        """
        if key in self._func_by_name or not _GHIDRA_AUTO_FUNC.match(key):
            return key
        return names_by_address.get(int(key.split("_", 1)[1], 16)) or key

    def _collision_owner(
        self, name: Any, reason: str, existing_functions: dict[str, str],
    ) -> dict[str, str]:
        """Çakışma nedeninde adın sahibi olan fonksiyon; öbür nedenlerde boş sözlük.

        ``existing_address``: sahibin adresi. ``existing_name``: sahibin Ghidra adı, yalnız
        reddedilen addan farklıysa (ithal adının ``_``'siz hâliyle çakışma).
        """
        if reason != _name_validity.REASON_COLLISION:
            return {}
        owner_name = existing_functions.get(name, "")
        owner: dict[str, str] = {}
        info = self._func_by_name.get(owner_name)
        if info is not None and info.address:
            owner["existing_address"] = info.address
        if owner_name != name:
            owner["existing_name"] = owner_name
        return owner

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze_and_rename(
        self,
        decompiled_dir: Path,
        functions_json: Path,
        strings_json: Path,
        call_graph_json: Path,
        output_dir: Path,
        pre_names: dict[str, str] | None = None,
        xrefs_json: Path | None = None,
        pre_name_meta: dict[str, dict[str, Any]] | None = None,
        phase1_string_candidates: list[dict[str, Any]] | None = None,
    ) -> CNamingResult:
        """Tam pipeline: JSON'lari yukle, stratejileri calistir, C dosyalarini yeniden yaz.

        ``pre_name_meta``: ön adların künyesi (anahtar → ``{kind, name, exact,
        label, ks1}``). Künyedeki ``name`` ön adla aynı değilse künye yok
        sayılır. Verilmezse ön adlar bugünkü gibi işlenir.

        ``phase1_string_candidates`` (P13a / AD-09): Faz 1 çıkarıcısının dizgi
        içeriğinden kurduğu öneriler (``{key, name, confidence, source,
        evidence}``). Ön ad DEĞİLDİR: ``string_context`` adayı olarak eklenir ve
        susturma, ürün eşiği, ad geçerliliği süzgeçlerinden c_namer'ın kendi
        adaylarıyla aynı yoldan geçer. Verilmezse davranış değişmez.

        Args:
            decompiled_dir: Ghidra'dan gelen decompiled .c dosyalari dizini.
            functions_json: ghidra_functions.json yolu.
            strings_json: ghidra_strings.json yolu.
            call_graph_json: ghidra_call_graph.json yolu.
            output_dir: Isimlendirilmis C dosyalarinin yazilacagi dizin.
            pre_names: BinaryNameExtractor'dan gelen isimlendirmeler (opsiyonel).
            xrefs_json: ghidra_xrefs.json yolu (opsiyonel). Varsa string
                referanslarini ve callee bilgilerini fonksiyon bazinda yukler.

        Returns:
            CNamingResult: Tam sonuc.
        """
        errors: list[str] = []

        # 1. JSON dosyalarini yukle
        try:
            self._load_functions(functions_json)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            errors.append(f"ghidra_functions.json yuklenemedi: {exc}")
            logger.error("Functions JSON hatasi: %s", exc)
        # GK-AD1: imza işleme açık koşuda parametre üst verisi işlenmiş imzadan gelir.
        self._imza_isleme_acik = _static_yolu(functions_json, IMZA_ISLEME_RAPORU) is not None
        if self._imza_isleme_acik:
            for info in self._functions.values():
                info.imza_isleme = True
        # ADK (S-2c AD): dönüş daraltma geçişinin işlediği işlevlerde parametre üst verisi de
        # imza işlemesinden gelir: kapı işlev başına açılır (bu işlevlerde kanıt satırı, öbürlerinde
        # ad). İşçi kapısı ``info.imza_isleme``'yi, ana süreç kapısı ``_imza_isleme_acik`` + işlev
        # başına alanı okur; ikisi aynı kararı verir. Rapor yoksa (bayrak kapalı) hiçbir şey olmaz.
        self._donus_daraltma_islev = 0
        if not self._imza_isleme_acik:
            dar = _daraltilan_islevler(_static_yolu(functions_json, *DONUS_DARALTMA_YOLU))
            for info in self._functions.values():
                if dar and _adres_anahtari(info.address) in dar:
                    info.imza_isleme = True
                    self._donus_daraltma_islev += 1
            self._imza_isleme_acik = self._donus_daraltma_islev > 0
        # GK-AD1: yerel ad çakışma ekinin sırası depolama kimliğinden.
        self._yerel_kimlik = _yerel_kimlikler(
            _static_yolu(functions_json, *YUKSEK_DEGISKEN_DOKUMU),
        )

        try:
            self._load_strings(strings_json)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            errors.append(f"ghidra_strings.json yuklenemedi: {exc}")
            logger.error("Strings JSON hatasi: %s", exc)

        try:
            self._load_call_graph(call_graph_json)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            errors.append(f"ghidra_call_graph.json yuklenemedi: {exc}")
            logger.error("Call graph JSON hatasi: %s", exc)

        # Xrefs dosyasi varsa yukle (string_refs_by_func'u zenginlestirir)
        if xrefs_json is not None:
            try:
                self._load_xrefs(xrefs_json)
            except (OSError, json.JSONDecodeError, KeyError) as exc:
                errors.append(f"ghidra_xrefs.json yuklenemedi: {exc}")
                logger.warning("Xrefs JSON hatasi (atlaniyor): %s", exc)

        # Fonksiyon yoksa yapacak bir sey yok
        if not self._functions:
            return CNamingResult(
                success=False,
                errors=errors or ["Hicbir fonksiyon bilgisi yuklenemedi"],
            )

        # 2. C dosyalarini oku, fonksiyon body'lerini cikar
        c_files = sorted(decompiled_dir.glob("*.c")) if decompiled_dir.exists() else []
        if not c_files:
            errors.append(f"Decompiled C dosyasi bulunamadi: {decompiled_dir}")
            return CNamingResult(success=False, errors=errors)

        logger.info(
            "C namer basliyor: %d fonksiyon, %d string, %d C dosyasi",
            len(self._functions),
            len(self._strings),
            len(c_files),
        )

        # v1.2.2: Dosya okuma + body extraction paralel (10 P-core)
        def _read_and_extract(c_file: Path) -> tuple[str, str | None]:
            try:
                content = c_file.read_text(encoding="utf-8", errors="replace")
                return (content, None)
            except OSError as exc:
                return ("", f"C dosyasi okunamadi: {c_file.name}: {exc}")

        with ThreadPoolExecutor(max_workers=CPU_PERF_CORES) as pool:
            read_results = list(pool.map(_read_and_extract, c_files))

        for content, err in read_results:
            if err:
                errors.append(err)
            elif content:
                self._extract_function_bodies(content)

        # 3. Her fonksiyon icin 9 stratejiyi calistir (paralel -- ProcessPool, GIL bypass)
        self._candidates.clear()

        func_list = list(self._functions.values())
        total_funcs = len(func_list)
        num_workers = min(CPU_PERF_CORES, os.cpu_count() or CPU_PERF_CORES)
        logger.info(
            "Paralel strateji baslatiyor: %d fonksiyon, %d process (ProcessPool)",
            total_funcs, num_workers,
        )

        # --- Heuristik stratejiler (1-9) paralel (ProcessPoolExecutor) ---
        # Her worker process'te _init_heuristic_worker ile CVariableNamer
        # instance'i olusturulur.  Read-only veriler initargs ile aktarilir.
        # Her worker _run_heuristics_worker ile tek fonksiyon isler,
        # kendi candidates dict'ini dondurur.  Ana process merge eder.
        processed = 0
        failed = 0

        # callee_names dict'inde set'ler var -- set pickle edilebilir, OK
        initargs = (
            self._config,
            self._min_confidence,
            self._func_bodies,
            self._string_refs_by_func,
            self._callee_names,
            self._caller_names,
            self._call_graph_in,
            self._call_graph_out,
            self._functions,
            self._func_by_name,
            self._strings,
            getattr(self, "_silenced_subchannels", frozenset()),
        )

        # Belirlenimcilik (G9 / OL-7): isci sonuclari bitis (as_completed)
        # sirasiyla DEGIL, gonderim (func_list) sirasiyla birlestirilir. Bitis
        # sirasi zamanlamaya bagli; anahtar sirasini (cakisma son ekleri) ve
        # farkli iscilerden gelen esit guvenli adaylarin sirasini belirliyordu.
        # Aday kumesi ve karar kurallari degismez; yalniz sira sabitlenir.
        done_by_index: dict[int, dict[str, list[_NamingCandidate]]] = {}
        errors_by_index: dict[int, list[str]] = {}
        pool_error = ""

        with ProcessPoolExecutor(
            max_workers=num_workers,
            **havuz_baslatici(_init_heuristic_worker, initargs),
        ) as proc_pool:
            futs = {
                proc_pool.submit(_run_heuristics_worker, fi): idx
                for idx, fi in enumerate(func_list)
            }
            try:
                for future in as_completed(futs, timeout=1200):
                    processed += 1
                    idx = futs[future]
                    try:
                        err_name, worker_candidates = future.result(timeout=300)
                    except TimeoutError:
                        failed += 1
                        errors_by_index.setdefault(idx, []).append(
                            f"Heuristik timeout: {func_list[idx].name}")
                        continue
                    except Exception as exc:
                        failed += 1
                        errors_by_index.setdefault(idx, []).append(
                            f"Heuristik worker hatasi ({func_list[idx].name}): {exc}"
                        )
                        continue

                    if err_name:
                        failed += 1
                        errors_by_index.setdefault(idx, []).append(
                            f"Heuristik strateji hatasi: {err_name}")

                    done_by_index[idx] = worker_candidates

                    if processed % 500 == 0:
                        logger.info(
                            "  Heuristik ilerleme: %d/%d fonksiyon (%.0f%%)",
                            processed, total_funcs, 100.0 * processed / total_funcs,
                        )
            except TimeoutError:
                pool_error = (
                    "Heuristik asamasi toplam timeout (1200s) asildi, "
                    "bazi fonksiyonlar islenmemis olabilir"
                )
            except BrokenExecutor as exc:
                pool_error = f"Heuristik ProcessPool crash: {exc}"

        # Worker'lardan gelen candidates'i ana dict'e GONDERIM sirasiyla merge et
        for idx in sorted(done_by_index):
            for key, cands in done_by_index[idx].items():
                if key not in self._candidates:
                    self._candidates[key] = []
                self._candidates[key].extend(cands)
        for idx in sorted(errors_by_index):
            errors.extend(errors_by_index[idx])
        if pool_error:
            errors.append(pool_error)

        logger.info(
            "Heuristik stratejiler tamamlandi: %d basarili, %d hatali",
            processed - failed, failed,
        )

        # NOT (2026-05-13): LLM4Decompile blogu kaldirildi (B11, feedback_no_llm.md).

        # P13a / AD-09: Faz 1 dizgi kanalı önerileri string_context adayı olur (ön ad değil).
        # Kod yolu "aggressive": dizgiden kalıpla ad kuran yol; alt kanal sınıflayıcısı
        # (tarif.alt_kanal) onları c_namer'ın kendi agresif adaylarıyla aynı kanala koyar ve
        # aşağıdaki susturma / ürün eşiği / ad geçerliliği aynen uygulanır.
        for rec in phase1_string_candidates or ():
            if not isinstance(rec, dict):
                continue
            key, name, conf = rec.get("key"), rec.get("name"), rec.get("confidence")
            if not (isinstance(key, str) and key.startswith(self._GLOBAL_PREFIXES)
                    and isinstance(name, str) and name
                    and isinstance(conf, (int, float)) and not isinstance(conf, bool)):
                continue
            evidence = str(rec.get("evidence") or "")
            has_camel = any(c.isupper() for c in name[1:])
            self._add_candidate(_NamingCandidate(
                old_name=key,
                new_name=_sanitize_c_name(name, preserve_case=has_camel),
                confidence=float(conf),
                strategy="string_context",
                reason=f'Faz 1 {rec.get("source", "")}: "{evidence[:60]}"',
                evidence=evidence,
                code_path="aggressive",
                rule="phase1_extractor",
                evidence_origin="string_ref",
            ), func_name=key)

        # Cephe 1b — Alg 1: cross-function pass-through param miras (sıralı post-pass).
        # Worker'lar per-fonksiyon izole (bir worker komşu fonksiyonun adayını
        # göremez), bu yüzden gather'dan SONRA, çözümlemeden ÖNCE main-process'te
        # çalışır. Yalnız BOŞ param_N'lere miras verir (mevcut adayı EZMEZ).
        try:
            self._propagate_passthrough_params()
        except Exception as exc:  # savunmacı: propagasyon hatası pipeline'ı düşürmesin
            errors.append(f"pass-through propagasyon hatasi: {exc}")
            logger.warning("pass-through propagasyon atlandi: %s", exc, exc_info=True)

        # 4. En yuksek confidence'li ismi sec
        naming_map: dict[str, str] = {}
        by_strategy: dict[str, int] = {}
        confidence_map: dict[str, float] = {}  # old_name -> best.confidence
        strategy_map: dict[str, str] = {}      # old_name -> best.strategy
        high_conf = 0
        medium_conf = 0
        low_conf = 0
        used_new_names: set[str] = set()  # Cakisma onleme

        # P12a / AD-02: rol adayları ad adayı değildir; listeden ayrılır, kanıt olarak kalır.
        role_evidence = self._split_role_candidates()
        # GK-AD1: imza işlemesinden gelen parametrede eşik altı kanalın önerisi ad değil kanıttır.
        imza_kanit = self._split_imza_param_kanit()
        # P12b / AD-01: kebap adayının dizgisi bir seçenek / olay adıdır; rolü kanıt olarak kayda
        # geçer (susturmadan önce; susturma açık da kapalı da). Aday listesine dokunmaz.
        string_roles = self._kebab_string_roles()

        # Isim kokeni kaydi (plan v2.2 N0 b). Yalniz okur ve sayar; asagidaki
        # kararlarin hicbirine girdi degildir.
        prov: _ProvenanceRecorder | None = None
        if getattr(self, "_record_provenance", True):
            prov = _ProvenanceRecorder(self._min_confidence)
            prov.role_evidence = role_evidence
            if getattr(self, "_imza_isleme_acik", False):
                prov.imza_param_kanit = imza_kanit
                prov.imza_param_kanit_ana_surec = getattr(self, "_kanit_ana_surec", 0)
                if getattr(self, "_donus_daraltma_islev", 0):
                    prov.imza_param_kapi_daraltma = self._donus_daraltma_islev
            prov.string_roles = string_roles
            prov.candidate_keys = sum(1 for c in self._candidates.values() if c)
            prov.pre_names_given = len(pre_names) if pre_names else 0
            if self._b2i:
                prov.b2i = {"kurallar": sorted(self._b2i), "sayim": {}}

        # Plan v2.2 N1 adım 3: genel adların güven etiketi ve susturma sayaçları
        label_map: dict[str, str] = {}
        silenced_counts: dict[str, int] = {}
        silenced_set = getattr(self, "_silenced_subchannels", frozenset())
        global_min = getattr(self, "_global_min_confidence", None)

        # Susturma süzgeci (N0b kararı): genel anahtarlarda, alt kanalı susan
        # string_context adayları listeden çıkar. Liste sırası korunur; kalan
        # adayların seçimi değişmez. Strateji yalnız en iyi dizgiyi aday yaptığı
        # için (bkz. _strategy_string_context) susan dizginin yerine bir sonraki
        # dizgiye GEÇİLMEZ: geçilseydi ölçülen nüfus değişirdi.
        if silenced_set:
            silenced_counts = self._silence_candidates(silenced_set, prov)
        if prov is not None:
            prov.silencing = {
                "enabled": bool(silenced_set),
                "definition_version": _alt_kanal.DEFINITION_VERSION,
                "silenced": sorted(silenced_set),
                "candidates_dropped": dict(sorted(silenced_counts.items())),
            }
            prov.global_min_confidence = global_min

        # B2I i1: başka işlevde de geçen dizgi öz ad (``oz_ad``) kanıtı sayılmaz (çağıranın
        # ``__func__``'ı ya da satır içi kopyası); aday atılır, sonraki dizgiye geçilmez (susturma
        # gibi). Çağıran tarafına ad kuralı yazılmadı.
        if "i1" in self._b2i:
            i1_atilan = self._i1_ele()
            if prov is not None:
                prov.b2i_say(I1_ELEME_NEDENI, i1_atilan)

        # B2I i3: tanımı bu koşuda işlenmeyen ama adı işlenen dosyalarda geçen işlevin adı yazılmaz
        # (ad yalnız çağrı yerlerine yazılır, tanım / bildirim eski adda kalırdı: "çağrıda geçen
        # ama tanımı / bildirimi olmayan ad"). Ya hepsi ya hiçbiri: burada hiçbiri.
        i3_acik = "i3" in self._b2i
        islenen_dosyalar = {c.stem for c in c_files}
        i3_bellek: dict[str, bool] = {}

        def _i3_engel(ad: str) -> bool:
            if not i3_acik or ad in islenen_dosyalar or ad not in self._func_by_name:
                return False
            if ad not in i3_bellek:
                desen = re.compile(r"\b" + re.escape(ad) + r"\b")
                i3_bellek[ad] = any(desen.search(m) for m, _e in read_results if m)
            return i3_bellek[ad]

        # Ad geçerliliği süzgeci: verilen her ad geçerli bir C tanımlayıcısı ve ikili içinde
        # tek anlamlı olsun (kurallar, listeler ve kaynakları: name_validity). Susturmadan
        # SONRA çalışır: susan aday burada yeniden sayılmaz, susturma sayaçları değişmez.
        # Var olan fonksiyon adları ghidra_functions.json'dan (ithal, export, Ghidra'nın adı;
        # ithal adın baştaki "_" soyulmuş hâli de: Mach-O).
        existing_functions = self._existing_function_names()
        names_by_address = self._function_names_by_address()
        rejected_name_counts = self._reject_invalid_names(
            existing_functions, prov, names_by_address)

        # Pre-names: BinaryNameExtractor'dan gelen yuksek guvenirlikli isimler.
        # Künyesi olan ön adlar öncelik sırasıyla (elle > main > KS-1) öne alınır;
        # kalanlar verildikleri sırayla işlenir. Künye yoksa sıra ve davranış
        # eskisiyle aynıdır.
        if pre_names:
            for old_name, new_name in _baglama.ordered_pre_names(pre_names, pre_name_meta):
                if not old_name or len(old_name) < 2:
                    continue
                if _i3_engel(old_name):
                    if prov is not None:
                        prov.b2i_say(f"{I3_ELEME_NEDENI}:pre_names")
                    continue
                # Künye yalnız anlattığı ad hâlâ sözlükteki adsa geçerlidir
                meta = _baglama.meta_for(pre_name_meta, old_name, new_name)
                kind = meta["kind"] if meta else None
                if (_baglama.is_exact(meta) and isinstance(new_name, str)
                        and re.fullmatch(EXACT_NAME_PATTERN, new_name)):
                    # Tam ad iddiası (KS-1, elle): temizleme adı değiştirmesin
                    # (Vector_add -> vector_add, _foo -> foo)
                    sanitized = new_name
                else:
                    # CamelCase'i koru (Swift/ObjC isimleri icin)
                    has_camel = any(c.isupper() for c in new_name[1:]) if len(new_name) > 1 else False
                    sanitized = _sanitize_c_name(new_name, preserve_case=has_camel) if hasattr(new_name, '__len__') else str(new_name)
                strategy = pre_name_strategy(meta)
                # Ad geçerliliği: ön ad her türde (elle, main, KS-1 dahil) aynı kurallardan
                # geçer. Reddedilen ön ad verilmez ve "aynı ad" düşmesi sayılmaz; anahtar
                # aday listesiyle yarışmayı sürdürür.
                pre_reason = (
                    _name_validity.reject_reason(
                        sanitized, existing_functions=existing_functions,
                        own_name=self._own_function_name(old_name, names_by_address))
                    if sanitized and sanitized != "unnamed" else None
                )
                if pre_reason is not None:
                    rejected_name_counts[pre_reason] = rejected_name_counts.get(pre_reason, 0) + 1
                    if prov is not None:
                        prov.add_rejected_pre_name(
                            old_name, new_name, sanitized, pre_reason, strategy, kind,
                            self._collision_owner(sanitized, pre_reason, existing_functions),
                        )
                    continue
                if sanitized and sanitized != "unnamed" and sanitized not in used_new_names:
                    # KS-1'de künyedeki etiket; elle adda etiket yok; kalan her ön ad "doğrulanmadı"
                    label = _baglama.entry_label(meta)
                    naming_map[old_name] = sanitized
                    used_new_names.add(sanitized)
                    by_strategy[strategy] = by_strategy.get(strategy, 0) + 1
                    # P12a / AD-07: güven, ön adın kanalının ölçülmüş kesinliğidir (Wilson %95
                    # alt sınırı, naming_labels.MEASURED_PRE_NAME_PRECISION); ölçülmemiş kanalda
                    # güven yazılmaz. Eskiden her ön ada sabit 0,95 yazılıyordu. Ad seçimi güvene
                    # bakmaz: yalnız gösterilen ve dışa verilen sayı değişir.
                    pre_conf = measured_pre_name_confidence(meta)
                    if pre_conf is not None:
                        confidence_map[old_name] = pre_conf
                    strategy_map[old_name] = strategy
                    if label is not None:
                        label_map[old_name] = label
                    high_conf += 1
                    if prov is not None:
                        prov.add_pre_name(
                            old_name, new_name, sanitized,
                            strategy_map[old_name], pre_conf,
                            label=label, meta=meta,
                        )
                elif sanitized and sanitized != "unnamed" and prov is not None:
                    # aynı ad daha öncelikli bir ön adda kullanıldı: bu anahtar ad almaz
                    prov.pre_names_dropped_duplicate += 1
            logger.info("Pre-names: %d isim binary extractor'dan eklendi", len(pre_names))

        # v1.5.5: Scope-aware naming map -- fonksiyon-lokal degiskenleri
        # ayri tutarak farkli fonksiyonlardaki ayni Ghidra otomatik ismin
        # (iVar1, param_1 vb.) birbirine karismamasi saglanir.
        per_func_maps: dict[str, dict[str, str]] = {}  # func_name -> {old: new}
        global_map: dict[str, str] = {}  # DAT_, FUN_ gibi globaller
        # P12a / AD-08: yerel adlar FONKSİYON BAŞINA tekilleştirilir. Eskiden yerel anahtarlar
        # da ikili genelindeki ``used_new_names``'e yazılıyordu: htop'ta 2 626 yerel adın
        # 2 442'si ``buf_308`` türü sayaç eki taşıyordu ve bir fonksiyonun eklenip çıkması
        # sonraki bütün fonksiyonların yerel adlarını kaydırıyordu. Şimdi genel anahtarlar
        # önce karara bağlanır (``used_new_names`` yalnız genel adları tutar), yerel anahtarlar
        # sonra; yerel adın kullanılmış kümesi = kendi fonksiyonunun yerel adları ∪ bu koşuda
        # verilen genel adlar (yerel ad bir genel adı gölgelemesin).
        local_used: dict[str, set[str]] = {}
        # GK-AD4: bayrak a14'te öneriye inen yerel adlar (işlev → öneri kayıtları).
        yerel_a14 = self._yerel_ad_kipi == _yerel_ad.YEREL_AD_ESIGI_A14
        yerel_oneriler: dict[str, list[dict[str, Any]]] = {}
        if yerel_a14 and prov is not None:
            prov.yerel_ad_esigi = self._yerel_ad_kipi
        # B2I: b2a / b2b açıkken de öneri dosyası yazılır (öneriler GK-AD4 düzeninde).
        b2i_yerel = bool(self._b2i & B2I_YEREL_KURALLARI)
        ordered_keys = [k for k in self._candidates if not self._is_local_name_key(k)]
        # GK-AD1: yerel anahtarlar işlev içinde depolama kimliği sırasıyla (ek, Ghidra adının
        # sırasını değil değişkeni izlesin); kimliği kurulamayan bugünkü sırayla sonra.
        ordered_keys += self._yerel_ek_sirasi(
            [k for k in self._candidates if self._is_local_name_key(k)],
        )

        for key in ordered_keys:
            candidates = self._candidates[key]
            if not candidates:
                continue

            # Confidence'a gore sirala, en yuksek olan kazanir
            candidates.sort(key=lambda c: c.confidence, reverse=True)
            best = candidates[0]

            if best.confidence < self._min_confidence:
                if prov is not None:
                    prov.count_eliminated(
                        "below_min_confidence", key, candidates,
                        count_candidates=True,
                    )
                continue

            if "::" in key:
                func_name, old_name = key.split("::", 1)
            else:
                func_name = ""
                old_name = key

            # FIX (2026-07-12): GLOBAL fonksiyon adlarinda adres-gomulu/jenerik
            # heuristik stratejileri (call_graph -> helper_<adr>/dispatcher_<adr>,
            # callee_based -> <prefix>_<adr>, api_call -> manage_memory/calls_X)
            # naming_map'e KOYMA. Bunlar GT ile eslesmez (precision katili) ve
            # semantik bilgi degeri ~0 (adres = anlam degil). Yuksek-guven kaynaklar
            # (symbol/string_context/pre_names/api_param) gecer. Berke precision
            # sozlesmesi (150/160): dogru koyamayacaksan FUN_xxx birak. Bu isimler
            # ileride korroborasyon (byte-sig/cfg_iso/BSim) veya Claude katmaninda
            # yeniden degerlendirilir. (per_func degisken isimleri etkilenmez.)
            if not func_name and best.strategy in (
                "call_graph", "callee_based", "api_call",
            ):
                if prov is not None:
                    prov.count_eliminated("global_structural_filter", key, candidates)
                continue

            # Extractor zaten isimlendirdiyse atla (global map)
            if old_name in naming_map:
                if prov is not None:
                    prov.count_eliminated("pre_named", key, candidates)
                continue

            # B2I i3: genel işlev adı, tanımı işlenmiyorsa hiçbir yere yazılmaz (yukarıdaki not).
            if not func_name and _i3_engel(old_name):
                if prov is not None:
                    prov.b2i_say(f"{I3_ELEME_NEDENI}:{best.strategy}")
                continue

            # Ürün eşiği (plan v2.2 N1 adım 3): genel adda en iyi aday eşiğin
            # altındaysa ad verilmez (ör. DAT_ -> global_<4 hane>, güven 0,30).
            # Yerel adlar etkilenmez. Öntanımlı None: uygulanmaz.
            if not func_name and global_min is not None and best.confidence < global_min:
                if prov is not None:
                    prov.count_eliminated("below_global_min_confidence", key, candidates)
                continue

            # B2I b2a / b2b: çelişkili ``api_param`` ↔ ``body_param`` değişkeninde ya da çağrı yerleri
            # farklı ad öneren ``api_param`` adında ad koda girmez, öneri satırına iner.
            if b2i_yerel and self._is_local_name_key(key):
                kural = self._b2i_yerel_kurali(candidates)
                if kural is not None:
                    b2i_yazim = self._b2i_yazimi(old_name, candidates, kural)
                    yerel_oneriler.setdefault(func_name, []).append(b2i_yazim["oneri"])
                    if prov is not None:
                        prov.add_rename(key, func_name, old_name, str(best.new_name),
                                        candidates, yazim=b2i_yazim)
                        prov.b2i_say(kural)
                    continue

            # GK-AD4 (A-14, A-50): bayrak a14'te yerel / parametre adı ölçülmüş satırı eşiği
            # sağlamıyorsa koda yazılmaz, öneriye iner. Kod adı almaz, çakışma eki tüketmez.
            yazim: dict[str, Any] | None = None
            if yerel_a14 and self._is_local_name_key(key):
                yazim = self._yerel_ad_yazimi(old_name, candidates)
                if yazim["yazim"] == _yerel_ad.YAZIM_ONERI:
                    yerel_oneriler.setdefault(func_name, []).append(yazim["oneri"])
                    if prov is not None:
                        prov.add_rename(key, func_name, old_name, str(best.new_name),
                                        candidates, yazim=yazim)
                    continue

            # Cakisma kontrolu: ayni yeni isim birden fazla eski isme verilmesin.
            # Adı ilk isteyen anahtar eksiz alır, sonraki _2, _3 ... ekini (anahtar sırası
            # belirlenimli: G9). İkili kapsamlı adda ek, var olan fonksiyon adlarını da atlar.
            # Yerel adda kapsam kendi fonksiyonudur (AD-08; yukarıdaki not).
            if self._is_local_name_key(key):
                func_used = local_used.get(func_name)
                if func_used is None:
                    func_used = local_used[func_name] = set()
                new_name = _name_validity.unique_name(
                    best.new_name, _UsedNames(func_used, used_new_names),
                )
                func_used.add(new_name)
            else:
                new_name = _name_validity.unique_name(
                    best.new_name, used_new_names, existing_functions,
                )
                used_new_names.add(new_name)
            by_strategy[best.strategy] = by_strategy.get(best.strategy, 0) + 1
            # Gercek confidence + strateji'yi disa aktar (NameMerger'in flat 0.70
            # duzlemesini onlemek icin). Zayif yapisal stratejiler (call_graph,
            # callee_based) burada gercek 0.5-0.65 tasir; merger'da c_namer_structural
            # dusuk-agirlik source'una etiketlenip UNK esigi altinda elenir.
            confidence_map[old_name] = best.confidence
            strategy_map[old_name] = best.strategy

            if best.confidence >= 0.7:
                high_conf += 1
            elif best.confidence >= 0.4:
                medium_conf += 1
            else:
                low_conf += 1

            best_label: str | None = None
            best_sub: str | None = None
            if func_name:
                # Fonksiyon-bazli lokal rename
                per_func_maps.setdefault(func_name, {})[old_name] = new_name
            else:
                # Global rename (DAT_, FUN_ vb.)
                global_map[old_name] = new_name
                # Sezgisel adayın etiketi: ölçülmüş "kesin" kanal yalnız KS-1 ön
                # adıdır; aday listesinden gelen her genel ad "doğrulanmadı"dır.
                best_sub = self._string_sub_channel(best)
                best_label = LABEL_UNVERIFIED
                label_map[old_name] = best_label

            if prov is not None:
                prov.add_rename(key, func_name, old_name, new_name, candidates,
                                label=best_label, sub_channel=best_sub, yazim=yazim)

        if prov is not None:
            prov.attach_pre_name_alternatives(self._candidates)

        # naming_map = global_map + pre_names (flat map, backward compat)
        naming_map.update(global_map)

        # Istatistik: toplam lokal rename sayisi
        total_local = sum(len(m) for m in per_func_maps.values())

        logger.info(
            "Isimlendirme karari: %d global + %d fonksiyon-lokal (%d fonksiyon), "
            "%d high, %d medium, %d low confidence",
            len(naming_map),
            total_local,
            len(per_func_maps),
            high_conf,
            medium_conf,
            low_conf,
        )
        for strategy, count in sorted(by_strategy.items(), key=lambda x: -x[1]):
            logger.info("  Strateji %s: %d isim", strategy, count)

        # 5. C dosyalarina uygula (paralel -- 10 core)
        # v1.5.5: Global AhoReplacer + per-function AhoReplacer
        output_dir.mkdir(parents=True, exist_ok=True)
        output_files: list[Path] = []

        # Global Aho-Corasick automaton: DAT_, FUN_ gibi tum dosyalarda gecerli
        _global_replacer = AhoReplacer(naming_map) if naming_map else None

        # Per-function AhoReplacer'lar onceden olustur (thread-safe)
        _func_replacers: dict[str, AhoReplacer] = {}
        for fn, fmap in per_func_maps.items():
            if fmap:
                _func_replacers[fn] = AhoReplacer(fmap)

        def _rename_one(c_file):
            content = c_file.read_text(encoding="utf-8", errors="replace")

            # 1. Global replace (DAT_, FUN_ vb. -- tum dosyalarda)
            if _global_replacer:
                content = _global_replacer.replace(content)

            # 2. Fonksiyon-bazli replace: dosya adi = fonksiyon adi
            # Ghidra her fonksiyonu ayri .c dosyasina yazdigindan
            # dosya stem'i fonksiyon adidir (orn: FUN_001234ab.c)
            func_name = c_file.stem
            func_replacer = _func_replacers.get(func_name)
            if func_replacer:
                content = func_replacer.replace(content)

            out_path = output_dir / c_file.name
            out_path.write_text(content, encoding="utf-8")
            return out_path

        with ThreadPoolExecutor(max_workers=CPU_PERF_CORES) as pool:
            for result in pool.map(_rename_one, c_files):
                output_files.append(result)

        # Naming map'i de JSON olarak kaydet (global + per-func ayri)
        map_file = output_dir / "naming_map.json"
        try:
            # Backward compat: flat map + per_func_maps ayri bolumde
            full_map = {
                "global": naming_map,
                "per_function": per_func_maps,
            }
            map_file.write_text(
                json.dumps(full_map, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as e:
            logger.debug("naming_map.json yazilamadi (%s): %s", map_file, e, exc_info=True)

        # GK-AD4: öneriye inen yerel adlar belge bloğu için dosyaya (bayrak a14 ya da B2I b2a / b2b).
        if yerel_a14 or b2i_yerel:
            try:
                _yerel_ad.oneri_dosyasi_yaz(
                    output_dir / _yerel_ad.ONERI_DOSYASI, "c_namer", yerel_oneriler,
                    (c.stem for c in c_files))
            except OSError as e:
                errors.append(f"{_yerel_ad.ONERI_DOSYASI} yazilamadi: {e}")

        # Isim kokeni kaydini naming_map.json'un yanina yaz. naming_map.json
        # gibi: yazilamazsa sessizce devam edilir (debug log). Kayit ad
        # secimini hicbir kosulda bozmamali; bu yuzden JSON uretim hatalari
        # da yutulur. ensure_ascii: ham kanit dizgilerinde tek basina kalmis
        # surrogate olsa bile UTF-8 kodlama hatasi cikmaz.
        if prov is not None:
            prov_file = output_dir / NAMING_PROVENANCE_FILE
            if prov.failed:
                logger.warning(
                    "%s yazilmadi: kayit sirasinda hata (ad secimi etkilenmedi)",
                    NAMING_PROVENANCE_FILE,
                )
            else:
                try:
                    prov_file.write_text(
                        json.dumps(
                            prov.to_dict(), indent=1, ensure_ascii=True,
                            sort_keys=True,
                        ),
                        encoding="utf-8",
                    )
                except (OSError, TypeError, ValueError) as e:
                    logger.debug(
                        "%s yazilamadi (%s): %s", NAMING_PROVENANCE_FILE,
                        prov_file, e, exc_info=True,
                    )

        total_renamed = len(naming_map) + total_local
        logger.info(
            "C namer tamamlandi: %d sembol yeniden adlandirildi "
            "(%d global, %d lokal), %d dosya yazildi",
            total_renamed,
            len(naming_map),
            total_local,
            len(output_files),
        )

        # Ornek mappings
        for old, new in list(naming_map.items())[:15]:
            logger.info("  [global] %s -> %s", old, new)
        for fn, fmap in list(per_func_maps.items())[:5]:
            for old, new in list(fmap.items())[:3]:
                logger.info("  [%s] %s -> %s", fn, old, new)

        return CNamingResult(
            success=True,
            output_files=output_files,
            naming_map=naming_map,
            total_renamed=total_renamed,
            by_strategy=by_strategy,
            high_confidence=high_conf,
            medium_confidence=medium_conf,
            low_confidence=low_conf,
            errors=errors,
            confidence_map=confidence_map,
            strategy_map=strategy_map,
            label_map=label_map,
            silenced_counts=dict(sorted(silenced_counts.items())),
            rejected_name_counts=dict(sorted(rejected_name_counts.items())),
        )

    # ------------------------------------------------------------------
    # JSON yukleyiciler
    # ------------------------------------------------------------------

    def _load_functions(self, path: Path) -> None:
        """ghidra_functions.json'u yukle."""
        if not path.exists():
            logger.warning("ghidra_functions.json bulunamadi: %s", path)
            return

        data = json.loads(path.read_text(encoding="utf-8"))
        funcs = data.get("functions", [])

        self._functions.clear()
        self._func_by_name.clear()

        for raw in funcs:
            info = _FunctionInfo(
                name=raw.get("name", ""),
                address=raw.get("address", ""),
                size=raw.get("size", 0),
                params=raw.get("parameters", raw.get("params", [])),
                return_type=raw.get("return_type", ""),
                calling_convention=raw.get("calling_convention", ""),
                is_import=bool(raw.get("is_thunk") or raw.get("is_external")),
            )
            if info.address:
                self._functions[info.address] = info
            if info.name:
                self._func_by_name[info.name] = info

        logger.info("Fonksiyonlar yuklendi: %d adet", len(self._functions))

    def _load_strings(self, path: Path) -> None:
        """ghidra_strings.json'u yukle, fonksiyona gore indeksle.

        Buyuk dosyalar (>50MB) icin lazy/streaming mode: tum JSON'u RAM'e
        almak yerine satirlik okuyarak sadece fonksiyon-string indeksini
        (_string_refs_by_func) olusturur. _strings listesi buyuk dosyada
        bos kalir -- c_namer stratejileri zaten _string_refs_by_func
        uzerinden calisir.
        """
        if not path.exists():
            logger.warning("ghidra_strings.json bulunamadi: %s", path)
            return

        file_size = path.stat().st_size
        # 50MB ustu dosyalar icin streaming mode
        large_file_threshold = 50 * 1024 * 1024

        if file_size > large_file_threshold:
            self._load_strings_streaming(path, file_size)
        else:
            self._load_strings_full(path)

    def _load_strings_full(self, path: Path) -> None:
        """Kucuk dosyalar icin tam JSON yukleme (mevcut davranis)."""
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_strings = data.get("strings", [])

        self._strings.clear()
        self._string_refs_by_func.clear()

        for raw in raw_strings:
            # refs veya function alanini kullan
            refs = raw.get("refs", [])
            func_field = raw.get("function")
            if not refs and func_field:
                refs = [func_field] if isinstance(func_field, str) else []

            # xrefs alanindaki fonksiyon adreslerini de refs'e ekle
            # (string_extractor.py xref fix ciktisi)
            raw_xrefs = raw.get("xrefs", [])
            if raw_xrefs:
                existing_refs = set(refs)
                for xr in raw_xrefs:
                    if isinstance(xr, dict):
                        func_addr_ref = xr.get("from_func_addr")
                        if func_addr_ref and func_addr_ref not in existing_refs:
                            refs.append(func_addr_ref)
                            existing_refs.add(func_addr_ref)

            sref = _StringRef(
                value=raw.get("value", ""),
                address=raw.get("address", ""),
                refs=refs,
            )
            self._strings.append(sref)

            # Fonksiyon adresine gore indeksle
            for func_addr in sref.refs:
                if func_addr not in self._string_refs_by_func:
                    self._string_refs_by_func[func_addr] = []
                self._string_refs_by_func[func_addr].append(sref.value)

        logger.info(
            "String'ler yuklendi: %d adet, %d fonksiyona referans",
            len(self._strings),
            len(self._string_refs_by_func),
        )

    def _load_strings_streaming(self, path: Path, file_size: int) -> None:
        """Buyuk dosyalar icin streaming JSON parsing.

        Tum JSON'u RAM'e almak yerine json.JSONDecoder ile incremental
        parse yapar. Sadece fonksiyon-string indeksini olusturur,
        _StringRef objeleri RAM'de tutulmaz.
        """
        logger.info(
            "Buyuk strings dosyasi (%.1f MB): streaming mode ile yukleniyor",
            file_size / (1024 * 1024),
        )

        self._strings.clear()
        self._string_refs_by_func.clear()

        string_count = 0

        # ijson varsa streaming JSON, yoksa chunk'li okuma
        try:
            import ijson
            with open(path, "rb") as f:
                # "strings.item" prefix'i ile her string objesini teker teker al
                for raw in ijson.items(f, "strings.item"):
                    refs = raw.get("refs", [])
                    func_field = raw.get("function")
                    if not refs and func_field:
                        refs = [func_field] if isinstance(func_field, str) else []

                    raw_xrefs = raw.get("xrefs", [])
                    if raw_xrefs:
                        existing_refs = set(refs)
                        for xr in raw_xrefs:
                            if isinstance(xr, dict):
                                func_addr_ref = xr.get("from_func_addr")
                                if func_addr_ref and func_addr_ref not in existing_refs:
                                    refs.append(func_addr_ref)
                                    existing_refs.add(func_addr_ref)

                    value = raw.get("value", "")
                    string_count += 1

                    for func_addr in refs:
                        if func_addr not in self._string_refs_by_func:
                            self._string_refs_by_func[func_addr] = []
                        self._string_refs_by_func[func_addr].append(value)

                    if string_count % 50000 == 0:
                        logger.info(
                            "Streaming strings: %d string islendi, %d fonksiyon indekslendi",
                            string_count, len(self._string_refs_by_func),
                        )

        except ImportError:
            # ijson yok -- fallback: standart json ile oku ama string objelerini tutma
            logger.info("ijson bulunamadi, standart json fallback (daha fazla RAM kullanacak)")
            data = json.loads(path.read_text(encoding="utf-8"))
            raw_strings = data.get("strings", [])

            for raw in raw_strings:
                refs = raw.get("refs", [])
                func_field = raw.get("function")
                if not refs and func_field:
                    refs = [func_field] if isinstance(func_field, str) else []

                raw_xrefs = raw.get("xrefs", [])
                if raw_xrefs:
                    existing_refs = set(refs)
                    for xr in raw_xrefs:
                        if isinstance(xr, dict):
                            func_addr_ref = xr.get("from_func_addr")
                            if func_addr_ref and func_addr_ref not in existing_refs:
                                refs.append(func_addr_ref)
                                existing_refs.add(func_addr_ref)

                value = raw.get("value", "")
                string_count += 1

                for func_addr in refs:
                    if func_addr not in self._string_refs_by_func:
                        self._string_refs_by_func[func_addr] = []
                    self._string_refs_by_func[func_addr].append(value)

            # data referansini hemen serbest birak
            del data, raw_strings

        logger.info(
            "String'ler (streaming) yuklendi: %d adet, %d fonksiyona referans",
            string_count,
            len(self._string_refs_by_func),
        )

    def _load_call_graph(self, path: Path) -> None:
        """ghidra_call_graph.json'u yukle, in/out degree hesapla."""
        if not path.exists():
            logger.warning("ghidra_call_graph.json bulunamadi: %s", path)
            return

        data = json.loads(path.read_text(encoding="utf-8"))
        raw_nodes = data.get("nodes", {})
        edges = data.get("edges", [])

        self._call_graph_in.clear()
        self._call_graph_out.clear()
        self._callee_names.clear()
        self._caller_names.clear()

        # nodes dict veya list olabilir
        if isinstance(raw_nodes, dict):
            nodes = list(raw_nodes.values())
        elif isinstance(raw_nodes, list):
            nodes = raw_nodes
        else:
            nodes = []

        # Adres -> isim map'i
        addr_to_name: dict[str, str] = {}
        for node in nodes:
            if isinstance(node, str):
                continue
            addr = node.get("address", "")
            name = node.get("name", "")
            if addr:
                addr_to_name[addr] = name
                self._call_graph_in[addr] = 0
                self._call_graph_out[addr] = 0
                self._callee_names[addr] = set()
                self._caller_names[addr] = set()

        for edge in edges:
            src = edge.get("from", "")
            dst = edge.get("to", "")

            if src in self._call_graph_out:
                self._call_graph_out[src] += 1
            if dst in self._call_graph_in:
                self._call_graph_in[dst] += 1

            # Callee/caller isimlerini kaydet
            dst_name = addr_to_name.get(dst, "")
            src_name = addr_to_name.get(src, "")
            if src in self._callee_names and dst_name:
                self._callee_names[src].add(dst_name)
            if dst in self._caller_names and src_name:
                self._caller_names[dst].add(src_name)

        logger.info(
            "Call graph yuklendi: %d node, %d edge",
            len(nodes),
            len(edges),
        )

    def _load_xrefs(self, path: Path) -> None:
        """ghidra_xrefs.json'u yukle, string referanslarini ve callee'leri zenginlestir.

        Xrefs dosyasi fonksiyon bazinda strings_used ve functions_called bilgisi icerir.
        Bu bilgiler ghidra_strings.json'daki bos refs alanlarini tamamlar.
        """
        if not path.exists():
            logger.warning("ghidra_xrefs.json bulunamadi: %s", path)
            return

        data = json.loads(path.read_text(encoding="utf-8"))
        fxrefs = data.get("function_xrefs", {})

        if not fxrefs:
            logger.info("Xrefs dosyasinda function_xrefs bulunamadi")
            return

        enriched_strings = 0
        enriched_callees = 0

        for addr, info in fxrefs.items():
            func_name = info.get("name", "")
            func_addr = info.get("address", addr)

            # String referanslarini ekle
            strings_used = info.get("strings_used", [])
            if strings_used:
                if func_addr not in self._string_refs_by_func:
                    self._string_refs_by_func[func_addr] = []
                existing = set(self._string_refs_by_func[func_addr])
                for s in strings_used:
                    val = s if isinstance(s, str) else s.get("value", "") if isinstance(s, dict) else ""
                    if val and val not in existing:
                        self._string_refs_by_func[func_addr].append(val)
                        existing.add(val)
                        enriched_strings += 1

            # Callee isimlerini ekle (call graph'i tamamla)
            funcs_called = info.get("functions_called", [])
            if funcs_called and func_addr in self._callee_names:
                for called in funcs_called:
                    cname = called.get("name", "") if isinstance(called, dict) else str(called)
                    if cname:
                        if cname not in self._callee_names[func_addr]:
                            self._callee_names[func_addr].add(cname)
                            enriched_callees += 1

        logger.info(
            "Xrefs yuklendi: %d ek string ref, %d ek callee (toplam %d fonksiyon)",
            enriched_strings, enriched_callees, len(fxrefs),
        )

    # ------------------------------------------------------------------
    # C dosyasindan fonksiyon body cikarma
    # ------------------------------------------------------------------

    def _extract_function_bodies(self, content: str) -> None:
        """C dosyasindan fonksiyon body'lerini cikar (basit heuristic).

        Ghidra ciktisi genelde:
            return_type func_name(params) {
                ...
            }
        seklindedir. Ayırma ``govde_olaylari``'nda (saf; B2I2 ölçümü de onu kullanır);
        ``b2i_kurallari`` ``govde`` içeriyorsa tanım sınaması sıkılaşır.
        """
        # Aho-Corasick ile fonksiyon isimlerini ara -- O(N+M)
        # (Eski yontem: devasa alternation regex O(N*M), 22K+ isim)
        all_names = list(self._func_by_name.keys())
        func_finder = AhoFinder(all_names) if all_names else None
        for ad, govde, _satir, _imza_sonu in govde_olaylari(
                content, func_finder, GOVDE_KURALI in getattr(self, "_b2i", frozenset())):
            self._func_bodies[ad] = govde

    # ------------------------------------------------------------------
    # Strateji calistirma
    # ------------------------------------------------------------------

    def _run_all_strategies(self, func_info: _FunctionInfo) -> None:
        """Bir fonksiyon icin tum 8 stratejiyi calistir (backward compat).

        NOT: analyze_and_rename artik paralel calistirma kullaniyor.
        Bu metot harici kullanim veya test icin korundu.
        """
        self._run_heuristic_strategies(func_info)
        # NOT (2026-05-13): _strategy_llm4decompile kaldirildi (B11)

    def _run_heuristic_strategies(self, func_info: _FunctionInfo) -> None:
        """Heuristik stratejileri calistir (ML haric, thread-safe)."""
        self._strategy_symbol(func_info)
        self._strategy_string_context(func_info)
        self._strategy_api_call(func_info)
        self._strategy_call_graph(func_info)
        self._strategy_dataflow(func_info)
        self._strategy_type_based(func_info)
        self._strategy_api_param_propagation(func_info)
        self._strategy_body_param_naming(func_info)
        self._strategy_fortran_in_stack(func_info)
        self._strategy_local_var_naming(func_info)

    def _add_candidate(self, candidate: _NamingCandidate, func_name: str = "") -> None:
        """Candidate listesine ekle (thread-safe).

        v1.5.5: Scope-aware key -- fonksiyon-lokal degiskenler (param_N,
        local_XX, iVar1 vb.) ``func_name::old_name`` formatinda key alir.
        Boylece farkli fonksiyonlardaki ayni otonom isim birbirine karismaz.

        Global semboller (DAT_, FUN_, PTR_ vb.) ise eski davranisi korur:
        tek key = old_name, tum dosyalarda ayni sekilde rename edilir.
        """
        with self._candidates_lock:
            # Global prefix'ler scope-independent kalmali
            if func_name and not candidate.old_name.startswith(self._GLOBAL_PREFIXES):
                key = "%s::%s" % (func_name, candidate.old_name)
            else:
                key = candidate.old_name
            if key not in self._candidates:
                self._candidates[key] = []
            self._candidates[key].append(candidate)

    # ------------------------------------------------------------------
    # Cephe 1b — Alg 1: cross-function pass-through param miras
    # ------------------------------------------------------------------

    def _build_resolved_param_map(
        self,
        _sig_cache: dict[str, list[tuple[str, bool]] | None] | None = None,
    ) -> dict[str, dict[int, tuple[str, float]]]:
        """func -> {pozisyon: (en-iyi-aday-adı, conf)} çözülmüş param haritası.

        Kaynak = mevcut self._candidates (body_param/dataflow/type_based/api_param
        + önceki propagasyon turları). Pozisyon imza sırasından (`_extract_sig_
        params`) gelir — param_N indeksine değil imza pozisyonuna bağlıdır, böylece
        karışık (kısmen adlandırılmış) imzalarda da hizalama doğru kalır.

        İŞ 2 (2026-07-17): ``_sig_cache`` verilirse imza-param çıkarımı memoize
        edilir. ``_extract_sig_params`` gövdenin SAF fonksiyonu ve _func_bodies
        propagasyon boyunca değişmez → fixed-point turları arasında (5×'e kadar)
        yeniden hesaplamak boşunadır. Davranış-nötr: sonuç birebir aynı, yalnız
        tekrar hesap önlenir. Cache yoksa (None) eski davranış korunur.
        """
        resolved: dict[str, dict[int, tuple[str, float]]] = {}
        for fname, body in self._func_bodies.items():
            if _sig_cache is None:
                params = _extract_sig_params(body, fname)
            elif fname in _sig_cache:
                params = _sig_cache[fname]
            else:
                params = _extract_sig_params(body, fname)
                _sig_cache[fname] = params
            if not params:
                continue
            posmap: dict[int, tuple[str, float]] = {}
            for i, (pname, _is_ptr) in enumerate(params):
                cands = self._candidates.get("%s::%s" % (fname, pname))
                if not cands:
                    continue
                best = max(cands, key=lambda c: c.confidence)
                posmap[i] = (best.new_name, best.confidence)
            if posmap:
                resolved[fname] = posmap
        return resolved

    def _propagate_passthrough_params(self) -> None:
        """Caller'ın BOŞ param_N'lerine, çağrılan iç fonksiyonun çözülmüş param
        adını miras ettir (cross-function pass-through, sıralı post-pass).

        call-graph.json argüman POZİSYONU içermez → pozisyon yalnız decompiled
        `.c` gövdesindeki çağrı-site ifadesinde var. Bu metod caller gövdesini
        parse eder (`_split_args_balanced` reuse), copy-propagation alias'ıyla
        (`local_X=param_N`) argümanı caller param'ına çözer, callee'nin o pozisyon-
        daki çözülmüş adını yukarı taşır. Fixed-point (transitif zincir) + 7 guard
        (tasarım §6.2). Miras conf = kaynak × sönümleme; çözümleme en yüksek conf'u
        seçtiğinden fonksiyonun KENDİ doğrudan-kullanım sinyali mirası yener.
        """
        from karadul.reconstruction.api_param_db import APIParamDB
        split_args = APIParamDB._split_args_balanced
        extract_args = APIParamDB._extract_balanced_args

        # İŞ 2 (2026-07-17, davranış-nötr memoization) — imza-param çıkarımı ve
        # copy-propagation alias'ı gövdenin SAF fonksiyonudur; _func_bodies
        # propagasyon boyunca DEĞİŞMEZ → fixed-point turları arasında (5×'e kadar)
        # yeniden hesaplamak boşunadır. Bir kez hesapla, hem caller döngüsünde
        # hem _build_resolved_param_map'te (aynı cache dict) reuse et. Sonuç
        # birebir aynı; yalnız tekrar hesap önlenir.
        # NOT: `_sig_params` hem callee (aşağıdaki n_params) hem caller (cparams)
        # imzasını verir — eski ayrı callee_param_cache ile birleştirildi.
        _sig_params_cache: dict[str, list[tuple[str, bool]] | None] = {}

        def _sig_params(name: str) -> list[tuple[str, bool]] | None:
            if name not in _sig_params_cache:
                _sig_params_cache[name] = _extract_sig_params(
                    self._func_bodies.get(name, ""), name)
            return _sig_params_cache[name]

        _alias_cache: dict[str, dict[str, str]] = {}

        def _param_alias(name: str) -> dict[str, str]:
            a = _alias_cache.get(name)
            if a is None:
                a = _build_param_alias(self._func_bodies.get(name, ""))
                _alias_cache[name] = a
            return a

        # İŞ 2 — regex-derleme cache. `_call_arg_lists` her callee için taze
        # `re.compile(re.escape(callee)+...)` derliyordu; binlerce distinct callee
        # Python'un 512-kapasiteli `re._cache`'ini thrash eder (aynı callee her
        # tur + her caller için yeniden derlenir). Derlenen deseni callee başına
        # bir kez cache'le — desen callee'nin saf fonksiyonu, davranış birebir.
        _pat_cache: dict[str, "re.Pattern[str]"] = {}

        def _callee_call_pattern(callee: str) -> "re.Pattern[str]":
            pat = _pat_cache.get(callee)
            if pat is None:
                pat = re.compile(r"(?<![\w])" + re.escape(callee) + r"\s*\(")
                _pat_cache[callee] = pat
            return pat

        def _call_arg_lists(body: str, callee: str) -> list[list[str]]:
            """callee(args) çağrılarının argüman-listelerini döndür."""
            out: list[list[str]] = []
            for m in _callee_call_pattern(callee).finditer(body):
                paren = m.end() - 1
                args_str = extract_args(body, paren)
                if args_str is None:
                    continue
                out.append(split_args(args_str))
            return out

        propagated: set[tuple[str, int]] = set()  # (caller, pos) — çift-miras önleme
        added_total = 0
        callers = list(self._func_bodies.keys())

        for _round in range(_PASSTHROUGH_MAX_ROUNDS):
            # İŞ 2: sig-cache'i paylaş — resolved map imza çıkarımını memoize eder,
            # sonraki caller döngüsü ve turlar aynı cache'ten okur.
            resolved = self._build_resolved_param_map(_sig_cache=_sig_params_cache)
            if not resolved:
                break
            new_this_round = 0
            for caller in callers:
                body = self._func_bodies.get(caller, "")
                if not body or "param_" not in body:
                    continue
                cparams = _sig_params(caller)  # İŞ 2: memoize (statik)
                if not cparams:
                    continue
                # caller param adı -> imza pozisyonu
                cpos = {pname: i for i, (pname, _ip) in enumerate(cparams)}
                alias = _param_alias(caller)  # İŞ 2: memoize (statik)

                for callee, cres in resolved.items():
                    if callee == caller:
                        continue  # self-recursion (self-edge) atla
                    # Ucuz ön-eleme: callee adı caller gövdesinde HİÇ geçmiyorsa
                    # çağrı-site yok → imza çıkarma + regex taramasını atla. Bu
                    # O(F×R×|gövde|) iç döngüyü büyük binary'lerde (binlerce fn)
                    # pratik hale getirir; substring yoksa çağrı da yok →
                    # davranış birebir korunur.
                    if callee not in body:
                        continue
                    callee_params = _sig_params(callee)  # İŞ 2: birleşik cache
                    if callee_params is None:
                        continue  # variadic/ayrıştırılamaz → pozisyon güvensiz
                    n_params = len(callee_params)
                    for args in _call_arg_lists(body, callee):
                        # Guard #3: arg sayısı == callee param sayısı (variadic/
                        # kısmi-inline → pozisyon kayması → yanlış miras).
                        if len(args) != n_params:
                            continue
                        for k, arg in enumerate(args):
                            src = cres.get(k)
                            if src is None:
                                continue  # callee bu pozisyonu adlandırmamış
                            src_name, src_conf = src
                            # Guard #1: kaynak güveni eşiği.
                            if src_conf < _PASSTHROUGH_MIN_SOURCE_CONF:
                                continue
                            # Argümanı caller param'ına çöz (düz param_N veya
                            # tek-atamalı local_X alias'ı; aritmetik/adres-alma
                            # → karmaşık ifade, atla — tasarım §6.3).
                            arg = arg.strip()
                            if _GHIDRA_AUTO_PARAM.match(arg):
                                pname = arg
                            elif arg in alias:
                                pname = alias[arg]
                            else:
                                continue
                            pos = cpos.get(pname)
                            if pos is None:
                                continue
                            # Guard #2: yalnız BOŞ param_N hedefi.
                            tgt_name, tgt_is_ptr = cparams[pos]
                            if not _GHIDRA_AUTO_PARAM.match(tgt_name):
                                continue
                            if (caller, pos) in propagated:
                                continue
                            if self._candidates.get("%s::%s" % (caller, tgt_name)):
                                continue  # zaten adayı var → EZME
                            # Guard #5: tip uyumu (açık ptr↔scalar çelişkisi atla).
                            if tgt_is_ptr != callee_params[k][1]:
                                continue
                            # Guard #6: sönümleme + min_confidence tabanı.
                            new_conf = src_conf * _PASSTHROUGH_DAMPING
                            if new_conf < self._min_confidence:
                                continue
                            self._add_candidate(_NamingCandidate(
                                old_name=tgt_name,
                                new_name=src_name,
                                confidence=new_conf,
                                strategy="passthrough",
                                reason=(f"pass-through: {callee} pos{k} "
                                        f"'{src_name}' (conf {src_conf:.2f}×"
                                        f"{_PASSTHROUGH_DAMPING})"),
                            ), func_name=caller)
                            propagated.add((caller, pos))
                            new_this_round += 1
            added_total += new_this_round
            if new_this_round == 0:
                break  # fixed-point: yeni miras yok
        if added_total:
            logger.info("Pass-through miras: %d param komşudan adlandırıldı",
                        added_total)

    # ------------------------------------------------------------------
    # Strateji 1: Symbol-Based (confidence: 0.95)
    # ------------------------------------------------------------------

    def _strategy_symbol(self, func_info: _FunctionInfo) -> None:
        """Export/debug symbol'leri kontrol et. Gercek isimler olduklari gibi birakilir."""
        name = func_info.name
        if not name:
            return

        # Ghidra otomatik ismi degilse -> gercek sembol, koru
        if not _is_ghidra_auto_name(name):
            # ObjC class ismi: _OBJC_CLASS_$_XXX -> class adini cikar
            objc_match = _OBJC_CLASS.search(name)
            if objc_match:
                class_name = objc_match.group(1)
                self._add_candidate(_NamingCandidate(
                    old_name=name,
                    new_name=_sanitize_c_name(class_name),
                    confidence=0.95,
                    strategy="symbol",
                    reason=f"ObjC class: {class_name}",
                ), func_name=func_info.name)
                return

            # C++ mangled name
            if _CPP_MANGLED.match(name):
                demangled = self._try_demangle_cpp(name)
                if demangled and demangled != name:
                    self._add_candidate(_NamingCandidate(
                        old_name=name,
                        new_name=_sanitize_c_name(demangled),
                        confidence=0.95,
                        strategy="symbol",
                        reason=f"C++ demangled: {demangled}",
                    ), func_name=func_info.name)
                return

            # Gercek isim -- dokunma (candidate ekleme, zaten anlamli)
            return

    @staticmethod
    def _try_demangle_cpp(mangled: str) -> str | None:
        """C++ mangled name'i demangle etmeyi dene.

        Basit heuristic -- tam demangle icin c++filt lazim ama
        burada en yaygin pattern'leri yakaliyoruz.
        """
        # _ZN<len>name<len>name...E -> namespace::class::method
        # BA-2: eski `_ZN(\d+\w+)+E` iç içe niceleyiciydi (\d ⊂ \w): `E`
        # içermeyen uzun girdide üstel geri izleme. `(\d+\w+)+` ile `\d\w+`
        # aynı dili tanır; eşleşme yine en sağdaki uygun `E`'de biter, span ve
        # grup 1 aynı (grup okunmaz, yalnız eşleşmenin varlığı).
        match = re.match(r"_ZN(\d\w+)E", mangled)
        if match:
            parts: list[str] = []
            remainder = mangled[3:]  # _ZN'den sonrasi
            while remainder and remainder[0].isdigit():
                # Uzunluk oku
                len_str = ""
                while remainder and remainder[0].isdigit():
                    len_str += remainder[0]
                    remainder = remainder[1:]
                length = int(len_str)
                if length > 0 and length <= len(remainder):
                    parts.append(remainder[:length])
                    remainder = remainder[length:]
                else:
                    break
            if parts:
                return "_".join(parts)

        # _Z<len>name... (namespace'siz)
        match = re.match(r"_Z(\d+)(\w+)", mangled)
        if match:
            length = int(match.group(1))
            name = match.group(2)
            if length <= len(name):
                return name[:length]

        return None

    # ------------------------------------------------------------------
    # Strateji 2: String-Context (confidence: 0.7-0.9)
    # ------------------------------------------------------------------

    def _strategy_string_context(self, func_info: _FunctionInfo) -> None:
        """Fonksiyondaki string literal'lerden isim cikar.

        Iki asama:
        1. Agresif: ClassName::Method, ObjC selector, Valve path, URL, hata mesaji
        2. Klasik: Keyword extraction (mevcut davranis)
        """
        if not _is_ghidra_auto_name(func_info.name):
            return  # Zaten anlamli ismi var

        # Fonksiyona referans veren string'leri bul
        strings = self._string_refs_by_func.get(func_info.address, [])

        # Ek olarak fonksiyon body'sindeki string literal'leri tara
        body = self._func_bodies.get(func_info.name, "")
        # v1.8.0: [^"]{3,80} negated char class -> O(n) linear, boyut siniri gereksiz.
        inline_strings = re.findall(r'"([^"]{3,80})"', body)
        all_strings = strings + inline_strings

        if not all_strings:
            return

        # --- Asama 1: Agresif string pattern matching ---
        best_aggressive: tuple[str, float, str] | None = None
        # Koken kaydi: kazananin kurali ve all_strings indeksi (secime katilmaz)
        best_aggressive_rule = ""
        best_aggressive_idx = -1
        for s_idx, s in enumerate(all_strings):
            result = _match_string_aggressive(s)
            if result:
                name, conf, rule = result
                if best_aggressive is None or conf > best_aggressive[1]:
                    best_aggressive = (name, conf, s)
                    best_aggressive_rule = rule
                    best_aggressive_idx = s_idx

        if best_aggressive:
            name, conf, src_string = best_aggressive
            aggressive_cand = _NamingCandidate(
                old_name=func_info.name,
                new_name=name,
                confidence=conf,
                strategy="string_context",
                reason=f'Aggressive: "{src_string[:60]}"',
                evidence=src_string,
                code_path="aggressive",
                rule=best_aggressive_rule,
                evidence_origin=_string_evidence_origin(
                    best_aggressive_idx, len(strings)),
            )
            self._add_candidate(aggressive_cand, func_name=func_info.name)
            # Agresif match bulduysa klasik'e de devam et (daha iyi isim olabilir)
            # Ama confidence zaten yuksekse atla. P12d (K-2): aday susacaksa (N0b
            # susturması, ana süreçte) atlanmaz; susan aday klasik aşamanın önünü kesmez.
            if conf >= 0.75 and self._string_sub_channel(aggressive_cand) not in getattr(
                    self, "_silenced_subchannels", frozenset()):
                return

        # --- Asama 2: Klasik keyword extraction ---
        # 4. oge all_strings indeksi: yalniz koken kaydi icin (siralama
        # anahtari yalniz skor; esitlikte ilk gorulen kazanir, eskisi gibi).
        scored: list[tuple[float, str, list[str], int]] = []

        for s_idx, s in enumerate(all_strings):
            keywords = _extract_keywords_from_string(s)
            if not keywords:
                continue

            # Skor: kelime sayisi * ortalama kelime uzunlugu (spesifiklik)
            avg_len = sum(len(w) for w in keywords) / len(keywords)
            score = len(keywords) * avg_len
            # Cok uzun string'leri cezalandir
            if len(s) > 100:
                score *= 0.5
            scored.append((score, s, keywords, s_idx))

        if not scored:
            return

        scored.sort(key=lambda x: x[0], reverse=True)
        best_score, best_string, best_keywords, best_idx = self._classic_evidence(
            scored, len(strings))

        # Isim olustur: kelimeleri birlestir
        new_name = "_".join(best_keywords[:3])
        new_name = _sanitize_c_name(new_name)
        # ÖK-1: kanıt dizgisi tek bir C tanımlayıcısıysa ad dizginin kendisi (bayrakla).
        verbatim = self._oz_ad_verbatim_name(best_string)
        if verbatim is not None:
            new_name = verbatim

        if not new_name or new_name == "unnamed":
            return

        # Confidence: daha fazla keyword = daha yuksek
        confidence = min(0.9, 0.7 + len(best_keywords) * 0.05)

        self._add_candidate(_NamingCandidate(
            old_name=func_info.name,
            new_name=new_name,
            confidence=confidence,
            strategy="string_context",
            reason=f'String: "{best_string[:60]}"',
            evidence=best_string,
            code_path="classic",
            rule="keywords",
            evidence_origin=_string_evidence_origin(best_idx, len(strings)),
        ), func_name=func_info.name)

    def _oz_ad_verbatim_name(self, evidence: str) -> str | None:
        """Klasik aşamada kanıt dizgisinin kendisi ad olacaksa o dizgi; yoksa None (ÖK-1).

        ``binary_reconstruction.oz_ad_verbatim`` açıkken ve kanıt (baştaki / sondaki boşluk
        atılmış) tek bir C tanımlayıcısı, iç kısmında en az bir alt çizgi ve en az bir küçük harf
        taşıyorsa ad dönüştürülmeden yazılır: harf, rakam ve belirteç sayısı korunur
        (``ZSTD_getCParamsFromCDict`` → ``ZSTD_getCParamsFromCDict``; anahtar sözcük yolu
        ``zstd_getcparamsfromcdict`` kurardı). ``_sanitize_c_name`` çağrılmaz. Tamamı büyük harfli
        dizgi (``EXIT_FAILURE``) ve alt çizgisiz tek sözcük bu yola girmez. Bayrak kapalıyken
        her zaman None: bugünkü yol aynen.
        """
        br = getattr(getattr(self, "_config", None), "binary_reconstruction", None)
        if not getattr(br, "oz_ad_verbatim", False):
            return None
        e = evidence.strip()
        if (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", e) and "_" in e.strip("_")
                and any(c.islower() for c in e)):
            return e
        return None

    def _classic_evidence(
        self, scored: list[tuple[float, str, list[str], int]], n_refs: int,
    ) -> tuple[float, str, list[str], int]:
        """Klasik aşamanın kanıt dizgisi (P12d D2).

        ``scored`` puana göre azalan sırada (eşitlikte görülme sırası). Öntanımlı seçim ilk
        öğedir. Susturma açıkken o dizginin adayı susan bir alt kanala düşüyorsa, AYNI puanı ve
        AYNI adı veren dizgiler arasında susmayan alt kanala düşen ilki kanıt olur: ad değişmez,
        yalnız adı taşıyan kanıt değişir. Neden: aynı adı aynı puanla veren dizgilerin sırası
        dizgi bağlarının yüklenme sırasıdır (GHIDRA-16'dan beri dizgi adresi sırası); sıra,
        adın susup susmayacağına karar vermemeli. Farklı ad veren ya da daha düşük puanlı
        dizgiye GEÇİLMEZ (analyze_and_rename'deki susturma notu).
        """
        best = scored[0]
        silenced = getattr(self, "_silenced_subchannels", frozenset())
        if not silenced:
            return best
        name = _sanitize_c_name("_".join(best[2][:3]))
        if self._classic_sub_channel(best, name, n_refs) not in silenced:
            return best
        for alt in scored[1:]:
            if alt[0] != best[0]:
                break
            if _sanitize_c_name("_".join(alt[2][:3])) != name:
                continue
            if self._classic_sub_channel(alt, name, n_refs) not in silenced:
                return alt
        return best

    @staticmethod
    def _classic_sub_channel(
        entry: tuple[float, str, list[str], int], name: str, n_refs: int,
    ) -> str:
        """Klasik adayın alt kanalı (``_string_sub_channel`` ile aynı dört alan)."""
        return _alt_kanal.classify(
            evidence=entry[1], name=name, code_path="classic",
            evidence_origin=_string_evidence_origin(entry[3], n_refs),
        )

    # ------------------------------------------------------------------
    # Strateji 3: API-Call (confidence: 0.6-0.8)
    # ------------------------------------------------------------------

    def _strategy_api_call(self, func_info: _FunctionInfo) -> None:
        """Fonksiyonun cagirdigi API'lerden isim cikar."""
        if not _is_ghidra_auto_name(func_info.name):
            return

        # Fonksiyonun cagirdigi isimler
        callee_names = self._callee_names.get(func_info.address, set())

        # Ek olarak body'den fonksiyon cagrilarini cikar
        body = self._func_bodies.get(func_info.name, "")
        if body:
            # v1.8.0: _C_FUNC_CALL = r"\b(\w+)\s*\(" -- O(n) safe,
            # negated char class degil ama \w ve \s arasinda overlap yok.
            body_calls = set(_C_FUNC_CALL.findall(body))
            # C keyword'lerini filtrele
            c_keywords = {
                "if", "else", "for", "while", "do", "switch", "case",
                "return", "sizeof", "typeof", "goto", "break", "continue",
            }
            body_calls -= c_keywords
            callee_names = callee_names | body_calls

        if not callee_names:
            return

        # Callee isimlerini normalize et: leading underscore strip
        # Ghidra callee isimleri '_CGRectGetWidth' gibi basta _ ile gelir
        # ama COMBO_PATTERNS/SINGLE_API_HINTS bunu icermez.
        # Hem orijinal hem stripped versiyonu tut (FUN_xxx korunsun).
        normalized_callees: set[str] = set()
        for cn in callee_names:
            normalized_callees.add(cn)
            stripped = cn.lstrip("_")
            if stripped and stripped != cn:
                normalized_callees.add(stripped)
        callee_names = normalized_callees

        # Combo pattern'leri kontrol et (en spesifik once)
        best_match: tuple[str, float] | None = None

        for required_apis, suggested_name, confidence in _API_COMBO_PATTERNS:
            # required_apis'in tamaminin callee'lerde bulunmasi gerek
            if required_apis.issubset(callee_names):
                if best_match is None or confidence > best_match[1]:
                    best_match = (suggested_name, confidence)

        if best_match:
            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=best_match[0],
                confidence=best_match[1],
                strategy="api_call",
                reason=f"API combo match: {', '.join(sorted(callee_names)[:5])}",
            ), func_name=func_info.name)
            return

        # Combo bulunamazsa, en belirgin tek API'den isim cikar
        # Single API hint'leri confidence'a gore sirala
        # Belirlenimcilik (G9 / OL-7): set sirasi karma tohumuna bagli; esit
        # guvenli ipuclarinda kazanan ad sirasina gore secilir.
        api_hits: list[tuple[str, str, float]] = []
        for api_name in sorted(callee_names):
            if api_name in _SINGLE_API_HINTS:
                prefix, conf = _SINGLE_API_HINTS[api_name]
                api_hits.append((api_name, prefix, conf))

        if api_hits:
            # En yuksek confidence'li olanini sec
            api_hits.sort(key=lambda x: x[2], reverse=True)
            api_name, prefix, conf = api_hits[0]
            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=f"{prefix}{func_info.address[-4:]}",
                confidence=conf,
                strategy="api_call",
                reason=f"Single API: {api_name}",
            ), func_name=func_info.name)
            return

        # Hala bulunamadiysa: bilinen (non-FUN_xxx) callee'den isim turet
        # Sadece standart libc/system fonksiyonu OLMAYAN callee'leri kullan
        # (standart fonksiyonlar zaten _SINGLE_API_HINTS'te yakalanmis olmali)
        _COMMON_LIBC = {
            "malloc", "calloc", "realloc", "free", "memcpy", "memset", "memmove",
            "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strncat",
            "strstr", "strchr", "strrchr", "printf", "fprintf", "sprintf", "snprintf",
            "fopen", "fclose", "fread", "fwrite", "fgets", "open", "close", "read",
            "write", "stat", "fstat", "access", "exit", "abort", "atoi", "strtol",
            "memcmp", "bzero", "puts", "fputs", "sscanf", "qsort", "tolower", "toupper",
            "strerror", "perror", "getenv", "setenv",
        }
        # Esit uzunlukta ad sirasi ikinci anahtar (set sirasi karma tohumuna
        # bagliydi; G9 / OL-7)
        known_callees = sorted(
            (n for n in callee_names if not _is_ghidra_auto_name(n)
             and not n.startswith("thunk_") and len(n) > 3
             and n.lstrip("_") not in _COMMON_LIBC),
            key=lambda n: (len(n), n),
        )
        if known_callees:
            # En spesifik (en uzun isimli) callee'yi dominant callee olarak sec
            dominant = known_callees[-1]
            # Temizle: ___ prefix'leri kaldir
            clean = dominant.lstrip("_")
            name = _sanitize_c_name(f"calls_{clean}")
            if name and name != "unnamed" and name != "calls_":
                self._add_candidate(_NamingCandidate(
                    old_name=func_info.name,
                    new_name=name,
                    confidence=0.40,
                    strategy="api_call",
                    reason=f"Dominant callee: {dominant}",
                ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # Strateji 4: Call-Graph Positional (confidence: 0.5-0.7)
    # ------------------------------------------------------------------

    def _strategy_call_graph(self, func_info: _FunctionInfo) -> None:
        """Call graph pozisyonundan ve callee kombinasyonundan isim cikar.

        Iki alt strateji:
        1. Positional: in/out degree'den isim (leaf, root, handler, dispatcher)
        2. Callee-based: FUN_xxx'in cagirdigi bilinen fonksiyonlardan isim tahmin et
           Ornek: fopen+fread+fclose cagrisi -> "read_file"
        """
        if not _is_ghidra_auto_name(func_info.name):
            return

        addr = func_info.address
        in_deg = self._call_graph_in.get(addr, 0)
        out_deg = self._call_graph_out.get(addr, 0)

        # Callee-based naming: Fonksiyonun cagirdigi bilinen API'leri kullanarak
        # _API_COMBO_PATTERNS'ten isim tahmin et. Body'den callee'leri cikar.
        callee_names = self._callee_names.get(addr, set())
        body = self._func_bodies.get(func_info.name, "")
        if body:
            # v1.8.0: _C_FUNC_CALL = r"\b(\w+)\s*\(" -- O(n) safe
            body_calls = set(_C_FUNC_CALL.findall(body))
            c_keywords = {
                "if", "else", "for", "while", "do", "switch", "case",
                "return", "sizeof", "typeof", "goto", "break", "continue",
            }
            body_calls -= c_keywords
            callee_names = callee_names | body_calls

        # Callee isimlerini normalize et: leading underscore strip
        # (ayni normalizasyon _strategy_api_call'da da var)
        normalized_cg: set[str] = set()
        for cn in callee_names:
            normalized_cg.add(cn)
            stripped = cn.lstrip("_")
            if stripped and stripped != cn:
                normalized_cg.add(stripped)
        callee_names = normalized_cg

        if callee_names:
            # Bilinen (Ghidra otomatik ismi OLMAYAN) callee'leri filtrele
            known_callees = {
                n for n in callee_names if not _is_ghidra_auto_name(n)
            }
            unknown_callees = {
                n for n in callee_names if _is_ghidra_auto_name(n)
            }

            # Eger tum callee'ler biliniyorsa (veya cogunlugu biliniyorsa)
            # callee kombinasyonundan isim tahmin et
            total_callees = len(known_callees) + len(unknown_callees)
            if known_callees and total_callees > 0:
                known_ratio = len(known_callees) / total_callees

                # Combo pattern eslestirmesi -- en spesifik once
                best_combo: tuple[str, float] | None = None
                for required_apis, suggested_name, confidence in _API_COMBO_PATTERNS:
                    if required_apis.issubset(known_callees):
                        if best_combo is None or confidence > best_combo[1]:
                            best_combo = (suggested_name, confidence)

                if best_combo:
                    # Callee-based naming _strategy_api_call'dan farkli:
                    # Burada call graph verisini de kullaniyoruz, bu yuzden
                    # eger api_call stratejisi calismazsa fallback olarak
                    # callee-based naming devreye girer.
                    # Confidence'i biraz dusur cunku body parse hatasi olabilir
                    adjusted_conf = best_combo[1] * (0.85 if known_ratio >= 0.8 else 0.7)
                    self._add_candidate(_NamingCandidate(
                        old_name=func_info.name,
                        new_name=best_combo[0],
                        confidence=adjusted_conf,
                        strategy="callee_based",
                        reason=f"Callee combo: {', '.join(sorted(known_callees)[:5])} "
                               f"(known_ratio={known_ratio:.0%})",
                    ), func_name=func_info.name)
                    # Combo bulduysa positional heuristik'e gerek yok
                    return

                # Combo bulunamazsa: SINGLE_API_HINTS'ten en belirgin callee
                # (ad sirasiyla; set sirasi karma tohumuna bagliydi, G9 / OL-7)
                for api_name in sorted(known_callees):
                    if api_name in _SINGLE_API_HINTS:
                        prefix, conf = _SINGLE_API_HINTS[api_name]
                        adjusted_conf = conf * (0.85 if known_ratio >= 0.8 else 0.7)
                        self._add_candidate(_NamingCandidate(
                            old_name=func_info.name,
                            new_name=f"{prefix}{func_info.address[-4:]}",
                            confidence=adjusted_conf,
                            strategy="callee_based",
                            reason=f"Callee single API: {api_name} "
                                   f"(known_ratio={known_ratio:.0%})",
                        ), func_name=func_info.name)
                        break  # En iyi bulduguyla devam et

        if in_deg == 0 and out_deg == 0:
            return  # Izole fonksiyon, bilgi yok

        # Leaf node: hicbir fonksiyon cagirmiyor -> utility/helper
        if out_deg == 0 and in_deg > 0:
            # Cok fazla cagiriliyorsa -> cok kullanilan utility
            if in_deg >= 10:
                suffix = "utility"
                confidence = 0.65
            elif in_deg >= 3:
                suffix = "helper"
                confidence = 0.55
            else:
                suffix = "leaf"
                confidence = 0.5

            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=f"{suffix}_{func_info.address[-4:]}",
                confidence=confidence,
                strategy="call_graph",
                reason=f"Leaf node: in={in_deg}, out={out_deg}",
            ), func_name=func_info.name)
            return

        # Root node: kimse cagirmiyor ama cok cagiriyor -> entry/init
        if in_deg == 0 and out_deg > 0:
            if out_deg >= 5:
                suffix = "init"
                confidence = 0.6
            else:
                suffix = "entry_point"
                confidence = 0.55

            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=f"{suffix}_{func_info.address[-4:]}",
                confidence=confidence,
                strategy="call_graph",
                reason=f"Root node: in={in_deg}, out={out_deg}",
            ), func_name=func_info.name)
            return

        # High in-degree -> handler/callback
        if in_deg >= 5:
            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=f"handler_{func_info.address[-4:]}",
                confidence=0.55,
                strategy="call_graph",
                reason=f"High in-degree: {in_deg}",
            ), func_name=func_info.name)
            return

        # High out-degree -> dispatcher
        if out_deg >= 8:
            self._add_candidate(_NamingCandidate(
                old_name=func_info.name,
                new_name=f"dispatcher_{func_info.address[-4:]}",
                confidence=0.55,
                strategy="call_graph",
                reason=f"High out-degree: {out_deg}",
            ), func_name=func_info.name)
            return

    # ------------------------------------------------------------------
    # Strateji 5: Dataflow (confidence: 0.3-0.5)
    # ------------------------------------------------------------------

    def _strategy_dataflow(self, func_info: _FunctionInfo) -> None:
        """Parametre kullanimindan parametre isimlerini cikar.

        C kodunu regex ile parse ederek param_N'in nasil kullanildigini analiz eder.

        v1.8.0: Tum regex aramalari SATIR BAZLI yapilir.  Body once
        splitlines() ile parcalanir, her satir (~100 char) uzerinde aranir.
        52 pattern * 200 degisken * 100 char = ~1M karakter (guvenli).
        Boyut siniri YOK, hicbir fonksiyon atlanmaz.
        """
        body = self._func_bodies.get(func_info.name, "")
        if not body:
            return

        # v1.8.0: Body'yi ONCE satirlara parcala (tek maliyet O(n))
        body_lines = body.splitlines()

        def _line_search(
            pattern: re.Pattern[str], satirlar: list[str] | None = None,
        ) -> bool:
            """Herhangi bir satirda pattern eslesiyor mu.

            HZ-7a: ``satirlar`` verilirse yalnız onlarda aranır (adı içeren satırlar;
            yalnız ``_ozel_desen_suzgec_uygun`` şablonlarda verilir).
            """
            for ln in (body_lines if satirlar is None else satirlar):
                if pattern.search(ln):
                    return True
            return False

        # HZ-7a: desenler (şablon, ad) başına bir kez derlenir (`_ozel_desen`); ön süzgecin
        # uygulanabildiği şablonlar liste sırasıyla bir kez belirlenir.
        ust_sinir = _ozel_desen_ust_siniri(self._config)
        suzgec = [_ozel_desen_suzgec_uygun(p) for p, _s, _c in _PARAM_USAGE_PATTERNS]

        def _desen_ara(ad: str) -> tuple[str | None, float]:
            """Adın en yüksek güvenli kullanım deseni (bugünkü döngüyle aynı seçim)."""
            ad_satirlari = [ln for ln in body_lines if ad in ln]
            best: str | None = None
            best_c = 0.0
            for (pattern, suggested, conf), uygun in zip(_PARAM_USAGE_PATTERNS, suzgec):
                # Pattern'deki PARAM'i gercek ad ile degistir (önbellekli)
                specific_pattern = _ozel_desen(pattern, ad, ust_sinir)
                if _line_search(specific_pattern, ad_satirlari if uygun else None):
                    if conf > best_c:
                        best_c = conf
                        best = suggested
            return best, best_c

        # Her parametre icin usage pattern'lerini kontrol et
        params = func_info.params
        for i, param_raw in enumerate(params):
            if isinstance(param_raw, str):
                param_name = param_raw
                param_type = ""
            elif isinstance(param_raw, dict):
                param_name = param_raw.get("name", f"param_{i + 1}")
                param_type = param_raw.get("type", "")
            else:
                continue

            if not _is_ghidra_auto_name(param_name):
                continue  # Zaten anlamli ismi var

            # Hizli on-filtre: param_name body'de yok -> atla
            if param_name not in body:
                continue

            best_name: str | None
            best_conf: float
            best_name, best_conf = _desen_ara(param_name)

            if best_name and best_conf >= self._min_confidence:
                # Ayni fonksiyondaki diger parametrelerle cakisma kontrolu
                # Param index'i suffix olarak ekle
                final_name = best_name
                if i > 0:
                    final_name = f"{best_name}_{i + 1}"

                # GK-AD1: imza işlemesinden gelen parametrede kanıt satırı (ad yazmaz).
                self._add_param_candidate(func_info, _NamingCandidate(
                    old_name=param_name,
                    new_name=final_name,
                    confidence=best_conf,
                    strategy="dataflow",
                    reason=f"Usage pattern in {func_info.name}",
                ))

        # local_XX degiskenleri icin de analiz yap
        # Belirlenimcilik (G9 / OL-7): dict.fromkeys = govdede ilk gorulme
        # sirasi. set sirasi karma tohumuna bagliydi ve aday ekleme sirasini,
        # dolayisiyla cakisma son eklerini belirliyordu (local / DAT_ / auto).
        local_vars = dict.fromkeys(_C_LOCAL_USAGE.findall(body))
        for local_name in local_vars:
            if not _is_ghidra_auto_name(local_name):
                continue

            best_name, best_conf = _desen_ara(local_name)

            if best_name and best_conf >= self._min_confidence:
                self._add_candidate(_NamingCandidate(
                    old_name=local_name,
                    new_name=best_name,
                    confidence=best_conf,
                    strategy="dataflow",
                    reason=f"Local usage in {func_info.name}",
                ), func_name=func_info.name)

        # DAT_xxx global degiskenleri
        dat_vars = dict.fromkeys(_C_DAT_USAGE.findall(body))
        for dat_name in dat_vars:
            if not _is_ghidra_auto_name(dat_name):
                continue

            # DAT degiskenlerinin string referanslarindan isim cikarilabilir
            # (basit heuristic: body'de DAT'in yakininda string varsa)
            # Burada sadece tip-bazli fallback
            self._add_candidate(_NamingCandidate(
                old_name=dat_name,
                new_name=f"global_{dat_name[-4:]}",
                confidence=0.3,
                strategy="dataflow",
                reason=f"Global data reference in {func_info.name}",
            ), func_name=func_info.name)

        # Ghidra auto-var'lar: uVar1, iVar2 vb.
        auto_vars = dict.fromkeys(_C_AUTOVAR_USAGE.findall(body))
        for var_name in auto_vars:
            if not _GHIDRA_AUTO_VAR.match(var_name):
                continue

            # Hizli on-filtre
            if var_name not in body:
                continue

            best_name, best_conf = _desen_ara(var_name)

            if best_name and best_conf >= self._min_confidence:
                self._add_candidate(_NamingCandidate(
                    old_name=var_name,
                    new_name=best_name,
                    confidence=best_conf,
                    strategy="dataflow",
                    reason=f"Auto-var usage in {func_info.name}",
                ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # Strateji 6: Type-Based (confidence: 0.2-0.4)
    # ------------------------------------------------------------------

    def _strategy_type_based(self, func_info: _FunctionInfo) -> None:
        """Ghidra'nin verdigi tip bilgisinden isim cikar."""
        # Fonksiyon parametreleri
        for i, param_raw in enumerate(func_info.params):
            if isinstance(param_raw, str):
                param_name = param_raw
                param_type = ""
            elif isinstance(param_raw, dict):
                param_name = param_raw.get("name", f"param_{i + 1}")
                param_type = param_raw.get("type", "")
            else:
                continue

            if not _is_ghidra_auto_name(param_name):
                continue
            if not param_type:
                continue

            for type_pattern, suggested, conf in _TYPE_NAMING:
                if type_pattern.match(param_type.strip()):
                    final_name = suggested
                    # Ayni fonksiyonda birden fazla ayni tipte parametre olabilir
                    if i > 0:
                        final_name = f"{suggested}_{i + 1}"

                    # GK-AD1: imza işlemesinden gelen parametrede kanıt satırı (ad yazmaz).
                    self._add_param_candidate(func_info, _NamingCandidate(
                        old_name=param_name,
                        new_name=final_name,
                        confidence=conf,
                        strategy="type_based",
                        reason=f"Type: {param_type}",
                    ))
                    break  # Ilk eslesen yeterli

        # Fonksiyon return type'indan fonksiyon ismi ipucu
        if _is_ghidra_auto_name(func_info.name) and func_info.return_type:
            ret_type = func_info.return_type.strip()

            # void return -> muhtemelen setter/handler/callback
            if ret_type == "void":
                self._add_candidate(_NamingCandidate(
                    old_name=func_info.name,
                    new_name=f"proc_{func_info.address[-4:]}",
                    confidence=0.25,
                    strategy="type_based",
                    reason=f"Return type: void",
                ), func_name=func_info.name)
            # int return -> muhtemelen status/error kodu
            elif ret_type in ("int", "long"):
                self._add_candidate(_NamingCandidate(
                    old_name=func_info.name,
                    new_name=f"check_{func_info.address[-4:]}",
                    confidence=0.2,
                    strategy="type_based",
                    reason=f"Return type: {ret_type}",
                ), func_name=func_info.name)
            # bool return
            elif ret_type in ("bool", "_Bool"):
                self._add_candidate(_NamingCandidate(
                    old_name=func_info.name,
                    new_name=f"is_{func_info.address[-4:]}",
                    confidence=0.3,
                    strategy="type_based",
                    reason=f"Return type: {ret_type}",
                ), func_name=func_info.name)
            # pointer return
            elif ret_type.endswith("*"):
                self._add_candidate(_NamingCandidate(
                    old_name=func_info.name,
                    new_name=f"get_{func_info.address[-4:]}",
                    confidence=0.25,
                    strategy="type_based",
                    reason=f"Return type: {ret_type} (pointer)",
                ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # Strateji 7: API Param Propagation (confidence: 0.60-0.80)
    # ------------------------------------------------------------------

    def _strategy_api_param_propagation(self, func_info: _FunctionInfo) -> None:
        """Bilinen API cagrilarindan parametre isimlerini propagate et.

        Forward: send(param_1, param_2, param_3, 0) -> param_1=sockfd, param_2=buf, param_3=len
        Reverse: SSL_CTX_set_verify(ctx, mode, FUN_xxx) -> FUN_xxx=verify_callback
        """
        body = self._func_bodies.get(func_info.name, "")
        if not body:
            return

        try:
            from karadul.reconstruction.api_param_db import APIParamDB
        except ImportError as e:
            logger.debug("api_param_db import edilemedi, strateji atlandi: %s", e, exc_info=True)
            return

        if not hasattr(self, '_api_param_db'):
            self._api_param_db = APIParamDB()

        # Forward propagation: param_N -> anlamli isim
        renames = self._api_param_db.propagate_params(body)
        # B2I (B-2c): her adın bütün çağrı yerleri (kayıt; ``b2b`` açıkken tutarlılığı okunur)
        yerler = api_param_cagri_yerleri(
            body, getattr(self._api_param_db, "_call_re", None),
            getattr(self._api_param_db, "_db", {}) or {}, renames,
        ) if renames else {}
        for old_name, new_name in renames.items():
            self._add_candidate(_NamingCandidate(
                old_name=old_name,
                new_name=new_name,
                confidence=0.70,
                strategy="api_param",
                reason="API parameter propagation (forward)",
                cagri_yerleri=yerler.get(old_name, ()),
            ), func_name=func_info.name)

        # Reverse propagation: FUN_xxx bir API'ye geri çağrı olarak geçiyorsa ROLÜ (P12a /
        # AD-02: ad değil, rol kanıtı; seçimden önce _split_role_candidates ayırır)
        reverse_renames = self._api_param_db.reverse_propagate_function_names(body)
        for old_name, new_name in reverse_renames.items():
            api, arg = _enclosing_call(body, old_name)
            self._add_candidate(_NamingCandidate(
                old_name=old_name,
                new_name=new_name,
                confidence=0.75,
                strategy=STRATEGY_API_PARAM_REVERSE,
                reason="API callback reverse propagation",
                role_api=api,
                role_arg=arg,
                role_caller=func_info.name,
            ), func_name=func_info.name)

    def _kebab_string_roles(self) -> dict[str, list[dict[str, Any]]]:
        """Genel anahtarların ``kebap_ad`` adaylarındaki dizginin rolü (P12b / AD-01).

        Kebap dizgisi (``monitor-silence``) fonksiyonun okuduğu seçeneğin ya da yaydığı olayın
        adıdır; fonksiyonun adı değildir. Rol (``tarif.alt_kanal.KebabIndex``: anahtar erişimi,
        olay yayar, karşılaştırma …) ikili genelindeki çağrı yerlerinden hesaplanır ve yalnız köken
        kaydına gider. Aday listesi DEĞİŞMEZ; seçim ve susturma bundan bağımsızdır.
        """
        wanted: dict[str, list[str]] = {}
        for key in sorted(self._candidates):
            if "::" in key:
                continue
            for cand in self._candidates[key]:
                if self._string_sub_channel(cand) != _alt_kanal.SUB_KEBAB_NAME:
                    continue
                string = (cand.evidence or "").strip()
                if string and string not in wanted.setdefault(key, []):
                    wanted[key].append(string)
        if not wanted:
            return {}
        index = _alt_kanal.KebabIndex(self._func_bodies)
        return {key: [index.role(key, s) for s in strings] for key, strings in wanted.items()}

    def _imza_param_kanit_mi(self, func_info: _FunctionInfo, strategy: str) -> bool:
        """GK-AD1: bu kanalın bu işlevdeki parametre önerisi ad değil kanıt satırı mı.

        ``imza_isleme`` alanı olmayan işlev bilgisi (eski çağıranlar, ördek tipli testler)
        bayrak kapalı sayılır: davranış bugünkü gibi.
        """
        imza = bool(getattr(func_info, "imza_isleme", False))
        return imza and strategy in IMZA_PARAM_KANIT_KANALLARI

    def _add_param_candidate(self, func_info: _FunctionInfo, cand: _NamingCandidate) -> None:
        """Parametre adayı; imza işlemesinden gelen parametrede eşik altı kanal kanıt yazar."""
        if self._imza_param_kanit_mi(func_info, cand.strategy):
            cand = _NamingCandidate(
                old_name=cand.old_name,
                new_name=cand.new_name,
                confidence=cand.confidence,
                strategy=STRATEGY_IMZA_PARAM_KANIT,
                reason=f"{cand.strategy}: {cand.reason}",
            )
        self._add_candidate(cand, func_name=func_info.name)

    def _imza_param_kanit_ana_surec(self) -> int:
        """İşçide dönüşmemiş eşik altı parametre adaylarını ana süreçte kanıt adayına çevir.

        Kapı (``_add_param_candidate``) işçi süreçte uygulanır; ürün koşusunda işçinin yüklediği
        kod ana süreçten farklı olabildiği ölçüldü (GK-AD1: S8 EV kolunda kapı açık, kanıt 0).
        Burada aynı kural ana süreçte yeniden uygulanır; çevrilen aday sayısı döner (köken
        kaydında ``imza_param_kanit_ana_surec``). Bayrak kapalıyken hiçbir şey yapmaz.
        """
        if not getattr(self, "_imza_isleme_acik", False):
            return 0
        n = 0
        for key, cands in self._candidates.items():
            if "::" not in key:
                continue
            func_name, old_name = key.split("::", 1)
            info = self._func_by_name.get(func_name)
            if info is None or not info.imza_isleme or not old_name.startswith("param_"):
                continue
            for i, c in enumerate(cands):
                param_dali = (c.strategy == "type_based" and c.reason.startswith("Type: ")) or (
                    c.strategy == "dataflow" and c.reason.startswith("Usage pattern in "))
                if param_dali and c.strategy in IMZA_PARAM_KANIT_KANALLARI:
                    cands[i] = _NamingCandidate(
                        old_name=c.old_name, new_name=c.new_name, confidence=c.confidence,
                        strategy=STRATEGY_IMZA_PARAM_KANIT, reason=f"{c.strategy}: {c.reason}",
                    )
                    n += 1
        return n

    def _split_imza_param_kanit(self) -> dict[str, list[dict[str, Any]]]:
        """Kanıt satırı adaylarını (GK-AD1) ad adaylarından ayır; anahtar başına sıralı kanıt."""
        self._kanit_ana_surec = self._imza_param_kanit_ana_surec()
        kanit: dict[str, list[dict[str, Any]]] = {}
        for key in list(self._candidates):
            cands = self._candidates[key]
            satirlar = [c for c in cands if c.strategy == STRATEGY_IMZA_PARAM_KANIT]
            if not satirlar:
                continue
            self._candidates[key] = [c for c in cands if c.strategy != STRATEGY_IMZA_PARAM_KANIT]
            rows = {(c.reason.split(":", 1)[0], c.new_name, c.reason.split(": ", 1)[-1],
                     round(c.confidence, 4)) for c in satirlar}
            kanit[key] = [
                {"kanal": k, "oneri": ad, "gerekce": g, "guven": cf}
                for k, ad, g, cf in sorted(rows)
            ]
        return dict(sorted(kanit.items()))

    def _yerel_ek_sirasi(self, keys: list[str]) -> list[str]:
        """GK-AD1: aynı işlevde aynı adı isteyen yerel anahtarların sırası depolama kimliğinden.

        Yalnız (işlev, en iyi aday adı) grubunda 2+ anahtar varsa grubun kendi konumları içinde
        yeniden sıralanır (öbür anahtarların sırası aynı). Kimliği olan önce (alan, ofset),
        kimliği kurulamayan bugünkü sırayla sonra. Ad seçimi (``unique_name``) bu sırayı izler.
        """
        kimlik = getattr(self, "_yerel_kimlik", None) or {}
        if not kimlik:
            return keys
        gruplar: dict[tuple[str, str], list[int]] = {}
        for i, key in enumerate(keys):
            cands = self._candidates.get(key) or []
            if not cands or "::" not in key:
                continue
            best = max(cands, key=lambda c: c.confidence)
            gruplar.setdefault((key.split("::", 1)[0], best.new_name), []).append(i)
        out = list(keys)
        for (func_name, _ad), konumlar in gruplar.items():
            if len(konumlar) < 2:
                continue
            kf = kimlik.get(func_name) or {}

            def _sira(i: int, kf: dict = kf) -> tuple:
                yer = kf.get(keys[i].split("::", 1)[1])
                return (0, yer[0], yer[1], i) if yer is not None else (1, "", 0, i)

            for hedef, kaynak in zip(konumlar, sorted(konumlar, key=_sira)):
                out[hedef] = keys[kaynak]
        return out

    def _split_role_candidates(self) -> dict[str, list[dict[str, Any]]]:
        """Rol adaylarını (``api_param_reverse``) ad adaylarından ayır (P12a / AD-02).

        Aday listesinden çıkarır; anahtar başına tekrarsız, sıralı rol kanıtı döndürür:
        ``{"role", "api", "arg_index", "caller"}``. Yalnız rol adayı olan anahtarın listesi boşalır
        (ad adayı yok sayılır; köken kaydında elenme nedeni değildir).
        """
        evidence: dict[str, list[dict[str, Any]]] = {}
        for key in list(self._candidates):
            cands = self._candidates[key]
            roles = [c for c in cands if c.strategy == STRATEGY_API_PARAM_REVERSE]
            if not roles:
                continue
            self._candidates[key] = [c for c in cands if c.strategy != STRATEGY_API_PARAM_REVERSE]
            rows = {(c.new_name, c.role_api, c.role_arg, c.role_caller) for c in roles}
            evidence[key] = [
                {"role": r, "api": a or None, "arg_index": i if i >= 0 else None,
                 "caller": cl or None}
                for r, a, i, cl in sorted(rows)
            ]
        return dict(sorted(evidence.items()))

    # ------------------------------------------------------------------
    # Strateji 11: Gövde-tabanlı Parametre İsimlendirme (confidence: 0.35-0.42)
    # ------------------------------------------------------------------

    def _strategy_body_param_naming(self, func_info: _FunctionInfo) -> None:
        """param_N'i decompiled C GÖVDESİNDEN çıkarıp kullanım-şekliyle isimlendir.

        KÖK SEBEP (2026-07-16): ARM64 stripped Mach-O'da Ghidra
        ghidra_functions.json'a params=[] yazıyor → func_info.params BOŞ →
        _strategy_dataflow/_strategy_type_based'in parametre döngüleri hiç
        ateşlenmiyor. param_N yalnızca gövde imzasında + kullanımında var. Bu
        strateji onu oradan okur (domain-bağımsız, leakage-siz — kural kaynak
        adından değil, makine-kodu kullanımından türer).

        Not: param sayısı çok az binary'de metadata'dan gelebilir; o durumda
        _strategy_dataflow zaten çalışır ve buradaki adaylar onunla yarışır
        (confidence'a göre en yüksek kazanır). İki yol çakışmaz.
        """
        body = self._func_bodies.get(func_info.name, "")
        if not body or "param_" not in body:
            return

        # İmzadaki parametre bloğunu fonksiyon adıyla çıpala:
        #   "<ret> <fname>(<params>)"  (docstring/@param yorumlarını atla).
        # P12c: dengeli parantez; dönüş tipi önceki satırda / köşeli / ns:: olabilir.
        raw = _signature_params_blob(body, func_info.name)
        if raw is None:
            return
        params_blob = raw.strip()
        if not params_blob or params_blob == "void":
            return

        # Kullanım taraması için imza satırının kendisini (tip bildirimi gürültüsü)
        # gövdeden çıkarmaya gerek yok: tüm regex'ler param_N'e çıpalı ve
        # DISASSEMBLY bloğu _func_bodies'te YOK (kapanış '}'sinden önce biter).
        for part in _split_top_level_commas(params_blob):
            part = part.strip()
            if not part:
                continue
            toks = re.findall(r"[A-Za-z_]\w*", part.replace("*", " "))
            if not toks:
                continue
            pname = toks[-1]
            if not _GHIDRA_AUTO_PARAM.match(pname):
                continue  # zaten anlamlı adı var (ör. library-sig'den crc/buf/len)
            if pname not in body:
                continue
            is_ptr = "*" in part
            verdict = _classify_body_param(body, pname, is_ptr)
            if verdict is None:
                continue
            new_name, conf, reason = verdict
            if conf < self._min_confidence:
                continue
            self._add_candidate(_NamingCandidate(
                old_name=pname,
                new_name=new_name,
                confidence=conf,
                strategy="body_param",
                reason=reason,
            ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # Strateji 10: Fortran in_stack Reconstruction (confidence: 0.80)
    # ------------------------------------------------------------------

    def _strategy_fortran_in_stack(self, func_info: _FunctionInfo) -> None:
        """Fortran-derlenmi fonksiyonlarda in_stack_XXXXXXXX -> param_N donusumu.

        ARM64'te Ghidra, 8'den fazla parametreli fonksiyonlarda stack
        parametrelerini in_stack_XXXXXXXX olarak gosterir. Bu strateji:
        1. Fonksiyonun Fortran-derlenmi olup olmadigini tespit eder
        2. in_stack degiskenlerini offset sirasina gore param_N olarak isimlendirir
        3. FortranParamDB'den bilinen parametre isimlerini uygular

        Fortran tespit kriterleri:
        - Fonksiyon adi _name_ formatinda (trailing underscore)
        - Callee listesinde gfortran runtime cagrilari var
        """
        body = self._func_bodies.get(func_info.name, "")
        if not body:
            return

        try:
            from karadul.reconstruction.fortran_param_db import (
                FortranParamDB,
                InStackReconstructor,
                _IN_STACK_RE,
            )
        except ImportError as e:
            logger.debug("fortran_param_db import edilemedi, strateji atlandi: %s", e, exc_info=True)
            return

        # in_stack var mi hizli kontrol
        if "in_stack_" not in body:
            return

        # Fortran fonksiyon tespiti: callee'lerde gfortran var mi?
        callee_names = self._callee_names.get(func_info.address, set())
        if not hasattr(self, '_fortran_param_db'):
            self._fortran_param_db = FortranParamDB()

        is_fortran = self._fortran_param_db.has_gfortran_callees(callee_names)

        # Trailing underscore kontrolu (fallback).
        # v1.10.0 H1 fix: _memcpy_, _gcc_personality_v0_, _pthread_*_ gibi
        # libc/GCC ASM stub/wrapper isimleri de `_..._` pattern'ine uyuyor ama
        # Fortran DEGIL. Conservative blacklist ile false positive'i azaltiyoruz.
        if not is_fortran:
            name = func_info.name
            if (len(name) >= 3
                    and name.startswith("_")
                    and name.endswith("_")
                    and not name.startswith("__")
                    and not _is_non_fortran_underscore_name(name)):
                is_fortran = True

        if not is_fortran:
            return

        # in_stack -> param_N mapping
        reconstructor = InStackReconstructor(self._fortran_param_db)
        result = reconstructor.reconstruct(body, func_name=func_info.name)

        if not result.success or not result.mappings:
            return

        for mapping in result.mappings:
            self._add_candidate(_NamingCandidate(
                old_name=mapping.in_stack_name,
                new_name=mapping.param_name,
                confidence=0.80,
                strategy="fortran_in_stack",
                reason=f"ARM64 stack param (offset 0x{mapping.offset:x})",
            ), func_name=func_info.name)

        # FortranParamDB'den bilinen isimleri de uygula
        known_names = self._fortran_param_db.get_param_names(func_info.name)
        if known_names:
            total_params = result.register_param_count + result.in_stack_count
            for i in range(min(total_params, len(known_names))):
                old_param = f"param_{i + 1}"
                new_name = known_names[i]
                if old_param != new_name:
                    self._add_candidate(_NamingCandidate(
                        old_name=old_param,
                        new_name=new_name,
                        confidence=0.85,
                        strategy="fortran_param_db",
                        reason=f"Fortran param DB: {func_info.name}",
                    ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # Strateji 9: Local Variable Naming (confidence: 0.25-0.55)
    # ------------------------------------------------------------------

    def _strategy_local_var_naming(self, func_info: _FunctionInfo) -> None:
        """Ghidra auto-var'lara (uVar1, iVar2, local_XX, bVar5) anlamli isim ver.

        Uc katmanli analiz:
        1. Type-declaration: Fonksiyon body'sindeki tip bildirimlerinden isim cikar
           (uint uVar1; -> val, char *pcVar5; -> str, bool bVar1; -> flag)
        2. Usage-based: Degiskenin nasil kullanildigini analiz et
           (loop counter -> i, malloc return -> buf, strlen arg -> str)
        3. Prefix fallback: Hicbir pattern eslesmediyse Ghidra prefix'inden isim cikar
           (uVar -> val, iVar -> ret, bVar -> flag)

        v1.8.0: Tum regex aramalari SATIR BAZLI yapilir.  Boyut siniri
        kaldirildi -- hicbir fonksiyon atlanmaz.
        """
        body = self._func_bodies.get(func_info.name, "")
        if not body:
            return

        # v1.8.0: Body'yi ONCE satirlara parcala
        body_lines = body.splitlines()

        def _line_search(
            pattern: re.Pattern[str], satirlar: list[str] | None = None,
        ) -> bool:
            # HZ-7a: ``satirlar`` verilirse yalnız onlarda (adı içeren satırlar).
            for ln in (body_lines if satirlar is None else satirlar):
                if pattern.search(ln):
                    return True
            return False

        # HZ-7a: desenler (şablon, ad) başına bir kez derlenir (`_ozel_desen`).
        ust_sinir = _ozel_desen_ust_siniri(self._config)
        suzgec = [_ozel_desen_suzgec_uygun(p) for p, _s, _c in _LOCAL_VAR_USAGE_PATTERNS]
        # Layer 1.5'in dönüş yakalama deseni (bugünkü
        # ``r"\b" + re.escape(var_name) + r"\s*=\s*(\w+)\s*\("`` ile aynı metin).
        ret_kalip = re.compile(r"\bPARAM\s*=\s*(\w+)\s*\(")
        ret_suzgec = _ozel_desen_suzgec_uygun(ret_kalip)

        # 1. Collect ALL Ghidra auto-vars in this function
        # Use wide regex to also catch pcVar5, plVar3, ppvVar7, etc.
        auto_vars = set(_C_AUTOVAR_USAGE_WIDE.findall(body))
        local_vars = set(_C_LOCAL_USAGE.findall(body))
        all_ghidra_vars: set[str] = set()

        for v in auto_vars:
            if _GHIDRA_AUTO_VAR_WIDE.match(v):
                all_ghidra_vars.add(v)
        for v in local_vars:
            if _GHIDRA_AUTO_LOCAL.match(v):
                all_ghidra_vars.add(v)

        if not all_ghidra_vars:
            return

        # 2. Parse type declarations from function body (line-by-line)
        #    Extracts: "uint uVar1;" -> ("uint", "uVar1")
        var_types: dict[str, str] = {}
        for line in body_lines:
            m = _LOCAL_DECL_RE.match(line)
            if m:
                decl_type = m.group(1).strip()
                var_name = m.group(2).strip()
                if var_name in all_ghidra_vars:
                    var_types[var_name] = decl_type

        # Track loop counter names used (for i/j/k allocation)
        loop_counter_names_used: list[str] = []

        for var_name in sorted(all_ghidra_vars):
            # Skip if already has a high-confidence candidate from other strategies
            key = f"{func_info.name}::{var_name}"
            existing = self._candidates.get(key, [])
            if any(c.confidence >= 0.50 for c in existing):
                continue

            # Hizli on-filtre: var_name body'de yok -> atla
            if var_name not in body:
                continue

            best_name: str | None = None
            best_conf: float = 0.0
            best_reason: str = ""

            # HZ-7a: adı içeren satırlar bir kez süzülür.
            ad_satirlari = [ln for ln in body_lines if var_name in ln]

            # --- Layer 1: Usage-based analysis (highest priority) ---
            # v1.8.0: Satir bazli arama
            for (pattern, suggested, conf), uygun in zip(_LOCAL_VAR_USAGE_PATTERNS, suzgec):
                try:
                    specific = _ozel_desen(pattern, var_name, ust_sinir)
                except re.error as e:
                    logger.debug(
                        "Local var pattern derlenemedi (var=%s, pattern=%r): %s",
                        var_name, pattern.pattern, e,
                    )
                    continue
                if _line_search(specific, ad_satirlari if uygun else None):
                    if conf > best_conf:
                        best_conf = conf
                        best_name = suggested
                        best_reason = f"Usage pattern: {suggested}"

            # Special: loop counter assignment (i -> j -> k for nested)
            if best_name == "i":
                _LOOP_NAMES = ["i", "j", "k", "m", "n"]
                # Find next available loop counter name
                for ln in _LOOP_NAMES:
                    if ln not in loop_counter_names_used:
                        best_name = ln
                        loop_counter_names_used.append(ln)
                        break
                else:
                    best_name = f"idx_{len(loop_counter_names_used)}"
                    loop_counter_names_used.append(best_name)

            # --- Layer 1.5: Return value semantic naming ---
            # If generic "ret" matched (conf 0.30), try to extract function name
            # for a more descriptive name: var = someFunc(...) -> someFunc_ret
            if best_name == "ret" and best_conf <= 0.35:
                _ret_capture_re = _ozel_desen(ret_kalip, var_name, ust_sinir)
                for ln in (ad_satirlari if ret_suzgec else body_lines):
                    m = _ret_capture_re.search(ln)
                    if m:
                        func_called = m.group(1)
                        # Skip Ghidra auto-names and C keywords
                        if (not _is_ghidra_auto_name(func_called)
                                and func_called not in _RET_SEMANTIC_SKIP
                                and len(func_called) > 2):
                            # Use function name to build descriptive return name
                            # Strip leading underscore(s) from libc-style names
                            clean = func_called.lstrip("_")
                            if clean:
                                best_name = f"{clean}_ret"
                                best_conf = 0.40
                                best_reason = f"Return capture: {func_called}()"
                        break

            # --- Layer 2: Type-declaration based (medium priority) ---
            if best_conf < 0.40 and var_name in var_types:
                decl_type = var_types[var_name]
                for type_pattern, type_suggested, type_conf in _TYPE_NAMING:
                    if type_pattern.match(decl_type):
                        # Boost confidence slightly since we have actual type info
                        boosted_conf = min(type_conf + 0.10, 0.45)
                        if boosted_conf > best_conf:
                            best_conf = boosted_conf
                            best_name = type_suggested
                            best_reason = f"Type declaration: {decl_type}"
                        break

            # --- Layer 3: Ghidra prefix fallback (lowest priority) ---
            if best_conf < 0.25 and _GHIDRA_AUTO_VAR_WIDE.match(var_name):
                # Extract prefix before "Var": uVar1->u, pcVar5->p, plVar3->p
                prefix_part = var_name[:var_name.index("Var")]
                prefix_char = prefix_part[0]  # Use first char for fallback lookup
                # Multi-letter prefix -> more specific fallback
                if len(prefix_part) >= 2 and prefix_part.startswith("pc"):
                    fallback_name, fallback_conf = "str", 0.30
                elif len(prefix_part) >= 2 and prefix_part.startswith("pl"):
                    fallback_name, fallback_conf = "long_ptr", 0.25
                elif len(prefix_part) >= 2 and prefix_part.startswith("pp"):
                    fallback_name, fallback_conf = "ptr_ptr", 0.25
                elif len(prefix_part) >= 2 and prefix_part.startswith("pu"):
                    fallback_name, fallback_conf = "uint_ptr", 0.25
                elif len(prefix_part) >= 2 and prefix_part.startswith("pi"):
                    fallback_name, fallback_conf = "int_ptr", 0.25
                elif prefix_char in _GHIDRA_PREFIX_FALLBACK:
                    fallback_name, fallback_conf = _GHIDRA_PREFIX_FALLBACK[prefix_char]
                else:
                    fallback_name, fallback_conf = "val", 0.20

                if fallback_conf > best_conf:
                    best_conf = fallback_conf
                    best_name = fallback_name
                    best_reason = f"Prefix fallback: {prefix_part}Var -> {fallback_name}"

            # For local_XX: if no usage pattern matched, keep with type prefix
            if best_conf < 0.25 and _GHIDRA_AUTO_LOCAL.match(var_name):
                if var_name in var_types:
                    decl_type = var_types[var_name]
                    # undefined8 local_78 -> qword_78
                    if "undefined8" in decl_type:
                        best_name = f"qword_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "undefined4" in decl_type:
                        best_name = f"dword_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "undefined2" in decl_type:
                        best_name = f"word_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "undefined1" in decl_type or "undefined" in decl_type:
                        best_name = f"byte_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "char" in decl_type and "*" in decl_type:
                        best_name = f"str_{var_name[-2:]}"
                        best_conf = 0.30
                        best_reason = f"Typed local: {decl_type}"
                    elif "int" in decl_type or "long" in decl_type:
                        best_name = f"val_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "bool" in decl_type or "_Bool" in decl_type:
                        best_name = f"is_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"
                    elif "*" in decl_type:
                        best_name = f"ptr_{var_name[-2:]}"
                        best_conf = 0.25
                        best_reason = f"Typed local: {decl_type}"

            # Lokal-özel eşik: düşük-conf tip/prefix fallback isimleri (val_XX,
            # qword_XX, ptr_XX...) emit edilmez -> Ghidra placeholder kalır (FP değil).
            # Param/fonksiyon isimleri bu eşikten ETKİLENMEZ (ayrı stratejiler).
            if best_name and best_conf >= max(self._min_confidence, _LOCAL_MIN_CONF):
                self._add_candidate(_NamingCandidate(
                    old_name=var_name,
                    new_name=best_name,
                    confidence=best_conf,
                    strategy="local_var",
                    reason=best_reason,
                ), func_name=func_info.name)

    # ------------------------------------------------------------------
    # NOT (2026-05-13): Strateji 10 _strategy_llm4decompile kaldirildi
    # Berke kalici karari: feedback_no_llm.md — deterministic, CPU-only.
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Naming map'i C koduna uygulama
    # ------------------------------------------------------------------

    @staticmethod
    def _apply_naming_map(content: str, naming_map: dict[str, str]) -> str:
        """Naming map'i C kaynak koduna uygula.

        Aho-Corasick automaton ile tek geciste tum replace'leri yapar.
        O(N + matches) karmasiklik -- regex alternation'a kiyasla
        pattern sayisindan bagimsiz.
        """
        if not naming_map:
            return content

        replacer = AhoReplacer(naming_map)
        return replacer.replace(content)

    # ------------------------------------------------------------------
    # Istatistik
    # ------------------------------------------------------------------

    def get_stats(self, result: CNamingResult) -> dict[str, Any]:
        """CNamingResult'tan ozet istatistik cikar.

        Args:
            result: analyze_and_rename sonucu.

        Returns:
            Ozet dict.
        """
        return {
            "total_renamed": result.total_renamed,
            "by_strategy": result.by_strategy,
            "high_confidence": result.high_confidence,
            "medium_confidence": result.medium_confidence,
            "low_confidence": result.low_confidence,
            "confidence_distribution": {
                "0.0-0.2": result.low_confidence,
                "0.2-0.4": sum(
                    1 for cands in self._candidates.values()
                    for c in cands
                    if 0.2 <= c.confidence < 0.4
                    and c.old_name in result.naming_map
                ),
                "0.4-0.7": result.medium_confidence,
                "0.7-1.0": result.high_confidence,
            },
            "total_functions": len(self._functions),
            "auto_named_functions": sum(
                1 for f in self._functions.values()
                if _is_ghidra_auto_name(f.name)
            ),
            "total_strings": len(self._strings),
            "output_files": len(result.output_files),
            "errors": len(result.errors),
        }
