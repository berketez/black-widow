"""KR-1: kripto / algoritma tanıma katmanlarının işlev düzeyinde ölçümü.

Ürün koduna dokunmaz. Girdi: ürünün bir koşusunun çalışma alanı (``ws/workspaces/<ad>/<zaman>``)
ve çıktısı (``out``), koşulan (simgesiz) ikili ve gerçek adların kaynağı (Debian ``dbgsym``
``.debug`` dosyaları; ``build-id`` ile bulunur). Hiçbir ikili çalıştırılmaz ya da yüklenmez:
ELF dosyaları ``pyelftools`` ile okunur.

Katmanlar (``kripto_aile_esleme.json`` → ``katmanlar``):
  K1 sabit, K2 yapı, K3 API: ``c_algorithm_id`` katmanları, ürünün kayıtlı ayrıştırılmış C'si
  üstünde katman katman yeniden oynatılır (ürünün kendi ``algorithms.json``'ı ile tutarlılık
  ayrıca denetlenir). K4 mühendislik: ``engineering_algorithms.json``. K5 imza veritabanı:
  ``signature_matches.json``. K6 YARA: dosya düzeyi. K9 son ad: ``out/naming_map.json``.

Alt komutlar:
  gt     <ikili> --debug-kok D            gerçek ad → aile sayıları (küme tablosu için)
  olc    --ws W --out O --ikili I --debug-kok D --anahtar A --cikti J
  ozet   J1 J2 ...  --cikti S             aile × katman tablosu

Kullanım (worktree kökünden): ``python scripts/measurement/kripto_tanima_olc.py olc ...``
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

ESLEME_YOLU = Path(__file__).with_name("kripto_aile_esleme.json")

# Sınıflama sonuçları (bir etiketin bir işleve düşmesi)
KR_DOGRU = "dogru"                # etiketin ailesi gerçek ailelerden biri; etiket kesin aile
KR_DOGRU_GENEL = "dogru_genel"    # etiket genel sınıf (ör. "Hash function rounds"), kümesi gerçek aileyi kapsıyor
KR_YANLIS_AILE = "yanlis_aile"    # işlev kripto / algoritma işlevi, etiketin ailesi başka
KR_YANLIS_ALARM = "yanlis_alarm"  # işlevin gerçek adı hiçbir aileye girmiyor
KR_CAGIRAN = "cagiran"            # K3: aile dışı işlev, aile API'sini çağırıyor ("kullanır" iddiası)
KR_DEGERLENDIRILEMEZ = "gt_yok"   # işlevin gerçek adı yok (PLT kökü, gerçek ad kaynağında simge yok)

KATMANLAR = ("K1_sabit", "K2_yapi", "K3_api", "K4_muhendislik", "K5_imza_vt", "K9_son_ad")
AD_SIZINTISIZ = ("K1_sabit", "K2_yapi_adsiz")

# K2'de karar için ad kullanan desenler: çağrılan işlevin adı (pbkdf, eliptik eğri) ya da
# tanımlayıcı sözcüğü bağlam koşulu (feistel, blok kipi). Ad sızıntısız kolda sayılmaz.
K2_AD_KULLANAN = ("Password-based key derivation", "Elliptic curve operations",
                  "Feistel cipher", "Block cipher mode of operation")

# Ürünün tablosunda olmayan ailelerin ayırt edici sabitleri (yalnız kaçanların neden sınıfı ve
# ikilide sabit var mı denetimi için; standartlardan). Ürünün bildiği aileler için ürünün kendi
# ALGORITHM_SIGNATURES tablosu kullanılır (bkz. ``referans_sabitler``).
EK_SABITLER: dict[str, list[int]] = {
    "SipHash": [0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573],
    "xxHash": [0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1,
               0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9,
               0x85EBCA77C2B2AE63, 0x27D4EB2F165667C5],
    "SM3": [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA,
            0xE38DEE4D, 0xB0FB0E4E, 0x79CC4519, 0x7A879D8A],
    "CRC": [0xEDB88320, 0x04C11DB7, 0x82F63B78, 0x1EDC6F41, 0x77073096, 0xEE0E612C,
            0x990951BA, 0xC96C5795D7870F42, 0x42F0E1EBA9EA3693, 0x95AC9329AC4BC9B5,
            0xAD93D23594C935A9, 0xD800000000000000],
    "Diğer kriptosuz karma (Murmur/FNV/City)": [0xCC9E2D51, 0x1B873593, 0x85EBCA6B, 0xC2B2AE35,
            0xFF51AFD7ED558CCD, 0xC4CEB9FE1A85EC53, 0x811C9DC5, 0x01000193,
            0xCBF29CE484222325, 0x100000001B3],
    "PRNG (MT/xorshift)": [0x9908B0DF, 0x6C078965, 0x9D2C5680, 0xEFC60000,
                           0xB5026F5AA96619E9, 0x5851F42D4C957F2D, 0x71D67FFFEDA60000,
                           0xFFF7EEE000000000],
    "BLAKE2": [0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
               0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A],
    "Poly1305": [0x0FFFFFFC0FFFFFFF, 0x0FFFFFFC0FFFFFFC, 0x3FFFF03, 0x3FFC0FF, 0x3F03FFF],
}

# Ürünün sabit tablosundaki adlar → eşlemedeki aile adı
URUN_SABIT_AILESI = {
    "AES": "AES", "SHA-256": "SHA-256", "SHA-512": "SHA-512", "SHA-1": "SHA-1", "MD5": "MD5",
    "CRC32": "CRC", "CRC16-CCITT": "CRC", "DES": "DES/3DES", "ChaCha20/Salsa20": "ChaCha/Salsa",
    "Blowfish": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "Twofish": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "Poly1305": "Poly1305", "GOST": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "Keccak/SHA-3": "SHA-3/Keccak", "BLAKE2": "BLAKE2", "Whirlpool": "MD4/RIPEMD/Whirlpool/Tiger",
    # KR-2'de eklenen / yeniden adlandırılan ürün sabit aileleri
    "BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2", "RIPEMD-160": "MD4/RIPEMD/Whirlpool/Tiger",
    "MD4": "MD4/RIPEMD/Whirlpool/Tiger", "SM3": "SM3", "SipHash": "SipHash",
    "xxHash32": "xxHash", "xxHash64": "xxHash", "CRC-32C": "CRC", "CRC-64": "CRC",
    "MT19937": "PRNG (MT/xorshift)", "MT19937-64": "PRNG (MT/xorshift)",
    "CAST5": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "IDEA": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "Serpent/TEA/XTEA": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
    "Camellia": "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED",
}

# Ürünün yapısal desenlerinin kapsadığı aileler (kaçan sınıflaması: "katman bu aileyi biliyor mu")
YAPI_AILELERI = {
    "AES", "DES/3DES", "Blowfish/Twofish/CAST/Camellia/IDEA/TEA/GOST/SEED", "SHA-1", "SHA-256",
    "SHA-512", "MD5", "Büyük sayı/Montgomery", "Eliptik eğri", "GHASH/GCM", "HMAC/KDF",
    "LZ ailesi", "zlib/deflate", "Huffman/FSE", "Base64",
}


# ---------------------------------------------------------------------------
# Eşleme
# ---------------------------------------------------------------------------

def esleme_yukle(yol: Path = ESLEME_YOLU) -> dict[str, Any]:
    """Aile eşlemesini oku ve kalıpları derle."""
    ham = json.loads(Path(yol).read_text(encoding="utf-8"))
    aileler = [(a["aile"], a["sinif"], [re.compile(k) for k in a["ad_kaliplari"]])
               for a in ham["aileler"]]
    etiketler = [(re.compile(e["kalip"]), tuple(e["aileler"])) for e in ham["etiket_kaliplari"]]
    return {"aileler": aileler, "etiketler": etiketler,
            "genel": tuple(ham["genel_etiketler"]), "kripto_disi": tuple(ham["kripto_disi_etiket"]),
            "sinif": {a: s for a, s, _ in aileler}}


def ad_aileleri(ad: str, esleme: dict[str, Any]) -> frozenset[str]:
    """Gerçek (ya da üründe görünen) işlev adının aileleri. Boş küme: aile dışı."""
    if not ad:
        return frozenset()
    kucuk = ad.lower()
    return frozenset(aile for aile, _s, kaliplar in esleme["aileler"]
                     if any(k.search(kucuk) for k in kaliplar))


def etiket_aileleri(etiket: str, esleme: dict[str, Any]) -> tuple[frozenset[str], bool]:
    """Ürün etiketinin (algoritma adı) aile kümesi ve genel sınıf olup olmadığı."""
    kucuk = etiket.lower().strip()
    aileler: set[str] = set()
    for kalip, uyan in esleme["etiketler"]:
        if kalip.search(kucuk):
            aileler.update(uyan)
    genel = any(g in kucuk for g in esleme["genel"])
    return frozenset(aileler), genel


def aday_aileleri(adaylar: Iterable[str], esleme: dict[str, Any]) -> tuple[frozenset[str], bool]:
    """KR-2: sabit katmanının aday aile adlarının (``candidates``) aile kümesi (her aday ayrı
    çevrilir; belirsiz etiketin aile kümesi adaylarınkinin birleşimi)."""
    aileler: set[str] = set()
    genel = False
    for ad in adaylar:
        a, g = etiket_aileleri(ad, esleme)
        aileler |= a
        genel = genel or g
    return frozenset(aileler), genel


def cagri_grafigi(ws: Path) -> dict[int, set[int]]:
    """``static/ghidra_call_graph.json`` (``edges``: from / to onaltılık adres) → çağıran → çağrılanlar."""
    yol = Path(ws) / "static/ghidra_call_graph.json"
    if not yol.exists():
        return {}
    d = json.loads(yol.read_text(encoding="utf-8"))
    sonuc: dict[int, set[int]] = defaultdict(set)
    for k in d.get("edges", []) if isinstance(d, dict) else []:
        try:
            sonuc[int(str(k["from"]), 16)].add(int(str(k["to"]), 16))
        except (KeyError, ValueError):
            continue
    return dict(sonuc)


def siniflandir(etiket_ailesi: frozenset[str], genel: bool, gt_ailesi: frozenset[str] | None,
                katman: str) -> str:
    """Bir etiketin düştüğü işleve göre sınıfı. ``gt_ailesi`` None: işlevin gerçek adı yok."""
    if gt_ailesi is None:
        return KR_DEGERLENDIRILEMEZ
    if not gt_ailesi:
        return KR_CAGIRAN if katman == "K3_api" else KR_YANLIS_ALARM
    if etiket_ailesi & gt_ailesi:
        return KR_DOGRU_GENEL if genel else KR_DOGRU
    return KR_YANLIS_AILE


# ---------------------------------------------------------------------------
# Gerçek adlar (ELF + dbgsym)
# ---------------------------------------------------------------------------

def _build_id(elf: Any) -> str | None:
    for bolum in elf.iter_sections():
        if bolum.name == ".note.gnu.build-id":
            for not_ in bolum.iter_notes():
                if not_["n_type"] == "NT_GNU_BUILD_ID":
                    return not_["n_desc"]
    return None


def debug_dosyasi(ikili: Path, debug_kok: Path) -> Path | None:
    """``build-id`` ile ``<debug_kok>/usr/lib/debug/.build-id/xx/yyyy.debug``."""
    from elftools.elf.elffile import ELFFile
    with open(ikili, "rb") as f:
        bid = _build_id(ELFFile(f))
    if not bid:
        return None
    aday = Path(debug_kok) / "usr/lib/debug/.build-id" / bid[:2] / f"{bid[2:]}.debug"
    return aday if aday.exists() else None


def elf_islev_simgeleri(debug: Path) -> dict[int, str]:
    """``.symtab``'taki FUNC simgeleri: göreli adres → ad (aynı adreste birden çoksa ilki)."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    sonuc: dict[int, str] = {}
    with open(debug, "rb") as f:
        elf = ELFFile(f)
        for bolum in elf.iter_sections():
            if not isinstance(bolum, SymbolTableSection) or bolum.name != ".symtab":
                continue
            for s in bolum.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_value"] and s.name:
                    sonuc.setdefault(int(s["st_value"]), s.name)
    return sonuc


def elf_dt_init(ikili: Path) -> int | None:
    from elftools.elf.elffile import ELFFile
    with open(ikili, "rb") as f:
        elf = ELFFile(f)
        dyn = elf.get_section_by_name(".dynamic")
        if dyn is None:
            return None
        for t in dyn.iter_tags():
            if t.entry.d_tag == "DT_INIT":
                return int(t.entry.d_val)
    return None


def gt_aileleri(simgeler: dict[int, str], esleme: dict[str, Any]) -> dict[str, int]:
    """Aile → gerçek adı o aileye giren işlev sayısı."""
    sayi: Counter[str] = Counter()
    for ad in simgeler.values():
        for aile in ad_aileleri(ad, esleme):
            sayi[aile] += 1
    return dict(sorted(sayi.items()))


# ---------------------------------------------------------------------------
# Ürün çalışma alanı
# ---------------------------------------------------------------------------

def ghidra_islevleri(ws: Path) -> dict[str, int]:
    """Ghidra işlev adı → adres (int). Aynı adı taşıyan birden çok işlevde ilki."""
    sonuc: dict[str, int] = {}
    for adr, ad in ghidra_adresleri(ws).items():
        sonuc.setdefault(ad, adr)
    return sonuc


def ghidra_adresleri(ws: Path) -> dict[int, str]:
    """Ghidra işlev adresi → ad (aynı adlı işlevlerin hepsi; ad → adres sözlüğü bunları yitirir)."""
    d = json.loads((ws / "static/ghidra_functions.json").read_text(encoding="utf-8"))
    return {int(f["address"], 16): f["name"] for f in sorted(d.get("functions", []),
                                                              key=lambda f: f.get("address", ""))
            if f.get("name") and f.get("address")}


def ad_adres(ad: str, ghidra: dict[str, int]) -> int | None:
    if ad in ghidra:
        return ghidra[ad]
    m = re.fullmatch(r"FUN_([0-9a-fA-F]+)", ad or "")
    return int(m.group(1), 16) if m else None


def referans_sabitler(yalniz_urun: bool = False) -> dict[str, set[int]]:
    """Aile → ayırt edici sabitler (ürün tablosu + EK_SABITLER), zayıflar ayıklanmış.

    ``yalniz_urun``: yalnız ürünün ``ALGORITHM_SIGNATURES`` tablosundakiler (ürünün bildiği sabit).
    """
    from karadul.reconstruction.c_algorithm_id import ALGORITHM_SIGNATURES, _is_weak_constant
    sonuc: dict[str, set[int]] = defaultdict(set)
    for ad, gruplar in ALGORITHM_SIGNATURES.items():
        aile = URUN_SABIT_AILESI.get(ad)
        if not aile:
            continue
        for degerler in gruplar.values():
            sonuc[aile].update(v for v in degerler if not _is_weak_constant(v))
    if not yalniz_urun:
        for aile, degerler in EK_SABITLER.items():
            sonuc[aile].update(v for v in degerler if not _is_weak_constant(v))
    return dict(sonuc)


def govde_sabitleri(govde: str) -> set[int]:
    """Gövdedeki sayı belirteçleri (ürünün belirteç toplayıcısı: ikiye tümleyen ve 64→32 yarılar dahil)."""
    from karadul.reconstruction.c_algorithm_id import _collect_constant_tokens
    degerler, genis, _ = _collect_constant_tokens(govde)
    out = set(degerler)
    for g in genis:
        out.update((g & 0xFFFFFFFF, g >> 32))
    return out


def ikilide_sabit_aileleri(ikili: Path, referans: dict[str, set[int]]) -> dict[str, int]:
    """Aile → ikili baytlarında küçük sonlu (LE) 32/64 bit olarak geçen ayırt edici sabit sayısı."""
    veri = Path(ikili).read_bytes()
    sonuc = {}
    for aile, degerler in referans.items():
        n = 0
        for v in degerler:
            kod = struct.pack("<Q", v) if v > 0xFFFFFFFF else struct.pack("<I", v)
            if kod in veri:
                n += 1
        sonuc[aile] = n
    return sonuc


def elf_dosya_konumu_adres(ikili: Path) -> list[tuple[int, int, int]]:
    """Yüklenen bölütler: (dosya konumu, dosya boyu, sanal adres). ELF: PT_LOAD; Mach-O: segment
    (``lief`` ile, yalnız okuma)."""
    with open(ikili, "rb") as f:
        sihir = f.read(4)
    if sihir == b"\x7fELF":
        from elftools.elf.elffile import ELFFile
        with open(ikili, "rb") as f:
            return [(int(s["p_offset"]), int(s["p_filesz"]), int(s["p_vaddr"]))
                    for s in ELFFile(f).iter_segments() if s["p_type"] == "PT_LOAD"]
    import lief
    ikili_l = lief.parse(str(ikili))
    if ikili_l is None:
        return []
    return [(int(s.file_offset), int(s.file_size), int(s.virtual_address))
            for s in ikili_l.segments if s.file_size]


def sabit_tablo_araliklari(ikili: Path, referans: dict[str, set[int]], taban: int,
                           pay: int = 0x40) -> dict[str, list[tuple[int, int]]]:
    """Aile → sabitlerinin ikilide durduğu sanal adres aralıkları (Ghidra adresiyle).

    Her bulunan sabitin her geçişi bir nokta; birbirine 0x100'den yakın noktalar tek aralıkta
    toplanır, aralık iki yana ``pay`` kadar genişletilir (tablo başı ilk sabitten önce olabilir).
    """
    veri = Path(ikili).read_bytes()
    bolutler = elf_dosya_konumu_adres(ikili)

    def _adres(konum: int) -> int | None:
        for dk, boy, va in bolutler:
            if dk <= konum < dk + boy:
                return va + (konum - dk) + taban
        return None

    sonuc: dict[str, list[tuple[int, int]]] = {}
    for aile, degerler in referans.items():
        noktalar: list[int] = []
        for v in degerler:
            kod = struct.pack("<Q", v) if v > 0xFFFFFFFF else struct.pack("<I", v)
            i = veri.find(kod)
            while i != -1 and len(noktalar) < 4096:
                a = _adres(i)
                if a is not None:
                    noktalar.append(a)
                i = veri.find(kod, i + 1)
        noktalar.sort()
        araliklar: list[tuple[int, int]] = []
        for a in noktalar:
            if araliklar and a - araliklar[-1][1] <= 0x100:
                araliklar[-1] = (araliklar[-1][0], a)
            else:
                araliklar.append((a, a))
        if araliklar:
            sonuc[aile] = [(b - pay, s + 8 + pay) for b, s in araliklar]
    return sonuc


_VERI_BASVURU = re.compile(r"\b(?:DAT|UNK|PTR_DAT|PTR|s_\w*?|u_\w*?)_([0-9a-fA-F]{6,16})\b")


def govde_veri_basvurulari(govde: str) -> set[int]:
    """Gövdedeki ``DAT_…`` / ``PTR_…`` başvurularının adresleri."""
    return {int(m.group(1), 16) for m in _VERI_BASVURU.finditer(govde)}


def tabloya_basvuruyor(govde: str, araliklar: Iterable[tuple[int, int]]) -> bool:
    adresler = govde_veri_basvurulari(govde)
    return any(b <= a <= s for a in adresler for b, s in araliklar)


# ---------------------------------------------------------------------------
# K1–K3 yeniden oynatma
# ---------------------------------------------------------------------------

def katman_tara(decompiled: Path, functions_json: Path, strings_json: Path) -> dict[str, Any]:
    """``CAlgorithmIdentifier`` katmanlarını işlev işlev ayrı ayrı koş.

    Dönüş: ``etiketler`` [(katman, işlev adı, etiket adı, ad_kullanir)], ``ayiklanan`` {ad: (gövde
    uzunluğu, kesik mi)}, ``tam_govde`` {ad: tam gövde}, ``urun_tekrar`` (identify() sonucu).
    """
    from karadul.reconstruction import c_algorithm_id as _cai
    from karadul.reconstruction.c_algorithm_id import CAlgorithmIdentifier, _strip_ghidra_warnings
    # KR-2: sabit taraması tam gövdede, yapı / API gövde başında (ürünle aynı); eski kodda sınır yok.
    bas = getattr(_cai, "STRUCT_API_BODY_MAX_CHARS", None)
    alg = CAlgorithmIdentifier()
    tum = alg.identify(decompiled, functions_json, strings_json)
    etiketler: list[tuple[str, str, str, bool]] = []
    # (işlev adı, etiket adı) -> (iddia, adaylar); yalnız K1 (KR-2 alanları; eski kodda boş)
    iddia: dict[tuple[str, str], tuple[str, list[str]]] = {}
    ayiklanan: dict[str, tuple[int, bool]] = {}
    tam_govde: dict[str, str] = {}
    for c in sorted(Path(decompiled).rglob("*.c")):
        icerik = _strip_ghidra_warnings(c.read_text(encoding="utf-8", errors="replace"))
        for ad, govde, adres in alg._extract_functions(icerik, {}, c.stem):
            tam = _tam_govde(icerik, ad)
            ayiklanan[ad] = (len(tam), len(tam) > len(govde))
            tam_govde[ad] = tam
            for m in alg._scan_constants(govde, ad, adres):
                etiketler.append(("K1_sabit", ad, m.name, False))
                iddia[(ad, m.name)] = (getattr(m, "claim", ""), list(getattr(m, "candidates", []) or []))
            if bas is not None:
                govde = govde[:bas]
            for m in alg._scan_structural(govde, ad, adres):
                etiketler.append(("K2_yapi", ad, m.name, m.name.split(" (")[0] in
                                  tuple(k.split(" (")[0] for k in K2_AD_KULLANAN)))
            for m in alg._scan_apis(govde, ad, adres):
                etiketler.append(("K3_api", ad, m.name, True))
    return {"etiketler": etiketler, "ayiklanan": ayiklanan, "tam_govde": tam_govde, "iddia": iddia,
            "urun_tekrar": [(a.name, a.function_name, a.detection_method) for a in tum.algorithms]}


def yapi_kismi(govde: str, aileler: Iterable[str], esleme: dict[str, Any]) -> dict[str, Any] | None:
    """Ailenin yapısal desenlerinde (etiket kümesi aileyi kapsayan) gövdenin kısmi kanıtı.

    Ürünün gördüğü gövdeyle (ilk 5 000 karakter) çalışır. En çok kanıt türü bulan desen döner:
    {desen, tur, eslesme, esik_tur, esik_eslesme}; ilgili desen yoksa None.
    """
    from karadul.reconstruction import c_algorithm_id as _cai
    from karadul.reconstruction.c_algorithm_id import (
        STRUCT_MIN_DISTINCT_KINDS, STRUCTURAL_PATTERNS, _code_only, _without_comments)
    govde = govde[:getattr(_cai, "STRUCT_API_BODY_MAX_CHARS", 5000)]
    kod, dizgili = _code_only(govde), _without_comments(govde)
    aileler = set(aileler)
    en_iyi = None
    for spec in STRUCTURAL_PATTERNS.values():
        if not (etiket_aileleri(spec["description"], esleme)[0] & aileler):
            continue
        tur, eslesme = 0, 0
        for tablo, metin in ((spec.get("data_evidence", {}), dizgili), (spec.get("evidence", {}), kod)):
            for regex in tablo.values():
                n = len(regex.findall(metin))
                if n:
                    tur += 1
                    eslesme += n
        kay = {"desen": spec["description"], "tur": tur, "eslesme": eslesme,
               "esik_tur": spec.get("min_kinds", STRUCT_MIN_DISTINCT_KINDS),
               "esik_eslesme": spec.get("min_matches", 1)}
        if en_iyi is None or (tur, eslesme) > (en_iyi["tur"], en_iyi["eslesme"]):
            en_iyi = kay
    return en_iyi


def _tam_govde(icerik: str, ad: str) -> str:
    """İşlevin tam gövdesi (5000 karakter sınırı olmadan; süslü ayraç eşleme)."""
    m = re.search(r"\b" + re.escape(ad) + r"\s*\([^)]*\)\s*\{", icerik)
    if not m:
        return ""
    i, derinlik = m.end() - 1, 0
    for j in range(i, len(icerik)):
        if icerik[j] == "{":
            derinlik += 1
        elif icerik[j] == "}":
            derinlik -= 1
            if derinlik == 0:
                return icerik[i:j + 1]
    return icerik[i:]


# ---------------------------------------------------------------------------
# Ölçüm
# ---------------------------------------------------------------------------

def _ws_bul(ws: Path) -> Path:
    """``ws`` koşu kökü ise ``ws/workspaces/<ad>/<zaman>``'a in."""
    ws = Path(ws)
    if (ws / "static").is_dir():
        return ws
    adaylar = sorted(ws.glob("workspaces/*/*/static"))
    if len(adaylar) != 1:
        raise SystemExit(f"{ws}: {len(adaylar)} çalışma alanı")
    return adaylar[0].parent


def kacan_nedeni(ghidra_var: bool, ayiklandi: bool, kesik_disarida: bool,
                 urun_aileyi_biliyor: bool, govdede_sabit: int, tabloya_basvuru: bool) -> str:
    """Kaçan bir aile işlevinin neden sınıfı (sırayla ilk tutan).

    ``tabloya_basvuru``: gövde, ailenin sabitlerinin ikilide durduğu veri aralığına (``DAT_…``)
    başvuruyor; tablo veride, tarayıcı yalnız C metnine baktığı için görmüyor.
    """
    if not ghidra_var:
        return "ghidra_islevi_yok"
    if not ayiklandi:
        return "katman_islevi_ayiklamiyor"
    if kesik_disarida:
        return "govde_5000_sinirinda_kesik"
    if not urun_aileyi_biliyor:
        if govdede_sabit:
            return "katman_aileyi_bilmiyor_sabit_govdede"
        if tabloya_basvuru:
            return "katman_aileyi_bilmiyor_sabit_veride"
        return "katman_aileyi_bilmiyor_sabit_yok"
    if govdede_sabit:
        return "sabit_govdede_esik_alti"
    if tabloya_basvuru:
        return "sabit_veride_tarayici_bakmiyor"
    return "sabit_yok_sarmalayici_ya_da_yalniz_yapi"


#: Mach-O başlık sihirleri (32 / 64 bit, iki bayt sırası) ve evrensel (fat) kap.
MACHO_SIHIRLERI = frozenset({b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
                             b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"})


def macho_mi(ikili: Path) -> bool:
    """İkili Mach-O mu (ilk dört bayt). C adının simgede ``_`` önekiyle yazılması Mach-O'ya özgüdür;
    ELF'te ``_`` adın kendisidir (``_start``, ``__libc_csu_init``) ve soyulmaz (ALT kalem 6)."""
    with open(ikili, "rb") as f:
        return f.read(4) in MACHO_SIHIRLERI


def nm_islev_simgeleri(nm_metni: str, onek_soy: bool = True) -> dict[int, str]:
    """``/usr/bin/nm --defined-only`` çıktısındaki metin simgeleri (T/t): adres → ad.

    ``onek_soy`` (Mach-O; ``olc`` ikiliden belirler) ise C adlarının başındaki ``_`` atılır;
    aynı adreste birden çoksa ilki."""
    sonuc: dict[int, str] = {}
    for satir in nm_metni.splitlines():
        parca = satir.split()
        if len(parca) != 3 or parca[1] not in ("T", "t"):
            continue
        ad = parca[2][1:] if onek_soy and parca[2].startswith("_") else parca[2]
        sonuc.setdefault(int(parca[0], 16), ad)
    return sonuc


def ad_eslesmesinden_taban(simgeler: dict[int, str], adres_ad: dict[int, str],
                           onek_soy: bool = True) -> int | None:
    """Gerçek ad kaynağı ile Ghidra'nın aynı adı verdiği işlevlerin adres farkının en sığı (mod).
    ``onek_soy`` (Mach-O) ise Ghidra adının başındaki ``_`` atılarak eşlenir."""
    ad_adres_g: dict[str, int] = {}
    for a, ad in adres_ad.items():
        # Mach-O: Ghidra "_ad", nm kolu "ad"
        ad_adres_g.setdefault(ad[1:] if onek_soy and ad.startswith("_") else ad, a)
    farklar = Counter(ad_adres_g[ad] - a for a, ad in simgeler.items() if ad in ad_adres_g)
    return farklar.most_common(1)[0][0] if farklar else None


def adres_ortusmesinden_taban(simgeler: dict[int, str], adres_ad: dict[int, str],
                              adaylar: tuple[int, ...] = (0, 0x100000, 0x100000000)) -> int | None:
    """Ad eşleşmesi yokken (simgesiz kopya): gerçek ad adreslerinin en çoğunu Ghidra işlev
    başına düşüren aday taban; en az yarısı örtüşmüyorsa None."""
    if not simgeler:
        return None
    en_iyi = max(adaylar, key=lambda t: sum(1 for a in simgeler if a + t in adres_ad))
    ortusen = sum(1 for a in simgeler if a + en_iyi in adres_ad)
    return en_iyi if ortusen * 2 >= len(simgeler) else None


def olc(ws: Path, out: Path, ikili: Path, debug_kok: Path | None, anahtar: str,
        esleme: dict[str, Any], nm_dosyasi: Path | None = None) -> dict[str, Any]:
    ws = _ws_bul(ws)
    sonuc: dict[str, Any] = {"anahtar": anahtar, "ws": str(ws), "ikili": str(ikili)}
    ghidra = ghidra_islevleri(ws)
    adres_ad = ghidra_adresleri(ws)
    macho = macho_mi(ikili)   # ``_`` öneki yalnız Mach-O'da soyulur / eşlenir
    sonuc["onek_soyuldu"] = macho
    if nm_dosyasi is not None:
        # Mach-O kitaplık: gerçek adlar dışa aktarım + yerel simgeler (nm); ürüne de görünür.
        simgeler = nm_islev_simgeleri(Path(nm_dosyasi).read_text(encoding="utf-8"), onek_soy=macho)
        taban = ad_eslesmesinden_taban(simgeler, adres_ad, onek_soy=macho)
        if taban is None:  # simgesiz kopya: ad yok, adres örtüşmesinden
            taban = adres_ortusmesinden_taban(simgeler, adres_ad)
        if taban is None:
            sonuc["durum"] = "taban_bulunamadi"
            return sonuc
    else:
        debug = debug_dosyasi(ikili, debug_kok)
        if debug is None:
            sonuc["durum"] = "gercek_ad_yok"
            return sonuc
        simgeler = elf_islev_simgeleri(debug)
        dt_init = elf_dt_init(ikili)
        taban = (ghidra["_DT_INIT"] - dt_init) if ("_DT_INIT" in ghidra and dt_init) else 0x100000
    sonuc["taban"] = hex(taban)
    gt: dict[int, str] = {a + taban: ad for a, ad in simgeler.items()}
    gt_aile = {a: ad_aileleri(ad, esleme) for a, ad in gt.items()}
    sonuc["gt_islev"] = len(gt)
    sonuc["gt_ghidrada"] = sum(1 for a in gt if a in adres_ad)
    aile_islevleri = {a: f for a, f in gt_aile.items() if f}
    sonuc["aile_islevi"] = len(aile_islevleri)
    # Ad sızıntısı denetimi: ürünün Ghidra'dan aldığı ad gerçek adla aynı mı (dışa aktarım /
    # .dynsym ile gelen adlar). K1 ve K2-adsız ad okumaz; K3, K5, K9 ve K2'nin ad kullanan
    # desenleri için bu sayı bağlamdır.
    def _ayni(a: int, ad: str) -> bool:
        # Mach-O'da Ghidra C adlarını baştaki "_" ile tutar; nm kolunda o "_" atılmıştır. ELF'te
        # "_ad" ile "ad" ayrı simgedir: önek yalnız Mach-O'da eşlenir.
        g = adres_ad.get(a)
        return g is not None and (g == ad or (macho and g == "_" + ad))

    sonuc["gercek_ad_gorunen"] = {
        "islev": sum(1 for a, ad in gt.items() if _ayni(a, ad)),
        "aile_islevi": sum(1 for a in aile_islevleri if _ayni(a, gt[a])),
    }
    sonuc["aile_sayilari"] = gt_aileleri(simgeler, esleme)

    tar = katman_tara(ws / "deobfuscated/decompiled", ws / "static/ghidra_functions.json",
                      ws / "static/ghidra_strings.json")
    # Ürünün kendi kaydıyla tutarlılık (yeniden oynatma ürünün yaptığını mı yapıyor)
    alg_json = ws / "reconstructed/algorithms.json"
    urun_kayit = json.loads(alg_json.read_text(encoding="utf-8")) if alg_json.exists() else None
    if urun_kayit is not None:
        u = sorted((a["name"], a["function"]) for a in urun_kayit["algorithms"])
        t = sorted((n, f) for n, f, _ in tar["urun_tekrar"])
        sonuc["urun_kaydi_tutarli"] = (u == t)
        sonuc["urun_kaydi_sayisi"] = len(u)
    else:
        sonuc["urun_kaydi_tutarli"] = None

    etiketler: list[dict[str, Any]] = []
    for katman, fad, etiket, ad_kullanir in tar["etiketler"]:
        adr = ad_adres(fad, ghidra)
        kay = {"katman": katman, "adres": adr, "etiket": etiket, "ad_kullanir": ad_kullanir}
        if katman == "K1_sabit" and (fad, etiket) in tar.get("iddia", {}):
            kay["iddia"], kay["adaylar"] = tar["iddia"][(fad, etiket)]
        etiketler.append(kay)

    # K4 mühendislik
    eng = ws / "reconstructed/engineering_algorithms.json"
    if eng.exists():
        ed = json.loads(eng.read_text(encoding="utf-8"))
        for a in ed.get("algorithms", []):
            kat = str(a.get("category", "")).lower()
            if any(k in kat for k in ("crypt", "hash", "cipher", "compress", "checksum", "mac", "kdf")):
                etiketler.append({"katman": "K4_muhendislik",
                                  "adres": ad_adres(a.get("function_name", ""), ghidra),
                                  "etiket": str(a.get("name", "")), "ad_kullanir": False})
    # K5 imza veritabanı (eşleşen ad bir aileye giriyorsa etiket sayılır)
    sig = ws / "reconstructed/signature_matches.json"
    if sig.exists():
        for m in json.loads(sig.read_text(encoding="utf-8")).get("matches", []):
            ad = m.get("matched") or ""
            if ad_aileleri(ad, esleme) and m.get("address"):
                etiketler.append({"katman": "K5_imza_vt", "adres": int(str(m["address"]), 16),
                                  "etiket": ad, "ad_kullanir": True, "yontem": m.get("method")})
    # K9 son ad
    son_ad = _son_adlar(out, ghidra)
    for adr, ad in son_ad.items():
        if ad_aileleri(ad, esleme):
            etiketler.append({"katman": "K9_son_ad", "adres": adr, "etiket": ad, "ad_kullanir": True})

    # Sınıfla
    for e in etiketler:
        if e["katman"] in ("K5_imza_vt", "K9_son_ad"):
            ea, genel = ad_aileleri(e["etiket"], esleme), False
        elif e.get("adaylar"):
            ea, genel = aday_aileleri(e["adaylar"], esleme)
        else:
            ea, genel = etiket_aileleri(e["etiket"], esleme)
        gtf = gt_aile.get(e["adres"]) if e["adres"] in gt else None
        e["aileler"] = sorted(ea)
        e["genel"] = genel
        e["sinif"] = siniflandir(ea, genel, gtf, e["katman"])
        e["gt_aileleri"] = sorted(gtf) if gtf else []
    # Görünürlük: K1–K3 tespitinin işlevi son çıktıda yorum / belge etiketi / ad taşıyor mu
    yorumlar = _algoritma_yorumlari(out, ghidra, son_ad)
    for e in etiketler:
        if e["katman"] in ("K1_sabit", "K2_yapi", "K3_api"):
            e["yorumda"] = e["adres"] in yorumlar["yorum"]
            e["belgede"] = e["adres"] in yorumlar["belge"]
    # KR-2: "uses" (kullanır / başlatır) iddiasının doğruluğu: iddia edilen aile işlevin kendi
    # gerçek ailesinde ya da Ghidra çağrı grafiğinde doğrudan çağırdığı işlevlerin gerçek ailelerinde.
    cagrilan = cagri_grafigi(ws)
    for e in etiketler:
        if e.get("iddia") == "uses" and e["adres"] in gt:
            komsu = set(gt_aile.get(e["adres"]) or ())
            for c in cagrilan.get(e["adres"], ()):
                komsu |= set(gt_aile.get(c) or ())
            e["kullanir_dogrulandi"] = bool(set(e["aileler"]) & komsu)
    sonuc["etiketler"] = [{k: (hex(v) if k == "adres" and v is not None else v) for k, v in e.items()}
                          for e in etiketler]
    referans = referans_sabitler()
    ikilide = ikilide_sabit_aileleri(ikili, referans)
    sonuc["ikilide_sabit"] = {k: v for k, v in sorted(ikilide.items()) if v}
    araliklar = sabit_tablo_araliklari(ikili, referans, taban)
    referans_urun = referans_sabitler(yalniz_urun=True)
    araliklar_urun = sabit_tablo_araliklari(ikili, referans_urun, taban)

    # İşlev düzeyi tablo (her aile işlevi)
    urun_bildigi = set(URUN_SABIT_AILESI.values()) | YAPI_AILELERI
    islevler = []
    for adr, aileler in sorted(aile_islevleri.items()):
        gh_ad = adres_ad.get(adr)
        kay = {"adres": hex(adr), "aileler": sorted(aileler), "ghidrada": gh_ad is not None}
        for katman in ("K1_sabit", "K2_yapi", "K2_yapi_adsiz", "K3_api", "K4_muhendislik",
                       "K5_imza_vt", "K9_son_ad"):
            kay[katman] = _islev_katman_sinifi(etiketler, adr, katman)
        ayik = tar["ayiklanan"].get(gh_ad) if gh_ad else None
        kay["ayiklandi"] = ayik is not None
        kay["kesik"] = bool(ayik and ayik[1])
        govde = tar["tam_govde"].get(gh_ad, "") if gh_ad else ""
        sabitler = govde_sabitleri(govde) if govde else set()
        g_sabit = sum(len(referans.get(a, set()) & sabitler) for a in aileler)
        kesik_disarida = False
        if kay["kesik"]:
            ilk = govde_sabitleri(govde[:5000])
            kesik_disarida = any((referans.get(a, set()) & sabitler) - ilk for a in aileler)
        g_sabit_urun = sum(len(referans_urun.get(a, set()) & sabitler) for a in aileler)
        kay["govdede_sabit"] = g_sabit
        kay["govdede_urun_sabiti"] = g_sabit_urun
        basvuru = bool(govde) and any(tabloya_basvuruyor(govde, araliklar.get(a, ())) for a in aileler)
        basvuru_urun = bool(govde) and any(tabloya_basvuruyor(govde, araliklar_urun.get(a, ()))
                                           for a in aileler)
        kay["tabloya_basvuru"] = basvuru
        kay["yapi_kismi"] = yapi_kismi(govde, aileler, esleme) if govde else None
        # Aile ürünce biliniyor ama gövdedeki / tablodaki sabitler yalnız ek tablodan (ör. CRC64,
        # CRC16 XMODEM; ürün yalnız CRC32'yi biliyor): bu alt türü katman bilmiyor sayılır.
        urun_bilir = bool(aileler & urun_bildigi) and not (
            (g_sabit and not g_sabit_urun) or (basvuru and not basvuru_urun and not g_sabit_urun))
        adsiz_dogru = kay["K1_sabit"] in (KR_DOGRU, KR_DOGRU_GENEL) or kay["K2_yapi_adsiz"] in (KR_DOGRU, KR_DOGRU_GENEL)
        if not adsiz_dogru:
            kay["kacan_nedeni"] = kacan_nedeni(
                gh_ad is not None, ayik is not None, kesik_disarida,
                urun_bilir, g_sabit, basvuru)
        dogru_k13 = any(kay[k] in (KR_DOGRU, KR_DOGRU_GENEL) for k in ("K1_sabit", "K2_yapi", "K3_api"))
        if dogru_k13:
            kay["yorumda"] = adr in yorumlar["yorum"]
            kay["belgede"] = adr in yorumlar["belge"]
            kay["son_adda"] = kay["K9_son_ad"] in (KR_DOGRU, KR_DOGRU_GENEL)
        islevler.append(kay)
    sonuc["islevler"] = islevler
    sonuc["yara"] = _yara(ws)
    return sonuc


def _islev_katman_sinifi(etiketler: list[dict[str, Any]], adr: int, katman: str) -> str:
    """Bir aile işlevinin bir katmandaki en iyi sınıfı (dogru > dogru_genel > yanlis_aile > yok)."""
    if katman == "K2_yapi_adsiz":
        ilgili = [e for e in etiketler if e["katman"] == "K2_yapi" and not e["ad_kullanir"]]
    else:
        ilgili = [e for e in etiketler if e["katman"] == katman]
    siniflar = {e["sinif"] for e in ilgili if e["adres"] == adr}
    for s in (KR_DOGRU, KR_DOGRU_GENEL, KR_YANLIS_AILE):
        if s in siniflar:
            return s
    return "yok"


def _son_adlar(out: Path, ghidra: dict[str, int]) -> dict[int, str]:
    """``out/naming_map.json``: Ghidra adı → son ad; adrese çevrilir."""
    yol = Path(out) / "naming_map.json"
    if not yol.exists():
        return {}
    d = json.loads(yol.read_text(encoding="utf-8"))
    return son_adlar_haritadan(d, ghidra)


def son_adlar_haritadan(d: Any, ghidra: dict[str, int]) -> dict[int, str]:
    """``naming_map.json`` içeriği (``mappings``: eski → {new_name} ya da eski → ad) → adres → son ad."""
    harita = d.get("mappings", d.get("functions", {})) if isinstance(d, dict) else {}
    sonuc = {}
    for eski, yeni in harita.items():
        ad = yeni.get("new_name") if isinstance(yeni, dict) else yeni
        if not isinstance(ad, str):
            continue
        adr = ad_adres(eski, ghidra)
        if adr is not None:
            sonuc[adr] = ad
    return sonuc


_ADRES_SATIRI = re.compile(r"^//\s*Address:\s*([0-9a-fA-F]+)", re.MULTILINE)
_ALGORITMA_IZI = re.compile(r"ALGORITHM:|@algorithm\b")


def algoritma_yorum_adresleri(metin: str) -> set[int]:
    """Bir çıktı dosyasında ``ALGORITHM:`` yorumu ya da ``@algorithm`` etiketi taşıyan işlevlerin
    adresleri (her iz, kendinden önceki ``// Address:`` başlığına bağlanır)."""
    basliklar = [(m.start(), int(m.group(1), 16)) for m in _ADRES_SATIRI.finditer(metin)]
    adresler: set[int] = set()
    for y in _ALGORITMA_IZI.finditer(metin):
        onceki = [a for bas, a in basliklar if bas < y.start()]
        if onceki:
            adresler.add(onceki[-1])
    return adresler


def _algoritma_yorumlari(out: Path, ghidra: dict[str, int], son_ad: dict[int, str]) -> dict[str, set[int]]:
    """Son çıktıda (``out/src``) yorum (``ALGORITHM:``) ve belge etiketi (``@algorithm``) taşıyan
    işlevlerin adresleri, ayrı ayrı."""
    sonuc: dict[str, set[int]] = {"yorum": set(), "belge": set()}
    src = Path(out) / "src"
    for c in src.rglob("*.c") if src.exists() else ():
        metin = c.read_text(encoding="utf-8", errors="replace")
        if "ALGORITHM:" in metin:
            sonuc["yorum"] |= algoritma_yorum_adresleri(re.sub(r"@algorithm\b", "", metin))
        if "@algorithm" in metin:
            sonuc["belge"] |= algoritma_yorum_adresleri(metin.replace("ALGORITHM:", ""))
    return sonuc


def _yara(ws: Path) -> list[dict[str, Any]]:
    yol = ws / "reports/pipeline_result.json"
    if not yol.exists():
        return []
    d = json.loads(yol.read_text(encoding="utf-8"))
    hits = (((d.get("stages") or {}).get("static") or {}).get("stats") or {}).get("yara_hits") or []
    return [{"kural": h.get("rule"), "etiketler": h.get("tags")} for h in hits]


# ---------------------------------------------------------------------------
# Özet
# ---------------------------------------------------------------------------

def ozetle(kayitlar: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """İkili kayıtlarından katman × (kapsama, isabet) ve aile × katman tablosu."""
    katmanlar = ("K1_sabit", "K2_yapi", "K2_yapi_adsiz", "K3_api", "K4_muhendislik",
                 "K5_imza_vt", "K9_son_ad")
    toplam = 0
    kapsama: Counter[str] = Counter()
    kapsama_kesin: Counter[str] = Counter()
    aile_toplam: Counter[str] = Counter()
    aile_katman: dict[str, Counter[str]] = defaultdict(Counter)
    etiket_sinif: dict[str, Counter[str]] = defaultdict(Counter)
    kacan: Counter[str] = Counter()
    kacan_aile: dict[str, Counter[str]] = defaultdict(Counter)
    yapi_alt: Counter[str] = Counter()
    sabit_tasiyan: Counter[str] = Counter({"islev": 0, "K1_dogru": 0, "adsiz_dogru": 0})
    adsiz_kapsama = 0
    gorunur = {"dogru_k13": 0, "yorumda": 0, "belgede": 0, "son_adda": 0, "hicbiri": 0}
    # KR-2: K1 etiketleri iddia düzeyine göre (core / uses / "iddiasiz" eski kod) ve "uses" doğrulaması
    iddia_sinif: dict[str, Counter[str]] = defaultdict(Counter)
    for k in kayitlar:
        for e in k.get("etiketler", []):
            etiket_sinif[e["katman"]][e["sinif"]] += 1
            if e["katman"] == "K1_sabit":
                kol = e.get("iddia") or "iddiasiz"
                iddia_sinif[kol][e["sinif"]] += 1
                if "kullanir_dogrulandi" in e:
                    iddia_sinif[kol]["kullanir_dogrulandi" if e["kullanir_dogrulandi"]
                                     else "kullanir_dogrulanamadi"] += 1
                if e["sinif"] in (KR_YANLIS_ALARM, KR_YANLIS_AILE) and (e.get("yorumda") or e.get("belgede")):
                    iddia_sinif[kol]["yanlis_ve_ciktida_gorunen"] += 1
            if e["sinif"] in (KR_YANLIS_ALARM, KR_YANLIS_AILE) and (e.get("yorumda") or e.get("belgede")):
                etiket_sinif[e["katman"]]["yanlis_ve_ciktida_gorunen"] += 1
            if e["katman"] == "K2_yapi" and not e["ad_kullanir"]:
                etiket_sinif["K2_yapi_adsiz"][e["sinif"]] += 1
        for f in k.get("islevler", []):
            toplam += 1
            for a in f["aileler"]:
                aile_toplam[a] += 1
            for kt in katmanlar:
                if f[kt] in (KR_DOGRU, KR_DOGRU_GENEL):
                    kapsama[kt] += 1
                    for a in f["aileler"]:
                        aile_katman[a][kt] += 1
                if f[kt] == KR_DOGRU:
                    kapsama_kesin[kt] += 1
            adsiz = f["K1_sabit"] in (KR_DOGRU, KR_DOGRU_GENEL) or f["K2_yapi_adsiz"] in (KR_DOGRU, KR_DOGRU_GENEL)
            if adsiz:
                adsiz_kapsama += 1
            # Sonradan döküm (ön kayıtta yok): gövdesinde ailenin sabiti ya da tablosuna başvuru
            # olan işlevler; sabit katmanının görebileceği üst sınır.
            if f.get("govdede_sabit", 0) or f.get("tabloya_basvuru"):
                sabit_tasiyan["islev"] += 1
                sabit_tasiyan["K1_dogru"] += int(f["K1_sabit"] in (KR_DOGRU, KR_DOGRU_GENEL))
                sabit_tasiyan["adsiz_dogru"] += int(adsiz)
            if "kacan_nedeni" in f:
                kacan[f["kacan_nedeni"]] += 1
                for a in f["aileler"]:
                    kacan_aile[a][f["kacan_nedeni"]] += 1
                yk = f.get("yapi_kismi")
                if yk is None:
                    yapi_alt["yapisal_desen_yok"] += 1
                elif yk["tur"] == 0:
                    yapi_alt["desen_var_iz_yok"] += 1
                elif yk["tur"] < yk["esik_tur"] or yk["eslesme"] < yk["esik_eslesme"]:
                    yapi_alt["desen_esik_alti"] += 1
                else:
                    yapi_alt["desen_esikte_baska_kosul"] += 1
            if "yorumda" in f:
                gorunur["dogru_k13"] += 1
                gorunur["yorumda"] += int(f["yorumda"])
                gorunur["belgede"] += int(f.get("belgede", False))
                gorunur["son_adda"] += int(f["son_adda"])
                gorunur["hicbiri"] += int(not (f["yorumda"] or f.get("belgede") or f["son_adda"]))
    isabet = {}
    for kt, c in etiket_sinif.items():
        degerlendirilen = sum(v for s, v in c.items()
                              if s in (KR_DOGRU, KR_DOGRU_GENEL, KR_YANLIS_AILE, KR_YANLIS_ALARM))
        dogru = c.get(KR_DOGRU, 0) + c.get(KR_DOGRU_GENEL, 0)
        isabet[kt] = {"etiket": sum(v for s, v in c.items() if s != "yanlis_ve_ciktida_gorunen"),
                      "siniflar": dict(c),
                      "isabet": (round(dogru / degerlendirilen, 3) if degerlendirilen else None)}
    return {
        "aile_islevi": toplam,
        "kapsama": {kt: {"dogru": kapsama[kt], "kesin_aile": kapsama_kesin[kt],
                         "oran": round(kapsama[kt] / toplam, 3) if toplam else None}
                    for kt in katmanlar},
        "ad_sizintisiz_kapsama": {"dogru": adsiz_kapsama,
                                  "oran": round(adsiz_kapsama / toplam, 3) if toplam else None},
        "sabit_tasiyan_islev": dict(sabit_tasiyan),
        "isabet": isabet,
        "aile_toplam": dict(sorted(aile_toplam.items())),
        "aile_katman": {a: dict(c) for a, c in sorted(aile_katman.items())},
        "kacan": dict(kacan.most_common()),
        "kacan_yapi_alt": dict(yapi_alt.most_common()),
        "kacan_aile": {a: dict(c) for a, c in sorted(kacan_aile.items())},
        "gorunurluk": gorunur,
        "K1_iddia": {kol: dict(c) for kol, c in sorted(iddia_sinif.items())},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    alt = ap.add_subparsers(dest="komut", required=True)
    g = alt.add_parser("gt")
    g.add_argument("ikili", type=Path)
    g.add_argument("--debug-kok", type=Path, required=True)
    o = alt.add_parser("olc")
    o.add_argument("--ws", type=Path, required=True)
    o.add_argument("--out", type=Path, required=True)
    o.add_argument("--ikili", type=Path, required=True)
    o.add_argument("--debug-kok", type=Path, default=None)
    o.add_argument("--nm", type=Path, default=None, help="Mach-O: /usr/bin/nm --defined-only çıktısı (gerçek ad)")
    o.add_argument("--anahtar", required=True)
    o.add_argument("--cikti", type=Path, required=True)
    z = alt.add_parser("ozet")
    z.add_argument("kayitlar", type=Path, nargs="+")
    z.add_argument("--cikti", type=Path, required=True)
    a = ap.parse_args(argv)
    esleme = esleme_yukle()
    if a.komut == "gt":
        debug = debug_dosyasi(a.ikili, a.debug_kok)
        if debug is None:
            print(json.dumps({"ikili": str(a.ikili), "durum": "gercek_ad_yok"}, ensure_ascii=False))
            return 0
        simgeler = elf_islev_simgeleri(debug)
        print(json.dumps({"ikili": str(a.ikili), "islev": len(simgeler),
                          "aile_islevi": sum(1 for ad in simgeler.values() if ad_aileleri(ad, esleme)),
                          "aileler": gt_aileleri(simgeler, esleme)}, ensure_ascii=False))
        return 0
    if a.komut == "olc":
        s = olc(a.ws, a.out, a.ikili, a.debug_kok, a.anahtar, esleme, nm_dosyasi=a.nm)
        a.cikti.parent.mkdir(parents=True, exist_ok=True)
        a.cikti.write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
        print(json.dumps({k: s.get(k) for k in ("anahtar", "durum", "gt_islev", "aile_islevi",
                                                 "urun_kaydi_tutarli", "urun_kaydi_sayisi")},
                         ensure_ascii=False))
        return 0
    kayitlar = [json.loads(p.read_text(encoding="utf-8")) for p in a.kayitlar]
    oz = ozetle(kayitlar)
    a.cikti.parent.mkdir(parents=True, exist_ok=True)
    a.cikti.write_text(json.dumps(oz, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(oz, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
