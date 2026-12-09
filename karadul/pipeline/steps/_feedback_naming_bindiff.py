"""Feedback loop — BinDiff alt-fazi.

stages.py L2396-2564'un birebir kopyasi. BinDiff iki kaynaktan eslestirir:
(a) reference_binary config (geriye uyum), (b) ref_db cache auto-scan.
Per-match confidence map iter'lar arasi persistent tutulur.

PK-1 (yöntem kapısı; KARARLAR A-2, A-13, A-30): eşleşmeler yöntemine göre ikiye ayrılır.
Ölçülmüş kesinliğinin Wilson alt sınırı ``AD_ESIGI``'ni geçen yöntem (``yontem_kapisi.ad_verebilir``)
ad yazar; geçmeyen ya da ölçülmemiş yöntemin eşleşmesi ad yazmaz, kanıt satırı olur
(``stats["bindiff_evidence"]``, sayaç ``stats["bindiff_method_gate"]``, köken kaydında
``reference_evidence``; yazıcı ``write_reference_evidence``).

PK-4 (KARARLAR A-13, A-14, A-51): ``binary_reconstruction.enable_anchored_reference_matching`` açıkken
(öntanım kapalı) kaynak (a)'nın (``reference_binary``) adları ``BinaryDiffer`` yerine çapalı eşleyiciden gelir
(``karadul.reconstruction.kimlik.kanal``): ``bindiff_confidence_map[anahtar] = (ad, güven, "basvuru_<aşama>")``,
güven aşamanın ölçülmüş Wilson alt sınırı. Ad kayıtları köken kaydının ``reference_names`` bölümüne,
aile / tek aday / kapıda kalan ``reference_evidence``'a (kaynak ``basvuru``) yazılır. Kaynak (b) (``ref_db``)
değişmez. Bayrak kapalıyken davranış aynen.

PK-4c (hata onarımı; bayrak yok): bayrak kapalıyken kaynak (a)'nın ``BinaryDiffer`` yolu başvurunun Ghidra
adını olduğu gibi yazıyordu; Mach-O başvuruda bu simge adıdır (``_foo``), C adı değil → ELF hedefin koduna
``_foo`` gidiyordu. Yöntem kapısından geçen adlar artık C adına indirilir: ``olgu.ad_normal(ad, başvurunun
biçimi)`` (çapalı kanalın aynı kuralı; Mach-O ``_`` soyulur, derleyici klonu tabana iner, ``OUTLINED_FUNCTION_N``
ad sayılmaz). Kod her hedefte C adı taşıdığı için (Mach-O hedefte de ürün adları öneksiz) kural hedefin
biçimine bağlı değildir; ELF başvurunun adı (``_start``, ``__libc_…``) olduğu gibi kalır. Kanıt satırları
(``reference_evidence``) başvurudaki özgün adı korur. Başvuru verilmeyen koşuda bu yol hiç çalışmaz.

PK-4d (KARARLAR A-14, A-50 madde 3): kaynak (a)'nın ``BinaryDiffer`` yolunda iki kapı daha:
  - **Ghidra'nın adlı bulduğu işlev yeniden adlandırılmaz** (``drop_known_targets``): anahtar (hedefin Ghidra
    adı) jenerik değilse (``olgu.jenerik_ad``; çapalı kanalın "sorgunun adı jenerik değilse ad yazılmaz"
    kuralı) ad yazılmaz; sayaç ``stats[KNOWN_TARGET_STAT]``.
  - **Yön kapısı** (``direction_gate``): adın kesinliği yön başına (hedef biçimi ← başvuru biçimi) ölçülmüş
    (``YON_OLCUMU``). Ölçülmüş yön A-14'ü sağlamıyorsa (Wilson %95 alt sınırı ≥ ``AD_ESIGI`` ve ≥
    ``A14_EN_AZ_PROGRAM`` bağımsız program) ad koda yazılmaz; ``reference_evidence``'a kanıt satırı olur
    (neden ``yon_kapisi``, özgün ad + C adı + yön + ölçüm). Ölçülmemiş yön bugünkü gibi ad yazar.
    **Bayrak arkasında** (A-50 madde 3: öntanım değişikliği bayrakla başlar, hedef seti ölçümünden sonra Berke'ye
    gelir): ``binary_reconstruction.bindiff_yon_kapisi`` = ``kapali`` (öntanım; alan yoksa da) → adlar PK-4c'deki
    gibi koda yazılır, kapının kararı yalnız sayaçta (``kapida_kalacakti``); ``acik`` → kanıt satırı. Okuyucu
    ``direction_gate_mode``; bilinmeyen değer hata verir. Sayaç ``stats[DIRECTION_GATE_STAT]`` iki kipte de yazılır.
Hüküm 4 bayraksızdır (kod düzeyinde etkisi ölçülen beş hedefte 0; PK-4c'nin no-op sınıfını kapsar). Başvuru
verilmeyen koşuda ikisi de çalışmaz (``_config_source`` ilk satırda döner).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from karadul.core.naming_labels import A14_EN_AZ_PROGRAM, AD_ESIGI
from karadul.reconstruction.kimlik import olgu as _olgu
from karadul.reconstruction.kimlik import yontem_kapisi as _kapi
from karadul.reconstruction.tarif import baglama as _baglama

logger = logging.getLogger(__name__)

# Köken kaydı (``naming_provenance.json``) bölümü: kapıdan düşen başvuru eşleşmeleri.
REFERENCE_EVIDENCE_SECTION = "reference_evidence"
# c_namer koşmadıysa (köken kaydı yoksa) yazılan ayrı dosya (``reconstructed/`` altında).
REFERENCE_EVIDENCE_FALLBACK_FILE = "reference_evidence.json"
KAYNAK_BINDIFF = "bindiff"
KAYNAK_REFDIFF = "reference_differ"
# PK-4: çapalı başvuru kanalı
KAYNAK_BASVURU = "basvuru"
REFERENCE_NAMES_SECTION = "reference_names"
ANCHORED_FLAG = "enable_anchored_reference_matching"
# ``stats`` içinde yalnız yazılana dek tutulan satır listeleri (yazıldıktan sonra çıkarılır)
_ANCHORED_NAME_ROWS = "_anchored_reference_name_rows"
_ANCHORED_EVIDENCE_ROWS = "_anchored_reference_evidence_rows"
# PK-4c: ``BinaryDiffer`` adlarının C adına indirilmesi (sayaç ``stats``'ta bu anahtarla)
NAME_NORMALIZATION_STAT = "bindiff_name_normalization"
# PK-4d: Ghidra'nın adlı bulduğu işlev (sayaç) ve yön kapısı (sayaç, kanıt satırının nedeni)
KNOWN_TARGET_STAT = "bindiff_known_target"
DIRECTION_GATE_STAT = "bindiff_direction_gate"
NEDEN_YON_KAPISI = "yon_kapisi"
# PK-4d: yön kapısının bayrağı (``binary_reconstruction.bindiff_yon_kapisi``; alan ``config.py`` yamasıyla gelir)
YON_KAPISI_ALANI = "bindiff_yon_kapisi"
YON_KAPISI_KAPALI = "kapali"
YON_KAPISI_ACIK = "acik"
YON_KAPISI_KIPLERI: tuple[str, ...] = (YON_KAPISI_KAPALI, YON_KAPISI_ACIK)
# Eski ``BinaryDiffer`` yolunun (``string_refs`` adları, PK-4c onarımından sonra) ölçülmüş kesinliği, yön başına:
# (hedef biçimi, başvuru biçimi) → (doğru, ad verilen, bağımsız program sayısı). Kaynak PK-4c
# (``docs/arge/2026-11-19_mythos/kimlik/PK-4c.md`` B5; ürünün kendi çıktısı, ``urun_olc --harita son``):
# ELF ← Mach-O üç program havuzu (Debian tmux ← Mac tmux 3.8 94 / 100, Debian htop ← GCC htop 14 / 14, Debian sort
# ← gsort 5 / 5); Mach-O ← Mach-O iki program (S8 mac/tmux ← Mac tmux 3.8 281 / 285, PK-4c; S8 mac/htop ← GCC htop
# 3.5.3 56 / 59, PK-4d hüküm 5). Wilson alt sınırı tabloya YAZILMAZ, ``baglama.wilson`` ile hesaplanır. Tabloda
# olmayan yön ölçülmemiştir: bugünkü davranış (ad yazar).
YON_OLCUMU: dict[tuple[str, str], tuple[int, int, int]] = {
    (_olgu.ELF, _olgu.MACHO): (113, 119, 3),
    (_olgu.MACHO, _olgu.MACHO): (337, 344, 2),
}
YON_OLCUM_KAYNAGI = ("docs/arge/2026-11-19_mythos/kimlik/PK-4c.md (B5); "
                     "docs/arge/2026-11-19_mythos/kimlik/PK-4d.md (hüküm 5)")


def reference_platform(ref_binary: Path) -> str:
    """Başvurunun ikili biçimi (``olgu.ELF`` / ``olgu.MACHO`` / ``olgu.BILINMIYOR``).

    Çapalı kanalın kullandığı okuyucu (``olgu.calisma_alanindan`` → ``_platform_tani``: ilk dört bayt).
    Okunamayan ya da tanınmayan dosya ``BILINMIYOR`` (ad olduğu gibi kalır, yalnız klon eki tabana iner).
    """
    return _olgu._platform_tani(Path(ref_binary))


def normalize_reference_names(
    named: dict[str, tuple[str, float, str]],
    platform: str,
    *,
    stats: dict[str, Any],
) -> dict[str, tuple[str, float, str]]:
    """PK-4c: yöntem kapısından geçen başvuru adlarını C adına indir (``olgu.ad_normal``; kopya kural yok).

    Dönen sözlük aynı biçimde (anahtar → (C adı, güven, yöntem)); ``ad_normal`` boş dönerse (makine
    dışlayıcısı parçası) ad yazılmaz. C adı anahtarın kendisiyse (hedefin Ghidra adı zaten bu: ör. ELF hedefte
    dışa aktarılan ``Settings_write`` ↔ Mach-O başvurunun ``_Settings_write``'ı) yazılacak ad yoktur: sözlüğe
    girmez (girerse ön ad olarak sonraki yinelemede başka biçime dönebiliyor; PK-4c htop ölçümü).
    Sayaç ``stats[NAME_NORMALIZATION_STAT]``: ``platform``, ``ayni`` (değişmedi), ``onek`` (Mach-O ``_``
    soyuldu), ``klon`` (klon eki tabana indi), ``ad_degil`` (yazılmadı), ``hedef_adi`` (hedefin adıyla aynı;
    yazılmadı).
    """
    sayac = stats.setdefault(NAME_NORMALIZATION_STAT, {
        "platform": platform, "ayni": 0, "onek": 0, "klon": 0, "ad_degil": 0, "hedef_adi": 0})
    out: dict[str, tuple[str, float, str]] = {}
    for anahtar, (ref_name, conf, method) in named.items():
        c_name = _olgu.ad_normal(ref_name, platform)
        if not c_name:
            sayac["ad_degil"] += 1
            continue
        if c_name == anahtar:
            sayac["hedef_adi"] += 1
            continue
        onekli = _olgu.platform_adi(ref_name, platform)
        if c_name == ref_name:
            sayac["ayni"] += 1
        else:
            sayac["onek"] += int(onekli != ref_name)
            sayac["klon"] += int(c_name != onekli)
        out[anahtar] = (c_name, conf, method)
    return out


def _target_addresses(matches: Any) -> dict[str, str]:
    """Hedef adı → hedef adresi (eşleşmelerden; ilk eşleşme)."""
    addr_of: dict[str, str] = {}
    for m in matches or ():
        t = getattr(m, "target_name", None)
        if t and t not in addr_of:
            addr_of[t] = getattr(m, "target_address", None)
    return addr_of


def _adres_sayisi(adres: Any) -> tuple[int, ...]:
    try:
        return (int(str(adres), 16),)
    except (TypeError, ValueError):
        return ()


def drop_known_targets(
    named: dict[str, tuple[str, float, str]],
    matches: Any,
    *,
    stats: dict[str, Any],
) -> dict[str, tuple[str, float, str]]:
    """PK-4d hüküm 4: Ghidra'nın adlı bulduğu (jenerik olmayan) işleve eski yol ad yazmaz.

    Anahtar hedefin Ghidra adıdır; ``olgu.jenerik_ad(anahtar, adres)`` (çapalı kanalın ``Fonksiyon.bilinen``
    tanımı) değilse eşleşme düşer. Sayaç ``stats[KNOWN_TARGET_STAT]``: ``bilinen_sorgu`` (düşen), ``ayni_ad``
    (düşenlerden başvuru adı Ghidra adıyla aynı ya da yalnız ``_`` önekiyle farklı olan: PK-4c'nin no-op
    sınıfı), ``jenerik`` (geçen).
    """
    say = stats.setdefault(KNOWN_TARGET_STAT, {"bilinen_sorgu": 0, "ayni_ad": 0, "jenerik": 0})
    addr_of = _target_addresses(matches)
    out: dict[str, tuple[str, float, str]] = {}
    for anahtar, deger in named.items():
        if _olgu.jenerik_ad(anahtar, _adres_sayisi(addr_of.get(anahtar))):
            say["jenerik"] += 1
            out[anahtar] = deger
            continue
        say["bilinen_sorgu"] += 1
        say["ayni_ad"] += int(deger[0] in (anahtar, "_" + anahtar))
    return out


def target_platform(pc: Any) -> str:
    """Hedefin ikili biçimi: ``pc.target.target_type`` (ELF / Mach-O / evrensel Mach-O), yoksa dosyanın ilk dört
    baytı (``reference_platform`` ile aynı okuyucu). Bilinmiyorsa ``olgu.BILINMIYOR``."""
    target = getattr(pc, "target", None)
    tur = getattr(getattr(target, "target_type", None), "value", None)
    if tur == "elf_binary":
        return _olgu.ELF
    if tur in ("macho_binary", "universal_binary"):
        return _olgu.MACHO
    yol = getattr(target, "path", None)
    return _olgu._platform_tani(Path(yol)) if yol else _olgu.BILINMIYOR


def direction_allows_names(hedef: str, basvuru: str) -> tuple[bool, list[dict[str, Any]]]:
    """Yön kapısı: bu yönde eski yol ad yazabilir mi (A-14) ve dayandığı ölçüm satırları.

    Satırlar ``YON_OLCUMU``'ndan: hedef biçimi biliniyorsa yalnız (hedef, başvuru); bilinmiyorsa başvuru biçimi
    tutan bütün satırlar (biri bile A-14'ü sağlamıyorsa kapı kapalı: hedefin hangi yön olduğu gösterilemez).
    Satır yoksa yön ölçülmemiştir: ``(True, [])`` (bugünkü davranış).
    """
    if hedef == _olgu.BILINMIYOR:
        anahtarlar = sorted(k for k in YON_OLCUMU if k[1] == basvuru)
    else:
        anahtarlar = [(hedef, basvuru)] if (hedef, basvuru) in YON_OLCUMU else []
    satirlar: list[dict[str, Any]] = []
    for h, b in anahtarlar:
        dogru, n, program = YON_OLCUMU[(h, b)]
        alt = _baglama.wilson(dogru, n)[0]
        satirlar.append({"yon": f"{h}<-{b}", "dogru": dogru, "n": n, "program": program,
                         "wilson_alt": round(alt, 4),
                         "a14": bool(alt >= AD_ESIGI and program >= A14_EN_AZ_PROGRAM)})
    return all(s["a14"] for s in satirlar), satirlar


def direction_gate_mode(pc: Any) -> str:
    """Yön kapısının kipi (``binary_reconstruction.bindiff_yon_kapisi``); alan yoksa ``kapali``.

    Bilinmeyen dizgi açık hata verir (sessizce kapalıya düşmez). Dizgi olmayan değer (sınama taklidi ayar) alan
    yokmuş gibi ``kapali`` sayılır (``yerel_ad_olcumu.yerel_ad_esigi_kipi`` ile aynı kural).
    """
    br = getattr(getattr(pc, "config", None), "binary_reconstruction", None)
    kip = getattr(br, YON_KAPISI_ALANI, YON_KAPISI_KAPALI)
    if not isinstance(kip, str):
        return YON_KAPISI_KAPALI
    if kip not in YON_KAPISI_KIPLERI:
        raise ValueError(
            f"binary_reconstruction.{YON_KAPISI_ALANI}: bilinmeyen değer {kip!r} (geçerli: {YON_KAPISI_KIPLERI})")
    return kip


def direction_gate(
    named: dict[str, tuple[str, float, str]],
    original: dict[str, tuple[str, float, str]],
    matches: Any,
    *,
    hedef: str,
    basvuru_bicimi: str,
    stats: dict[str, Any],
    basvuru: str | None = None,
    kip: str = YON_KAPISI_ACIK,
) -> tuple[dict[str, tuple[str, float, str]], list[dict[str, Any]]]:
    """PK-4d hüküm 3: A-14'ü sağlamayan yönde ad koda değil kanıt satırına (``kip`` ``acik``).

    ``kip`` ``kapali`` (ürünün öntanımı): adlar olduğu gibi döner (PK-4c davranışı), karar yalnız sayaçta:
    ``kapida_kalacakti`` = açık kipte kanıt satırına inecek ad sayısı.

    ``named``: C adına inmiş adlar (``normalize_reference_names`` çıktısı); ``original``: aynı anahtarların
    başvurudaki özgün adı (kanıt satırına ``ozgun_ad`` olarak). Dönen: (koda gidecek adlar, kanıt satırları).
    Satır ``yontem_kapisi.kanit_satiri`` biçiminde; ``nedenler`` ``[yon_kapisi]``, ek alanlar ``c_adi``,
    ``yon``, ``yon_olcumu``. Sayaç ``stats[DIRECTION_GATE_STAT]``.
    """
    izin, satirlar = direction_allows_names(hedef, basvuru_bicimi)
    st = stats.setdefault(DIRECTION_GATE_STAT, {
        "kip": kip, "hedef": hedef, "basvuru": basvuru_bicimi, "ad_verebilir": izin, "olcum": satirlar,
        "kaynak": YON_OLCUM_KAYNAGI, "ad": 0, "kanit": 0, "kapida_kalacakti": 0})
    if not izin:
        st["kapida_kalacakti"] += len(named)
    if izin or kip != YON_KAPISI_ACIK:
        st["ad"] += len(named)
        return named, []
    addr_of = _target_addresses(matches)
    rows: list[dict[str, Any]] = []
    for anahtar, (c_name, conf, method) in named.items():
        ozgun = (original.get(anahtar) or (c_name,))[0]
        satir = _kapi.kanit_satiri(
            kaynak=KAYNAK_BINDIFF, anahtar=anahtar, ad=ozgun, yontem=method,
            adres=addr_of.get(anahtar), eslesme_guveni=conf, basvuru=basvuru)
        satir["nedenler"] = [NEDEN_YON_KAPISI]
        satir["c_adi"] = c_name
        satir["yon"] = f"{hedef}<-{basvuru_bicimi}"
        satir["yon_olcumu"] = satirlar
        rows.append(satir)
    st["kanit"] += len(rows)
    return {}, rows


def anchored_enabled(pc: Any) -> bool:
    """PK-4 bayrağı: yalnız gerçek ``True`` açar (öntanım kapalı)."""
    br = getattr(getattr(pc, "config", None), "binary_reconstruction", None)
    return getattr(br, ANCHORED_FLAG, False) is True


def gate_counter(stats: dict[str, Any], key: str, method: str | None, outcome: str) -> None:
    """``stats[key]`` sayacı: ``yöntem → {"ad": n, "kanit": m}``."""
    row = stats.setdefault(key, {}).setdefault(str(method), {"ad": 0, "kanit": 0})
    row[outcome] = row.get(outcome, 0) + 1


def split_by_method_gate(
    conf_map: dict[str, tuple[str, float, str]],
    matches: Any,
    *,
    stats: dict[str, Any],
    basvuru: str | None = None,
) -> tuple[dict[str, tuple[str, float, str]], list[dict[str, Any]]]:
    """``transfer_names_with_confidence`` çıktısını yöntem kapısından geçir.

    Dönen: (ad yazabilenler — aynı biçimde, kanıt satırları). Sayaçlar ``bindiff_method_gate``'e.
    ``matches``: eşleşmelerin hedef adresini kanıt satırına yazmak için (``DiffMatch.target_address``).
    """
    addr_of: dict[str, str] = {}
    for m in matches or ():
        t = getattr(m, "target_name", None)
        if t and t not in addr_of:
            addr_of[t] = getattr(m, "target_address", None)
    names: dict[str, tuple[str, float, str]] = {}
    evidence: list[dict[str, Any]] = []
    for t_name, (ref_name, conf, method) in conf_map.items():
        if _kapi.ad_verebilir(method):
            names[t_name] = (ref_name, conf, method)
            gate_counter(stats, "bindiff_method_gate", method, "ad")
            continue
        gate_counter(stats, "bindiff_method_gate", method, "kanit")
        evidence.append(_kapi.kanit_satiri(
            kaynak=KAYNAK_BINDIFF, anahtar=t_name, ad=ref_name, yontem=method,
            adres=addr_of.get(t_name), eslesme_guveni=conf, basvuru=basvuru,
        ))
    return names, evidence


def write_reference_evidence(
    *, pc: Any, kaynak: str, rows: list[dict[str, Any]], stats: dict[str, Any],
    section: str = REFERENCE_EVIDENCE_SECTION,
) -> None:
    """Kanıt satırlarını köken kaydına yaz (``naming_provenance.json`` → ``reference_evidence``).

    Hedef: Faz 2'nin ilk yinelemesinde c_namer'ın köken kaydı (``reconstructed/src``; birleştirici
    ``name_merger`` bölümünü aynı dosyaya, öbür bölümleri koruyarak yazar). Kayıt yoksa (c_namer
    koşmadı) ``reconstructed/reference_evidence.json``. Bölüm bir satır listesidir (P-ÜV6a'nın
    ``ust_veri_kanit`` biçimi); bu ``kaynak``'ın eski satırları değiştirilir, öbür kaynağınkiler kalır.
    Satır yoksa dosyaya dokunulmaz. Yazılamazsa yalnız istatistiğe not düşülür. ``section``: PK-4'ün ad
    kayıtları aynı yazıcıyla ``reference_names`` bölümüne yazılır (sayaç ``<bölüm>_provenance``).
    """
    if not rows:
        return
    from karadul.core.naming_labels import NAMING_PROVENANCE_FILE

    stat_key = ("reference_evidence_provenance" if section == REFERENCE_EVIDENCE_SECTION
                else f"{section}_provenance")

    try:
        reconstructed = Path(pc.workspace.get_stage_dir("reconstructed"))
        target = reconstructed / "src" / NAMING_PROVENANCE_FILE
        if not target.is_file():
            target = reconstructed / REFERENCE_EVIDENCE_FALLBACK_FILE
        data: Any = {}
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("köken kaydı sözlük değil")
        old = data.get(section)
        kept = [r for r in old if isinstance(r, dict) and r.get("kaynak") != kaynak] \
            if isinstance(old, list) else []
        data[section] = sorted(
            kept + list(rows),
            key=lambda r: (str(r.get("kaynak")), str(r.get("anahtar")), str(r.get("ozgun_ad"))))
        target.parent.mkdir(parents=True, exist_ok=True)
        # c_namer'ın yazım biçimiyle aynı (indent=1, ensure_ascii, sort_keys)
        target.write_text(json.dumps(data, indent=1, ensure_ascii=True, sort_keys=True),
                          encoding="utf-8")
        stats[stat_key] = f"yazildi:{target.name}"
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        stats[stat_key] = f"yazilamadi:{type(exc).__name__}"

# P13a / AD-11 + B-C6: BinDiff / ReferenceDiffer'ın ezemediği ön ad türleri: elle (analist),
# ``main`` girişi (yükleyicinin bulduğu), KS-1 kesin çapası. Öncelik ``tarif.baglama``'da
# (elle > main > KS-1 > Faz 1 > gnulib > ELF önyükü); eşleşme adları bu sırada yok, ölçülmemiş.
DIFF_PROTECTED_KINDS = frozenset(_baglama.PROTECTED_KINDS | {_baglama.KIND_KS1})


def pre_name_meta_of(ctx: Any) -> dict[str, Any] | None:
    """Faz 2 tohumundaki ön ad künyesi (``pre_name_meta``); yoksa None."""
    artifacts = getattr(ctx, "artifacts", None)
    try:
        meta = artifacts.get("pre_name_meta") if artifacts is not None else None
    except Exception:
        return None
    return meta if isinstance(meta, dict) else None


def update_unprotected(
    extracted_names: dict[str, str],
    new_names: dict[str, str],
    meta: dict[str, Any] | None,
) -> list[str]:
    """``new_names``'i ön ad sözlüğüne yaz; korunan türdeki (elle, main, KS-1) künyeli adı EZME.

    Künye ancak sözlükteki adı anlatıyorsa geçerlidir (``baglama.meta_for``). Dönen: yazılmayan
    (korunan) anahtarlar, sıralı.
    """
    kept: list[str] = []
    for key, name in new_names.items():
        entry = _baglama.meta_for(meta, key, extracted_names.get(key, ""))
        if entry is not None and entry.get("kind") in DIFF_PROTECTED_KINDS:
            if extracted_names.get(key) != name:
                kept.append(key)
            continue
        extracted_names[key] = name
    return sorted(kept)


def run_bindiff(
    *,
    ctx: Any,
    func_data: Any,
    string_data: Any,
    functions_json: Path,
    strings_json: Path,
    call_graph_json: Path,
    bindiff_confidence_map: dict[str, tuple[str, float, str]],
    bindiff_names: dict[str, str],
    extracted_names: dict[str, str],
    stats: dict[str, Any],
    errors: list[str],
) -> None:
    """BinDiff (config + ref_db) eslestirme; yalnizca iter==0 cagrilir."""
    pc = ctx.pipeline_context
    try:
        from karadul.analyzers.bindiff import BinaryDiffer
        differ = BinaryDiffer()

        target_func_data = func_data if isinstance(func_data, dict) else (
            json.loads(functions_json.read_text(encoding="utf-8", errors="replace"))
            if functions_json.exists() else None
        )
        target_str_data = string_data if string_data is not None else (
            json.loads(strings_json.read_text(encoding="utf-8", errors="replace"))
            if strings_json.exists() else None
        )

        _config_source(
            pc=pc, differ=differ,
            target_func_data=target_func_data,
            target_str_data=target_str_data,
            bindiff_confidence_map=bindiff_confidence_map,
            bindiff_names=bindiff_names,
            stats=stats,
            target_static=_target_static_dir(pc, functions_json),
        )

        if target_func_data:
            _refdb_source(
                pc=pc, differ=differ,
                target_func_data=target_func_data,
                target_str_data=target_str_data,
                call_graph_json=call_graph_json,
                bindiff_confidence_map=bindiff_confidence_map,
                bindiff_names=bindiff_names,
                stats=stats,
            )

        # PK-1: kapıdan düşen eşleşmeler kanıt satırı olarak köken kaydına
        write_reference_evidence(
            pc=pc, kaynak=KAYNAK_BINDIFF,
            rows=stats.get("bindiff_evidence") or [], stats=stats,
        )
        # PK-4: kanalın kanıt satırları ve ad kayıtları (bayrak kapalıyken liste yok: dosyaya dokunulmaz)
        write_reference_evidence(
            pc=pc, kaynak=KAYNAK_BASVURU,
            rows=stats.pop(_ANCHORED_EVIDENCE_ROWS, None) or [], stats=stats,
        )
        write_reference_evidence(
            pc=pc, kaynak=KAYNAK_BASVURU,
            rows=stats.pop(_ANCHORED_NAME_ROWS, None) or [], stats=stats,
            section=REFERENCE_NAMES_SECTION,
        )

        if bindiff_names:
            stats["bindiff_matches"] = len(bindiff_names)
            # Yalnız yöntem kapısından geçen adlar (``split_by_method_gate``)
            protected = update_unprotected(
                extracted_names, bindiff_names, pre_name_meta_of(ctx))
            if protected:
                stats["bindiff_protected_pre_names"] = len(protected)
            logger.info(
                "BinDiff toplam: %d fonksiyon eslesti", len(bindiff_names),
            )
    except ImportError:
        logger.debug("BinDiff modulu bulunamadi, atlaniyor")
    except Exception as exc:
        logger.warning("BinDiff hatasi (atlaniyor): %s", exc)
        errors.append(f"BinDiff hatasi: {exc}")


def _config_source(
    *,
    pc: Any, differ: Any,
    target_func_data: Any,
    target_str_data: Any,
    bindiff_confidence_map: dict[str, tuple[str, float, str]],
    bindiff_names: dict[str, str],
    stats: dict[str, Any],
    target_static: Path | None = None,
) -> None:
    """Kaynak (a): reference_binary config. PK-4 bayrağı açıksa ``BinaryDiffer`` yerine çapalı kanal."""
    ref_binary = getattr(
        pc.config.binary_reconstruction, "reference_binary", "",
    )
    if not (ref_binary and Path(ref_binary).exists()):
        return
    if anchored_enabled(pc):
        _anchored_source(
            ref_binary=Path(ref_binary), target_static=target_static,
            target_str_data=target_str_data,
            bindiff_confidence_map=bindiff_confidence_map,
            bindiff_names=bindiff_names, stats=stats,
        )
        return
    # PK-4d: yön kapısının kipi; bilinmeyen değer burada hata verir (aşağıdaki geniş ``except``'e düşmeden,
    # ``run_bindiff``'in hata listesine ``BinDiff hatasi`` olarak çıkar; bu kaynaktan ad yazılmaz)
    yon_kipi = direction_gate_mode(pc)
    try:
        ref_functions_json = Path(ref_binary).parent / "ghidra_functions.json"
        ref_strings_json = Path(ref_binary).parent / "ghidra_strings.json"
        if not (ref_functions_json.exists() and target_func_data):
            logger.debug(
                "BinDiff(config): referans Ghidra ciktilari bulunamadi (%s)",
                ref_functions_json if ref_binary else "N/A",
            )
            return

        ref_data = json.loads(
            ref_functions_json.read_text(encoding="utf-8", errors="replace"),
        )
        ref_str_data = None
        if ref_strings_json.exists():
            ref_str_data = json.loads(
                ref_strings_json.read_text(encoding="utf-8", errors="replace"),
            )
        diff_result = differ.compare(
            reference=ref_data, target=target_func_data,
            ref_strings=ref_str_data, target_strings=target_str_data,
        )
        conf_map = differ.transfer_names_with_confidence(diff_result)
        if conf_map:
            # PK-1: yalnız kapıdan geçen yöntemin eşleşmesi ad yazar; kalan kanıt satırı
            matches = getattr(diff_result, "matches", None)
            named, evidence = split_by_method_gate(
                conf_map, matches,
                stats=stats, basvuru=Path(ref_binary).name,
            )
            # PK-4d hüküm 4: Ghidra'nın adlı bulduğu işlev yeniden adlandırılmaz
            named = drop_known_targets(named, matches, stats=stats)
            # PK-4c: koda giden ad C adı (Mach-O başvurunun ``_`` öneki soyulur); kanıt satırı özgün adla
            ref_platform = reference_platform(Path(ref_binary))
            original = dict(named)
            named = normalize_reference_names(named, ref_platform, stats=stats)
            # PK-4d hüküm 3: A-14'ü sağlamayan yönde ad kanıt satırına (köken kaydı ``reference_evidence``)
            named, yon_kaniti = direction_gate(
                named, original, matches, hedef=target_platform(pc), basvuru_bicimi=ref_platform,
                stats=stats, basvuru=Path(ref_binary).name, kip=yon_kipi)
            evidence = evidence + yon_kaniti
            bindiff_confidence_map.update(named)
            bindiff_names.update({t: v[0] for t, v in named.items()})
            stats.setdefault("bindiff_evidence", []).extend(evidence)
            stats["bindiff_config_matches"] = len(conf_map)
            stats["bindiff_config_match_rate"] = diff_result.match_rate
            logger.info(
                "BinDiff(config): %d fonksiyon eslesti (match_rate=%.2f)",
                len(conf_map), diff_result.match_rate,
            )
    except Exception as exc:
        logger.warning("BinDiff(config) hatasi (atlaniyor): %s", exc)


def _target_static_dir(pc: Any, functions_json: Path) -> Path:
    """Hedefin Ghidra çıktı dizini (``static/``): eşleyici çağrı grafiği, xref, CFG ve P-code'u oradan okur.

    ``functions_json`` ürün koşusunda ``deobfuscated/`` kopyasını gösterebilir (yanında xref / CFG yok); önce
    çalışma alanının ``static`` aşama dizini, olmazsa ``functions_json``'ın dizini.
    """
    try:
        static = Path(pc.workspace.get_stage_dir("static"))
        if (static / "ghidra_functions.json").is_file():
            return static
    except (AttributeError, TypeError, OSError):
        pass
    return Path(functions_json).parent


def _surum_dizgisi(strings_data: Any) -> str | None:
    """``VersionDetector``'ın tespitleri tek dizgide (``kitaplık sürüm; …``, sıralı); tespit yoksa ``None``.

    Kitaplık sürümüdür, programın sürümü değil: yalnız künyeye ve "farklı" etiketine girer, eşliği kanıtlamaz.
    """
    if not strings_data:
        return None
    try:
        from karadul.reconstruction.reference_differ import VersionDetector
        tespitler = VersionDetector().detect_from_strings(strings_data)
    except Exception:  # tespit kanala engel olmaz; künyede "bilinmiyor"
        logger.debug("PK-4: sürüm tespiti yapılamadı", exc_info=True)
        return None
    parcalar = sorted({f"{d.library} {d.version}" for d in tespitler})
    return "; ".join(parcalar) if parcalar else None


def _anchored_source(
    *,
    ref_binary: Path,
    target_static: Path | None,
    target_str_data: Any,
    bindiff_confidence_map: dict[str, tuple[str, float, str]],
    bindiff_names: dict[str, str],
    stats: dict[str, Any],
) -> None:
    """PK-4: kaynak (a)'yı çapalı eşleyiciyle eşle; adları ``bindiff_confidence_map``'e, kanıtı köken kaydına.

    Sayaçlar ``stats["anchored_reference"]``; başvurunun ``static/``'i bulunamazsa durum ``veri_yok`` ve neden.
    """
    from karadul.pipeline.steps._feedback_naming_candidates import _is_unnamed
    from karadul.reconstruction.kimlik import kanal as _kanal

    st: dict[str, Any] = stats.setdefault("anchored_reference", {})
    st["basvuru"] = ref_binary.name
    b_static, b_ikili, neden = _kanal.basvuru_konumu(ref_binary)
    if b_static is None or target_static is None:
        st.update(durum=_kanal.DURUM_VERI_YOK, neden=neden or "hedef_static_yok")
        return
    b_strings = None
    try:
        b_strings = json.loads((b_static / "ghidra_strings.json").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        b_strings = None
    try:
        sonuc = _kanal.basvuru_esle(
            target_static, None, b_static, b_ikili,
            hedef_surum=_surum_dizgisi(target_str_data), basvuru_surum=_surum_dizgisi(b_strings),
        )
    except Exception as exc:  # eşleyici hatası ad yazdırmaz; sessiz değil
        logger.warning("PK-4 başvuru kanalı hatası (ad yazılmadı): %s", exc)
        st.update(durum="hata", neden=f"{type(exc).__name__}: {exc}")
        return
    st.update(durum=sonuc.durum, neden=sonuc.neden, sayaclar=sonuc.sayaclar,
              nokta=sonuc.kunye.get("nokta"), tablo_kaniti=sonuc.kunye.get("tablo_kaniti"),
              surum=sonuc.kunye.get("surum"))
    if sonuc.durum != _kanal.DURUM_TAMAM:
        return
    farkli_olabilir = bool(sonuc.kunye.get("basvuru_surumu_farkli_olabilir", True))
    surum = (sonuc.kunye.get("surum") or {}).get("durum")
    name_rows: list[dict[str, Any]] = []
    known_diff = 0
    for a in sonuc.adlar:
        bindiff_confidence_map[a.anahtar] = (a.ad, a.guven, a.yontem)
        bindiff_names[a.anahtar] = a.ad
        # "bilinen ad" iki tanımı (PK-2 notu 5): ölçüm tanımında jenerik, ürünün ``_is_unnamed``'inde adlı
        if not _is_unnamed(a.anahtar):
            known_diff += 1
        name_rows.append({
            "kaynak": KAYNAK_BASVURU, "anahtar": a.anahtar, "adres": f"0x{a.adres:x}", "ozgun_ad": a.ad,
            "asama": a.asama, "yontem": a.yontem, "guven": a.guven, "tur": a.tur,
            "basvuru": ref_binary.name, "surum_durumu": surum,
            "basvuru_surumu_farkli_olabilir": farkli_olabilir,
        })
    st["ad_verilen"] = len(name_rows)
    st["urun_bilinen_farki"] = known_diff
    st["kanit_satiri"] = len(sonuc.kanitlar)
    stats[_ANCHORED_NAME_ROWS] = name_rows
    stats[_ANCHORED_EVIDENCE_ROWS] = [{**r, "basvuru": ref_binary.name} for r in sonuc.kanitlar]
    stats["bindiff_config_matches"] = len(name_rows)
    logger.info("PK-4 başvuru kanalı: %d ad, %d kanıt satırı (%s)",
                len(name_rows), len(sonuc.kanitlar), ref_binary.name)


def _refdb_source(
    *,
    pc: Any, differ: Any,
    target_func_data: Any,
    target_str_data: Any,
    call_graph_json: Path,
    bindiff_confidence_map: dict[str, tuple[str, float, str]],
    bindiff_names: dict[str, str],
    stats: dict[str, Any],
) -> None:
    """Kaynak (b): ref_db auto-scan (reference_binary gerektirmez)."""
    try:
        ref_db_path = getattr(
            pc.config.binary_reconstruction, "reference_db_path", "",
        )
        ref_db_dir = Path(ref_db_path) if ref_db_path else (
            Path.home() / ".cache" / "karadul" / "ref_db"
        )
        if not ref_db_dir.exists():
            return

        from karadul.reconstruction.reference_differ import ReferenceDB
        ref_db = ReferenceDB(ref_db_dir)
        ref_db_entries = ref_db.all_entries()

        target_cg_data = None
        if call_graph_json.exists():
            try:
                target_cg_data = json.loads(
                    call_graph_json.read_text(encoding="utf-8", errors="replace"),
                )
            except Exception:
                logger.debug(
                    "Call graph JSON parse basarisiz (refdb)", exc_info=True,
                )

        refdb_total = 0
        for rdb_entry in ref_db_entries:
            if not rdb_entry.functions_json.exists():
                continue
            try:
                rdb_funcs = json.loads(
                    rdb_entry.functions_json.read_text(
                        encoding="utf-8", errors="replace",
                    ),
                )
                rdb_strings = None
                if rdb_entry.strings_json and rdb_entry.strings_json.exists():
                    rdb_strings = json.loads(
                        rdb_entry.strings_json.read_text(
                            encoding="utf-8", errors="replace",
                        ),
                    )
                rdb_call_graph = None
                if (
                    rdb_entry.call_graph_json
                    and rdb_entry.call_graph_json.exists()
                ):
                    rdb_call_graph = json.loads(
                        rdb_entry.call_graph_json.read_text(
                            encoding="utf-8", errors="replace",
                        ),
                    )

                rdb_diff = differ.compare(
                    reference=rdb_funcs,
                    target=target_func_data,
                    ref_strings=rdb_strings,
                    target_strings=target_str_data,
                    ref_call_graph=rdb_call_graph,
                    target_call_graph=target_cg_data,
                )
                rdb_conf = differ.transfer_names_with_confidence(rdb_diff)
                if rdb_conf:
                    # PK-1: yöntem kapısı (kalan eşleşme kanıt satırı)
                    named, evidence = split_by_method_gate(
                        rdb_conf, getattr(rdb_diff, "matches", None), stats=stats,
                        basvuru=f"{rdb_entry.library}/{rdb_entry.version}",
                    )
                    stats.setdefault("bindiff_evidence", []).extend(evidence)
                    for t_name, (ref_name, conf, method) in named.items():
                        existing = bindiff_confidence_map.get(t_name)
                        if existing is None or conf > existing[1]:
                            bindiff_confidence_map[t_name] = (
                                ref_name, conf, method,
                            )
                            bindiff_names[t_name] = ref_name
                    refdb_total += len(rdb_conf)
                    logger.debug(
                        "BinDiff(ref_db): %s/%s -- %d eslesti",
                        rdb_entry.library, rdb_entry.version, len(rdb_conf),
                    )
            except Exception as rdb_exc:
                logger.debug(
                    "BinDiff(ref_db): %s/%s hatasi: %s",
                    rdb_entry.library, rdb_entry.version, rdb_exc,
                )
                continue

        if refdb_total > 0:
            stats["bindiff_refdb_matches"] = refdb_total
            logger.info(
                "BinDiff(ref_db): toplam %d fonksiyon eslesti (%d kutuphane)",
                refdb_total, len(ref_db_entries),
            )
    except ImportError:
        logger.debug("BinDiff(ref_db): ReferenceDB import edilemedi")
    except Exception as exc:
        logger.warning("BinDiff(ref_db) hatasi (atlaniyor): %s", exc)
