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
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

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
            named, evidence = split_by_method_gate(
                conf_map, getattr(diff_result, "matches", None),
                stats=stats, basvuru=Path(ref_binary).name,
            )
            # PK-4c: koda giden ad C adı (Mach-O başvurunun ``_`` öneki soyulur); kanıt satırı özgün adla
            named = normalize_reference_names(
                named, reference_platform(Path(ref_binary)), stats=stats)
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
