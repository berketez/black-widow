"""GeriKurmaStep — GK-M1: derleme birimini proje çıktısının ``geri_kurma/`` ağacına yazar.

Bayrak ``analysis.geri_kurma``: ``kapali`` (öntanım; adım hiçbir şey yazmaz, sayaç da yazmaz) |
``onsoz`` (birim başına önsöz + ``compile_commands.json`` + özet kayıt; ``gerikurma.birim``) |
``donusum`` (GK-M2: ``onsoz`` + tamsayı ↔ işaretçi açık dönüşümü, ``gerikurma.donusum``).
Kapalıyken adım Faz 3 listesine hiç girmez (``stages.py``); buradaki kapı ikinci emniyettir.

``kapali`` ve ``onsoz`` kipinde adım derleyici ÇALIŞTIRMAZ: yalnız dosya yazar. ``donusum`` kipinde
(A-50 madde 1, K-5) ``birim.yaz`` önsözleri yazdıktan sonra her birimi ürünün kendi derleme
komutuyla ``clang -fsyntax-only`` ile tanı için derler (sınırlar ``birim.clang_kos``'ta); dönüşümlü
metin ``src/``'ye değil ``geri_kurma/birim/`` altına ayrı birim kopyası olarak yazılır ve
``compile_commands.json``'ın ``file`` alanı o kopyayı gösterir (ilke 4: okunan çıktı değişmez).
Derleyici ``tools.clang`` ayarından (yoksa ``clang``) ``shutil.which`` ile bulunur; bulunamazsa
dönüşüm "atlandı: derleyici yok" (hata değil; önsöz yine yazılır). Okunan çıktıya (``src/``,
``include/``, ad haritaları) hiçbir kipte dokunmaz.

GK-V2: ``analysis.geri_kurma_veri`` = ``kapali`` (öntanım; çıktı GK-M2'ninkiyle bayt eşit) | ``bolum``.
``bolum``'da (ve ``geri_kurma != kapali`` iken) adım ``geri_kurma/veri/`` altına veri birimini
(``veri.c``; ``gerikurma.veri_birimi``, özgün ikili çalışma alanının ``raw/``'undan okunur), saplama
birimini (``eksik_islev.c``; ``gerikurma.saplama``) ve ``veri_haritasi.json``'u yazar,
``compile_commands.json``'a iki kayıt ekler. Ürün nesne derlemez (A-50): ``oz_denetim`` derleyicisizdir.
"""
from __future__ import annotations

import collections
import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

from karadul.pipeline.context import StepContext
from karadul.pipeline.registry import Step, register_step

logger = logging.getLogger(__name__)

BAYRAK_KAPALI = "kapali"
BAYRAK_ONSOZ = "onsoz"
BAYRAK_DONUSUM = "donusum"
BAYRAK_DEGERLERI = (BAYRAK_KAPALI, BAYRAK_ONSOZ, BAYRAK_DONUSUM)


def bayrak(config: Any) -> str:
    """``analysis.geri_kurma``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    analysis = getattr(config, "analysis", None)
    deger = getattr(analysis, "geri_kurma", BAYRAK_KAPALI)
    if deger not in BAYRAK_DEGERLERI:
        raise ValueError(f"analysis.geri_kurma bilinmeyen değer: {deger!r} (izinli: {BAYRAK_DEGERLERI})")
    return deger


def acik_mi(config: Any) -> bool:
    return bayrak(config) != BAYRAK_KAPALI


def derleyici_ayari(config: Any) -> Any:
    """``tools.clang`` (yama ``GKM2__config.py``); alan yoksa None (``clang``, ``shutil.which``)."""
    return getattr(getattr(config, "tools", None), "clang", None)


# ---------------------------------------------------------------------------
# GK-V2: veri birimi + saplama birimi (``geri_kurma/veri/``)
# ---------------------------------------------------------------------------
VERI_KAPALI = "kapali"
VERI_BOLUM = "bolum"
VERI_DEGERLERI = (VERI_KAPALI, VERI_BOLUM)
VERI_SURUMU = "gk-v2/1"
#: Büyük ikili kapısı: taşınan, sıfır olmayan bölümlerin bayt toplamı bunu aşarsa veri birimi yazılmaz
#: (ön kayıt §1: kaynak ≈ 7 × bayt; baytı dosyadan alma bu paketin işi değil).
VERI_BAYT_SINIRI = 64 * 2**20
VERI_CALISTI = "calisti"
VERI_ATLANDI_IKILI_YOK = "atlandı: özgün ikili yok"
VERI_ATLANDI_BUYUK = "atlandı: veri büyük"
VERI_ATLANDI_OZ_DENETIM = "atlandı: öz denetim temiz değil"
VERI_ATLANDI_BICIM = "atlandı: biçim bilinmiyor"
SAPLAMA_ATLANDI_DIZIN_YOK = "atlandı: function_index.json yok"
#: Ham dizinindeki hedef bilgisi ve evrensel dilim kaydı (``stages._open_macho_image``'ın sırası;
#: çalışma alanı dışındaki mutlak yol kullanılmaz).
HEDEF_BILGISI = "target_info.json"
DILIM_KAYDI = "universal_slice.json"
VERI_NOTU = ("saplama sayısı bağlanan işlev değildir: bağlama sayımı saplamalıdır "
             "(saplamada kalan işlev ölçümde ayrı satır)")


def veri_bayragi(config: Any) -> str:
    """``analysis.geri_kurma_veri``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    deger = getattr(getattr(config, "analysis", None), "geri_kurma_veri", VERI_KAPALI)
    if deger not in VERI_DEGERLERI:
        raise ValueError(f"analysis.geri_kurma_veri bilinmeyen değer: {deger!r} (izinli: {VERI_DEGERLERI})")
    return deger


def ozgun_ikili_bul(ham: Path, statik: Path) -> Path | None:
    """Çalışma alanındaki özgün ikili: evrensel dilim (``static/universal_slice.json``), sonra
    ``raw/target_info.json``'daki ad. Yalnız ``raw/`` içi; bulunamazsa None (uydurulmaz)."""
    adaylar: list[str] = []
    for yol, alan in ((statik / DILIM_KAYDI, "path"), (ham / HEDEF_BILGISI, "name")):
        try:
            v = json.loads(yol.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(v, dict) and v.get(alan):
            adaylar.append(Path(str(v[alan])).name)
    for ad in adaylar:
        p = ham / ad
        if ad not in ("", ".", "..") and p.is_file() and not p.is_symlink():
            return p
    return None


def _sha256(yol: Path) -> str:
    return hashlib.sha256(yol.read_bytes()).hexdigest()


def veri_hazirla(girdi: Any, ham: Path, statik: Path, uclu: str | None, proje: Path) -> tuple[dict, tuple, dict]:
    """Veri ve saplama biriminin içeriği (yazmadan): (göreli yol → metin, derleme kayıtları, kayıt bölümü).

    Saf modüller: ``gerikurma.veri_birimi`` (plan, kaynak, harita, öz denetim), ``gerikurma.saplama``."""
    from karadul.reconstruction.gerikurma import birim, saplama
    from karadul.reconstruction.gerikurma import imza_tablosu as I
    from karadul.reconstruction.gerikurma import veri_birimi as VB

    bicim = birim.bicim(girdi)
    bicim_bilinen = bicim in (I.BICIM_ELF, I.BICIM_MACHO)
    dosyalar: dict[str, str] = {}
    bolum: dict[str, Any] = {"surum": VERI_SURUMU, "bayt_siniri": VERI_BAYT_SINIRI, "not": VERI_NOTU,
                             "modul_surumleri": {Path(m.__file__).name: hashlib.sha256(
                                 Path(m.__file__).read_bytes()).hexdigest() for m in (VB, saplama)}}
    # veri birimi
    yol = ozgun_ikili_bul(ham, statik)
    if not bicim_bilinen:
        bolum["durum"] = VERI_ATLANDI_BICIM
    elif yol is None:
        bolum["durum"] = VERI_ATLANDI_IKILI_YOK
    else:
        bolum["ozgun_ikili"] = {"ad": yol.name, "sha256": _sha256(yol)}
        plan = VB.plan_kur(yol, VB.kod_adlari(girdi.birimler.values()),
                           VB.islev_adlari(girdi.function_index or {}), girdi.veri_dokumu)
        veri_bayti = sum(b.boy for b in plan.bolumler if b.sinif != VB.S_SIFIR)
        oz = VB.oz_denetim(plan)
        bolum["oz_denetim"] = oz
        bolum["sayaclar"] = dict(plan.sayaclar) | {
            "veri_bayti": veri_bayti,
            "tasinmayan_neden": dict(sorted(collections.Counter(n for _a, n in plan.tasinmayan).items())),
            "kapsam_disi": plan.kapsam_disi}
        if veri_bayti > VERI_BAYT_SINIRI:
            bolum["durum"] = VERI_ATLANDI_BUYUK
        elif not oz["temiz"]:
            bolum["durum"] = VERI_ATLANDI_OZ_DENETIM
        else:
            bolum["durum"] = VERI_CALISTI
            dosyalar[birim.veri_yolu(birim.VERI_BIRIMI)] = VB.kaynak(plan)
            dosyalar[birim.veri_yolu(birim.VERI_HARITASI)] = json.dumps(
                VB.harita(plan), ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    # saplama birimi (veri biriminden bağımsız)
    if not bicim_bilinen:
        bolum["saplama"] = {"durum": VERI_ATLANDI_BICIM}
    elif girdi.function_index is None:
        bolum["saplama"] = {"durum": SAPLAMA_ATLANDI_DIZIN_YOK}
    else:
        s = saplama.kume(girdi.function_index)
        bolum["saplama"] = {"durum": VERI_CALISTI, **saplama.kayit(s)}
        dosyalar[birim.veri_yolu(birim.SAPLAMA_BIRIMI)] = saplama.kaynak(s, bicim)
    kayitlar = tuple(birim.veri_derleme_kaydi(proje, birim.veri_yolu(ad), uclu)
                     for ad in (birim.VERI_BIRIMI, birim.SAPLAMA_BIRIMI)
                     if birim.veri_yolu(ad) in dosyalar)
    return dosyalar, kayitlar, bolum


def veri_yaz(proje: Path, dosyalar: dict[str, str]) -> None:
    """``geri_kurma/veri/`` dosyalarını yazar (yalnız bu dizin; ``birim.yaz``'dan SONRA çağrılır)."""
    from karadul.reconstruction.gerikurma import birim

    kok = proje / birim.DIZIN / birim.VERI_DIZINI
    for rel in sorted(dosyalar):
        hedef = proje / rel
        if hedef.parent != kok:
            raise ValueError(f"veri dosyası {kok} dışında: {rel!r}")
        kok.mkdir(parents=True, exist_ok=True)
        hedef.write_text(dosyalar[rel], encoding="utf-8")


# ---------------------------------------------------------------------------
# V-İ: ``analysis.geri_kurma_isaret`` = ``kapali`` (öntanım; önsöz bayt eşit) | ``kanit``
# ---------------------------------------------------------------------------
ISARET_KAPALI = "kapali"
ISARET_KANIT = "kanit"
ISARET_DEGERLERI = (ISARET_KAPALI, ISARET_KANIT)


def isaret_bayragi(config: Any) -> str:
    """``analysis.geri_kurma_isaret``; alan yoksa (yamasız config) ``kapali``. Bilinmeyen değer hata."""
    deger = getattr(getattr(config, "analysis", None), "geri_kurma_isaret", ISARET_KAPALI)
    if deger not in ISARET_DEGERLERI:
        raise ValueError(f"analysis.geri_kurma_isaret bilinmeyen değer: {deger!r} (izinli: {ISARET_DEGERLERI})")
    return deger


def isaret_girdisi_ekle(girdi: Any, ham: Path, statik: Path, isaret: str) -> Any:
    """Bayrak ``kanit``'ta önsöze V-İ girdisi: veri dökümüne ``bildirim.ISARET_ANAHTARI`` (kip + özgün ikilinin
    program içi GOT yuvaları → hedef). Döküm yoksa ya da bayrak kapalıysa girdi aynen."""
    if isaret != ISARET_KANIT or girdi.veri_dokumu is None:
        return girdi
    import dataclasses

    from karadul.reconstruction.gerikurma import bildirim as B
    from karadul.reconstruction.gerikurma import veri_birimi as VB

    yuvalar: dict[int, int] = {}
    yol = ozgun_ikili_bul(ham, statik)
    if yol is not None:
        try:
            yuvalar = {a: y.hedef for a, y in VB.ikili_oku(yol.read_bytes(), str(yol)).yuvalar.items()
                       if y.hedef is not None}
        except Exception as exc:  # okunamayan ikili: yalnız doğrudan adresleme izlenir
            logger.info("geri_kurma: işaret kanıtı için yuvalar okunamadı: %s", exc)
    dokum = {**girdi.veri_dokumu, B.ISARET_ANAHTARI: {"kip": B.ISARET_KANIT, "yuvalar": yuvalar}}
    return dataclasses.replace(girdi, veri_dokumu=dokum)


def agaci_yaz(proje: Path, statik: Path, ham: Path, ayar: Any, veri: str, isaret: str = ISARET_KAPALI) -> dict:
    """``geri_kurma/`` ağacı: ``birim.yaz`` (önsöz / dönüşüm) + bayrak ``bolum``'da veri ve saplama birimi.

    Adımın ``run``'ı ve Ghidra'sız yeniden oynatma bunu çağırır (tek yol). ``isaret`` (V-İ): ``kanit``'ta
    `dokum_boylu` veri bildirimi makine kanıtı hepsi işaretliyse işaretli yazılır."""
    from karadul.reconstruction.gerikurma import birim

    girdi = isaret_girdisi_ekle(birim.girdi_oku(proje, statik), ham, statik, isaret)
    if veri != VERI_BOLUM:
        return birim.yaz(proje, girdi, ayar)
    dosyalar, kayitlar, bolum = veri_hazirla(girdi, ham, statik, birim.hedef_uclusu(girdi), proje)
    kayit = birim.yaz(proje, girdi, ayar, ek_kayitlar=kayitlar, ek_bolum=bolum)
    veri_yaz(proje, dosyalar)
    return kayit


@register_step(
    name="geri_kurma",
    requires=[
        "project_dir",
    ],
    produces=[
        "geri_kurma_dir",
    ],
    parallelizable_with=[],
)
class GeriKurmaStep(Step):
    """Proje çıktısına derleme birimi (önsöz + derleme komutları + kayıt; kip ``donusum``: + dönüşüm)."""

    def run(self, ctx: StepContext) -> dict[str, Any]:
        pc = ctx.pipeline_context
        if not acik_mi(pc.config):
            return {"geri_kurma_dir": None}
        project_dir = ctx.artifacts.get("project_dir")
        if project_dir is None:
            ctx.stats["geri_kurma_status"] = "atlandi"
            ctx.stats["geri_kurma_status_reason"] = "proje kurulmadı (project_dir yok)"
            return {"geri_kurma_dir": None}

        from karadul.reconstruction.gerikurma import birim

        t0 = time.monotonic()
        try:
            veri = veri_bayragi(pc.config)      # bilinmeyen değer: yarım ağaç yazılmadan hata
            isaret = isaret_bayragi(pc.config)
            ayar = None
            kismi = birim.DN.kismi_bayragi(pc.config)     # K-E; bilinmeyen değer hata
            cagri = birim.CU.cagri_bayragi(pc.config)     # F-1; bilinmeyen değer hata
            if bayrak(pc.config) == BAYRAK_DONUSUM:
                ayar = birim.DonusumAyari(derleyici=birim.derleyici_bul(derleyici_ayari(pc.config)), kismi=kismi,
                                          cagri=cagri)
            statik = pc.workspace.get_stage_dir("static")
            ham = pc.workspace.get_stage_dir("raw")
            kayit = agaci_yaz(Path(project_dir), Path(statik), Path(ham), ayar, veri, isaret)
        except Exception as exc:  # adım hattı durdurmaz; neden kayda geçer
            logger.warning("geri_kurma: %s", exc)
            ctx.errors.append(f"geri_kurma: {type(exc).__name__}: {exc}")
            ctx.stats["geri_kurma_status"] = "hata"
            ctx.stats["geri_kurma_status_reason"] = f"{type(exc).__name__}: {exc}"
            ctx.stats["timing_geri_kurma"] = round(time.monotonic() - t0, 1)
            return {"geri_kurma_dir": None}
        ctx.stats["geri_kurma_status"] = "calisti"
        ctx.stats["geri_kurma_kip"] = kayit["kip"]
        ctx.stats["geri_kurma_veri_dokumu"] = kayit["veri_dokumu"]
        ctx.stats["geri_kurma_birim"] = kayit["birim_sayisi"]
        if "donusum" in kayit:
            d = kayit["donusum"]
            ctx.stats["geri_kurma_donusum"] = d["durum"]
            if d["durum"] == birim.DURUM_CALISTI:
                ctx.stats["geri_kurma_donusum_birim"] = d["etiketli_dosya"]
                ctx.stats["geri_kurma_donusum_toplam"] = d["donusum_toplam"]
                ctx.stats["geri_kurma_donusum_atlanan"] = sum(d["atlanan"].values())
                if "kismi" in d:
                    ctx.stats["geri_kurma_kismi_cevrilen"] = d["kismi"]["cevrilen"]
                if "cagri" in d:
                    ctx.stats["geri_kurma_cagri_yazilan"] = d["cagri"]["yazilan"]
            else:
                logger.info("geri_kurma: dönüşüm %s", d["durum"])
        if "veri" in kayit:
            v = kayit["veri"]
            ctx.stats["geri_kurma_veri"] = v["durum"]
            sy = v.get("sayaclar") or {}
            if v["durum"] == VERI_CALISTI:
                ctx.stats["geri_kurma_veri_bolum"] = sy.get("bolum", 0)
                ctx.stats["geri_kurma_veri_bayt"] = sy.get("bayt", 0)
                ctx.stats["geri_kurma_veri_yuva"] = sy.get("yuva", 0)
                ctx.stats["geri_kurma_veri_takma_ad"] = sy.get("takma_ad", 0)
                ctx.stats["geri_kurma_veri_tasinmayan_ad"] = sum((sy.get("tasinmayan_neden") or {}).values())
            else:
                logger.info("geri_kurma: veri birimi %s", v["durum"])
            s = v.get("saplama") or {}
            # Saplama ayrı satırdır: bağlanan işlev değil (bağlama sayımı saplamalıdır).
            ctx.stats["geri_kurma_saplama"] = s.get("saplama", s.get("durum"))
            ctx.stats["geri_kurma_baglama_disi"] = s.get("baglama_disi_birim", 0)
        ctx.stats["timing_geri_kurma"] = round(time.monotonic() - t0, 1)
        logger.info("geri_kurma: %d birim (%s)", kayit["birim_sayisi"], kayit["kip"])
        return {"geri_kurma_dir": Path(project_dir) / birim.DIZIN}
