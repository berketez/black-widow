"""Merkezi konfigürasyon — TÜM path'ler, timeout'lar, sabitler burada."""

from __future__ import annotations

import os
import glob
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml  # type: ignore[import-untyped]

from karadul.computation.config import ComputationConfig


import logging

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Merkezi cache-root cozumu (R3: cache izolasyonu)
# ---------------------------------------------------------------------------

# Tarihce: cache dizinleri (BSim DB, capa-rules, ref_db, cfg_cache vb.) kod
# icinde ~/.cache/karadul'a SABIT kodlanmisti; hicbir env override okunmuyordu.
# Bu, paralel/izole kosumlarin (test, benchmark, farkli kullanici) ayni DB'yi
# paylasip birbirini bozmasina yol aciyordu (orn. BSim "already ingested"
# fiyaskosu). resolve_cache_root() tek merkezden env override saglar.
_DEFAULT_CACHE_SUBDIR = ("karadul",)


def resolve_cache_root() -> Path:
    """Merkezi cache kok dizinini dondur (env override destekli).

    Oncelik sirasi:
      1. ``KARADUL_CACHE_DIR``  -- birincil, acik cache override.
      2. ``KARADUL_DATA_DIR``   -- ikincil (izolasyon konvansiyonu; CLI/test
         cagrilari bunu kullaniyordu ama kod okumuyordu -> artik onurlandirilir).
      3. ``~/.cache/karadul``   -- varsayilan.

    Doner: mutlak, kullanici-genisletilmis (``~`` cozulmus) Path. Dizin BURADA
    OLUSTURULMAZ (cagiran alt-dizinini mkdir eder); sadece kok yol cozulur.
    """
    for env_name in ("KARADUL_CACHE_DIR", "KARADUL_DATA_DIR"):
        raw = os.environ.get(env_name)
        if raw and raw.strip():
            return Path(raw).expanduser()
    return Path.home() / ".cache" / Path(*_DEFAULT_CACHE_SUBDIR)


# ---------------------------------------------------------------------------
# Veri kökü (GHIDRA-14, P15b): salt okur başvuru verisi
# ---------------------------------------------------------------------------
# ``Config.project_root`` eskiden hem çıktı kökü hem veri köküydü: ``--output-dir``
# (arayüz ve ölçüm her zaman veriyor) onu çıktı dizinine çekince dış imza JSON'ları,
# FLIRT bayt imzaları ve n-gram veritabanı sessizce bulunmuyordu; sonuç komutun
# hangi dizinden / girişten koşulduğuna bağlıydı. Artık ``project_root`` YALNIZ çıktı
# kökü, başvuru verisi ``data_root``'tan okunur.
#
# Ortam değişkeni bilerek ``KARADUL_DATA_DIR`` DEĞİL: o ad bugün yazılabilir veri
# dizinidir (arayüzün ``karadul.yaml`` / ``_runs`` dizini, ``ui/server.py``; uygulamada
# ``~/Library/Application Support/BlackWidow``) ve önbellek kökünün yedeğidir
# (``resolve_cache_root``). Başvuru verisini oraya bağlamak uygulamada imzaları
# kullanıcının yazma dizininde aratırdı; ayrı ve salt okur bir ad gerekir.
DATA_ROOT_ENV = "KARADUL_SIG_DATA_DIR"
DATA_ROOT_SOURCE_ENV = f"env:{DATA_ROOT_ENV}"
#: ``karadul`` paketinin bir üst dizini: geliştirmede depo kökü, kurulumda site-packages.
DATA_ROOT_SOURCE_PACKAGE = "package"
DATA_ROOT_SOURCE_CONFIG = "config"


def resolve_data_root() -> tuple[Path, str]:
    """Başvuru verisinin kökünü ve kaynağını döndür (çalışma dizininden bağımsız).

    Sıra: ``KARADUL_SIG_DATA_DIR`` → ``karadul`` paketinin bir üst dizini.
    Bu kökte aranır: ``signatures_*.json``, ``sigs/**`` (dış imza JSON'ları,
    ``sigs/ngram_name_db``), FLIRT bayt imzaları, ``signatures.lmdb``.
    """
    raw = os.environ.get(DATA_ROOT_ENV)
    if raw and raw.strip():
        return Path(raw).expanduser().resolve(), DATA_ROOT_SOURCE_ENV
    return Path(__file__).resolve().parent.parent, DATA_ROOT_SOURCE_PACKAGE


# ---------------------------------------------------------------------------
# İmza veritabanı (LMDB) yolu (K-5, P15b)
# ---------------------------------------------------------------------------
# Tek kaynak burada: lmdb modülünü içe aktarmadan çözülebilsin (arayüzün Hakkında
# paneli de aynı sırayı kullanır). ``sigdb_lmdb.resolve_lmdb_path`` buna devreder.
SIG_LMDB_ENV = "KARADUL_SIG_LMDB_PATH"
SIG_LMDB_FILENAME = "signatures.lmdb"
#: Eski kullanıcı konumu (P08 öncesi şema 1 veritabanı burada durur).
SIG_LMDB_LEGACY_PATH = Path.home() / ".karadul" / SIG_LMDB_FILENAME
SIG_LMDB_SOURCE_CONFIG = "config:perf.sig_lmdb_path"
SIG_LMDB_SOURCE_ENV = f"env:{SIG_LMDB_ENV}"
SIG_LMDB_SOURCE_DATA_ROOT = f"data_root:{SIG_LMDB_FILENAME}"
SIG_LMDB_SOURCE_DEFAULT = "default:~/.karadul/signatures.lmdb"


def resolve_sig_lmdb_path(
    config_path: Optional[Path | str] = None,
    data_root: Optional[Path | str] = None,
) -> tuple[Path, str]:
    """İmza veritabanı yolunu ve kaynağını döndür (lmdb içe aktarılmaz).

    Sıra: ``perf.sig_lmdb_path`` → ``KARADUL_SIG_LMDB_PATH`` (uygulama başlatıcısı
    bunu ``Contents/Resources/signatures.lmdb``'ye ayarlar) → veri kökündeki
    ``signatures.lmdb`` (varsa; geliştirmede depo kökünde yeni veritabanına bağ) →
    ``~/.karadul/signatures.lmdb`` (eski konum). Veri kökü verilmezse üçüncü adım
    atlanır (eski davranış; ``default_lmdb_path`` ve kurma betiğinin öntanımlı
    çıktısı). Şemanın denetimi açılışta yapılır (``SignatureDB``: şema 1 uyarısı).
    """
    if config_path:
        return Path(config_path).expanduser(), SIG_LMDB_SOURCE_CONFIG
    env_path = os.environ.get(SIG_LMDB_ENV)
    if env_path and env_path.strip():
        return Path(env_path).expanduser().resolve(), SIG_LMDB_SOURCE_ENV
    if data_root:
        cand = Path(data_root).expanduser() / SIG_LMDB_FILENAME
        if (cand / "data.mdb").is_file():
            return cand, SIG_LMDB_SOURCE_DATA_ROOT
    return SIG_LMDB_LEGACY_PATH, SIG_LMDB_SOURCE_DEFAULT


def _detect_cpu_cores() -> int:
    """Performans cekirdek sayisini tespit et (E-core haric)."""
    total = os.cpu_count() or 4
    # Apple Silicon: P-core sayisi genellikle toplamin %70-75'i
    # M4 Max: 14 toplam, 10 P-core. M3 Pro: 12 toplam, 6 P-core.
    # Genel heuristik: performance core ~ total * 0.7, min 2
    try:
        # macOS: sysctl ile gercek P-core sayisi
        # B21: safe_run + resolve_tool ile LD_PRELOAD/DYLD koruma.
        from karadul.core.safe_subprocess import resolve_tool, safe_run
        sysctl_path = resolve_tool("sysctl")
        if sysctl_path is not None:
            result = safe_run(
                [sysctl_path, "-n", "hw.perflevel0.logicalcpu"],
                capture_output=True, text=True, timeout=5.0,
            )
            if result.returncode == 0 and result.stdout.strip().isdigit():
                return int(result.stdout.strip())
    except Exception:
        logger.debug("sysctl P-core sayisi okunamadi, fallback kullaniliyor", exc_info=True)
    return max(2, int(total * 0.7))


def _read_cgroup_memory_limit_mb() -> Optional[int]:
    """Container (cgroup) bellek limitini MB olarak oku; yoksa None.

    cgroup v2: ``/sys/fs/cgroup/memory.max``
    cgroup v1: ``/sys/fs/cgroup/memory/memory.limit_in_bytes``

    ``"max"`` veya cok buyuk deger (limitsiz sentinel) -> None dondurur.
    """
    candidates = (
        "/sys/fs/cgroup/memory.max",                    # cgroup v2
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",  # cgroup v1
    )
    for path in candidates:
        try:
            raw = Path(path).read_text().strip()
        except OSError:
            continue
        if raw == "max":
            return None
        try:
            limit_bytes = int(raw)
        except ValueError:
            continue
        # cgroup v1 "limitsiz" cok buyuk bir sentinel deger olarak gelir.
        if limit_bytes <= 0 or limit_bytes >= (1 << 62):
            return None
        return int(limit_bytes / (1024 * 1024))
    return None


def _detect_available_memory_mb() -> int:
    """Kullanilabilir RAM miktarini MB olarak dondur.

    Container icinde cgroup bellek limiti varsa host RAM ile min'i alinir.
    Aksi halde Ghidra heap (RAM*0.4, config.py) cgroup limitini asip
    cgroup OOM-kill'e yol acar (Docker olcum container'i, v1.20.5).
    """
    host_mb: Optional[int] = None
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        host_mb = int(total / (1024 * 1024))
    except (ValueError, OSError, AttributeError):
        pass
    if host_mb is None:
        try:
            # B21: safe_run + resolve_tool ile LD_PRELOAD/DYLD koruma.
            from karadul.core.safe_subprocess import resolve_tool, safe_run
            sysctl_path = resolve_tool("sysctl")
            if sysctl_path is not None:
                result = safe_run(
                    [sysctl_path, "-n", "hw.memsize"],
                    capture_output=True, text=True, timeout=5.0,
                )
                if result.returncode == 0:
                    host_mb = int(result.stdout.strip()) // (1024 * 1024)
        except Exception:
            logger.debug("sysctl memsize okunamadi, fallback kullaniliyor", exc_info=True)

    cgroup_mb = _read_cgroup_memory_limit_mb()
    if host_mb is not None and cgroup_mb is not None:
        return min(host_mb, cgroup_mb)
    if cgroup_mb is not None:
        return cgroup_mb
    if host_mb is not None:
        return host_mb
    return 8192  # fallback: 8GB


# Modül seviyesinde bir kez hesapla
CPU_PERF_CORES = _detect_cpu_cores()
TOTAL_MEMORY_MB = _detect_available_memory_mb()
# Ghidra heap: toplam RAM'in %40'i, min 4GB, max 32GB
GHIDRA_HEAP_MB = max(4096, min(32768, int(TOTAL_MEMORY_MB * 0.4)))


def _resolve_path(p: str) -> Path:
    return Path(os.path.expanduser(p)).resolve()


# Sabitlenen Ghidra sürümü (plan v2 G3c, 2026-10-19). Geliştirme CLI'ı, uygulama
# paketi ve ölçüm hattı aynı kurulumu kullanır: aynı ikili farklı Ghidra
# sürümlerinde farklı C üretir, sayılar karşılaştırılamaz olur. Başka bir kurulum
# yalnız GHIDRA_INSTALL_DIR/GHIDRA_HOME ile seçilir ve uyarı verir.
GHIDRA_PINNED_VERSION = "12.1.2"
GHIDRA_PINNED_DIR = "~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC"

# Env yoksa ilk bakılan kurulum.
_GHIDRA_KNOWN_DIR = GHIDRA_PINNED_DIR
# Paket başlatıcısı (packaging/macos/app/bw_launch.sh) gömülü Ghidra varken bunu "1" yapar:
# o zaman Ghidra yalnız GHIDRA_INSTALL_DIR/GHIDRA_HOME altında aranır.
GHIDRA_STRICT_ENV = "KARADUL_GHIDRA_STRICT"


def _find_ghidra_tool(rel: str, fallback: str) -> Path:
    """Ghidra alt-aracını esnek bul (``rel`` = install-dir'e göreli, ör
    ``support/analyzeHeadless``).

    Öncelik: env (``GHIDRA_INSTALL_DIR``/``GHIDRA_HOME``) -> sabitlenen kurulum
    (``GHIDRA_PINNED_DIR``) -> yaygın konum glob'ları -> PATH -> fallback.
    Böylece .app/launcher ``GHIDRA_INSTALL_DIR`` ile taşınabilir; env yoksa
    sabitlenen sürüm bulunur. Ghidra yolu ``karadul.yaml``'a KONULMAZ (ayar
    paneli whitelist'i onu silerdi) -> env tek güvenli override.
    """
    bases: list[Path] = []
    for ev in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        v = os.environ.get(ev)
        if v:
            bases.append(Path(os.path.expanduser(v)))
    if os.environ.get(GHIDRA_STRICT_ENV) == "1":
        # Gömülü Ghidra taşıyan paket: yalnız env'deki kuruluma bakılır. Kurulum bozuksa
        # makinedeki başka bir Ghidra'ya (başka sürüm olabilir) SESSİZCE düşülmez; araç
        # bulunamaz ve arayüz bunu söyler.
        for base in bases:
            cand = base / rel
            if cand.exists():
                return cand.resolve()
        return (bases[0] / rel) if bases else _resolve_path(fallback)
    bases.append(_resolve_path(_GHIDRA_KNOWN_DIR))
    for pat in ("~/ghidra*", "~/Ghidra*", "/Applications/ghidra*",
                "/opt/homebrew/Caskroom/ghidra/*/ghidra_*", "/opt/ghidra*",
                "~/Desktop/*/ghidra*"):
        bases += [Path(p) for p in sorted(glob.glob(os.path.expanduser(pat)), reverse=True)]
    for base in bases:
        cand = base / rel
        if cand.exists():
            return cand.resolve()
    which = shutil.which(os.path.basename(rel))
    if which:
        return Path(which)
    return _resolve_path(fallback)


def ghidra_install_info(install_dir: Path | str) -> dict[str, Optional[str]]:
    """Ghidra kurulumunun sürümünü ``Ghidra/application.properties``'ten oku.

    Dosya yoksa ya da okunamazsa sürüm ``None`` döner, hata fırlatılmaz: rapor
    yazımı Ghidra bulunamadı diye düşmemeli.
    """
    root = Path(os.path.expanduser(str(install_dir)))
    props: dict[str, str] = {}
    try:
        text = (root / "Ghidra" / "application.properties").read_text(encoding="utf-8")
    except OSError:
        text = ""
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            props[key.strip()] = value.strip()
    return {
        "install_dir": str(root),
        "version": props.get("application.version"),
        "release": props.get("application.release.name"),
    }


_UNPINNED_GHIDRA_WARNED: set[str] = set()


def warn_if_ghidra_unpinned(install_dir: Path | str) -> dict[str, Optional[str]]:
    """Sabitlenen sürümden farklı bir Ghidra kullanılıyorsa kurulum başına bir kez uyar."""
    info = ghidra_install_info(install_dir)
    if info["version"] != GHIDRA_PINNED_VERSION and info["install_dir"] not in _UNPINNED_GHIDRA_WARNED:
        _UNPINNED_GHIDRA_WARNED.add(str(info["install_dir"]))
        logger.warning(
            "Ghidra %s kullanılıyor (%s); sabitlenen sürüm %s. Aynı ikili farklı "
            "sürümde farklı C üretir, sonuçlar karşılaştırılamaz.",
            info["version"] or "bilinmeyen sürüm", info["install_dir"], GHIDRA_PINNED_VERSION,
        )
    return info


@dataclass
class ToolPaths:
    """Dış araç konumları."""
    ghidra_headless: Path = field(default_factory=lambda: _find_ghidra_tool(
        "support/analyzeHeadless", f"{GHIDRA_PINNED_DIR}/support/analyzeHeadless",
    ))
    ghidra_run: Path = field(default_factory=lambda: _find_ghidra_tool(
        "ghidraRun", f"{GHIDRA_PINNED_DIR}/ghidraRun",
    ))
    synchrony: Path = field(default_factory=lambda: Path("/opt/homebrew/bin/synchrony"))
    radare2: Path = field(default_factory=lambda: Path("/opt/homebrew/bin/r2"))
    node: Path = field(default_factory=lambda: Path("node"))
    npm: Path = field(default_factory=lambda: Path("npm"))
    otool: Path = field(default_factory=lambda: Path("otool"))
    strings: Path = field(default_factory=lambda: Path("strings"))
    nm: Path = field(default_factory=lambda: Path("nm"))
    lipo: Path = field(default_factory=lambda: Path("lipo"))
    codesign: Path = field(default_factory=lambda: Path("codesign"))
    frida: Path = field(default_factory=lambda: Path("frida"))
    # GK-M2: ``analysis.geri_kurma="donusum"`` adımının derleyicisi (ad ya da yol; ``shutil.which`` ile
    # çözülür; adı ``clang`` / ``clang-<sürüm>`` olmayan program hata). Okuyan: pipeline/steps/geri_kurma.py.
    clang: Path = field(default_factory=lambda: Path("clang"))


@dataclass
class Timeouts:
    """Zaman aşımı süreleri (saniye)."""
    ghidra: int = 7200  # 2 saat — buyuk binary icin
    frida_attach: int = 30
    frida_spawn_wait: float = 2.0
    subprocess: int = 7200  # buyuk binary strings/nm icin
    babel_parse: int = 60
    synchrony: int = 120
    # --- Bayrak ön paketi (KARARLAR A-19 a): okunmuyor; bağlayan paket INERT satırını siler ---
    # ÖL-2: Ghidra köprüsünün her çıkarım adımına süre bütçesi (sn; 0 = sınırsız).
    ghidra_adim: int = 3600  # okuyan: ghidra/headless.py _analyze_pyghidra (ÖL-2)


@dataclass
class RetryConfig:
    """Hata kurtarma ayarları."""
    max_retries: int = 3
    base_delay: float = 1.0
    max_delay: float = 30.0
    circuit_breaker_threshold: int = 5
    circuit_breaker_reset: float = 60.0


@dataclass
class AnalysisConfig:
    """Analiz parametreleri."""
    max_file_size_mb: int = 500
    string_min_length: int = 4
    ghidra_max_heap_mb: int = field(default_factory=lambda: GHIDRA_HEAP_MB)
    # P16c: analizden önce kapatılacak Ghidra çözümleyicileri (ad, Ghidra'daki gibi).
    # Boş = Ghidra öntanımı. Kapatmak decompile çıktısını değiştirebilir (ölçüm:
    # docs/arge/2026-11-18_onarim/P16c.md kalem 2); bu yüzden öntanım boş.
    ghidra_disabled_analyzers: list[str] = field(default_factory=list)
    webpack_module_min_size: int = 50
    # Eski zincir (DeobfuscationManager; yalnız ElectronAnalyzer.deobfuscate()).
    # P20b (Berke kararı 2026-11-19): "beautify" ve "babel_transforms" adımları
    # silindi; listede kalırlarsa koşmaz, atlandı + neden olarak raporlanır.
    deobfuscation_chain: list[str] = field(
        default_factory=lambda: ["synchrony"]
    )
    # ETKİSİZ (BORU-13, P15b): okuyan tek yol (stages.py `_execute_legacy` / use_deep)
    # P-S2'de silindi. Kullanıcı YAML'ı kırılmasın diye alan duruyor; yazılırsa
    # INERT_SETTINGS uyarısı basılır.
    use_deep_deobfuscation: bool = True
    # P20 (2026-11-18): derin hatta synchrony ön geçişi (obfuscator.io dize
    # dizisi / denetim akışı geri alma). Öntanımlı KAPALI; açıkken synchrony
    # çıktısı yalnız ayrıştırılabiliyorsa kullanılır (deep_pipeline.py).
    deep_synchrony_prepass: bool = False
    # NOT (2026-05-13): LLM-Assisted Variable Naming kaldirildi.
    # Berke kalici karari: feedback_no_llm.md — deterministic, CPU-only.
    # --- Bayrak ön paketi (KARARLAR A-19 a): okunmuyor; bağlayan paket INERT satırını siler ---
    # ÖL-1: aynı Ghidra çözümleyicisi bu kadar sn tepedeyse kapatılıp sürdürülür (0 = kapalı).
    cozumleyici_takilma_sn: int = 600  # okuyan: ghidra/headless.py _run_auto_analysis (ÖL-1)
    # ÖL-1: çözümleyici bekçisinin okuma aralığı (sn).
    bekci_aralik_sn: int = 15  # okuyan: ghidra/headless.py _run_auto_analysis (ÖL-1)
    # ÖL-3: büyük Ghidra çıktıları akış biçiminde dosyaya yazılır (kapalı = bugünkü yol).
    akis_yazimi: bool = False  # ETKİSİZ: ÖL-3 bağlayacak (INERT_SETTINGS)
    # ÖL-3b: ikili istihbarat aşamasının süre bütçesi (sn; 0 = sınırsız).
    istihbarat_butcesi_sn: int = 0  # ETKİSİZ: ÖL-3b bağlayacak (INERT_SETTINGS)
    # HZ-3: dinamik decompile dağıtımında parti boyu (0 = bugünkü statik parçalama).
    decompile_parti_boyu: int = 0  # ETKİSİZ: HZ-3 bağlayacak (INERT_SETTINGS)
    # HZ-4a: çağrı grafı / xref / CFG dökümünde tek başvuru geçişi (kapalı = bugünkü döngüler).
    dokum_tek_gecis: bool = True  # okuyan: ghidra/headless.py _analyze_pyghidra (HZ-4a)
    # HZ-4b (koşullu paket): döküm Java yardımcı sınıfıyla üretilir.
    dokum_java_yardimci: bool = False  # ETKİSİZ: HZ-4b bağlayacak (INERT_SETTINGS)
    # GK-AS1 (A-41): imza işleme geçişi. "kapali" (öntanım): çıktı bugünküyle bayt eşit. "acik":
    # otomatik analizden sonra bütün işlevler decompile edilir, imzalar (parametre sayısı / tipi,
    # dönüş) karar işlevinin politikasıyla veritabanına ``ANALYSIS`` kaynağıyla işlenir, ikinci
    # işlemeyle tip kilitlenir; bütün dökümler ve decompile işlenmiş veritabanından koşar.
    # Okuyan: ghidra/headless.py _analyze_pyghidra → ghidra/imza_isleme.py. Öntanımda açma kararı
    # ad bağı kayma ölçümü ve büyük ikilide süre ölçümünden sonra (GK-AS1_ON_TASARIM §3.4).
    imza_isleme: str = "kapali"
    # GK-AS1: karar politikası, ``imza_karari.POLITIKALAR`` ("kanit" | "hepsi" | "kanit_v1"; GK-AS2:
    # V1, void engelinde dönüş çağıranların okuduğu en geniş boyda); bilinmeyen değer hata.
    imza_isleme_politikasi: str = "kanit"
    # GK-AS1: belgeli imza tablosu (reconstruction/gerikurma/imza_tablosu.py) içe aktarılan
    # işlevlere otomatik analizden ÖNCE ``IMPORTED`` kaynağıyla uygulanır (tip yöneticisinde
    # olmayan tipi anan kayıt uygulanmaz). Okuyan: ghidra/headless.py → imza_isleme.tabloyu_uygula.
    imza_tablosu_ghidra: bool = False
    # S-1: tablo kolunun tek ada daraltılmışı. "kapali" (öntanım): çıktı bugünküyle bayt eşit. "acik":
    # yalnız ``__stack_chk_fail`` dış işlevine imza tablosundaki belgeli dönmez ``void (void)`` imza
    # otomatik analizden ÖNCE ``IMPORTED`` kaynağıyla uygulanır (decompile çağrı yerine artık argüman
    # yazmaz). ``imza_tablosu_ghidra`` açıkken etkisiz (tablo zaten uygular). Rapor
    # ``ghidra_output/stack_chk_imzasi.json`` (``ghidra_imza_isleme.json``'a yazılmaz: ad kanalları
    # değişmesin). Okuyan: ghidra/headless.py → imza_isleme.stack_chk_imzasini_uygula.
    # S-2: "acik_donus": "acik"in kapısı + otomatik analizden SONRA 16 baytlık (x0:x1) dönüşü
    # çağıranların okuduğu boya indiren dar kural (decompile dönüşü x0:x1 birleşimi, en az bir doğrudan
    # çağıran, hiçbir çağıran x1'i okumuyor, en az biri dönüşü okuyor; boy okuyanların en genişi;
    # GK-AS2'nin V1 düzeneği). İmza işleme ya da tablo kolu açıkken daraltma atlanır. Rapor
    # ``ghidra_output/stack_chk_donus.json``. Okuyan: imza_isleme.donus_daraltma_gecisi.
    # S-2b / S-2c: "acik_donus" (S-2c'nin kabul kolu A5) daraltmaya kurallar ekler: (P-a2) çağıranlı
    # daraltılanın işaretçi parametresi ``ulonglong``; (P-b2) çağıran büyümez; (G) çağıransız işlev, her
    # dönüş yolunda x1'e son yazan ``mov x1,#0x0`` ise 8 bayt (tutucu yürüyüş: gövde dışı akış ve hesaplanan
    # atlama kanıtı bozar); (G+) okuyan yok + kanıt + x8 girdisi yok → 8 bayt; (Z2) tutarsız parametre +
    # kanıt → işlevin kendi sayısı; (W) her dönüş yolunda ``w0`` yazımı ve okunan ≤ 4 → 4 bayt.
    # S-2d: "acik_donus" = A5 + (Q') q0 deposu ve çağıran var: her dönüş yolunda v0'a son yazan ``d0`` /
    # ``s0`` skaler yazımı → ``double`` / ``float`` (okuyan şart değil; okuma kanıtın boyunu aşmamalı).
    # "acik_donus_d" = "acik_donus" + (D) daraltılanın her dönüş yolunda x0'a son yazan 64 bitlik yazımsa boy
    # 8'in altına inmez (yalnız ölçüm: S8'de çağıranların dönüşünü 16 bayta çıkarıyor). Yeniden
    # üretim: "acik_donus_s2c" (S-2c'nin A5'i), "acik_donus_s2" (S-2, kuralsız), "acik_donus_s2b" (S-2b'nin
    # A3'ü), "acik_donus_p2" (S-2b'nin A4'ü). Yalnız ölçüm: "acik_donus_olcum:<kural>+<kural>…" (pa, pb, g,
    # pa2, pb2, g_s2b, q, g_arti, w, z_ust, z_tutarsiz, d, q_govde; Q ve Z1 küçük sınamada tutmadı).
    # Bilinmeyen değer / kural hata (imza_isleme.stack_chk_bayragi).
    stack_chk_imzasi: str = "kapali"
    # GK-M1 (A-41): derleme birimi. "kapali" (öntanım): adım Faz 3 listesine girmez, çıktı bugünküyle
    # bayt eşit. "onsoz": proje köküne yalnız ``geri_kurma/`` yazılır (birim önsözü, derleme komutları,
    # özet kayıt; ``reconstruction/gerikurma/birim.py``). Derleyici çalıştırılmaz.
    # GK-M2 (A-50 madde 1, K-5): "donusum" = "onsoz" + tamsayı ↔ işaretçi açık dönüşümü: birimler
    # ürünün komutuyla ``clang -fsyntax-only`` ile tanı için derlenir (yalnız ürünün yazdığı birimler;
    # kabuk yok, süre ve çıktı sınırı); dönüşümlü metin ``geri_kurma/birim/``'e yazılır, ``src/`` değişmez.
    # Derleyici ``tools.clang``; bulunamazsa dönüşüm "atlandı: derleyici yok" (önsöz yine yazılır).
    # Okuyan: stages.py Faz 3 adım listesi → pipeline/steps/geri_kurma.py; bilinmeyen değer hata.
    geri_kurma: str = "kapali"
    # GK-V2 (A-41, A-50): veri bölümleri. "kapali" (öntanım): çıktı bugünküyle bayt eşit. "bolum": yalnız
    # ``geri_kurma != "kapali"`` iken etkili; ``geri_kurma/veri/`` altına veri birimi (``veri.c``: özgün
    # ikilinin veri bölümleri tek C nesnesi olarak, ``reconstruction/gerikurma/veri_birimi.py``), saplama
    # birimi (``eksik_islev.c``: içe aktarım taslağı olmayan her işleve zayıf tuzak; ``gerikurma/saplama.py``)
    # ve ``veri_haritasi.json`` yazılır; ``compile_commands.json``'a iki kayıt. Ürün nesne derlemez;
    # öz denetim derleyicisiz. Okuyan: pipeline/steps/geri_kurma.py; bilinmeyen değer hata.
    geri_kurma_veri: str = "kapali"
    # V-İ (A-41): `dokum_boylu` (`undefinedN`) veri bildiriminin işareti. "kapali" (öntanım): önsöz bugünküyle
    # bayt eşit. "kanit": yalnız ``geri_kurma != "kapali"`` iken etkili; değer olarak kullanılan `undefinedN`
    # bildiriminde, birimlerin özgün komut dökümündeki yazmaç izinin hepsi işaretliyse bildirim ``intN_t``
    # yazılır (``reconstruction/gerikurma/bildirim.py`` ``isaret_uygula``; karar tablosu
    # ``gerikurma/V-I_on_kayit.md`` §1). Okuyan: pipeline/steps/geri_kurma.py; bilinmeyen değer hata.
    geri_kurma_isaret: str = "kapali"
    # K-E (A-41): Ghidra'nın kısmi erişim yazımı (``x._O_S_``: x'in [O, O+S) baytları) → geçerli C. "kapali"
    # (öntanım): çıktı bugünküyle bayt eşit. "acik": yalnız ``geri_kurma == "donusum"`` iken etkili; dönüşüm
    # katmanı geçişi bellek görünümüyle çevirir (``reconstruction/gerikurma/kismi_erisim.py``; ``may_alias``,
    # ``aligned(1)``, ``_Static_assert`` ile boy denetimi), metin ``geri_kurma/birim/``'e yazılır, ``src/``
    # değişmez. "acik2" (K-E3): "acik" + S ∉ {1,2,4,8,16} geçişi (paketli yapıda 8·S bitlik bit alanı), dizi
    # dönen işlevin bildirimi / tanımı (``T [N] ad(`` → N baytlık işaretsiz tamsayı; AArch64'te x0:x1) ve dizi
    # ataması / ``return dizi;`` (bütün dizinin bellek görünümü); "acik" çıktısı değişmez. Okuyan:
    # reconstruction/gerikurma/donusum.py ``kismi_bayragi`` (adım üzerinden); bilinmeyen değer hata.
    geri_kurma_kismi: str = "kapali"
    # F-1 (A-41, A-50 madde 1): çağrı yerindeki FAZLA argümanın kanıtla atılması; yalnız "donusum" kipinde,
    # yalnız ``geri_kurma/birim/`` kopyasına yazar (``src/`` ve ad haritası değişmez). "kapali" (öntanım):
    # çıktı bugünküyle bayt eşit. "fazla_tablo": kanıt belgeli kitaplık imza tablosu (``__stack_chk_fail``
    # vb.). "fazla": ek olarak çağrılan program işleviyse ve özgün makine kodu fazladan yazmacı tüketmediğini
    # gösteriyorsa (AArch64). Okuyan: reconstruction/gerikurma/cagri_uzlasma.py ``cagri_bayragi`` (adım
    # üzerinden); bilinmeyen değer hata. Tasarım: docs/arge/2026-11-19_mythos/gerikurma/F-1_TASARIM.md.
    geri_kurma_cagri: str = "kapali"
    # GK-AD4 (A-14, A-50 madde 3): yerel değişken / parametre adı kapısı. "kapali" (öntanım): çıktı
    # bugünküyle bayt eşit. "a14": ölçülmüş satırı (core/yerel_ad_olcumu.py; GK-AD2 tablosu) A-14'ü
    # sağlamayan yerel / parametre adı koda yazılmaz, işlevin belge bloğuna öneri satırı olarak iner.
    # Okuyan: reconstruction/c_namer.py, engineering/semantic_namer.py, c_comment_generator.py;
    # bilinmeyen değer hata. Öntanımda açma kararı Berke'nin (PLAN B-5).
    yerel_ad_esigi: str = "kapali"


@dataclass
class SourceMatchConfig:
    """Source matching ayarlari -- minified fonksiyonlari orijinal kaynakla eslestirme.

    NpmFingerprinter eslestirmesinden sonra, eslesen paketlerin orijinal
    kaynak kodunu cekip fonksiyon bazli eslestirme yapar.
    """
    enabled: bool = False                  # Source matching default OFF (B12: network kapali)
    min_similarity: float = 0.65           # Minimum fonksiyon benzerlik skoru (0.0-1.0)
    consistency_ratio: float = 0.3         # Toplu tutarlilik esigi
    unpkg_timeout: int = 10                # Tek HTTP istek timeout (saniye)
    unpkg_delay_ms: int = 50               # Istekler arasi bekleme (rate limit)
    max_packages: int = 100                # En fazla kac paket indirilecek
    npm_pack_fallback: bool = True         # unpkg basarisiz olursa npm pack dene
    fingerprint_cache: bool = True         # Fingerprint sonuclarini cache'le


# NOT (2026-05-13): MLConfig kaldirildi (Berke karari feedback_no_llm.md).
# Eski alanlar: enable_llm4decompile, llm4decompile_model_path, ml_device,
# ml_dtype, max_new_tokens, ml_temperature, ml_batch_size, ml_min/max_function_size.


@dataclass
class NetworkConfig:
    """Tum network erisimleri default OFF (deterministic / offline kalmak icin).

    Berke karari (2026-05-13): karadul varsayilan olarak hicbir HTTP/urllib cagrisi
    yapmamali. `--enable-network` veya `--online` CLI flag'i ile veya YAML'da
    `network.enabled: true` ile acilir.

    Alt-konfigler `SourceMatchConfig.enabled` ve reference_populator/dts_namer
    kendi `allow_network` parametrelerini bu master switch'ten alir.
    """
    enabled: bool = False
    allow_dts_fetch: bool = False
    allow_reference_download: bool = False
    allow_source_match: bool = False

    # P15a (2026-11-18; P-GÜV'ün bıraktığı karar): alt izinlerin öntanımı.
    #  - Yalnız VERİ indiren izinler ana anahtarı izler: `network.enabled` açıksa
    #    (YAML ya da `--enable-network` / `--online` / arayüzün ağ düğmesi) ve YAML'da
    #    açıkça `false` yazılmadıysa açılır. `allow_dts_fetch` (unpkg'den .d.ts metni),
    #    `allow_source_match` (unpkg'den paket kaynağı, Layer 1.5).
    #  - İndirdiğini DERLEYİP ÇALIŞTIRAN izin ana anahtarı İZLEMEZ:
    #    `allow_reference_download` (başvuru kaynağını indirip `./Configure` + `make`)
    #    yalnız YAML'da açıkça `true` ise açıktır.
    #  Ana anahtar kapalıyken alt izinlerin hiçbiri etkili değildir (okuyucular
    #  `enabled` ile birlikte bakar).
    MASTER_FOLLOWING_PERMISSIONS = ("allow_dts_fetch", "allow_source_match")

    def apply_master_switch(self, explicit_keys: frozenset[str] | set[str] = frozenset()) -> None:
        """Ana anahtar açıksa, açıkça yazılmamış veri izinlerini aç."""
        if self.enabled is not True:
            return
        for name in self.MASTER_FOLLOWING_PERMISSIONS:
            if name not in explicit_keys:
                setattr(self, name, True)

    def enable(self, explicit_keys: frozenset[str] | set[str] = frozenset()) -> None:
        """Ağı aç (`--enable-network`); açıkça kapatılmamış veri izinleri de açılır."""
        self.enabled = True
        self.apply_master_switch(explicit_keys)


@dataclass
class NameMergerConfig:
    """Bayesian isim birlestirme ayarlari.

    Kaynak bazli agirliklar (w_i): korelasyonu absorbe eder.
    w_i = 1.0 -> tamamen bagimsiz kaynak (naive Bayes).
    w_i < 1.0 -> diger kaynaklarla korelasyonlu, bilgi azaltilir.

    Bkz: docs/IMPOSSIBLE-RE-MATH-ANALYSIS.md Bolum 4.4
    """
    source_weights: dict[str, float] = field(default_factory=lambda: {
        "binary_extractor": 1.0,    # Bagimsiz (debug strings, RTTI)
        "c_namer": 1.0,             # Zaten min_confidence ile filtrelenmis, cift zayiflatma gereksiz
        # FIX (2026-07-12): c_namer'in zayif yapisal stratejileri (call_graph/
        # callee_based -> helper_<adr>, dispatcher_<adr> adres-gomulu uydurmalar).
        # weight NORMAL (1.0), ama bu isimlerin confidence'i _add_c_namer'da 0.25'e
        # SABITLENIR (adres-gomulu isim = sahte 0.55-0.65 guveni, gercek bilgi ~0).
        # Tek-kaynak: sigmoid(logit(0.25))=0.25 < UNK(0.30) -> FUN_xxx birakilir.
        # Byte-sig/cfg_iso korrobore olursa posterior yukselir -> isim verilir.
        # (weight dusurmek posterior'i 0.5'e YAKLASTIRIR, UNK'a degil -- bu yuzden
        #  cozum weight degil confidence sabitleme.)
        "c_namer_structural": 1.0,
        "string_intel": 0.8,        # Kismen bagimsiz
        "signature_db": 1.0,        # Tamamen bagimsiz (FLIRT)
        "swift_demangle": 1.0,      # Tamamen bagimsiz
        "pcode_dataflow": 0.9,      # P-Code def-use chain analizi
        "source_matcher": 0.85,     # Bagimsiz kaynak, yuksek kesinlik
        # B11 (2026-05-13): llm4decompile kaldirildi (feedback_no_llm.md)
        "byte_pattern": 1.0,        # Tamamen bagimsiz
        # B8/B7/B18 (2026-05-13): yeni naming kanallari
        "dwarf": 0.95,              # DWARF .debug_info — compiler-emitted ground truth
        "pdb": 0.95,                # PDB symbol recovery (PE-only)
        "bn_symbol": 0.85,          # BinaryNinja symbol extraction
        "trex_struct": 0.75,        # TRex lifted IL struct inference
        "rust_demangler": 0.95,     # Rust ABI deterministic demangle
        "go_demangler": 0.90,       # Go heuristic demangle
        "function_id": 0.95,        # Ghidra FunctionID -- yuksek guvenilirlik (hash-based)
        "bsim": 0.85,              # BSim fonksiyon benzerligi
        "computation_recovery": 0.9, # Computation pipeline (cfg match, constant analysis)
        "signature_fusion": 0.95,    # Dempster-Shafer fusion -- bagimsiz evidence birlesimi
        "reference_differ": 0.95,    # Reference binary match -- FLIRT/FID seviyesinde guvenilir
        "interprocedural_propagation": 0.85,  # Inter-procedural param name propagation -- call-arg graph based
        "cross_binary_transfer": 0.80,         # CFG fingerprint cache -- cross-binary eslestirme
        "callee_profile": 0.75,                # Callee-profile propagation -- domain-based inference
        "capa_capability": 0.85,               # CAPA capability detection -- Mandiant rule-based
        # v1.10.0 C1 fix: Semantic namer kaynaklarini Bayesian weight tablosuna ekle.
        # Bu kaynaklar daha once tanimsizdi -> default_weight=0.7 aliyorlardi (yanlis).
        "sig_db_params": 1.0,            # FLIRT/BSim sig DB payload params -- tam guven
        "signature_based": 0.95,         # API_PARAM_DB statik lookup (libc/POSIX)
        "algorithm_template": 0.85,      # Algoritma template match (crypto/hash vb.)
        "call_graph_propagation": 0.75,  # Call graph hop-based propagation
        "struct_context": 0.70,          # Struct field context isim cikarimi
        "call_context": 0.65,            # Callee-based inference
        "type_heuristic": 0.55,          # Tip ve kullanim oruntusu
        # v1.10.0 M4 entegrasyon: computation paketleri NameMerger evidence source'u
        "cfg_iso_template": 0.85,            # CFG hibrit iso template eslemesi
        "computation_fusion": 0.90,          # Log-odds ensemble fusion (byte+CFG+proto)
        "computation_struct_recovery": 0.80, # MaxSMT struct layout kurtarma
        # v1.21 (2026-05-14): Engineering algorithm fusion -- karadul/reconstruction/engineering
        # paketi pipeline'a fuse edildi. Constant/API/Formula tabanli 3 ayri kanal.
        "engineering_constant": 0.85,        # IEEE-754 sabit eslesmesi (Gauss, k-eps, FEA)
        "engineering_api": 0.90,             # BLAS/LAPACK/FFTW/PETSc cagri imzalari (yuksek precision)
        "engineering_formula": 0.88,         # FormulaReconstructor template eslesmesi (algoritma sabit + yapi)
    })
    default_weight: float = 0.7     # Bilinmeyen kaynak icin fallback
    unk_threshold: float = 0.30     # Altinda isim atanmaz (UNK)
    max_confidence: float = 0.99    # Ust sinir (asla %100 deme)
    min_confidence: float = 0.01    # Alt sinir (asla %0 deme)
    multi_source_prior: float = 0.5 # Baslangic prior (uniform)

    @classmethod
    def load_tuned_weights(cls, path: Path) -> "NameMergerConfig":
        """`scripts/tune_merger_weights.py` ciktisindan weight'leri yukle.

        v1.10.0 Batch 5A: Tuning JSON'u source_weights'i override eder.
        Diger alanlar varsayilanlari korur. Dosya yoksa/bozuksa varsayilan
        config dondurulur + uyari log'lanir.

        Args:
            path: `sigs/tuned_weights.json` yolu.

        Returns:
            NameMergerConfig instance (tuned veya default fallback).
        """
        import json as _json
        import logging as _logging
        _log = _logging.getLogger(__name__)
        cfg = cls()
        p = Path(path) if not isinstance(path, Path) else path
        if not p.exists():
            _log.warning("tuned_weights.json bulunamadi: %s", p)
            return cfg
        try:
            data = _json.loads(p.read_text(encoding="utf-8"))
        except (OSError, _json.JSONDecodeError) as exc:
            _log.error("tuned_weights.json parse hatasi: %s", exc)
            return cfg
        weights = data.get("weights")
        if not isinstance(weights, dict):
            _log.error("tuned_weights.json formatsız (weights key yok)")
            return cfg
        # Mevcut source_weights'i overlay et
        updated = dict(cfg.source_weights)
        for k, v in weights.items():
            if isinstance(v, (int, float)) and 0.0 <= v <= 1.0:
                updated[k] = float(v)
        cfg.source_weights = updated
        return cfg


@dataclass
class BinaryReconstructionConfig:
    """Binary tersine muhendislik ayarlari."""
    enable_c_naming: bool = True
    enable_type_recovery: bool = True
    # T-3 (2026-12-07): c_type_recoverer'ın küresel undefined eşlemesinin kipi. "eski" (öntanım):
    # bugünkü davranış, çıktı bayt eşit (düz undefined → uint64_t). "genislik": düz undefined
    # Ghidra'da 1 bayttır, projenin types.h'si de uint8_t der; uint8_t yazılır (eski satır
    # *(undefined *) erişimini ve undefined * üstündeki adımı 1 → 8 bayta çıkarıyordu).
    # Ölçüm ve gerekçe: docs/arge/2026-11-19_mythos/gerikurma/T-3.md, T-3_TASARIM.md.
    # T-3b (2026-12-09): "genislik_isaret" = "genislik" + undefined4 → uint32_t (types.h'nin
    # typedef uint32_t undefined4; ile aynı işaret; ölçüm gerikurma/T-3b.md). eski dışındaki
    # kiplerde yapı tarafı da düz undefined'ı 1 bayt sayar (_TYPE_SIZES). Bilinmeyen değer hata
    # verir (c_type_recoverer.tip_esleme_kipi).
    tip_esleme: str = "eski"
    enable_algorithm_id: bool = True
    enable_comment_generation: bool = True
    # OP-1 bulgusu (B2I2, 2026-12-11): mantık yorumunun ileri bakış penceresi satır sonundaki blok
    # yorumları (`/* OPAQUE_PRED … */`, `/* DECRYPTED … */`) saymaz. Öntanım kapalı (yorumlar bayt eşit).
    # Okuyan reconstruction/c_comment_generator.py `yorum_penceresi_yorumsuz`.
    yorum_penceresi_yorumsuz: bool = False
    enable_string_decryption: bool = True
    enable_packed_detection: bool = True
    enable_binary_name_extraction: bool = True
    enable_byte_pattern_matching: bool = True  # FUN_xxx byte pattern ile kutuphane fonksiyonu tanima
    enable_engineering_analysis: bool = True  # Muhendislik/finans/ML/DSP algoritma tespiti
    enable_struct_recovery: bool = True       # Algoritma-bazli struct field isimlendirme
    enable_semantic_naming: bool = True       # Parametre semantik isimlendirme
    enable_block_annotation: bool = True      # Kod blogu muhendislik annotasyonu
    enable_xtride_typing: bool = True         # v1.8.6: XTRIDE n-gram tabanli degisken tip cikarimi
    # T-1 (2026-12-05): tip adımlarının ölçülmüş kapısı. "eski" (öntanım): bugünkü davranış, çıktı
    # bayt eşit. "olculmus": XTRIDE'ın değişikliği yalnız (eski Ghidra tipi → yeni tip sınıfı) satırı
    # ölçülmüş tabloda A-14'ü sağlıyorsa koda yazılır; sağlamayan reconstructed/xtride_tip_onerileri*.json'a
    # öneri olarak iner (tablo: xtride_typer.XTRIDE_TIP_OLCUMU; ölçüm gerikurma/T-1.md). c_type_recoverer
    # tarafı bu kapıya henüz bağlı değil (küresel eşleme; tasarım sorusu, T-1.md "kalan").
    # T-2 (2026-12-07): "tutarli" = "olculmus" + kullanım tutarlılığı: tip ancak değişkenin gövdedeki
    # bütün kullanımları yeni tiple de geçerliyse bildirime yazılır (xtride_typer.kullanim_tutarliligi);
    # değilse öneri kaydına ``neden: kullanim`` ile iner. yerel_ad_esigi="a14"ün derlenebilirlik
    # önkoşulu (S8 K4P: a14 1 603, a14 + tutarli 1 962; ölçüm gerikurma/T-2.md). Değer denetimi
    # xtride_typer.tip_kapisi_kipi'nde (bilinmeyen değer hata).
    # T-2b (2026-12-09): "tutarli2" = "tutarli" + kuralın t2/2 sürümü: çağrılanın bilinen imzasıyla
    # (belgeli kitaplık tablosu, sonra projedeki tanım başlığı) v = f(…) ataması, f(…, &v) / f(…, v)
    # argümanı ve v == 0 / v != 0 da tutarlı sayılır; kabulün dayanağı öneri kaydında
    # (kanitli_dosyalar). Ölçüm gerikurma/T-2b.md.
    tip_kapisi: str = "eski"
    # GK-EÖ1 (2026-12-09): ELF çıktısında `_` önekli içe aktarılan veri adının yazımı. "kapali" (öntanım):
    # bugünkü davranış, çıktı bayt eşit (Ghidra'nın erişim genişliği öneki: `_stderr`, `___stack_chk_guard`).
    # "c_adi": c_project_builder `_X`'i C adıyla yazar (`stderr`) — yalnız ELF, `X` içe aktarım tablosunda ve
    # işlev değil, `_X` programın kendi adı değil, `X` kodda yalnız `&X` biçiminde geçiyor. Kural ve ölçüm:
    # docs/arge/2026-11-19_mythos/gerikurma/GK-EO1.md. Değer denetimi c_project_builder'da (bilinmeyen değer hata).
    elf_ice_veri_adi: str = "kapali"
    enable_ngram_naming: bool = True          # v1.8.7: N-gram degisken isim tahmini (STRIDE/XTRIDE)
    ngram_confidence_threshold: float = 0.55  # v1.8.7: Minimum confidence (0.0-1.0)
    # Varsayılan kapalı (2026-10-17): DynamicNamer süreç genelinde gözlenen API
    # listesini C metnindeki her çağrı yerine regex'le uyguluyor; o çağrı yeri hiç
    # çalışmamış olsa da kanıta "called at runtime" yazıp 0,88 güven veriyor. Aynı
    # statik ad c_namer._strategy_api_param_propagation'da zaten var. Fonksiyona
    # bağlı dinamik kanıt (çağıran çerçevesi, plan v2 DN-1) gelene kadar kapalı.
    enable_dynamic_naming: bool = False       # v1.9.0: Frida trace -> degisken isimlendirme
    # Öntanımlı KAPALI (2026-11-10): çıktı sağlamlığı denetiminde (119 ikili) akış sadeleştirme,
    # goto içeren fonksiyonların çoğunda C metnini bozdu (ayraç dengesi ya da koşul/dönüş mantığı
    # değişiyor; docs/arge/2026-11-10_cikti_saglamligi/rapor.md). Yanlış kod göstermektense
    # Ghidra'nın ham akışı korunur. Düzeltilip ölçülmeden açılmaz.
    enable_flow_simplification: bool = False  # Goto elimination / label renaming (v1.5.5)
    goto_max_inline_lines: int = 15           # Tek-hedefli goto inline icin max block satir sayisi
    max_algo_matches: int = 0                   # Algorithm match budget (0 = unlimited)
    # BLR (2026-12-11): algoritma bulgularını (ad, işlev ADRESİ) anahtarıyla birleştir. Kapalıyken
    # (öntanım) anahtar (ad, işlev adı): aynı adlı ayrı işlevler (zstd / sqlite3'te deflate, inflate,
    # uncompress thunk'ları) tek bulguya iner ve yorum yalnız ilk dosyanın işlevine düşer. Açıkken her
    # adres ayrı bulgu (sayı ve yorum yeri değişir; A-50 madde 3: ölçülmeden açılmaz).
    algoritma_adres_anahtari: bool = False
    pdb_auto_load: bool = True              # Windows PE icin PDB otomatik yukleme
    pdb_search_paths: list[str] = field(default_factory=list)  # Ek PDB arama dizinleri
    enable_function_id: bool = True         # Ghidra FunctionID analyzer
    function_id_db_paths: list[str] = field(default_factory=list)  # ETKİSİZ: .fidb Ghidra'ya verilmiyor (INERT_SETTINGS)
    min_naming_confidence: float = 0.7  # NSA-grade: dusuk confidence isim verme, yanlis isim isimsizden kotu
    # Plan v2.2 N1 adım 3 (kanıtlı adlandırma). Üçü de öntanımlı AÇIK (2026-11-10, "aç"):
    # ölçülmüş çapalar ad verir, zayıf alt kanallar susar, ürün eşiği genel adlara uygulanır.
    # Üçü de kapatılırsa ad haritası 1.20 çıktısıyla aynıdır. Hangi KS-1 satırının "kesin"
    # sayılacağı ve hangi alt kanalın susacağı kullanıcı ayarı DEĞİLDİR; ölçümden türeyen
    # tablolar ürün modüllerinde durur (tarif/baglama.py, tarif/alt_kanal.py). Bayraklar
    # ablasyon kolları için vardır.
    enable_ks1_anchors: bool = True            # KS-1 kesin çapaları ön ad kanalından ad verir
    enable_subchannel_silencing: bool = True   # N0b'de zayıf çıkan string_context alt kanalları susar
    apply_global_naming_threshold: bool = True  # min_naming_confidence c_namer'ın genel adlarına uygulanır
    max_functions_to_process: int = 0  # 0 = limitsiz, tum fonksiyonlari isle
    max_decompile_timeout_per_func: int = 30  # fonksiyon başına decompile süresi (ghidra/headless.py okuyor)
    # Harici signature JSON dosyalari (build-signature-db.py ciktilari)
    external_signature_paths: list[str] = field(default_factory=list)
    # BinDiff: referans binary yolu (debug sembollerle). Verilirse karsilastirma yapilir.
    reference_binary: str = ""
    # Reference Differ: bilinen yazilim tespiti + reference binary eslestirme
    enable_reference_differ: bool = True  # String'lerden versiyon tespiti + CFG matching
    reference_db_path: str = ""           # Reference binary DB dizini (bos ise atlaniyor)
    # Ghidra Data Type Archive (.gdt) dosya yollari.
    # macOS system type'lari icin: mac_osx.gdt, generic_clib.gdt vb.
    # Ghidra kurulum dizinindeki Ghidra/Features/Base/data/typeinfo/ altinda bulunur.
    # Tam yol verilirse o kullanilir, kisa isim verilirse Ghidra typeinfo'da aranir.
    ghidra_data_type_archives: list[str] = field(default_factory=list)
    # --- Buyuk binary destegi (224MB+) ---
    # Ghidra decompile batch boyutu: kac fonksiyon ayni anda islenir.
    # Buyuk binary'lerde tum fonksiyonlari tek seferde decompile etmek
    # JVM heap'i patlatir. 5000'lik batch'lerde GC nefes alir.
    ghidra_batch_size: int = 5000  # P16c: ETKİSİZ — decompile parçası işçi sayısından (CPU_PERF_CORES); headless artık okumuyor
    # Bu boyutun ustundeki binary'ler "buyuk" kabul edilir (MB).
    # mmap, chunked decompile ve lazy string loading aktif olur.
    large_binary_threshold_mb: int = 100
    # Buyuk binary icin Ghidra timeout carpani.
    # Normal timeout * bu deger = buyuk binary timeout.
    large_binary_timeout_multiplier: float = 4.0
    enable_pcode_extraction: bool = True   # P-Code selective extraction (v1.5: lightweight JSONL)
    pcode_format: str = "jsonl"             # "jsonl" (compact streaming) veya "legacy" (eski 4.7GB JSON)
    pcode_selective_ops: list[str] = field(default_factory=lambda: [
        "COPY", "LOAD", "STORE", "CALL", "CALLIND", "RETURN",
        "INT_ADD", "INT_SUB", "INT_MULT", "INT_DIV",
        "INT_AND", "INT_OR", "INT_XOR", "INT_LEFT", "INT_RIGHT",
        "FLOAT_ADD", "FLOAT_SUB", "FLOAT_MULT", "FLOAT_DIV",
        "CBRANCH", "PTRADD",
    ])
    # v1.7.4: Pipeline feedback loop -- type recovery <-> naming iterasyonu
    pipeline_iterations: int = 3           # Max iterasyon sayisi (1 = eski davranis, loop yok)
    pipeline_convergence_threshold: float = 0.01  # Yeni isim orani < %1 ise dur
    # v1.10.0 M1 T3.4: per-iteration timeout (guvenlik agi)
    pipeline_iteration_timeout: float = 600.0  # Saniye, iter bu kadardan uzun surerse sonrakiler atlanir
    # v1.10.0 M2 T6: minimum yeni isim esigi. Bu altinda ise converge.
    # 1 default -> hic yeni isim yoksa converge kabul et (yoksa max_iter'a kadar devam).
    pipeline_min_new_names_per_iter: int = 1
    # v1.8.6: CAPA capability detection -- Mandiant CAPA ile fonksiyon capability tespiti
    enable_capa: bool = True                # CAPA scan aktif mi (flare-capa yoksa sessiz atla)
    capa_rules_path: str = ""               # Bos = ~/.cache/karadul/capa-rules/ (default)
    capa_timeout: int = 600                 # CAPA scan timeout (saniye)
    # v1.10.0 M2 T4: SignatureDB params -> semantic_namer koprusu.
    # SignatureMatch.params None degilse (sig DB'de orijinal param isimleri var),
    # API_PARAM_DB statik lookup'tan ONCE denenir ve daha yuksek confidence ile yazilir.
    # Default True (bug fix niteliginde, feature flag yalnizca acil geri cikis icin).
    sig_params_enabled: bool = True
    sig_params_source_weight: float = 0.95  # API_PARAM_DB (0.92) ve digerlerinden yuksek
    # v1.10.0 M3 T8: TypeForge struct reconstruction (opsiyonel, harici arac).
    # TypeForge kurulu degilse ya da flag off ise pipeline aynen devam eder.
    # Graceful: kurulum eksikse sessiz atlama, hata fiyasko degil.
    enable_typeforge: bool = False
    typeforge_path: str | None = None        # Bos -> PATH'te 'typeforge' aranir
    typeforge_timeout: float = 600.0         # Subprocess timeout (saniye)
    typeforge_min_confidence: float = 0.85   # Merge icin minimum guven esigi
    # v1.10.0 M3 T9: C++ RTTI/vtable reconstruction (Itanium ABI, single inheritance)
    enable_rtti_recovery: bool = False       # okuyan: pipeline/steps/rtti_recovery.py (P-ÜV4; Faz 1 adımı: P-ÜV6b)
    rtti_abi: str = "itanium"                # `karadul rtti` öntanımı: "itanium" | "msvc" (analiz akışında okunmuyor)
    rtti_max_vtable_entries: int = 64        # Vtable basina max okunacak method slot
    # P13b / K-4: hata ayıklama bilgisi, ayrıştırılmış simge ve harici araç ad kanalları
    # (``_feedback_naming_candidates.K4_CHANNEL_FLAGS``). Ad üreten kanal ölçülmeden açılmaz.
    # PDB: libz3.dll + libz3.pdb'de ihraç tablosuyla çapraz denetim 771 / 771 aynı ad, aynı VA
    # (GT'den bağımsız; P13b.md) → "sembol varsa onu kullan" ürün davranışı olarak açık; yalnız
    # PE + yan .pdb + llvm-pdbutil varken çalışır. Öbürlerinin doğruluğu ölçülmedi → kapalı.
    enable_pdb_naming: bool = True
    enable_dwarf_naming: bool = False         # ikilideki ya da .dSYM'deki DWARF (GT ile aynı kaynak)
    enable_rust_naming: bool = False          # Rust legacy / v0 ad ayrıştırma (nm simgeleri)
    enable_go_naming: bool = False            # Go simgeleri (nm)
    enable_binaryninja_naming: bool = False   # Binary Ninja fonksiyon adları (lisans gerekir)
    enable_trex_naming: bool = False          # TRex yapı ipucu (girdisi üretilmiyor: desteklenmiyor)
    enable_rtti_naming: bool = False          # RTTI kanıtını köken kaydına yaz: yuva ad DEĞİL kanıt satırı (A-32; okuyan: _feedback_naming_candidates.py, P-ÜV6b)
    # v1.13 Dalga 1: anti-debug + packer fingerprint pipeline step'leri.
    # Default True -- opt-out flag'leri. KARADUL_DISABLE_ANTI_DEBUG vb.
    # ile ileride env override eklenebilir.
    enable_anti_debug_detection: bool = True  # AntiDebugStep
    enable_packer_fingerprint: bool = True    # PackerFingerprintStep
    # v1.14 D2: FLIRT trie matcher entegrasyonu (byte_pattern step).
    # Imza sayisi flirt_trie_threshold'u astiginda klasik linear path yerine
    # FlirtTrieMatcher kullanilir (prefix trie + sliding window O(n*d_avg)).
    # flirt_use_trie=False -> her zaman eski (linear) path. Acil geri cikis.
    flirt_use_trie: bool = True               # Genel switch (False ile linear yol)
    flirt_trie_threshold: int = 50            # >threshold imza varsa trie path
    # Faz 2 (2026-07-14): Analist manuel override JSON dosyasi (acik yol).
    # Bos/None -> ~/.karadul/overrides/<binary_hash>.json otomatik kesfedilir
    # (stages._apply_manual_overrides hash'ten bulur). Bu alan SADECE
    # default-olmayan bir yol icin -- auto-discover'a EK ikinci kaynaktir.
    overrides_path: Optional[str] = None
    # Proje kurucuda adres sırasına dayalı yerleşim (2026-11-12). Öntanımlı KAPALI:
    # kapalıyken kurucunun çıktısı bayt bayt eskisiyle aynıdır (API kuralları + çağrı
    # grafı toplulukları). Açıkken fonksiyonlar adres sırasında bitişik dilimlere
    # ayrılır; yeni dilim, bellek bloğu değiştiğinde ya da yürütülebilir blokta ardışık
    # iki fonksiyon arasındaki dolgu `address_placement_padding_threshold` baytı
    # bulduğunda başlar. Dolgu sinyali olmayan ikilide ([eşik, hizalama) aralığında hiç
    # dolgu yok) kurucu eski yerleşime döner ve bunu README, analysis/placement.json ve
    # günlükte belirtir.
    # Eşik ve hizalama GELİŞTİRME SETİNDE seçildi (Debian 13 / AArch64 / GCC; ön kayıtsız
    # keşif, docs/arge/2026-11-11_harita/yerlesim_kesfi.md) ve araç zincirine özgüdür:
    # başka derleyici ya da hedefte sinyal olmayabilir. Doğrulama ölçümü yapılmadan
    # öntanımlı açılmaz; sayılar doğrulama setinde yeniden ayarlanmaz
    # (docs/arge/2026-11-12_yerlesim/).
    enable_address_placement: bool = False
    address_placement_padding_threshold: int = 16   # bayt; dolgu bundan küçük değilse sınır
    address_placement_alignment: int = 32           # bayt; sinyal bandının üst ucu (dışında)
    # ÇA-C (KARARLAR A-39, A-44 K-12): proje kurucusunun çıktı ağacı düzeni. "kume" (öntanım):
    # bugünkü ağaç (API kuralı / çağrı grafı topluluğu dizinleri; ÇA-B'nin ağacıyla bayt bayt aynı).
    # "ad": adı ölçülmüş eşiği geçen işlev kendi adını taşıyan dosyaya, Go / ObjC / Swift üst
    # verisinden adı gelen işlev dilin dizinine gider (docs/arge/2026-11-19_mythos/cikti/
    # CIKTI_AGACI_TASARIM.md). Değerler `cikti_agaci.DUZENLER`; bilinmeyen değer "kume" sayılır ve
    # hata listesine yazılır. Okuyan: reconstruction/c_project_builder.py `_tree_layout`.
    # Öntanımda açma kararı ÇA-H'nin ölçümünden sonra (K-11).
    cikti_agaci_duzeni: str = "kume"
    # K-1 (P-S1): capa yeteneklerinin koda yorum / ad olarak girmesi. Öntanımlı KAPALI:
    # PE'de ad haritasının girişlerinin çoğu capa'dandı ve CRT kodundan yanlış adlar
    # üretiyordu. Okuyan: pipeline/steps/capa_annotation.capa_code_feed_enabled (yalnız
    # gerçek True açar). `capa_scan.json` bayraktan bağımsız her zaman yazılır.
    enable_capa_code_feed: bool = False
    # --- Bayrak ön paketi (KARARLAR A-19 a): okunmuyor; bağlayan paket INERT satırını siler ---
    # KİMLİK. PK-4: başvuru (``reference_binary``) verilince adlar BinaryDiffer yerine çapalı eşleyiciden
    # gelir (``kimlik/kanal.py``; okuyan ``pipeline/steps/_feedback_naming_bindiff.anchored_enabled``).
    # Ölçüm: docs/arge/2026-11-19_mythos/kimlik/PK-4.md. Öntanım KAPALI (açılma kararı ana oturumun).
    enable_anchored_reference_matching: bool = False
    # PK-4d (KARARLAR A-14, A-50 madde 3): eski ``BinaryDiffer`` yolunun (çapalı kanal kapalıyken başvuru adları)
    # yön kapısı. "kapali" (öntanım): adlar PK-4c'deki gibi koda yazılır, kapının kararı yalnız sayaçta
    # (``bindiff_direction_gate.kapida_kalacakti``). "acik": A-14'ü sağlamayan yönde (Wilson alt < AD_ESIGI ya da
    # < 3 program) ad koda değil köken kaydına kanıt satırı (``reference_evidence``, neden ``yon_kapisi``).
    # Okuyan ``pipeline/steps/_feedback_naming_bindiff.direction_gate_mode`` (bilinmeyen değer hata verir).
    # Ölçüm: docs/arge/2026-11-19_mythos/kimlik/PK-4c.md (B5), PK-4d.md (ELF ← Mach-O 113 / 119, alt 0,894;
    # Mach-O ← Mach-O 337 / 344, alt 0,959, 2 program). Açılma kararı hedef seti ölçümünden sonra Berke'nin.
    bindiff_yon_kapisi: str = "kapali"
    # PK-5 (kimlik PLAN O8): GNU build-id'si eşleşen ayrık .debug dosyasından (``debug_file_dirs``'ta; ağ yok)
    # işlev adı okunur: K-4 kanalı ``dwarf_ayrik`` (okuyan ``pipeline/steps/_feedback_naming_candidates.
    # _add_separate_debug``, okuyucu ``analyzers/ayrik_debug.py``). Öntanım KAPALI: ölçüm kollarında hep kapalı
    # kalır (GT ile aynı kaynak); analist kullanımında açılması Berke kararı. Ölçüm: docs/arge/2026-11-19_mythos/
    # kimlik/PK-5.md.
    enable_separate_debug_naming: bool = False
    # PK-5: ayrık hata ayıklama dosyalarının aranacağı dizinler (analistin verdiği): <d>/.build-id/xx/yyyy.debug,
    # <d>/usr/lib/debug/.build-id/…, bir düzey paket alt dizini, düz <build-id>.debug / <ikili>.debug / *.debug.
    debug_file_dirs: list[str] = field(default_factory=list)
    # PK-7: satır içi tanığı olan başvuru eşlemesi ad değil kanıt satırı yazar.
    anchored_reference_witness_gate: bool = False  # ETKİSİZ: PK-7 bağlayacak (INERT_SETTINGS)
    # ÖZ KOD. ÖK-1: kanıt dizgisi tek tanımlayıcıysa ad dönüştürülmeden yazılır.
    oz_ad_verbatim: bool = False  # okuyan: reconstruction/c_namer.py _oz_ad_verbatim_name (ÖK-1)
    # B2I (2026-12-09): c_namer'da yanlış ad yazan üç durumun kuralları; liste, öntanım boş = hepsi kapalı
    # (ad haritası ve `.c` bayt eşit). "b2a": `api_param` ile `body_param` farklı ad veriyorsa yerel ad
    # koda girmez, öneri satırına iner; "b2b": çağrı yerleri farklı ad öneren `api_param` adı öneriye
    # iner; "i1": başka işlevde de geçen dizgi `oz_ad` kanıtı sayılmaz; "i3": tanım dosyası işlenmeyen
    # işlevin adı yalnız çağrı yerlerine yazılmaz; "govde" (B2I2): gövde ayırıcısı imzadan sonra `;`
    # gelen eşleşmeyi (çok satırlı çağrı) tanım saymaz. b2a / b2b açıkken R1 (semantic_namer) o
    # parametreye aday üretmez ve belge bloğu öneri satırlarını yazar. Okuyan reconstruction/c_namer.py
    # `b2i_kurallari` (bilinmeyen kural ve dizgi değer hata). Ölçüm: docs/arge/2026-11-19_mythos/
    # gerikurma/B2I.md, B2I2.md.
    b2i_kurallari: list[str] = field(default_factory=list)
    # ÖK-2: R1 teklik kapısı; tutmayan oz_ad adayı ad değil kanıt satırı olur.
    oz_ad_uniqueness_gate: bool = False  # ETKİSİZ: ÖK-2 bağlayacak (INERT_SETTINGS)
    # ÖK-3: G1; fonksiyonun tek başına andığı tanımlayıcı dizgi ad olur.
    enable_unique_identifier_names: bool = False  # ETKİSİZ: ÖK-3 bağlayacak (INERT_SETTINGS)
    # ÖK-4b: K1; kayıt tablosundaki dizginin ekinden ön ad üretilir.
    enable_record_affix_names: bool = False  # ETKİSİZ: ÖK-4b bağlayacak (INERT_SETTINGS)
    # ÖK-6: komşu adlı fonksiyonlardan modül öneki kanıt satırı (ad vermez).
    enable_module_prefix_evidence: bool = False  # ETKİSİZ: ÖK-6 bağlayacak (INERT_SETTINGS)
    # ÜST VERİ. P-ÜV1: Go pclntab üretici adımı (Faz 1 listesine P-ÜV6 ekler).
    enable_go_metadata_recovery: bool = False  # okuyan: pipeline/steps/go_metadata_recovery.py (P-ÜV1)
    # P-ÜV2: Objective-C yöntem listesi üretici adımı.
    enable_objc_metadata_recovery: bool = False  # okuyan: pipeline/steps/objc_metadata_recovery.py (P-ÜV2)
    # P-ÜV3: Swift tip üst verisi üretici adımı.
    enable_swift_metadata_recovery: bool = False  # okuyan: pipeline/steps/swift_metadata_recovery.py (P-ÜV3; Faz 1 adımı: P-ÜV6b)
    # P-ÜV6: Go pclntab ad kanalı.
    enable_go_pclntab_naming: bool = False  # okuyan: pipeline/steps/_feedback_naming_candidates.py (P-ÜV6a)
    # P-ÜV6: Objective-C yöntem ad kanalı.
    enable_objc_metadata_naming: bool = False  # okuyan: pipeline/steps/_feedback_naming_candidates.py (P-ÜV6a)
    # P-ÜV6b: Swift erişim fonksiyonu ad kanalı (ad verilemeyen tip ve yuvalar kanıt satırı; güven ölçülmüş tablodan).
    enable_swift_metadata_naming: bool = False  # okuyan: pipeline/steps/_feedback_naming_candidates.py (P-ÜV6b)
    # P-ÜV5: Mach-O LC_MAIN girişindeki fonksiyona main adı verilir.
    enable_macho_entry_main: bool = False  # okuyan: stages.py _recover_main_from_entry (P-ÜV5)
    # P-ÜV6c (P-ÜV7'nin denetimi): Go adlarına tutarlılık damgası; `tutarsiz` damgalı ad yazılmaz.
    enable_go_metadata_integrity: bool = False  # okuyan: pipeline/steps/go_metadata_recovery.py (P-ÜV6c)
    # HIZ. HZ-7c (koşullu paket): ölçülmüş koşulda ikinci feedback_loop turu atlanır.
    pipeline_tek_tur_kosulu: bool = False  # ETKİSİZ: HZ-7c bağlayacak (INERT_SETTINGS)


@dataclass
class BSimConfig:
    """BSim fonksiyon benzerlik analizi ayarlari."""
    enabled: bool = True                    # v1.11.0 shadow default AKTIF (guvenli)
    default_database: str = "karadul_bsim"
    db_path: str = ""                       # Bos = ~/.cache/karadul/bsim/
    auto_query: bool = True                 # Analiz sonrasi otomatik sorgu
    min_similarity: float = 0.7             # Minimum benzerlik esigi
    max_results_per_function: int = 5       # Fonksiyon basina max sonuc
    # v1.11.0 shadow-mode: pipeline step'i fusion/NameMerger'a YAZMAZ,
    # sadece artifacts/bsim_shadow.json dump eder. Hafta 2 veri toplandiktan
    # sonra False'a cekilip fusion'a baglanacak.
    shadow_mode: bool = True
    # v1.11.0 Hafta 2 kopru: shadow_mode=False VE use_bsim_fusion=True
    # oldugunda name merger collect_candidates icinde BSim evidence'i
    # source="bsim" ile eklenir. Varsayilan False -- opt-in. Rollback:
    # use_bsim_fusion=False yeter, shadow dump davranisi aynen kalir.
    use_bsim_fusion: bool = False
    # Fusion'da BSim evidence'ini kabul etmek icin minimum similarity.
    # min_similarity (0.7) query esigi; bu (fusion_min_similarity) fusion'a
    # evidence'in gecmesi icin gerekli ek esik. shadow payload zaten
    # min_similarity uzerindekilerle dolu, burasi fusion icin ekstra filtre.
    fusion_min_similarity: float = 0.7
    # Fonksiyon basina fusion'a en fazla kac BSim adayi eklenecek.
    # (Cok fazla aday ayni evidence'i birden fazla sayar; top-N ile sinirla.)
    fusion_max_candidates_per_function: int = 3
    # P16c: native sorgu tek GenSignatures + tek QueryNearest ile (eşleşme kümesi
    # fonksiyon başına yolla aynı; Mac htop 142 sn -> birkaç sn). False = eski yol.
    batch_query: bool = True
    # --- Bayrak ön paketi (KARARLAR A-19 a): okunmuyor; bağlayan paket INERT satırını siler ---
    # ÖL-2: depoda bu programdan başka kayıt yoksa sorgu atlanır (kendi kendine eşleşirdi).
    bos_depoda_sorgu_atla: bool = True  # okuyan: ghidra/bsim.py BSimDatabase (ÖL-2)
    # ÖL-2: BSim ingest süre bütçesi (sn; 0 = sınırsız).
    ingest_butcesi_sn: int = 900  # okuyan: ghidra/headless.py _analyze_pyghidra (ÖL-2)
    # HZ-2: ingest ve sorguda Ghidra'nın paralel taraması (kapalı = bugünkü tekli yol).
    paralel_tarama: bool = True  # okuyan: ghidra/bsim.py BSimDatabase (HZ-2)


@dataclass
class DeepTraceConfig:
    """v1.2 Deep Algorithm Tracing ayarlari."""
    max_trace_depth: int = 10           # DFS max derinlik
    max_trace_targets: int = 5          # Otomatik trace icin max hedef sayisi
    skip_runtime_functions: bool = True  # ObjC runtime, GCD, CF atlama
    enable_dispatch_resolution: bool = True   # ObjC/C++ dispatch cozumleme
    enable_data_flow: bool = True            # Fonksiyonlar arasi veri akisi
    enable_composition: bool = True          # Algoritma kompozisyon analizi
    enable_deep_trace: bool = True           # Derin cagri zinciri izleme
    min_dispatch_confidence: float = 0.3     # Dispatch cozumleme esigi
    composition_min_stages: int = 2          # Min asamali kompozisyon


@dataclass
class DebuggerConfig:
    """Debugger bridge ayarlari.

    GDB/LLDB ile runtime deger yakalama icin konfigürasyon.
    Binary'leri debugger altinda calistirarak register ve stack
    degerlerini toplar. Ghidra'nin statik tip tahminlerini
    dogrulamak icin kullanilir.

    UYARI: Binary'leri calistirmak guvenlik riski tasir.
    Sadece guvenilir binary'ler icin kullanin.
    """
    enabled: bool = False                   # Varsayilan KAPALI
    preferred_debugger: str = "auto"        # "auto", "lldb", "gdb"
    capture_timeout: float = 30.0           # Saniye
    max_breakpoints: int = 50
    max_captures_per_bp: int = 10
    auto_type_verification: bool = False    # Otomatik tip dogrulama


@dataclass
class ComputationRecoveryConfig:
    """Hesaplama bazli kurtarma (v1.4.0) ayarlari.

    4 katmanli opsiyonel pipeline: struct constraint solving, CFG fingerprinting,
    signature fusion ve formula extraction.  Varsayilan KAPALI -- CLI'da
    ``--compute-recovery`` ile veya YAML'da ``computation_recovery.enabled: true``
    ile aktif edilir.

    Her katman bagimsiz acilip kapatilabilir; bagimliliklari (z3-solver, sympy)
    yoksa graceful fallback uygulanir.
    """
    enabled: bool = False                       # Varsayilan KAPALI
    # --- Katman toggle'lari ---
    enable_constraint_solver: bool = True       # Layer 1: Z3/heuristic struct constraint
    enable_cfg_fingerprint: bool = True         # Layer 2: CFG template matching
    # v1.10.0 C2+C3: Dempster-Shafer fusion DEPRECATED -- double-counting
    # riski (codex teyit). Log-odds ensemble + Platt calibration icin
    # ``ComputationConfig.enable_computation_fusion`` kullanilmali.
    # Default True -> False yapildi; v1.11.0'da tamamen kaldirilacak.
    enable_signature_fusion: bool = False        # DEPRECATED: v1.11.0'da kaldirilacak. Yerine ComputationConfig.enable_computation_fusion kullan.
    enable_formula_extraction: bool = True      # Layer 4: C -> math formula
    # --- Threshold'lar ---
    constraint_min_fields: int = 2              # Struct olarak kabul icin min field sayisi
    constraint_min_confidence: float = 0.6      # Constraint sonucu min guven
    cfg_similarity_threshold: float = 0.93      # CFG cosine similarity esigi (v1.5.1: 0.75->0.93, FP azaltma)
    fusion_min_belief: float = 0.5              # Dempster-Shafer min belief
    formula_min_complexity: int = 3             # ETKİSİZ: formül çıkarıcı okumuyor (INERT_SETTINGS)
    # --- Propagasyon ---
    type_propagation_max_depth: int = 5         # BFS ile struct kimlik yayilim derinligi
    # --- Propagasyon (v1.5.9) ---
    fusion_propagation_decay: float = 0.50      # Hop basina guven azaltma carpani
    fusion_max_hops: int = 2                    # Maksimum propagasyon hop sayisi
    fusion_min_hint: float = 0.15               # Bu esik altindaki hint'ler atlanir
    # --- Formula extraction (v1.5.9) ---
    max_functions_for_formula: int = 2000       # Formula cikarma fonksiyon limiti
    # --- Go specific (v1.5.9) ---
    go_specific_patterns: bool = True           # Go dilinin ozel pattern'lerini kullan
    # --- Performans ---
    max_functions_per_layer: int = 0            # 0 = limitsiz
    # --- CFG Isomorphism (v1.10.0 M4 beta) ---
    # Hibrit matching: WL fingerprint + LSH -> VF2 rerank -> anchor validation.
    # Codex uyarisi: tek algoritma %60 tavan, hibrit sart.
    # v1.10.0: Berke karari "ship it" -- default AKTIF. Kapatmak icin
    # cli.py --no-cfg-iso veya YAML computation_recovery.enable_cfg_iso: false.
    enable_cfg_iso: bool = True                 # v1.10.0'dan itibaren default AKTIF
    cfg_iso_num_wl_iterations: int = 3          # WL iterasyon sayisi
    cfg_iso_lsh_num_hashes: int = 128           # MinHash imza boyutu
    # v1.10.0 Batch 6A: band_size 4 -> 8 (Codex audit). num_bands=128/band_size,
    # threshold t = (1/num_bands)^(1/band_size). 4 -> t~0.50 (cok gevsek, s=0.5'te
    # %87 candidate); 8 -> t~0.71 (orta sert); 16 -> t~0.84 (cok sert).
    # Siki sinif: s=0.71'in altinda candidate oranini dusurerek false positive'i
    # azaltir; VF2 rerank listesi daha anlamli olur.
    cfg_iso_lsh_band_size: int = 8              # LSH band boyutu
    cfg_iso_top_k_candidates: int = 10          # LSH top-K aday sayisi
    cfg_iso_min_confidence: float = 0.7         # Final min confidence
    cfg_iso_anchor_required_for_small_cfg: bool = True  # Kucuk CFG ambiguous guard
    cfg_iso_small_cfg_threshold: int = 4        # Altinda "kucuk" CFG sayilir
    cfg_iso_small_cfg_penalty: float = 0.4      # Kucuk CFG + anchor yok cezasi
    # v1.10.0 C1 (perf fix): VF2 NP-complete; buyuk CFG'lerde saniyeler
    # surebilir. Her VF2 match cagrisi icin saniye cinsi timeout. 0 -> disabled.
    # v1.10.0 Batch 6A: default 5s -> 30s (Codex audit). Artik hard-stop
    # multiprocessing ile korumaliyiz, timeout bitince CPU geri aliniyor.
    # Node cap (500) ile buyuk CFG'ler zaten VF2 atlar; 30s icin bile
    # pathological graflarda takilma riski yok.
    cfg_iso_vf2_timeout_s: float = 30.0         # Saniye cinsinden VF2 timeout
    cfg_iso_vf2_node_cap: int = 500             # ETKİSİZ: CFG eşleyici okumuyor (INERT_SETTINGS)


@dataclass
class PipelineConfig:
    """v1.10.0: Step registry pipeline konfigurasyonu.

    use_step_registry=True default (B2, 2026-05-13) — karadul.pipeline adım
    koşucusu TEK yoldur. False verilirse yalnız uyarı yazılır ve yine adım
    koşucusu çalışır: eski stages.py monolit yolu P-S2'de (2026-11-18) silindi
    (BORU-13, P15b). ``--experimental-step-registry`` bu yüzden etkisizdir.

    v1.15-B16 (paralel runner):
        parallel_steps=True default -- topological order'da ayni level'daki
            (birbirine baglilik yok) step'ler ThreadPoolExecutor ile paralel
            calisir. Subprocess agirlikli step'ler (Ghidra/TRex/BN/PDB) GIL'i
            tutmadigi icin ThreadPool yeterli. ProcessPool gerekmiyor.
        parallel_max_workers: paralel calisacak max step sayisi. Berke kurali:
            max 7 (paralel ajan limitiyle ayni felsefe). None ise hard cap 7.
    """
    use_step_registry: bool = True  # B2 (2026-05-13): default True, eski monolith yolu obsolete
    parallel_steps: bool = True
    parallel_max_workers: Optional[int] = None


@dataclass
class PerfConfig:
    """v1.10.0: Performans / bellek optimizasyonu ayarlari.

    LMDB-backed SignatureDB:
      use_lmdb_sigdb=True default (v1.12.0 sig_db Faz 1: auto-detect). LMDB
      dosyasi (~/.karadul/signatures.lmdb) VARSA LMDBSignatureDB kullanilir
      (~250MB RAM); YOKSA eski dict-based SignatureDB'ye (~3GB RAM) graceful
      fallback olur (bkz. asagidaki ayrintili not + SignatureDB._init_lmdb_backend).
      Gecis icin: scripts/build_sig_lmdb.py ile LMDB olusturulmali.

    lmdb_l1_cache_size: Sicak sembol lookup icin in-process LRU cache boyutu.
    sig_lmdb_path: None ise sıra (K-5, ``resolve_sig_lmdb_path``): KARADUL_SIG_LMDB_PATH
      → veri kökündeki signatures.lmdb → ~/.karadul/signatures.lmdb (eski konum).
      Açılan veritabanının yolu, kaynağı, şeması ve ad sayısı koşu istatistiğinde.

    naming_max_workers: None -> CPU_PERF_CORES kullanilir.
    naming_chunk_size: Her thread'e verilen c_file sayisi (cache-friendly
      256 varsayilan).
    naming_chunk_timeout: Tek chunk'in max calisma suresi (saniye). Asilirsa
      chunk basarisiz isaretlenir ve errors listesine eklenir.
    """
    # v1.12.0 sig_db Faz 1: Default True'ya cektik (auto-detect).
    # Davranis: flag True iken ~/.karadul/signatures.lmdb VARSA LMDB backend
    # aktif, YOKSA FileNotFoundError yakalanir ve eski dict yoluna graceful
    # fallback olur (bkz. SignatureDB._init_lmdb_backend). Boylece kullanici
    # LMDB insa etmemise de eski davranis korunur; insa ederse otomatik
    # dusuk-RAM moduna gecer.
    #
    # Tarihce (v1.10.0 M2): Default False idi -- LMDB DB fixture farki
    # (Ornek: `_dispatch_once` LMDB'de libSystem, dict'te libdispatch). Bu
    # risk artik sadece LMDB DOSYASI VAR VE ICERIGI ESKI/FARKLI ise geciyor;
    # dosya yoksa risk sifir (dict yolu calisir).
    use_lmdb_sigdb: bool = True
    sig_lmdb_path: Optional[Path] = None
    lmdb_l1_cache_size: int = 8192
    naming_max_workers: Optional[int] = None
    naming_chunk_size: int = 256
    naming_chunk_timeout: float = 60.0

    # v1.11.0 Jython Sunset Faz 1: Ghidra scriptleri icin PyGhidra 3.0 /
    # Python 3 migrasyonu. Default False -> yeni migrate edilmis script'ler
    # (karadul/ghidra/scripts/*.py) kullanilir. True -> legacy/ altindaki
    # Jython 2.7 orijinaller kullanilir (acil rollback icin).
    # Env override: KARADUL_USE_LEGACY_JYTHON=1 (ileride eklenecek).
    # Faz 1 kapsami: function_lister.py (Faz 2'de string_extractor,
    # type_recovery; Faz 3'te kalan 7 script).
    use_legacy_jython_scripts: bool = False
    # --- Bayrak ön paketi (KARARLAR A-19 a): okunmuyor; bağlayan paket INERT satırını siler ---
    # HZ-5: aynı belleği paylaşan başka süreç (ör. yerel model) için ayrılan bellek (MB).
    ayrilmis_bellek_mb: int = 0  # ETKİSİZ: HZ-5 bağlayacak (INERT_SETTINGS)
    # HZ-5: decompile iş parçacığı sayısına verim çekirdekleri de katılır.
    decompile_verim_cekirdegi: bool = False  # ETKİSİZ: HZ-5 bağlayacak (INERT_SETTINGS)
    # HZ-5 adım 8 (koşullu): JVM AppCDS arşivi.
    jvm_cds: bool = False  # ETKİSİZ: HZ-5 bağlayacak (INERT_SETTINGS)
    # HZ-7a: düzenli ifade deseni önbelleğinin girdi üst sınırı (dolunca temizlenir).
    desen_onbellegi_ust_sinir: int = 200_000  # okuyan: reconstruction/c_namer.py _ozel_desen_ust_siniri (HZ-7a)
    # HZ-7b: .c metni önbelleğinin bayt sınırı (MB; 0 = kapalı).
    metin_onbellegi_mb: int = 0  # ETKİSİZ: HZ-7b bağlayacak (INERT_SETTINGS)
    # HZ-7d: koşu boyunca tek süreç havuzu.
    ortak_havuz: bool = False  # ETKİSİZ: HZ-7d bağlayacak (INERT_SETTINGS)
    # HZ-7d: süreç havuzunda forkserver başlatma yöntemi.
    forkserver: bool = False  # ETKİSİZ: HZ-7d bağlayacak (INERT_SETTINGS)


@dataclass
class SecurityConfig:
    """v1.10.0 Fix Sprint + Batch 5B: Guvenlik sinirlari.

    max_archive_extract_size: ZIP/TAR bomb koruma sinir (byte). Arsiv
        icindeki uncompressed_size toplami bu degeri asarsa extraction
        reddedilir. Default 2GB.

    max_download_size: _download_file chunked read ust siniri (byte).
        Response bu degeri asarsa baglanti kesilir. Default 500MB.

    allowed_download_schemes: _download_file tarafindan kabul edilen
        URL scheme'leri (case-insensitive). "http" default DEGIL --
        sadece TLS.

    restrict_download_redirects_to_same_host: True ise urllib redirect'te
        ilk URL'nin hostname'inden farkli bir host'a yonlendirme
        reddedilir (Host header SSRF koruma).

    v1.10.0 Batch 5B (Red Team 2. tur):
    max_jar_attr_len_bytes: .class dosyasi attribute_info.attribute_length
        (u4) ust siniri. 4GB allocation DoS koruma.

    max_binary_size_bytes: analiz edilecek binary dosyanin max boyutu.
        packed_binary full-read() 10GB OOM koruma.

    max_decompress_bytes: Streaming zlib/gzip decompress ust siniri. Tek
        bir payload'un uncompressed hali bu degeri gecemez.

    max_z3_access_count: struct constraint solver'a verilen access listesi
        uzunlugu. Z3 exponential timeout koruma.

    max_flirt_entries: FLIRT signature DB'ye yukleme esnasinda tek dosya
        basi kabul edilen signature sayisi. Malicious .pat (1M entry)
        memory koruma.

    max_flirt_hex_length: .pat satirindaki hex pattern string uzunlugu.
        Regex CPU DoS.

    pyinstaller_reserved_names: Windows reserved dosya isimleri; extraction
        esnasinda bu isimlere denk gelen entry'ler reddedilir (Windows
        host uzerinde device acilmasini onler).

    max_python_decompile_modules: Python paketinden (PyInstaller/cx_Freeze)
        decompile zincirine giren .pyc üst sınırı. Her .pyc ayrı pycdc + pycdas
        alt süreci demek (2026-09-25 ölçümü: medyan 16 ms, p90 30 ms/modül; ama
        her çağrının zaman aşımı timeouts.subprocess). Aşılırsa küçük üst düzey
        paketler önce işlenir, kalanlar manifest'te sayılır ve listelenir.

    allow_target_execution: Dinamik analiz (Frida) hedef programı gerçekten
        çalıştırır: native ikiliyi spawn eder, JS paketini node ile, Electron
        uygulamasını ana ikilisiyle başlatır. Bilinmeyen ya da zararlı bir ikili
        analiz edilirken bu varsayılan olmamalı. Varsayılan False; yalnız açık
        istekle açılır: CLI `--dynamic` ya da YAML'da
        `security.allow_target_execution: true` (plan v2 §2, madde 3).
    """
    max_archive_extract_size: int = 2 * 1024 ** 3         # 2GB
    max_download_size: int = 500 * 1024 ** 2              # 500MB
    allowed_download_schemes: tuple[str, ...] = ("https",)
    restrict_download_redirects_to_same_host: bool = True
    # v1.10.0 Batch 5B
    max_jar_attr_len_bytes: int = 10 * 1024 * 1024        # 10MB
    max_binary_size_bytes: int = 500 * 1024 * 1024        # 500MB
    max_decompress_bytes: int = 100 * 1024 * 1024         # 100MB
    max_z3_access_count: int = 10_000
    max_flirt_entries: int = 100_000
    max_flirt_hex_length: int = 512
    max_otool_output_bytes: int = 64 * 1024 * 1024        # 64MB
    max_capa_stderr_bytes: int = 1 * 1024 * 1024          # 1MB
    max_python_decompile_modules: int = 2000
    allow_target_execution: bool = False
    # Windows reserved names (extraction reject) -- CVE COM1.txt vs.
    pyinstaller_reserved_names: tuple[str, ...] = (
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )


@dataclass
class MinConfidencePresets:
    """B22 (2026-05-13): Merkezi min_confidence esikleri (CLAUDE.md Kural 11).

    Onceden 11 ayri modulde hardcoded'di (0.01 - 0.85 arasinda 10 farkli
    sayi). Magic number drift'ini onlemek icin TUM `min_confidence` esikleri
    burada tanimlanir, tuketiciler `Config.min_confidence.X` uzerinden okur.

    Default'lar onceki hardcoded davranisi BIREBIR korur — bu refactor
    davranis degisikligi DEGILDIR, tek-kaynak-of-truth saglar.
    """
    bindiff_match: float = 0.7
    cfg_iso_matcher: float = 0.7
    reference_differ_detect: float = 0.5
    reference_differ_transfer: float = 0.80
    signature_db_filter: float = 0.5
    byte_pattern_match: float = 0.60
    context_namer: float = 0.1
    c_namer_apply: float = 0.15
    name_merger_legacy_param: float = 0.3
    param_recovery_apply: float = 0.6
    struct_recovery_rewrite: float = 0.6
    callee_profile: float = 0.30
    signature_fusion: float = 0.40
    binary_intel_subsystem: float = 0.3
    dispatch_resolver: float = 0.3
    calibrator_floor: float = 0.01

    def __post_init__(self) -> None:
        for fld in self.__dataclass_fields__:
            val = getattr(self, fld)
            if not (0.0 <= float(val) <= 1.0):
                raise ValueError(
                    f"MinConfidencePresets.{fld} [0,1] disinda: {val}",
                )


@dataclass
class DecompilersConfig:
    """v1.10.0 M2 T10: Decompiler backend secimi (Ghidra lock-in kirma).

    primary_backend: "ghidra" (default) | "angr". angr opsiyonel extra;
        kurulu degilse runtime'da `is_available()` False doner ve calistirma
        RuntimeError atar. Ghidra hicbir durumda kaldirilmaz -- default path.

    enable_parallel_decomp: True ise primary + secondary backend paralel
        calistirilir ve sonuclar karsilastirilabilir (ileriki sprint; bu
        version'da hala tek backend cagirilir, flag yer tutucudur).

    secondary_backend: Paralel mod icin ikinci backend. None ise paralel
        kapali.
    """
    primary_backend: str = "ghidra"
    enable_parallel_decomp: bool = False
    secondary_backend: Optional[str] = None
    # v1.11.0 Phase 1B: Fallback chain. Primary backend `is_available()` False
    # dondurur veya decompile() sirasinda RuntimeError firlatilirsa, listedeki
    # siradaki backend denenir. Default ["ghidra"] -- angr primary secilirse
    # Ghidra'ya duserim; ghidra primary ise (default) bos chain gibi davranir
    # (primary==fallback[0] ise tekrar denenmez).
    fallback_chain: list = field(default_factory=lambda: ["ghidra"])


# ---------------------------------------------------------------------------
# Bayrak ön paketi (KARARLAR A-19 a, 2026-11-20): ÖLÇEK planının yeni bölümleri
# ---------------------------------------------------------------------------
# Bölüm adları planın adlarıdır (olcek/PLAN.md). Alanların hiçbiri henüz okunmuyor
# (INERT_SETTINGS); öntanımlar bugünkü davranışı korur. Alan listesi, bağlayan paket ve
# silinecek INERT satırı: docs/arge/2026-11-20_dalga0/BAYRAK.md.


@dataclass
class PaketConfig:
    """`.app` paket analizi (ÖL-5a paket yöneticisi, ÖL-11 bilinen bileşen)."""
    # ÖL-5a: paket yöneticisi (yineleme ayıklama, öncelik, bütçe, kalıcı kuyruk); kapalı = bugünkü sıralı döngü.
    yonetici: bool = False  # ETKİSİZ: ÖL-5a bağlayacak (INERT_SETTINGS)
    # ÖL-5a: Resources / Helpers / PlugIns / Frameworks altındaki Mach-O'lar da analiz kuyruğuna girer.
    genis_kapsam: bool = False  # ETKİSİZ: ÖL-5a bağlayacak (INERT_SETTINGS)
    # ÖL-5a: paket analizinin toplam süre bütçesi (sn; 0 = sınırsız).
    toplam_butce_sn: int = 0  # ETKİSİZ: ÖL-5a bağlayacak (INERT_SETTINGS)
    # ÖL-5a: bileşen başına süre bütçesi (sn; 0 = sınırsız).
    bilesen_butce_sn: int = 0  # ETKİSİZ: ÖL-5a bağlayacak (INERT_SETTINGS)
    # ÖL-11: üçüncü taraf çalışma zamanı yol adından değil kimlikten tanınıp sıra sonuna alınır.
    bilinen_bilesen: bool = False  # ETKİSİZ: ÖL-11 bağlayacak (INERT_SETTINGS)


@dataclass
class KaynakConfig:
    """Disk ve bellek bekçisi (ÖL-6)."""
    # ÖL-6: koşudan önce disk tahmini; boş alan yetmezse koşu başlamaz.
    disk_on_denetim: bool = False  # ETKİSİZ: ÖL-6 bağlayacak (INERT_SETTINGS)
    # ÖL-6: boş alan < tahmin × bu çarpan ise ret.
    disk_guvenlik_carpani: float = 1.5  # ETKİSİZ: ÖL-6 bağlayacak (INERT_SETTINGS)
    # ÖL-6: süreç tepe belleği RAM'in bu oranını aşarsa kısmi bitiş (0 = kapalı).
    azami_bellek_orani: float = 0.0  # ETKİSİZ: ÖL-6 bağlayacak (INERT_SETTINGS)


@dataclass
class ReconstructConfig:
    """Yeniden kurma aşamasının ara çıktıları (ÖL-7)."""
    # ÖL-7: okuyucusu olmayan ara .c kopyaları da yazılır (True = bugünkü davranış).
    ara_kopyalar: bool = True  # ETKİSİZ: ÖL-7 bağlayacak (INERT_SETTINGS)


@dataclass
class OnbellekConfig:
    """sha256 anahtarlı Ghidra önbelleği (ÖL-9)."""
    # ÖL-9: Ghidra projesi + ghidra_output önbellekten okunur (planda `onbellek.ghidra`; ad çakışması, BAYRAK.md §1.3).
    ghidra_kosusu: bool = False  # ETKİSİZ: ÖL-9 bağlayacak (INERT_SETTINGS)
    # ÖL-9: önbelleğin disk sınırı (GB; 0 = sınır yok, önbellek kapalıyken okunmaz).
    azami_gb: float = 0.0  # ETKİSİZ: ÖL-9 bağlayacak (INERT_SETTINGS)


@dataclass
class BuyukIkiliConfig:
    """Büyük ikili kipi / tembel derinlik (ÖL-10; tasarım turu A-18)."""
    # ÖL-10: decompile ve ad hattı yalnız seçilen fonksiyonlarda.
    tembel: bool = False  # ETKİSİZ: ÖL-10 bağlayacak (INERT_SETTINGS)
    # ÖL-10: kipin devreye girdiği kod baytı eşiği (MB; 0 = eşik yok, kip devreye girmez).
    esik_mb: int = 0  # ETKİSİZ: ÖL-10 bağlayacak (INERT_SETTINGS)


# ---------------------------------------------------------------------------
# P15a / MEK-05 (2026-11-18): etkisiz ayarlar
# ---------------------------------------------------------------------------
# Bu alanlar ayar dosyasında yazılabilir ama analiz kodunda HİÇBİR yerde okunmuyor:
# değiştirmek hiçbir şeyi değiştirmez. Berke kararı (2026-11-18) gereği alanlar
# silinmez; burada nedenleriyle kayıtlıdır ve YAML'da yazılırsa `config validate`
# ve `analyze` stderr'e uyarı basar. Bir alan bağlandığında buradan çıkarılmalı:
# tests/test_p15a_etkisiz.py::test_inert_registry_is_accurate kaydı koda karşı denetler
# (bağlanan alan kayıtta kalırsa test kırmızı olur; okunmayan alan kayıtta yoksa da).
_THRESHOLD_IN_CODE = "eşik kodda ayrıca sabit yazılı; merkezî tablo değeri okunmuyor"


def _pending_binding(package: str) -> str:
    """Bayrak ön paketinin eklediği, henüz bağlanmamış alanın etkisizlik gerekçesi."""
    return f"henüz hiçbir kod okumuyor: alan önceden eklendi (bayrak ön paketi), {package} bağlayacak"


INERT_SETTINGS: dict[str, str] = {
    "tools.ghidra_run": "Ghidra yalnız tools.ghidra_headless üstünden çağrılıyor",
    "tools.radare2": "radare2 hiçbir yerde çağrılmıyor",
    "tools.lipo": "lipo PATH'ten aranıyor (resolve_tool / shutil.which); bu yol okunmuyor",
    "tools.codesign": "codesign hiçbir yerde çağrılmıyor",
    "timeouts.frida_spawn_wait": (
        "P-GÜV'den beri hedef askıda başlatılıyor ve kancalar yüklenince sürdürülüyor; "
        "bekleme yok"
    ),
    "analysis.max_file_size_mb": (
        "boyut sınırı security.max_binary_size_bytes'tan okunuyor; bu alan okunmuyor"
    ),
    "analysis.use_deep_deobfuscation": (
        "okuyan tek yol (eski monolit, use_deep) P-S2'de silindi; deobfuscation zinciri "
        "bu bayrağa bakmıyor"
    ),
    "binary_reconstruction.ghidra_batch_size": (
        "P16c: decompile parça boyu işçi sayısından (fonksiyon sayısı / CPU_PERF_CORES); "
        "bu değer hiç okunmuyordu, parametre kaldırıldı"
    ),
    "source_match.consistency_ratio": "kaynak eşleme bu değeri okumuyor",
    "source_match.unpkg_timeout": "kaynak eşleme bu değeri okumuyor",
    "source_match.unpkg_delay_ms": "kaynak eşleme bu değeri okumuyor",
    "source_match.npm_pack_fallback": "kaynak eşleme bu değeri okumuyor",
    "source_match.fingerprint_cache": "kaynak eşleme bu değeri okumuyor",
    "binary_reconstruction.function_id_db_paths": (
        "FunctionID analizine ek .fidb verilmiyor; yalnız enable_function_id okunuyor"
    ),
    "binary_reconstruction.max_functions_to_process": (
        "boru hattı fonksiyon sayısını sınırlamıyor; değer yalnız gösteriliyor (ARAYUZ-04)"
    ),
    "deep_trace.max_trace_depth": "derin izleme deep_trace bölümünü okumuyor",
    "deep_trace.max_trace_targets": "derin izleme deep_trace bölümünü okumuyor",
    "deep_trace.skip_runtime_functions": "derin izleme deep_trace bölümünü okumuyor",
    "deep_trace.enable_dispatch_resolution": (
        "derin izleme yalnız binary_reconstruction.enable_engineering_analysis ile açılıp kapanıyor"
    ),
    "deep_trace.enable_data_flow": (
        "derin izleme yalnız binary_reconstruction.enable_engineering_analysis ile açılıp kapanıyor"
    ),
    "deep_trace.enable_composition": (
        "derin izleme yalnız binary_reconstruction.enable_engineering_analysis ile açılıp kapanıyor"
    ),
    "deep_trace.enable_deep_trace": (
        "derin izleme yalnız binary_reconstruction.enable_engineering_analysis ile açılıp kapanıyor"
    ),
    "deep_trace.min_dispatch_confidence": "derin izleme deep_trace bölümünü okumuyor",
    "deep_trace.composition_min_stages": "derin izleme deep_trace bölümünü okumuyor",
    "debugger.auto_type_verification": "hata ayıklayıcı köprüsünün tip doğrulamasını çağıran yok",
    "computation_recovery.formula_min_complexity": "formül çıkarıcı bu eşiği okumuyor",
    "computation_recovery.cfg_iso_vf2_node_cap": "CFG eşleyici bu sınırı okumuyor",
    "security.max_download_size": "indirme kodu bu sınırı okumuyor",
    "security.allowed_download_schemes": "indirme kodu bu listeyi okumuyor",
    "security.restrict_download_redirects_to_same_host": "indirme kodu bu bayrağı okumuyor",
    "security.max_flirt_entries": (
        "FLIRT ayrıştırıcısı aynı değeri kendi sabitinden okuyor (flirt_parser._MAX_FLIRT_ENTRIES)"
    ),
    "security.max_flirt_hex_length": (
        "FLIRT ayrıştırıcısı aynı değeri kendi sabitinden okuyor (flirt_parser._MAX_FLIRT_HEX_LENGTH)"
    ),
    "security.max_capa_stderr_bytes": "capa çalıştırıcısı bu sınırı okumuyor",
    "security.pyinstaller_reserved_names": (
        "ayıklayıcı kendi listesini kullanıyor (packed_binary._WINDOWS_RESERVED_NAMES)"
    ),
    "min_confidence.bindiff_match": _THRESHOLD_IN_CODE,
    "min_confidence.cfg_iso_matcher": _THRESHOLD_IN_CODE,
    "min_confidence.reference_differ_detect": _THRESHOLD_IN_CODE,
    "min_confidence.reference_differ_transfer": _THRESHOLD_IN_CODE,
    "min_confidence.signature_db_filter": _THRESHOLD_IN_CODE,
    "min_confidence.byte_pattern_match": _THRESHOLD_IN_CODE,
    "min_confidence.name_merger_legacy_param": _THRESHOLD_IN_CODE,
    "min_confidence.param_recovery_apply": _THRESHOLD_IN_CODE,
    "min_confidence.struct_recovery_rewrite": _THRESHOLD_IN_CODE,
    "min_confidence.callee_profile": (
        _THRESHOLD_IN_CODE + " (pipeline/steps/_feedback_naming_candidates.py: 0.30)"
    ),
    "min_confidence.binary_intel_subsystem": _THRESHOLD_IN_CODE,
    "min_confidence.calibrator_floor": _THRESHOLD_IN_CODE,
    "decompilers.enable_parallel_decomp": "yer tutucu: tek arka uç çağrılıyor",
    "decompilers.secondary_backend": "yer tutucu: tek arka uç çağrılıyor",
    "computation.struct_split_weight": "MaxSMT çözücüsü bu ağırlığı okumuyor",
    "computation.struct_min_confidence": "MaxSMT çözücüsü bu eşiği okumuyor",
    # P13a / AD-12: yalnız silinen paralel ad koşucusu okuyordu (K-3 A5)
    "perf.naming_max_workers": "paralel ad koşucusu silindi (P13a); hiçbir kod okumuyor",
    "perf.naming_chunk_size": "paralel ad koşucusu silindi (P13a); hiçbir kod okumuyor",
    "perf.naming_chunk_timeout": "paralel ad koşucusu silindi (P13a); hiçbir kod okumuyor",
    # --- Bayrak ön paketi (KARARLAR A-19 a, 2026-11-20) ----------------------------------
    # Alan başına TEK satır, bağlayan pakete göre gruplu. Bağlayan paket alanı okumaya
    # başladığında yalnız kendi satırlarını siler ve alan satırındaki `# ETKİSİZ:` yorumunu
    # kaldırır (yama; ana oturum uygular). Tablo: docs/arge/2026-11-20_dalga0/BAYRAK.md.
    # ÖK-2 (Dalga 2)
    "binary_reconstruction.oz_ad_uniqueness_gate": _pending_binding("ÖK-2"),
    # P-ÜV1 / P-ÜV2 / P-ÜV3 (Dalga 2; üretici adımı okuyan ilk kod; Faz 1 listesine P-ÜV6 ekler)
    # ÖL-3 (Dalga 2)
    "analysis.akis_yazimi": _pending_binding("ÖL-3"),
    # HZ-3 (Dalga 2)
    "analysis.decompile_parti_boyu": _pending_binding("HZ-3"),
    # ÖL-3b (Dalga 2)
    "analysis.istihbarat_butcesi_sn": _pending_binding("ÖL-3b"),
    # ÖL-5a (Dalga 2)
    "paket.yonetici": _pending_binding("ÖL-5a"),
    "paket.genis_kapsam": _pending_binding("ÖL-5a"),
    "paket.toplam_butce_sn": _pending_binding("ÖL-5a"),
    "paket.bilesen_butce_sn": _pending_binding("ÖL-5a"),
    # ÖL-6 (Dalga 2)
    "kaynak.disk_on_denetim": _pending_binding("ÖL-6"),
    "kaynak.disk_guvenlik_carpani": _pending_binding("ÖL-6"),
    "kaynak.azami_bellek_orani": _pending_binding("ÖL-6"),
    # PK-7 (Dalga 3)
    "binary_reconstruction.anchored_reference_witness_gate": _pending_binding("PK-7"),
    # ÖK-4b (Dalga 3)
    "binary_reconstruction.enable_record_affix_names": _pending_binding("ÖK-4b"),
    # ÖK-3 (Dalga 3)
    "binary_reconstruction.enable_unique_identifier_names": _pending_binding("ÖK-3"),
    # ÖK-6 (Dalga 3)
    "binary_reconstruction.enable_module_prefix_evidence": _pending_binding("ÖK-6"),
    # ÖL-9 (Dalga 3)
    "onbellek.ghidra_kosusu": _pending_binding("ÖL-9"),
    "onbellek.azami_gb": _pending_binding("ÖL-9"),
    # HZ-5 (Dalga 3; jvm_cds yalnız adım 8 açılırsa)
    "perf.ayrilmis_bellek_mb": _pending_binding("HZ-5"),
    "perf.decompile_verim_cekirdegi": _pending_binding("HZ-5"),
    "perf.jvm_cds": _pending_binding("HZ-5"),
    # ÖL-10 (Dalga 4; tasarım turu A-18)
    "buyuk_ikili.tembel": _pending_binding("ÖL-10"),
    "buyuk_ikili.esik_mb": _pending_binding("ÖL-10"),
    # ÖL-7 (Dalga 4)
    "reconstruct.ara_kopyalar": _pending_binding("ÖL-7"),
    # ÖL-11 (Dalga 4)
    "paket.bilinen_bilesen": _pending_binding("ÖL-11"),
    # HZ-7b / HZ-7c / HZ-7d (Dalga 4; HZ-7c koşullu)
    "perf.metin_onbellegi_mb": _pending_binding("HZ-7b"),
    "binary_reconstruction.pipeline_tek_tur_kosulu": _pending_binding("HZ-7c"),
    "perf.ortak_havuz": _pending_binding("HZ-7d"),
    "perf.forkserver": _pending_binding("HZ-7d"),
    # HZ-4b (koşullu paket; dalga belirlenmedi)
    "analysis.dokum_java_yardimci": _pending_binding("HZ-4b"),
}


# GHIDRA-07 (2026-11-18): YAML'dan gelen değer bool tipli bir alana Python
# doğruluğuyla atanıyordu; "false" / "no" / "0" dizgileri DOĞRU sayılıyor ve
# ör. ``security.allow_target_execution: "false"`` hedef çalıştırma kapısını
# AÇIYORDU. Artık bool alanlar yalnız aşağıdaki değerleri kabul eder; geri
# kalan her şey açık hata verir (sessiz yutma yok). Bilinmeyen anahtar ve öbür
# tipler için doğrulama P15'in işi.
_BOOL_TRUE_STRINGS = frozenset({"true", "yes", "on", "1"})
_BOOL_FALSE_STRINGS = frozenset({"false", "no", "off", "0"})


class ConfigValueError(ValueError):
    """YAML'daki bir değer alanın tipine katı biçimde dönüştürülemedi.

    P15a: bilinmeyen bölüm / anahtar da bu hatadır. Yükleyici bütün sorunları
    toplayıp tek hata verir; ``problems`` her sorunu ayrı satır olarak taşır.
    """

    def __init__(self, message: str, problems: Optional[list[str]] = None) -> None:
        super().__init__(message)
        self.problems: list[str] = list(problems) if problems else [message]


def _strict_bool(value: object, where: str) -> bool:
    """Değeri katı biçimde bool'a çevir; anlaşılmayan değer ``ConfigValueError``."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in _BOOL_TRUE_STRINGS:
            return True
        if norm in _BOOL_FALSE_STRINGS:
            return False
    raise ConfigValueError(
        f"{where}: {value!r} bir doğruluk değeri değil; kabul edilenler: "
        "true/false, yes/no, on/off, 1/0"
    )


def _bool_field_names(obj: object) -> frozenset[str]:
    """Dataclass nesnesinin ``bool`` tipli alan adları."""
    import dataclasses

    if not dataclasses.is_dataclass(obj):
        return frozenset()
    return frozenset(
        f.name for f in dataclasses.fields(obj) if f.type in (bool, "bool")
    )


def _coerce_field(obj: object, section: str, key: str, value: object) -> object:
    """``_from_dict`` için ortak atama yolu: alanın tipine göre katı dönüşüm.

    P15a / GHIDRA-04: yalnız bool değil, her alan dataclass tipine göre denetlenir
    (``_coerce_value``). Anlaşılmayan değer ``ConfigValueError``.
    """
    hints = _field_type_hints(type(obj))
    if key not in hints:
        raise ConfigValueError(f"{section}.{key}: bilinmeyen anahtar")
    return _coerce_value(hints[key], value, f"{section}.{key}", getattr(obj, key, None))


# ---------------------------------------------------------------------------
# P15a / GHIDRA-04 (2026-11-18): katı YAML yükleyicisi
# ---------------------------------------------------------------------------
# Eskiden `_from_dict` her bölümde `if hasattr(...): setattr(...)` yapıyordu:
# yanlış yazılmış bölüm / anahtar sessizce atlanıyor, değer tipine bakılmadan
# atanıyor (`timeouts.ghidra: "abc"` kabul, Ghidra çağrısında patlıyor),
# `min_confidence` bölümü hiç yüklenmiyor, boş bölüm (`tools:` → None) bütün
# komutu `AttributeError` ile düşürüyor, `name_merger.source_weights: {bsim: 0.5}`
# öbür 36 kaynağın ağırlığını siliyordu. Artık: bölümler `Config`'in dataclass
# alanlarından türetilir (yenisi eklenince yükleyici kendiliğinden tanır); bilinmeyen
# bölüm / anahtar ve tipe uymayan değer `ConfigValueError` (hepsi tek iletide);
# boş bölüm boş sayılır; sözlük alanlar öntanımın ÜSTÜNE birleştirilir.


def _field_type_hints(cls: type) -> dict[str, object]:
    """Dataclass alanlarının çözülmüş tipleri (``from __future__ import annotations``)."""
    import dataclasses
    import typing

    cache = _TYPE_HINT_CACHE.get(cls)
    if cache is None:
        hints = typing.get_type_hints(cls)
        cache = {f.name: hints.get(f.name, object) for f in dataclasses.fields(cls)}
        _TYPE_HINT_CACHE[cls] = cache
    return cache


_TYPE_HINT_CACHE: dict[type, dict[str, object]] = {}


def _type_label(tp: object) -> str:
    return getattr(tp, "__name__", None) or str(tp).replace("typing.", "")


def _coerce_value(tp: object, value: object, where: str, default: object = None) -> object:
    """YAML değerini alanın tipine katı biçimde çevir; uymuyorsa ``ConfigValueError``.

    - ``bool``: ``_strict_bool``.
    - ``int``: tamsayı (bool değil); tam değerli ondalık (``600.0``) kabul. Dizgi reddedilir.
    - ``float``: tamsayı ya da ondalık (bool değil). Dizgi reddedilir.
    - ``str`` / ``Path``: dizgi. ``Optional[X]``: ``None`` ya da X.
    - ``list[X]`` / ``tuple[X, ...]``: YAML listesi, her öğe X (tek dizgi reddedilir:
      eskiden harf harf dolaşılıyordu).
    - ``dict[str, X]``: sözlük, öntanımın üstüne birleştirilir.
    """
    import types
    import typing

    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is typing.Union or origin is types.UnionType:
        if value is None and type(None) in args:
            return None
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _coerce_value(non_none[0], value, where, default)
        for a in non_none:
            try:
                return _coerce_value(a, value, where, default)
            except ConfigValueError:
                continue
        raise ConfigValueError(f"{where}: {value!r} beklenen tiplerin hiçbirine uymuyor ({_type_label(tp)})")
    if tp is bool:
        return _strict_bool(value, where)
    if tp is int:
        if isinstance(value, bool):
            raise ConfigValueError(f"{where}: {value!r} bir tamsayı değil (doğruluk değeri verilmiş)")
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        raise ConfigValueError(f"{where}: {value!r} bir tamsayı değil")
    if tp is float:
        if isinstance(value, bool):
            raise ConfigValueError(f"{where}: {value!r} bir sayı değil (doğruluk değeri verilmiş)")
        if isinstance(value, (int, float)):
            return float(value)
        raise ConfigValueError(f"{where}: {value!r} bir sayı değil")
    if tp is str:
        if isinstance(value, str):
            return value
        raise ConfigValueError(f"{where}: {value!r} bir dizgi değil")
    if tp is Path:
        if isinstance(value, (str, Path)):
            return Path(value)
        raise ConfigValueError(f"{where}: {value!r} bir dosya yolu (dizgi) değil")
    if tp is list or origin is list:
        if not isinstance(value, list):
            raise ConfigValueError(f"{where}: {value!r} bir liste değil (YAML'da `- öğe` biçiminde yazın)")
        if args:
            return [_coerce_value(args[0], v, f"{where}[{i}]") for i, v in enumerate(value)]
        return list(value)
    if tp is tuple or origin is tuple:
        if not isinstance(value, (list, tuple)):
            raise ConfigValueError(f"{where}: {value!r} bir liste değil (YAML'da `- öğe` biçiminde yazın)")
        item_tp = args[0] if args else object
        return tuple(_coerce_value(item_tp, v, f"{where}[{i}]") for i, v in enumerate(value))
    if tp is dict or origin is dict:
        if not isinstance(value, dict):
            raise ConfigValueError(f"{where}: {value!r} bir sözlük değil")
        key_tp, val_tp = (args + (object, object))[:2] if args else (object, object)
        merged = dict(default) if isinstance(default, dict) else {}
        for k, v in value.items():
            ck = _coerce_value(key_tp, k, f"{where} anahtarı")
            merged[ck] = _coerce_value(val_tp, v, f"{where}.{k}")
        return merged
    # Tanınmayan tip (object vb.): olduğu gibi.
    return value


def _suggest(name: object, choices: list[str]) -> str:
    import difflib

    close = difflib.get_close_matches(str(name), choices, n=1, cutoff=0.75)
    return f" (bunu mu demek istediniz: {close[0]!r}?)" if close else ""


def _config_sections() -> dict[str, type]:
    """YAML'da kabul edilen bölümler: ``Config``'in dataclass tipli alanları."""
    import dataclasses

    hints = _field_type_hints(Config)
    return {
        f.name: hints[f.name] for f in dataclasses.fields(Config)
        if isinstance(hints.get(f.name), type) and dataclasses.is_dataclass(hints[f.name])
    }


@dataclass
class Config:
    """Ana konfigürasyon."""
    tools: ToolPaths = field(default_factory=ToolPaths)
    timeouts: Timeouts = field(default_factory=Timeouts)
    retry: RetryConfig = field(default_factory=RetryConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    source_match: SourceMatchConfig = field(default_factory=SourceMatchConfig)
    binary_reconstruction: BinaryReconstructionConfig = field(
        default_factory=BinaryReconstructionConfig,
    )
    network: NetworkConfig = field(default_factory=NetworkConfig)
    min_confidence: MinConfidencePresets = field(default_factory=MinConfidencePresets)
    name_merger: NameMergerConfig = field(default_factory=NameMergerConfig)
    deep_trace: DeepTraceConfig = field(default_factory=DeepTraceConfig)
    bsim: BSimConfig = field(default_factory=BSimConfig)
    debugger: DebuggerConfig = field(default_factory=DebuggerConfig)
    computation_recovery: ComputationRecoveryConfig = field(
        default_factory=ComputationRecoveryConfig,
    )
    # v1.4.0.alpha: LLM'siz hesaplama bazli kurtarma (MaxSMT struct vb.).
    computation: ComputationConfig = field(default_factory=ComputationConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)
    perf: PerfConfig = field(default_factory=PerfConfig)
    decompilers: DecompilersConfig = field(default_factory=DecompilersConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    # Bayrak ön paketi (KARARLAR A-19 a): ÖLÇEK planının yeni bölümleri; alanları henüz okunmuyor.
    paket: PaketConfig = field(default_factory=PaketConfig)
    kaynak: KaynakConfig = field(default_factory=KaynakConfig)
    reconstruct: ReconstructConfig = field(default_factory=ReconstructConfig)
    onbellek: OnbellekConfig = field(default_factory=OnbellekConfig)
    buyuk_ikili: BuyukIkiliConfig = field(default_factory=BuyukIkiliConfig)
    # GHIDRA-14 (P15b): YALNIZ çıktı kökü (``workspaces/`` bunun altında; ``--output-dir``
    # bunu değiştirir). Veri okumak için kullanılmaz: başvuru verisi ``data_root``'ta.
    project_root: Path = field(default_factory=lambda: Path.cwd())
    # GHIDRA-14 (P15b): salt okur başvuru verisinin kökü (``resolve_data_root``). YAML
    # bölümü değil; ortam değişkeni ``KARADUL_SIG_DATA_DIR`` ya da programla verilir.
    data_root: Path = field(default_factory=lambda: resolve_data_root()[0])
    scripts_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent / "scripts")
    ghidra_scripts_dir: Path = field(default_factory=lambda: Path(__file__).parent / "ghidra" / "scripts")
    # P15a: YAML'da açıkça yazılmış anahtarlar ("bölüm.anahtar"). Yükleyici doldurur;
    # ağ alt izinlerinin öntanımı ve etkisiz ayar uyarıları buna bakar. YAML bölümü değil.
    yaml_keys: frozenset[str] = field(default_factory=frozenset, repr=False, compare=False)

    @classmethod
    def load(cls, path: Optional[Path | str] = None) -> Config:
        """YAML dosyasından yükle, yoksa varsayılan.

        ``path`` dizgi de olabilir. Açıkça verilen yol yoksa uyarı günlüğe yazılır ve
        varsayılanlara (``./karadul.yaml`` ya da yerleşik değerler) düşülür: yazım hatalı
        bir yol sessizce yok sayılmaz.
        """
        if path is not None and not isinstance(path, Path):
            path = Path(path)
        if path and path.exists():
            return cls._from_dict(cls._read_yaml(path))
        if path is not None:
            logger.warning("Yapılandırma dosyası bulunamadı: %s; varsayılanlar kullanılıyor", path)
        # Varsayılan config dosyası kontrolü
        default_path = Path.cwd() / "karadul.yaml"
        if default_path.exists():
            return cls._from_dict(cls._read_yaml(default_path))
        return cls()

    @staticmethod
    def _read_yaml(path: Path) -> object:
        """YAML'ı oku; ayrıştırma hatası da ``ConfigValueError`` (yığın izi yerine ileti)."""
        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as exc:
            raise ConfigValueError(f"{path}: YAML ayrıştırılamadı: {exc}") from exc
        return {} if data is None else data

    @classmethod
    def _from_dict(cls, data: object) -> Config:
        """YAML sözlüğünü katı biçimde yükle (P15a / GHIDRA-04).

        Bütün sorunlar (bilinmeyen bölüm / anahtar, tipe uymayan değer, bölüm
        sözlük değil) toplanır ve tek ``ConfigValueError`` ile bildirilir; hiçbir
        sorun sessizce yutulmaz. Boş bölüm (``tools:`` → ``None``) boş sayılır.
        YAML'da açıkça yazılan anahtarlar ``cfg.yaml_keys``'te durur.
        """
        import dataclasses

        cfg = cls()
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigValueError(
                f"ayar dosyasının kökü bölümlerden oluşan bir sözlük olmalı; "
                f"{type(data).__name__} verildi"
            )
        sections = _config_sections()
        problems: list[str] = []
        explicit: set[str] = set()
        for section, body in data.items():
            if section not in sections:
                problems.append(
                    f"{section}: bilinmeyen bölüm{_suggest(section, list(sections))}"
                )
                continue
            if body is None:
                continue
            if not isinstance(body, dict):
                problems.append(
                    f"{section}: bölüm `anahtar: değer` satırlarından oluşmalı; "
                    f"{body!r} verildi"
                )
                continue
            obj = getattr(cfg, section)
            hints = _field_type_hints(type(obj))
            for key, value in body.items():
                if key not in hints:
                    problems.append(
                        f"{section}.{key}: bilinmeyen anahtar{_suggest(key, list(hints))}"
                    )
                    continue
                try:
                    setattr(obj, key, _coerce_value(
                        hints[key], value, f"{section}.{key}", getattr(obj, key, None),
                    ))
                except ConfigValueError as exc:
                    problems.extend(exc.problems)
                    continue
                explicit.add(f"{section}.{key}")
            # Bölümün kendi aralık denetimi (ör. MinConfidencePresets [0,1],
            # ComputationConfig eşik sırası) yüklenen değerlerle yeniden koşar.
            post_init = getattr(obj, "__post_init__", None)
            if callable(post_init) and dataclasses.is_dataclass(obj):
                try:
                    post_init()
                except (ValueError, TypeError) as exc:
                    problems.append(f"{section}: {exc}")
        if problems:
            raise ConfigValueError(
                "ayar dosyasında %d sorun: %s" % (len(problems), "; ".join(problems)),
                problems,
            )
        cfg.yaml_keys = frozenset(explicit)
        cfg.network.apply_master_switch(explicit_keys={
            k.split(".", 1)[1] for k in explicit if k.startswith("network.")
        })
        return cfg

    def data_root_info(self) -> dict[str, str]:
        """Koşu istatistiği için veri kökü ve kaynağı (GHIDRA-14)."""
        env_root, source = resolve_data_root()
        mine = Path(self.data_root).expanduser()
        try:
            same = mine.resolve() == env_root
        except OSError:
            same = False
        return {
            "data_root": str(mine),
            "data_root_source": source if same else DATA_ROOT_SOURCE_CONFIG,
        }

    def validate(self) -> list[str]:
        """Kritik araçların varlığını kontrol et."""
        warnings_list = []
        if not self.tools.ghidra_headless.exists():
            warnings_list.append(f"Ghidra analyzeHeadless bulunamadı: {self.tools.ghidra_headless}")
        if not self.tools.synchrony.exists():
            warnings_list.append(f"synchrony bulunamadı: {self.tools.synchrony}")
        # v1.10.0 Fix-10: Config bridge / double-counting guard.
        # Eski D-S fusion + yeni log-odds fusion AYNI ANDA aktif olursa kanit
        # iki kere sayiliyor (codex teyit: belief mass double-counting).
        # Fail-loud: uyari listesine ekle, engine tarafi da DeprecationWarning atar.
        if (
            self.computation_recovery.enable_signature_fusion
            and self.computation.enable_computation_fusion
        ):
            warnings_list.append(
                "ComputationRecoveryConfig.enable_signature_fusion (D-S, "
                "DEPRECATED) ve ComputationConfig.enable_computation_fusion "
                "(log-odds) AYNI ANDA aktif -- double-counting riski. "
                "D-S'yi kapatin (v1.11.0'da otomatik kaldirilacak)."
            )
        return warnings_list

    def inert_setting_warnings(self) -> list[str]:
        """YAML'da yazılmış ama etkisi olmayan ayarlar için uyarılar (P15a / MEK-05).

        - ``INERT_SETTINGS``'teki bir anahtar YAML'da yazılmışsa (hiçbir kod okumuyor).
        - ``network`` alt izni YAML'da açık ama ``network.enabled`` kapalıysa (alt izin
          tek başına hiçbir şey açmaz).
        """
        out: list[str] = []
        for key in sorted(self.yaml_keys):
            reason = INERT_SETTINGS.get(key)
            if reason:
                out.append(f"{key} etkisiz: {reason}")
        if self.network.enabled is not True:
            for name in ("allow_dts_fetch", "allow_reference_download", "allow_source_match"):
                key = f"network.{name}"
                if key in self.yaml_keys and getattr(self.network, name) is True:
                    out.append(
                        f"{key} açık ama network.enabled kapalı: alt izin tek başına "
                        "ağı açmaz (etkisiz)"
                    )
        return out
