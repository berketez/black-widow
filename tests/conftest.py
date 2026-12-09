"""
Pytest fixture'lari — Black Widow (Karadul) test altyapisi.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Generator

import pytest

from karadul.config import DATA_ROOT_ENV, Config


# ---------------------------------------------------------------------------
# Başvuru verisinin kökü (ALT kalem 1): worktree'de veri bağı yoksa ana çalışma ağacı
# ---------------------------------------------------------------------------
#
# İzlenmeyen başvuru verisi (``sigs/``, ``signatures_*.json``, ``sigs_macos_system.json``,
# ``signatures.lmdb``, ``vendor/``) yalnız ana çalışma ağacında durur; ``git worktree`` ile açılan
# ağaçta yoktur (eskiden her ajan bağ kuruyordu, kurmazsa 4–7 sınama kalıyordu). Ürünün çözücüsü
# ``resolve_data_root()`` ``KARADUL_SIG_DATA_DIR``'ı okur (yoksa paket kökü); testler veriyi de o
# çözücüyle bulur. Bu ağaçta öğelerden biri eksikse ve değişken verilmemişse değişken, ana çalışma
# ağacı (``git rev-parse --git-common-dir``'in üstü) veriyi taşıyorsa ona ayarlanır. Ana ağaçta,
# bağları tam worktree'de ve CI'da (tek ağaç) hiçbir şey değişmez; değişken dışarıdan verilmişse
# dokunulmaz. ``scripts/node_modules`` bu yolla verilemez: Node ESM paketleri betiğin kendi
# dizininden arar (``NODE_PATH`` okunmaz); onu isteyen sınamalar bağ yoksa atlanır.
VERI_OGELERI = ("sigs", "signatures_homebrew.json", "signatures_homebrew_bytes.json",
                "sigs_macos_system.json", "signatures.lmdb", "vendor")


def _ana_calisma_agaci(depo: Path) -> Path | None:
    """``depo`` bir git worktree'siyse ana çalışma ağacının kökü; değilse ya da git yoksa None."""
    try:
        r = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                           cwd=depo, capture_output=True, text=True, timeout=10, check=False,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    ortak = Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None
    return ortak.parent if ortak is not None and ortak.name == ".git" else None


def _veri_koku_yedegi(depo: Path) -> Path | None:
    """Gerekirse ``KARADUL_SIG_DATA_DIR``'ı ana çalışma ağacına ayarlar; ayarladığı kökü döndürür."""
    if os.environ.get(DATA_ROOT_ENV, "").strip():
        return None
    if all((depo / o).exists() for o in VERI_OGELERI):
        return None
    ana = _ana_calisma_agaci(depo)
    if ana is None or ana.resolve() == depo.resolve() or not any((ana / o).exists() for o in VERI_OGELERI):
        return None
    os.environ[DATA_ROOT_ENV] = str(ana)
    return ana


#: Test modülleri içe aktarılmadan önce (modül düzeyindeki veri yolları çözücüden okunur).
VERI_KOKU_YEDEGI = _veri_koku_yedegi(Path(__file__).resolve().parents[1])


def pytest_report_header(config: pytest.Config) -> str | None:
    if VERI_KOKU_YEDEGI is None:
        return None
    return f"veri kökü: {VERI_KOKU_YEDEGI} ({DATA_ROOT_ENV}; bu ağaçta veri bağı yok)"


# ---------------------------------------------------------------------------
# Session-scoped fixtures -- tum test suite boyunca 1 kez calisir
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session", autouse=True)
def _isolated_cache_root(tmp_path_factory: pytest.TempPathFactory) -> Generator[None, None, None]:
    """Test takımı kullanıcının ortak önbelleğine (``~/.cache/karadul``) yazmasın.

    P16b: Ghidra'yı gerçekten koşan testler (``sample_macho``,
    ``hello_macho_arm64_stripped`` …) öntanımlı ayarla BSim ingest yapıyor ve
    örnek ikilileri kullanıcının ortak BSim deposuna ekliyordu (GHIDRA-02'deki
    ``rust_macho_arm64_stripped`` / ``hashbench_O2.stripped`` kayıtları oradan).
    ``resolve_cache_root()`` bu değişkeni okur; dışarıdan verilmişse dokunulmaz.
    """
    import os

    if os.environ.get("KARADUL_CACHE_DIR"):
        yield
        return
    os.environ["KARADUL_CACHE_DIR"] = str(tmp_path_factory.mktemp("karadul_cache"))
    try:
        yield
    finally:
        os.environ.pop("KARADUL_CACHE_DIR", None)


@pytest.fixture(scope="session", autouse=True)
def _warm_signature_db_cache() -> None:
    """SignatureDB class-level cache'ini test suite basinda doldur.

    SignatureDB init ~1.3s suruyor (1.5M+ signature, 240MB JSON parse).
    Bu fixture session basinda 1 kez calisarak, sonraki tum SignatureDB()
    cagrilarinin ~0.01s'de tamamlanmasini saglar.
    """
    try:
        from karadul.analyzers.signature_db import SignatureDB
        _db = SignatureDB(Config())
        del _db
    except Exception:
        pass  # Import/init hatasi test suite'i durdurmamali


# ---------------------------------------------------------------------------
# Step registry test izolasyonu
# ---------------------------------------------------------------------------
#
# Sorun: `karadul.pipeline.steps` paketi ilk import edildiginde, her step
# modulunun `@register_step` decorator'u global `_REGISTRY` dict'ine
# yazar. Python sys.modules cache'ledigi icin paket ikinci kez import
# edilince decorator'lar tekrar calismaz. Bazi test'ler
# `_clear_registry_for_tests()` cagirip registry'yi bosaltiyor ama
# save/restore yapmiyor — bu durumda sonraki test'ler bos registry ile
# karsilasiyor ve `get_step(...)` KeyError firlatiyor (25 test fail).
#
# Cozum: session basinda paketi bir kez import edip baseline snapshot al;
# her test'ten sonra registry'yi baseline'a geri yukle (autouse=True).

@pytest.fixture(scope="session")
def _step_registry_baseline() -> dict:
    """Session basinda tam yuklu registry'nin snapshot'i.

    karadul.pipeline.steps paketi import edilir (decorator yan etkisi
    registry'yi doldurur), ardindan mevcut `_REGISTRY` dict'inin kopyasi
    dondurulur. Sonraki test'lerin restore'u bu snapshot'a gore yapilir.
    """
    try:
        import karadul.pipeline  # noqa: F401 — decorator yan etkisi icin
        from karadul.pipeline.registry import _REGISTRY
        return dict(_REGISTRY)
    except Exception:
        # Import basarisiz olursa bos baseline dondur; etkilenen test'ler
        # zaten kendi hatalarini verir.
        return {}


@pytest.fixture(autouse=True)
def _restore_step_registry(_step_registry_baseline: dict) -> Generator[None, None, None]:
    """Her test sonrasi `_REGISTRY`'yi session baseline'ina geri yukle.

    Test icinde `_clear_registry_for_tests()` veya baska mutasyon
    yapilmis olsa bile, sonraki test'e gecerken registry tam yuklu halde
    olur. Test ICINDE mutasyon serbest — yalnizca test sinirinda resetlenir.
    """
    yield
    try:
        from karadul.pipeline.registry import _REGISTRY
        _REGISTRY.clear()
        _REGISTRY.update(_step_registry_baseline)
    except Exception:
        pass  # teardown hatasi test sonucunu gizlememeli


@pytest.fixture
def tmp_workspace(tmp_path: Path) -> Path:
    """Gecici workspace dizini olustur ve dondur."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "logs").mkdir()
    (ws / "output").mkdir()
    (ws / "intermediate").mkdir()
    return ws


@pytest.fixture
def sample_js_content() -> str:
    """Kucuk minified webpack-formati JS string."""
    return (
        '(function(e){var t={};function n(r){if(t[r])return t[r].exports;'
        'var o=t[r]={i:r,l:!1,exports:{}};return e[r].call(o.exports,o,o.exports,n),'
        'o.l=!0,o.exports}n.m=e,n.c=t,n.d=function(e,t,r){'
        'n.o(e,t)||Object.defineProperty(e,t,{enumerable:!0,get:r})},'
        'n.r=function(e){"undefined"!=typeof Symbol&&Symbol.toStringTag&&'
        'Object.defineProperty(e,Symbol.toStringTag,{value:"Module"}),'
        'Object.defineProperty(e,"__esModule",{value:!0})},n(0)})'
        '({0:function(e,t,n){"use strict";const r=n(1);console.log(r.hello())},'
        '1:function(e,t){"use strict";t.hello=function(){return"Hello from webpack bundle"}}});'
    )


@pytest.fixture
def sample_macho_header() -> bytes:
    """Mach-O 64-bit magic bytes + minimal header padding."""
    # MH_MAGIC_64 = 0xFEEDFACF (little-endian: CF FA ED FE)
    magic = b"\xcf\xfa\xed\xfe"
    # CPU type: x86_64 = 0x01000007 (LE)
    cpu_type = b"\x07\x00\x00\x01"
    # CPU subtype: ALL = 0x03
    cpu_subtype = b"\x03\x00\x00\x00"
    # File type: EXECUTE = 0x02
    filetype = b"\x02\x00\x00\x00"
    # Number of load commands (dummy: 0)
    ncmds = b"\x00\x00\x00\x00"
    # Size of load commands
    sizeofcmds = b"\x00\x00\x00\x00"
    # Flags
    flags = b"\x00\x00\x00\x00"
    # Reserved (64-bit)
    reserved = b"\x00\x00\x00\x00"
    # Padding to 64 bytes
    header = magic + cpu_type + cpu_subtype + filetype + ncmds + sizeofcmds + flags + reserved
    padding = b"\x00" * (64 - len(header))
    return header + padding


@pytest.fixture
def config() -> Config:
    """Test icin varsayilan Config instance."""
    return Config()


@pytest.fixture
def sample_js_file(tmp_path: Path, sample_js_content: str) -> Path:
    """Gecici dizinde minified JS dosyasi olustur."""
    js_file = tmp_path / "bundle.min.js"
    js_file.write_text(sample_js_content, encoding="utf-8")
    return js_file


@pytest.fixture
def sample_macho_file(tmp_path: Path, sample_macho_header: bytes) -> Path:
    """Gecici dizinde Mach-O binary olustur."""
    bin_file = tmp_path / "test_binary"
    bin_file.write_bytes(sample_macho_header)
    return bin_file


@pytest.fixture
def fixtures_dir() -> Path:
    """tests/fixtures/ dizinini dondur."""
    return Path(__file__).parent / "fixtures"
