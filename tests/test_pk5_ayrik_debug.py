"""PK-5 (kimlik PLAN O8): build-id ile ayrık .debug dosyasından işlev adı (kanal ``dwarf_ayrik``).

Sınama düzeneği asgari ELF'leri bellekte üretir (derleyici / ``objcopy`` gerekmez; depoya ikili konmaz):
soyulmuş "ikili" (build-id notu + yürütülebilir bölüm, ``.symtab`` yok) ve aynı build-id'li ``.debug``
(``.symtab`` + ``.strtab``; ``.text`` NOBITS). Ön kayıt: ``docs/arge/2026-11-19_mythos/kimlik/PK-5_on_kayit.md``.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from karadul.analyzers import ayrik_debug as AD
from karadul.config import Config
from karadul.core.naming_labels import NAMING_PROVENANCE_FILE
from karadul.pipeline.steps import _feedback_naming_candidates as FC
from karadul.pipeline.steps import _feedback_naming_merger as FM

BID = bytes.fromhex("fd454726f7ad74a034a07a5259d3a354633ae685")
BID_HEX = BID.hex()
OTHER_BID = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
TEXT = (0x1000, 0x3000)      # yürütülebilir aralık (bağlama adresi)
PIE_DELTA = 0x100000         # Ghidra PIE ELF'i 0x100000'e taşır
SRC = FC.SOURCE_SEPARATE_DEBUG

STT_FUNC, STT_OBJECT = 2, 1
STB_LOCAL, STB_GLOBAL = 0, 1


def _strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    data, off = b"\x00", {}
    for n in names:
        if n not in off:
            off[n] = len(data)
            data += n.encode() + b"\x00"
    return data, off


def make_elf(*, build_id: bytes | None = BID, owner: bytes = b"GNU", base: int = 0,
             text: tuple[int, int] = TEXT, syms: list[tuple[str, int, int, int]] | None = None,
             debug: bool = False, data_section: bool = True) -> bytes:
    """64 bit küçük sonlu ELF. ``syms``: (ad, adres, tür, bağ); ``.text`` = bölüm 2, ``.data`` = 3."""
    sections: list[dict] = [dict(name="", type=0, flags=0, addr=0, data=b"", size=0, link=0, entsize=0)]
    if build_id is not None:
        name = owner + b"\x00"
        npad = (len(name) + 3) // 4 * 4
        dpad = (len(build_id) + 3) // 4 * 4
        note = struct.pack("<III", len(name), len(build_id), 3) + name.ljust(npad, b"\x00") + \
            build_id.ljust(dpad, b"\x00")
        sections.append(dict(name=".note.gnu.build-id", type=7, flags=2, addr=base + 0x200, data=note,
                             size=len(note), link=0, entsize=0))
    text_idx = len(sections)
    tsize = text[1] - text[0]
    sections.append(dict(name=".text", type=8 if debug else 1, flags=6, addr=text[0],
                         data=b"" if debug else b"\x1f\x20\x03\xd5" * (tsize // 4), size=tsize,
                         link=0, entsize=0))
    data_idx = len(sections)
    if data_section:
        sections.append(dict(name=".data", type=8 if debug else 1, flags=3, addr=text[1] + 0x1000,
                             data=b"" if debug else b"\x00" * 0x100, size=0x100, link=0, entsize=0))
    if syms is not None:
        strtab, off = _strtab([s[0] for s in syms])
        tab = b"\x00" * 24
        for nm, addr, typ, bind in syms:
            shndx = data_idx if typ == STT_OBJECT else text_idx
            tab += struct.pack("<IBBHQQ", off[nm], (bind << 4) | typ, 0, shndx, addr, 8)
        sym_idx = len(sections)
        sections.append(dict(name=".symtab", type=2, flags=0, addr=0, data=tab, size=len(tab),
                             link=sym_idx + 1, entsize=24))
        sections.append(dict(name=".strtab", type=3, flags=0, addr=0, data=strtab, size=len(strtab),
                             link=0, entsize=0))
    shstr, shoff_names = _strtab([s["name"] for s in sections] + [".shstrtab"])
    sections.append(dict(name=".shstrtab", type=3, flags=0, addr=0, data=shstr, size=len(shstr), link=0,
                         entsize=0))
    phnum = 2
    pos = 64 + 56 * phnum
    blob = b""
    for s in sections:
        s["offset"] = pos + len(blob) if s["data"] else 0
        blob += s["data"]
        blob += b"\x00" * ((-len(blob)) % 8)
    shoff = pos + len(blob)
    total = shoff + 64 * len(sections)
    note_sec = next((s for s in sections if s["name"] == ".note.gnu.build-id"), None)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, total, total, 0x1000)
    if note_sec is not None:
        ph += struct.pack("<IIQQQQQQ", 4, 4, note_sec["offset"], note_sec["addr"], note_sec["addr"],
                          note_sec["size"], note_sec["size"], 4)
    else:
        ph += struct.pack("<IIQQQQQQ", 6, 4, 64, base + 64, base + 64, 112, 112, 8)  # PT_PHDR
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, text[0], 64, shoff, 0, 64, 56, phnum, 64, len(sections),
        len(sections) - 1)
    shdrs = b""
    for s in sections:
        shdrs += struct.pack("<IIQQQQIIQQ", shoff_names[s["name"]] if s["name"] else 0, s["type"],
                             s["flags"], s["addr"], s["offset"], s["size"], s["link"], 0, 8, s["entsize"])
    return ehdr + ph + blob + shdrs


DEBUG_SYMS = [
    ("main", 0x1100, STT_FUNC, STB_GLOBAL),
    ("parse_args", 0x1200, STT_FUNC, STB_LOCAL),
    ("emit_line.part.0", 0x1300, STT_FUNC, STB_LOCAL),       # klon eki
    ("zz_local_alias", 0x1400, STT_FUNC, STB_LOCAL),          # aynı adreste LOCAL + GLOBAL
    ("aa_global_name", 0x1400, STT_FUNC, STB_GLOBAL),
    ("$x", 0x1500, STT_FUNC, STB_LOCAL),                      # eşleme simgesi
    ("g_table", 0x4000, STT_OBJECT, STB_GLOBAL),              # veri
    ("far_away", 0x9000, STT_FUNC, STB_LOCAL),                # ikilinin yürütülebilir aralığı dışında
    ("x" * (AD.AD_EN_UZUN + 1), 0x1600, STT_FUNC, STB_LOCAL),  # çok uzun ad
    ("e843419@0196_000026a5_c4c8", 0x1800, STT_FUNC, STB_LOCAL),  # bağlayıcı kaplaması: C adı değil
]


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.fixture
def no_dwarf(monkeypatch):
    """dwarfdump çağrısı yok (sabit dosyada DWARF yok; süre ve araç bağımlılığı olmasın)."""
    monkeypatch.setattr(AD, "_dwarf_islevleri", lambda _y, _s: ([], None))


@pytest.fixture
def pair(tmp_path):
    ikili = write(tmp_path / "bin" / "prog", make_elf())
    dbg = make_elf(syms=DEBUG_SYMS, debug=True)
    return SimpleNamespace(ikili=ikili, dbg=dbg, root=tmp_path / "dbg")


def _bid_path(root: Path, bid: str = BID_HEX, prefix: str = "") -> Path:
    return root / prefix / ".build-id" / bid[:2] / f"{bid[2:]}.debug"


# --- build-id -----------------------------------------------------------------------------

def test_build_id_reads_gnu_note(tmp_path) -> None:
    assert AD.build_id(write(tmp_path / "a", make_elf())) == BID_HEX


def test_build_id_ignores_non_gnu_owner(tmp_path) -> None:
    """``stapsdt`` gibi başka sahipli tür 3 notu build-id değildir (m6)."""
    assert AD.build_id(write(tmp_path / "a", make_elf(owner=b"stapsdt"))) is None


def test_build_id_none_for_non_elf_and_truncated(tmp_path) -> None:
    assert AD.build_id(write(tmp_path / "a", b"MZ" + b"\x00" * 100)) is None
    assert AD.build_id(write(tmp_path / "b", make_elf()[:70])) is None


# --- bulma ------------------------------------------------------------------------------------

@pytest.mark.parametrize("prefix", ["", "usr/lib/debug"])
def test_find_in_build_id_layouts(pair, prefix) -> None:
    """``<d>/.build-id/xx/yyyy.debug`` ve ``<d>/usr/lib/debug/.build-id/…`` (m4)."""
    yol = write(_bid_path(pair.root, prefix=prefix), pair.dbg)
    b = AD.debug_dosyasi_bul(BID_HEX, [pair.root])
    assert b.yol == yol and b.duzen == "build_id"


def test_find_in_unpacked_package_subdir(pair) -> None:
    """Açılmış dbgsym paketleri: ``<d>/<paket>/usr/lib/debug/.build-id/…`` (m5)."""
    yol = write(_bid_path(pair.root / "x_prog-dbgsym_1.0_arm64", prefix="usr/lib/debug"), pair.dbg)
    write(_bid_path(pair.root / "a_other-dbgsym", bid=OTHER_BID.hex(), prefix="usr/lib/debug"),
          make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    b = AD.debug_dosyasi_bul(BID_HEX, [pair.root])
    assert b.yol == yol and b.duzen == "paket_dizini"


@pytest.mark.parametrize("name,duzen", [(f"{BID_HEX}.debug", "duz_build_id"), ("prog.debug", "duz_ad"),
                                         ("whatever.debug", "duz_tarama")])
def test_find_flat(pair, name, duzen) -> None:
    write(pair.root / "aaa.debug", make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    yol = write(pair.root / name, pair.dbg)
    b = AD.debug_dosyasi_bul(BID_HEX, [pair.root], "prog")
    assert b.yol == yol and b.duzen == duzen


def test_find_missing_dir_and_no_build_id(pair) -> None:
    assert AD.debug_dosyasi_bul(BID_HEX, [pair.root / "yok"]).yol is None
    assert AD.debug_dosyasi_bul(None, [pair.root]).denenen == 0


# --- yanlış build-id reddi (H3; m1) ------------------------------------------------------------

def test_wrong_build_id_rejected_at_claimed_path(pair, no_dwarf) -> None:
    write(_bid_path(pair.root), make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    write(pair.root / f"{BID_HEX}.debug", make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden == AD.NEDEN_BUILD_ID_UYUSMUYOR and r.adlar == []
    assert r.sayac["build_id_uyusmuyor"] == 2


def test_wrong_build_id_in_flat_scan_is_no_data(pair, no_dwarf) -> None:
    write(pair.root / "other.debug", make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden == AD.NEDEN_DOSYA_YOK and r.adlar == []
    assert r.sayac["duz_taramada_uyusmayan"] == 1


def test_no_build_id_in_binary(tmp_path, no_dwarf) -> None:
    ikili = write(tmp_path / "prog", make_elf(build_id=None))
    write(tmp_path / "d" / "x.debug", make_elf(syms=DEBUG_SYMS, debug=True))
    assert AD.ayrik_debug_oku(ikili, [tmp_path / "d"]).neden == AD.NEDEN_BUILD_ID_YOK


# --- adlar --------------------------------------------------------------------------------------

def _names(r) -> dict[int, str]:
    return {a.adres: a.ad for a in r.adlar}


def test_symtab_names_rules(pair, no_dwarf) -> None:
    write(_bid_path(pair.root), pair.dbg)
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden is None and r.build_id == BID_HEX and r.duzen == "build_id"
    assert _names(r) == {0x1100: "main", 0x1200: "parse_args", 0x1300: "emit_line",
                         0x1400: "aa_global_name"}
    klon = next(a for a in r.adlar if a.adres == 0x1300)
    assert klon.ozgun_ad == "emit_line.part.0"            # m7
    assert r.sayac["klon_eki_soyuldu"] == 1
    assert r.sayac["aralik_disi"] == 1                    # m8 (far_away)
    assert r.sayac["ad_cok_uzun"] == 1
    assert r.sayac["tanimlayici_degil"] == 1             # m17 (e843419@…)


def test_global_name_preferred_at_same_address(pair, no_dwarf) -> None:
    """Aynı adreste LOCAL ``zz_…`` ve GLOBAL ``aa_…``: GLOBAL önce (m10; alfabetik sıra da aynı yönde
    olmasın diye LOCAL adı alfabede önce)."""
    syms = [("aaa_local", 0x1100, STT_FUNC, STB_LOCAL), ("zzz_global", 0x1100, STT_FUNC, STB_GLOBAL)]
    write(_bid_path(pair.root), make_elf(syms=syms, debug=True))
    assert _names(AD.ayrik_debug_oku(pair.ikili, [pair.root])) == {0x1100: "zzz_global"}


def test_file_size_limit(pair, no_dwarf, monkeypatch) -> None:
    write(_bid_path(pair.root), pair.dbg)
    monkeypatch.setattr(AD, "DOSYA_BOYU_SINIRI", 100)
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden == AD.NEDEN_DOSYA_COK_BUYUK and r.adlar == []          # m9


def test_link_base_mismatch_rejected(pair, no_dwarf) -> None:
    write(_bid_path(pair.root), make_elf(syms=DEBUG_SYMS, debug=True, base=0x400000))
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden == AD.NEDEN_BAG_TABANI_UYUSMUYOR and r.adlar == []     # m12


def test_corrupt_symtab_is_error_not_crash(pair, no_dwarf) -> None:
    """Başlık ve not sağlam, ``.symtab`` dosya sonunu aşıyor (kesik dosya)."""
    data = bytearray(pair.dbg)
    # .symtab bölüm başlığının sh_size alanını büyüt
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    for i in range(shnum):
        if struct.unpack_from("<I", data, shoff + i * 64 + 4)[0] == 2:
            struct.pack_into("<Q", data, shoff + i * 64 + 32, 1 << 30)
    write(_bid_path(pair.root), bytes(data))
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert r.neden == AD.NEDEN_AYRISTIRILAMADI and r.adlar == []


def test_dwarf_fills_addresses_symtab_lacks(pair, monkeypatch) -> None:
    write(_bid_path(pair.root), pair.dbg)
    recs = [SimpleNamespace(name="main", address=0x1100, source_file="m.c", line_number=1),
            SimpleNamespace(name="other", address=0x1200, source_file="m.c", line_number=2),
            SimpleNamespace(name="inlined_only", address=0x1700, source_file="m.c", line_number=3),
            SimpleNamespace(name="decl", address=0, source_file="m.c", line_number=4)]
    monkeypatch.setattr(AD, "_dwarf_islevleri", lambda _y, _s: (recs, None))
    r = AD.ayrik_debug_oku(pair.ikili, [pair.root])
    assert _names(r)[0x1700] == "inlined_only"
    assert next(a for a in r.adlar if a.adres == 0x1700).kaynak == AD.KAYNAK_DWARF
    assert _names(r)[0x1200] == "parse_args"           # .symtab birincil
    assert r.sayac["dwarf_symtab_ayni"] == 1 and r.sayac["dwarf_symtab_farkli"] == 1
    assert r.sayac["dwarf_eklenen"] == 1


# --- kanal (K-4) --------------------------------------------------------------------------------

def _index(*addrs: int, named: dict[int, str] | None = None, delta: int = 0) -> FC.GhidraFunctionIndex:
    by_addr = {a: f"FUN_{a:08x}" for a in addrs}
    by_addr.update(named or {})
    return FC.GhidraFunctionIndex(by_addr=by_addr, names=frozenset(by_addr.values()), delta=delta)


def _flags(**on: bool) -> dict[str, bool]:
    return {src: bool(on.get(src)) for src in FC.K4_CHANNEL_FLAGS}


def _run(index, binary, dirs, **on):
    cands: dict = {}
    stats: dict = {}
    FC.add_k4_channels(flags=_flags(**on), index=index, binary_path=binary, pdb_symbols=[],
                       pdb_status=None, bn_functions=[], bn_status=None, trex_structs=[],
                       trex_status=None, debug_file_dirs=dirs, candidates=cands, stats=stats)
    return cands, stats["naming_channels"][SRC]


def test_channel_registered_and_unmeasured() -> None:
    assert FC.K4_CHANNEL_FLAGS[SRC] == "enable_separate_debug_naming"
    assert SRC in FC.UNMEASURED_SOURCES


def test_channel_pie_delta_binding(pair, no_dwarf) -> None:
    """Adres ikilinin bağlama adresi; Ghidra anahtarı + delta (m2)."""
    write(_bid_path(pair.root), pair.dbg)
    g = [a + PIE_DELTA for a in (0x1100, 0x1200, 0x1300)]
    idx = _index(*g, named={0x1400 + PIE_DELTA: "already_named"}, delta=PIE_DELTA)
    cands, ch = _run(idx, pair.ikili, [str(pair.root)], dwarf_ayrik=True)
    got = {k: v[0].name for k, v in cands.items()}
    assert got == {f"FUN_{g[0]:08x}": "main", f"FUN_{g[1]:08x}": "parse_args",
                   f"FUN_{g[2]:08x}": "emit_line"}
    assert all(v[0].source == SRC and v[0].confidence == FC.SEPARATE_DEBUG_CONFIDENCE
               for v in cands.values())
    assert "özgün ad emit_line.part.0" in cands[f"FUN_{g[2]:08x}"][0].reason
    assert ch["durum"] == "calisti" and ch["tuttu"] == 3 and ch["ghidra_adli"] == 1
    assert ch["build_id"] == BID_HEX and ch["dosya"].endswith(".debug") and ch["duzen"] == "build_id"


def test_channel_keeps_exact_identifier(pair, no_dwarf) -> None:
    """Simge adı zaten C tanımlayıcısıysa olduğu gibi kalır: baştaki ``_`` / ``__`` soyulmaz (eski
    ``c_identifier`` ``__argmatch_die``'ı ``argmatch_die`` yapıyordu; yeniden oynatmada 4 yanlış)."""
    syms = [("__lead_twice", 0x1100, STT_FUNC, STB_GLOBAL), ("_one.isra.0", 0x1200, STT_FUNC, STB_LOCAL)]
    write(_bid_path(pair.root), make_elf(syms=syms, debug=True))
    cands, ch = _run(_index(0x1100, 0x1200), pair.ikili, [str(pair.root)], dwarf_ayrik=True)
    assert {k: v[0].name for k, v in cands.items()} == {"FUN_00001100": "__lead_twice",
                                                       "FUN_00001200": "_one"}


def test_channel_skips_ambiguous_ghidra_key(pair, no_dwarf) -> None:
    """Ghidra'da aynı adlı iki adsız işlev (zstd'de iki ``thunk_FUN_…``): anahtar belirsiz, ad yazılmaz."""
    write(_bid_path(pair.root), pair.dbg)
    idx = FC.GhidraFunctionIndex(by_addr={0x1100: "thunk_FUN_00009999", 0x1200: "thunk_FUN_00009999",
                                          0x1300: "FUN_00001300"},
                                 names=frozenset({"thunk_FUN_00009999", "FUN_00001300"}))
    cands, ch = _run(idx, pair.ikili, [str(pair.root)], dwarf_ayrik=True)
    assert {k: v[0].name for k, v in cands.items()} == {"FUN_00001300": "emit_line"}
    assert ch["belirsiz_anahtar"] == 2


def test_add_resolved_default_still_strips() -> None:
    """Öbür K-4 kanallarının davranışı değişmez (``exact_identifier`` öntanımda kapalı)."""
    cands: dict = {}
    FC._add_resolved(source="dwarf", addr=0x1100, symbol=None, qualified="__x", confidence=0.95,
                     reason="r", index=_index(0x1100), candidates=cands, stats={})
    assert cands["FUN_00001100"][0].name == "x"


def test_channel_flag_off_is_disabled(pair, no_dwarf) -> None:
    write(_bid_path(pair.root), pair.dbg)
    cands, ch = _run(_index(0x1100), pair.ikili, [str(pair.root)])
    assert cands == {} and ch["durum"] == "kapali"          # m3
    # başka bir K-4 kanalı açıkken de (erken dönüş yok) bu kanal kapalı kalır
    cands, ch = _run(_index(0x1100), pair.ikili, [str(pair.root)], bn_symbol=True)
    assert cands == {} and ch["durum"] == "kapali"


def test_channel_wrong_build_id_writes_no_name(pair, no_dwarf) -> None:
    write(_bid_path(pair.root), make_elf(build_id=OTHER_BID, syms=DEBUG_SYMS, debug=True))
    cands, ch = _run(_index(0x1100, 0x1200), pair.ikili, [str(pair.root)], dwarf_ayrik=True)
    assert cands == {} and ch["durum"] == "hata" and ch["neden"] == "build_id_uyusmuyor"


@pytest.mark.parametrize("dirs,reason", [([], "debug_file_dirs boş"), (None, "debug_file_dirs boş")])
def test_channel_no_dirs(pair, dirs, reason) -> None:
    cands, ch = _run(_index(0x1100), pair.ikili, dirs, dwarf_ayrik=True)
    assert cands == {} and ch["durum"] == "veri_yok" and ch["neden"] == reason


def test_channel_reader_exception_is_error(pair, monkeypatch) -> None:
    import karadul.analyzers.ayrik_debug as mod

    def boom(*_a, **_k):
        raise RuntimeError("x")
    monkeypatch.setattr(mod, "ayrik_debug_oku", boom)
    cands, ch = _run(_index(0x1100), pair.ikili, [str(pair.root)], dwarf_ayrik=True)
    assert cands == {} and ch["durum"] == "hata"


# --- birleştirici: bayrak ve dizin yapılandırmadan (m11) ----------------------------------------

def _ctx(cfg, binary: Path) -> SimpleNamespace:
    return SimpleNamespace(
        pipeline_context=SimpleNamespace(config=cfg, metadata={}, target=None, workspace=None),
        artifacts={"binary_for_byte_match": binary})


def test_k4_inputs_passes_debug_dirs_from_config(pair) -> None:
    cfg = Config()
    cfg.binary_reconstruction.enable_separate_debug_naming = True
    cfg.binary_reconstruction.debug_file_dirs = [str(pair.root)]
    k4 = FM.k4_inputs(_ctx(cfg, pair.ikili), None)
    assert k4["flags"][SRC] is True and k4["debug_file_dirs"] == [str(pair.root)]


def test_k4_inputs_without_fields_defaults_off(pair) -> None:
    """Alan yokken (yama uygulanmamış eski ayar nesnesi) bayrak kapalı, dizin listesi boş."""
    br = SimpleNamespace(min_naming_confidence=0.7)
    k4 = FM.k4_inputs(_ctx(SimpleNamespace(binary_reconstruction=br), pair.ikili), None)
    assert k4["flags"][SRC] is False and k4["debug_file_dirs"] == []
    br.debug_file_dirs = "not-a-list"
    assert FM.k4_inputs(_ctx(SimpleNamespace(binary_reconstruction=br), pair.ikili), None)[
        "debug_file_dirs"] == []


def test_run_name_merger_writes_debug_names(tmp_path, pair, no_dwarf) -> None:
    """Uçtan uca: bayrak açık + dizin → ad koda gider; köken kaydında kaynak ``dwarf_ayrik``, güven null."""
    write(_bid_path(pair.root), pair.dbg)
    cfg = Config()
    cfg.binary_reconstruction.enable_separate_debug_naming = True
    cfg.binary_reconstruction.debug_file_dirs = [str(pair.root)]
    dec = tmp_path / "src"
    dec.mkdir()
    k1, k2 = "FUN_00001100", "FUN_00001200"
    (dec / "a.c").write_text(f"void {k1}(void){{ {k2}(); }}\n")
    (dec / NAMING_PROVENANCE_FILE).write_text(json.dumps({"schema": "x", "global": {}}))
    fj = tmp_path / "ghidra_functions.json"
    fj.write_text(json.dumps({"functions": [{"name": k1, "address": "1100"},
                                            {"name": k2, "address": "1200"}]}))
    rec = tmp_path / "rec"
    rec.mkdir()
    stats: dict = {}
    errors: list[str] = []
    harita, _adli, dizin = FM.run_name_merger(
        ctx=_ctx(cfg, pair.ikili), iter_index=0, decompiled_dir=dec, reconstructed_dir=rec,
        incremental_files=None, extracted_names={}, naming_result=None, bindiff_confidence_map={},
        refdiff_naming={}, fid_json=tmp_path / "fid.json", computation_result=None,
        pcode_naming_candidates=[], stats=stats, errors=errors, artifacts={}, functions_json=fj)
    assert errors == []
    assert harita == {k1: "main", k2: "parse_args"}
    assert "parse_args();" in (dizin / "a.c").read_text()
    karar = json.loads((dec / NAMING_PROVENANCE_FILE).read_text())["name_merger"]["decisions"][k1]
    assert karar["sources"] == [SRC] and karar["confidence"] is None
    assert stats["naming_channels"][SRC]["build_id"] == BID_HEX


def test_run_name_merger_flag_off_writes_nothing(tmp_path, pair, no_dwarf) -> None:
    write(_bid_path(pair.root), pair.dbg)
    cfg = Config()
    cfg.binary_reconstruction.debug_file_dirs = [str(pair.root)]   # dizin var, bayrak kapalı
    dec = tmp_path / "src"
    dec.mkdir()
    (dec / "a.c").write_text("void FUN_00001100(void){}\n")
    fj = tmp_path / "ghidra_functions.json"
    fj.write_text(json.dumps({"functions": [{"name": "FUN_00001100", "address": "1100"}]}))
    rec = tmp_path / "rec"
    rec.mkdir()
    stats: dict = {}
    harita, _adli, _d = FM.run_name_merger(
        ctx=_ctx(cfg, pair.ikili), iter_index=0, decompiled_dir=dec, reconstructed_dir=rec,
        incremental_files=None, extracted_names={}, naming_result=None, bindiff_confidence_map={},
        refdiff_naming={}, fid_json=tmp_path / "fid.json", computation_result=None,
        pcode_naming_candidates=[], stats=stats, errors=[], artifacts={}, functions_json=fj)
    assert not harita
    assert stats["naming_channels"][SRC]["durum"] == "kapali"
