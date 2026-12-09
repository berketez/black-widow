"""C Project Builder -- decompile edilmis binary'den organize IDE projesi uret.

Call graph + API analizi ile fonksiyonlari subsystem'lere ayirir,
kucuk fonksiyonlari birlestirir, CMake/Makefile/clangd dosyalari uretir.

Cikti yapisi:
  project/
    README.md
    CMakeLists.txt / Makefile / compile_commands.json
    .vscode/ .clangd
    include/          -- types.h + subsystem header'lari
    src/
      main.c                 -- entry point fonksiyonlari (varsa)
      subsystem_<ad>/        -- API kuralı ya da çağrı grafı topluluğu
        <fonksiyon>.c        -- dosya başına bir fonksiyon
        thunks_and_stubs.c   -- kısa fonksiyonlar tek dosyada
    analysis/
      call_graph.dot / algorithms.md / xref_index.md / subsystem_map.md

Değişmezler (2026-11-10 çıktı sağlamlığı denetimi, kusur 2 ve 14):
  * Girdideki her fonksiyon (kaynak dosya) çıktıda tam bir kez yer alır.
    Dosya adları harf duyarsız dosya sisteminde de çakışmaz. Kurucu bunu
    sonunda defterinden ve diskten denetler; ihlali `errors` listesine yazar
    ve `success=False` döner.
  * Yerleşim (alt sistem dizini, dosya adı) yalnız girdinin içeriğine
    bağlıdır; girdi sırasına ve PYTHONHASHSEED'e bağlı değildir.

Adres sırasına dayalı yerleşim (2026-11-12; bayrak arkasında, öntanımlı KAPALI:
`binary_reconstruction.enable_address_placement`):
  Fonksiyonlar adres sırasında bitişik dilimlere ayrılır; her dilim bir
  `subsystem_addr_<adres>/` dizinidir. Yeni dilim, bellek bloğu değiştiğinde ya
  da ardışık iki fonksiyon arasındaki dolgu eşiği bulduğunda başlar
  (`slice_by_padding`). Dolgu sinyali olmayan ikilide eski yerleşime dönülür ve
  bu README'ye, `analysis/placement.json`'a ve günlüğe yazılır. Bayrak kapalıyken
  çıktı bayt bayt eskisiyle aynıdır. Ölçüm ve sınırlar:
  docs/arge/2026-11-12_yerlesim/uygulama.md.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Çıktı ağacının saf çekirdeği (ÇA-A): yol kuralı ve kurucunun kendi adları orada tek yerde
# (ÇA-C hükmü 8). Çekirdek bu modülü içe aktarmaz; döngü yok.
from karadul.reconstruction import cikti_agaci as _ca

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Subsystem siniflandirma kurallari
# ---------------------------------------------------------------------------

# API fonksiyon adlari -> subsystem eslesmesi
# Bir fonksiyonun callee'leri bu pattern'lere gore taranir.
_SUBSYSTEM_RULES: list[tuple[str, list[str]]] = [
    ("network", [
        "socket", "connect", "send", "recv", "bind", "listen", "accept",
        "getaddrinfo", "gethostbyname", "htons", "inet_addr", "select",
        "poll", "epoll_create", "epoll_ctl", "sendto", "recvfrom",
        "setsockopt", "getsockopt", "shutdown",
    ]),
    ("crypto", [
        "SSL_", "EVP_", "CC", "SecKey", "MD5", "SHA", "AES_",
        "RSA_", "HMAC_", "RAND_bytes", "CCCrypt",
    ]),
    ("file_io", [
        "fopen", "fread", "fwrite", "fclose", "fgets", "fputs", "fprintf",
        "open", "read", "write", "close", "stat", "access", "lstat",
        "opendir", "readdir", "closedir", "mkdir", "unlink", "rename",
        "fseek", "ftell", "rewind", "fstat",
    ]),
    ("concurrency", [
        "pthread_", "dispatch_", "NSOperation", "os_unfair_lock",
        "sem_wait", "sem_post", "sem_init",
    ]),
    ("memory", [
        "malloc", "free", "realloc", "calloc", "mmap", "munmap",
        "mprotect", "vm_allocate", "vm_deallocate",
    ]),
    ("process", [
        "fork", "exec", "execve", "execvp", "kill", "waitpid",
        "posix_spawn", "system", "popen", "pclose", "pipe",
        "signal", "sigaction", "_exit",
    ]),
    ("objc_runtime", [
        "objc_msgSend", "objc_getClass", "objc_retain", "objc_release",
        "objc_alloc", "objc_allocWithZone",
        "_swift_", "swift_", "_Block_copy", "_Block_release",
    ]),
    ("ui", [
        "NSView", "UIView", "NSWindow", "UIWindow", "NSButton", "UIButton",
        "Controller", "NSApp", "UIApplication",
    ]),
]

# Prefix-match icin derlenmis lookup: (prefix, subsystem) sirali listesi
_PREFIX_RULES: list[tuple[str, str]] = []
_EXACT_RULES: dict[str, str] = {}


def _build_lookup() -> None:
    """Subsystem lookup tablolarini derle (modul yuklenince bir kez calisir)."""
    for subsystem, apis in _SUBSYSTEM_RULES:
        for api in apis:
            if api.endswith("_"):
                _PREFIX_RULES.append((api, subsystem))
            else:
                _EXACT_RULES[api] = subsystem
    # Uzun prefix'ler once eslesmeli (SSL_ vs S)
    _PREFIX_RULES.sort(key=lambda x: -len(x[0]))


_build_lookup()

# Eşit puanda alt sistem seçimi: kural tablosundaki sıra (girdi sırası değil).
_SUBSYSTEM_ORDER: dict[str, int] = {
    name: idx for idx, (name, _apis) in enumerate(_SUBSYSTEM_RULES)
}

# ---------------------------------------------------------------------------
# Entry point tespiti
# ---------------------------------------------------------------------------

_ENTRY_NAMES = frozenset({
    "main", "_main", "entry", "_entry", "start", "_start",
    "WinMain", "DllMain", "module_init", "_mod_init_func",
})

# Ghidra thunk fonksiyon pattern'i
_THUNK_RE = re.compile(r"^thunk_", re.IGNORECASE)

# Dosya adi sanitization icin guvenli olmayan karakterler (POSIX taşınabilir ad kümesi dışı;
# tek tanım çekirdekte: `cikti_agaci.TASINABILIR_DISI_RE`)
_UNSAFE_FILENAME_RE = _ca.TASINABILIR_DISI_RE

# Art arda noktalar ("..") dosya adında kalmaz.
_DOT_RUN_RE = re.compile(r'\.{2,}')

# Kaynak dosya başlığındaki adres satırı (ghidra/headless.py yazar). Çakışan
# dosya adlarını ayırt eden ek buradan alınır.
_ADDRESS_HEADER_RE = re.compile(r"^// Address:\s+(\S+)\s*$", re.MULTILINE)

# Alt sistem başlığındaki bildirimler tanımdan kurulur (B-B1, P18): birimin
# yorum, dizgi ve önişlemci satırı atılmış metninde dosya kapsamında açılan
# `{`'den önceki başlık `... ad(parametreler)` ile bitiyorsa bir tanımdır.
_C_NONCODE_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
_C_PREPROCESSOR_RE = re.compile(r"^[ \t]*#[^\n]*", re.MULTILINE)
_C_SCOPE_RE = re.compile(r"[{};]")
_C_TRAILING_NAME_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*$")
_C_IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")
# Tanım başlığı sayılmayan denetim sözcükleri (dengesiz ayraçtan sonra `if (...) {`).
_C_CONTROL_WORDS = frozenset({"if", "for", "while", "switch", "do", "else", "return", "sizeof"})

# Dosya adı gövdesinin (uzantısız) en çok uzunluğu. Dosya sistemi sınırı 255
# bayt; adres eki, sıra eki ve `.c` için pay kalır. ghidra/headless.py
# fonksiyon adını aynı uzunlukta keser.
_MAX_FILE_STEM_LEN = 200

# Kurucunun kendi yazdığı kaynak dosyaları; fonksiyon dosyaları bu adları alamaz (tek tanım
# çekirdekte: `cikti_agaci.GIRIS_GOVDESI`, `BIRLESIK_GOVDESI`, `KURUCU_GOVDE_RE`).
_ENTRY_FILE_STEM = _ca.GIRIS_GOVDESI
_MERGED_FILE_STEM = _ca.BIRLESIK_GOVDESI
_RESERVED_FILE_STEM_RE = _ca.KURUCU_GOVDE_RE
# Birleşik dosyanın (ve her parçasının) başlığı.
_MERGED_BANNER = (
    "// ==========================================================\n"
    "// Thunks, stubs and small wrapper functions (auto-merged)\n"
    "// ==========================================================\n\n"
)

# Ghidra'nın `undefinedN` tipleri "N bayt, türü bilinmiyor" der (P18 Kalem 3). Kodda Ghidra'nın
# adıyla kalırlar; typedef yalnız kodun ayrıştırılabilmesi içindir, tür iddiası değildir.
# Ghidra'da `undefined` 1 bayttır (eskiden `void*` yazılıyordu: yanlış boyut).
#
# GK-B (2026-11-28): Ghidra'nın öbür yerleşik (BuiltIn) tip adları da burada. Ölçülen: üretilen
# types.h bu adlar (`dword`, `qword`, `byte`, `uint`, `ulong` …) tanımsız olduğu için tek başına
# derlenmiyordu (GERI_KURMA_TASARIM.md §1.2). Her biri Ghidra'nın kendi tanımıdır (boyut ve
# işaret); C'de tam karşılığı olmayan boyutlar (3, 5, 6, 7 bayt) değer genişliği aynı olan
# `_BitInt` ile yazılır (sizeof derleyicinindir; yapı üyesinde dökümden gelen bayt dizisi
# kullanılır). `float10` (x87 80 bit) yazılmaz: hedefte karşılığı olmayabilir.
#
# GK-TK (2026-12-02): `code` Ghidra'da İŞLEV tipidir, işlev işaretçisi değil (karar verici:
# `setCoreType("code",1,TYPE_CODE,false)`, `TypeCode` "the function being pointed to by a function
# pointer"); işlev işaretçisi `code *`'dır. Eskiden `typedef void (*code)(void);` yazılıyordu:
# `(**(code **)X)()` bir kat fazla çözülüyordu (K2'de dört aday yanlış davrandı; GK-E2).
# GK-TK2 (2026-12-02): Ghidra'nın `code`'unun prototipi YOK (`type.cc`: "no prototype attached …
# anonymous function pointers"); `(void)` bizim eklememizdi ve `(*(code *)X)(a, b)` "too many
# arguments" veriyordu (S8'de argümanlı 622 çağrı). Prototipsiz bildirim `()` C23 öncesi
# standartta geçerlidir: derleme dosyaları `-std=c11` yazar (C23'te `()` = `(void)`).
#
# ALT (2026-12-09, CLAUDE.md §11): ürünün C standardı TEK tanım. Kullananlar: `_compile_flags`
# (Makefile, `compile_commands.json`), CMake, `.vscode` (iki dosya), `.clangd` ve
# `gerikurma.birim.DIL_BAYRAGI` (`geri_kurma/compile_commands.json`). Dört üretim noktasını
# `tests/test_gk_b_types_h.py::test_derleme_standardi_dort_noktada_c11` sınar.
C_STANDARD_YEAR = "11"
C_STANDARD = f"c{C_STANDARD_YEAR}"
C_STANDARD_FLAG = f"-std={C_STANDARD}"
GHIDRA_TYPEDEF_LINES: tuple[str, ...] = (
    "// ---- Ghidra undefined type definitions ----",
    "// undefinedN = N bytes of unknown kind (Ghidra). These typedefs only let the",
    "// code parse; they are not type claims.",
    "typedef uint8_t   undefined1;",
    "typedef uint16_t  undefined2;",
    "typedef uint32_t  undefined4;",
    "typedef uint64_t  undefined8;",
    "typedef uint8_t   undefined;",
    "typedef unsigned _BitInt(24) undefined3;",
    "typedef unsigned _BitInt(40) undefined5;",
    "typedef unsigned _BitInt(48) undefined6;",
    "typedef unsigned _BitInt(56) undefined7;",
    "typedef void    code();",
    "",
    "// ---- Ghidra built-in base types (Ghidra's own definitions: size and sign) ----",
    "// 3/5/6/7-byte integers have no C type; _BitInt keeps the value width (the storage",
    "// size is the compiler's).",
    "typedef uint8_t   byte;",
    "typedef int8_t    sbyte;",
    "typedef unsigned char uchar;",
    "typedef uint16_t  word;",
    "typedef int16_t   sword;",
    "typedef unsigned short ushort;",
    "typedef uint32_t  dword;",
    "typedef int32_t   sdword;",
    "typedef unsigned int uint;",
    "typedef uint64_t  qword;",
    "typedef int64_t   sqword;",
    "typedef unsigned long ulong;",
    "typedef long long longlong;",
    "typedef unsigned long long ulonglong;",
    "typedef uint16_t  wchar16;",
    "typedef uint32_t  wchar32;",
    "typedef _BitInt(24) int3;",
    "typedef unsigned _BitInt(24) uint3;",
    "typedef _BitInt(40) int5;",
    "typedef unsigned _BitInt(40) uint5;",
    "typedef _BitInt(48) int6;",
    "typedef unsigned _BitInt(48) uint6;",
    "typedef _BitInt(56) int7;",
    "typedef unsigned _BitInt(56) uint7;",
    "typedef _Float16  float2;",
    "",
)

# GK-B: types.h barındırılan (hosted) hiçbir sistem başlığını içermez. Ölçülen: `<stdint.h>`
# ana makinede SDK başlıklarını çekiyor ve hedefin tipleriyle çakışıyordu (Mac SDK'nın
# `__mbstate_t` birliği ↔ Linux hedefinin `__mbstate_t` yapısı; §1.4 madde 4). Sabit genişlikli
# tipler derleyicinin HEDEF için öntanımlı makrolarından gelir (clang ve GCC her hedefte
# tanımlar); `<stdint.h>` / `<stddef.h>` / `<stdbool.h>`'nin tanımladığı adların aynısı.
FREESTANDING_PRELUDE_LINES: tuple[str, ...] = (
    "// ---- Freestanding prelude: no hosted system header is included ----",
    "// Types come from the compiler's predefined macros for the target triple",
    "// (the names <stdint.h>, <stddef.h> and <stdbool.h> define).",
    "typedef __INT8_TYPE__    int8_t;",
    "typedef __INT16_TYPE__   int16_t;",
    "typedef __INT32_TYPE__   int32_t;",
    "typedef __INT64_TYPE__   int64_t;",
    "typedef __UINT8_TYPE__   uint8_t;",
    "typedef __UINT16_TYPE__  uint16_t;",
    "typedef __UINT32_TYPE__  uint32_t;",
    "typedef __UINT64_TYPE__  uint64_t;",
    "typedef __INT_LEAST8_TYPE__   int_least8_t;",
    "typedef __INT_LEAST16_TYPE__  int_least16_t;",
    "typedef __INT_LEAST32_TYPE__  int_least32_t;",
    "typedef __INT_LEAST64_TYPE__  int_least64_t;",
    "typedef __UINT_LEAST8_TYPE__  uint_least8_t;",
    "typedef __UINT_LEAST16_TYPE__ uint_least16_t;",
    "typedef __UINT_LEAST32_TYPE__ uint_least32_t;",
    "typedef __UINT_LEAST64_TYPE__ uint_least64_t;",
    "typedef __INT_FAST8_TYPE__    int_fast8_t;",
    "typedef __INT_FAST16_TYPE__   int_fast16_t;",
    "typedef __INT_FAST32_TYPE__   int_fast32_t;",
    "typedef __INT_FAST64_TYPE__   int_fast64_t;",
    "typedef __UINT_FAST8_TYPE__   uint_fast8_t;",
    "typedef __UINT_FAST16_TYPE__  uint_fast16_t;",
    "typedef __UINT_FAST32_TYPE__  uint_fast32_t;",
    "typedef __UINT_FAST64_TYPE__  uint_fast64_t;",
    "typedef __INTPTR_TYPE__  intptr_t;",
    "typedef __UINTPTR_TYPE__ uintptr_t;",
    "typedef __INTMAX_TYPE__  intmax_t;",
    "typedef __UINTMAX_TYPE__ uintmax_t;",
    "typedef __SIZE_TYPE__    size_t;",
    "typedef __PTRDIFF_TYPE__ ptrdiff_t;",
    "typedef __WCHAR_TYPE__   wchar_t;",
    "#define INT8_MAX   __INT8_MAX__",
    "#define INT16_MAX  __INT16_MAX__",
    "#define INT32_MAX  __INT32_MAX__",
    "#define INT64_MAX  __INT64_MAX__",
    "#define INT8_MIN   (-INT8_MAX - 1)",
    "#define INT16_MIN  (-INT16_MAX - 1)",
    "#define INT32_MIN  (-INT32_MAX - 1)",
    "#define INT64_MIN  (-INT64_MAX - 1)",
    "#define UINT8_MAX  __UINT8_MAX__",
    "#define UINT16_MAX __UINT16_MAX__",
    "#define UINT32_MAX __UINT32_MAX__",
    "#define UINT64_MAX __UINT64_MAX__",
    "#define INTPTR_MAX __INTPTR_MAX__",
    "#define UINTPTR_MAX __UINTPTR_MAX__",
    "#define SIZE_MAX   __SIZE_MAX__",
    "#define NULL ((void *)0)",
    "#define offsetof(type, member) __builtin_offsetof(type, member)",
    "#define bool _Bool",
    "#define true 1",
    "#define false 0",
    "#define __bool_true_false_are_defined 1",
    "",
)

# Ghidra'nın program bilgisinden (işlemci, adres genişliği, biçim) derleyici hedef üçlüsü.
# Yalnız bu tablodaki eşlemeler yazılır; bilinmeyen birleşimde üçlü yazılmaz (uydurma yok).
# ELF için işletim sistemi baytı okunmuyor: ELF → Linux varsayımı derleme dosyasında yorumla
# yazılır (S8 ve 119'un ELF ikilileri Debian'dır).
_TARGET_TRIPLES: dict[tuple[str, int, str], str] = {
    ("AARCH64", 64, "elf"): "aarch64-unknown-linux-gnu",
    ("x86", 64, "elf"): "x86_64-unknown-linux-gnu",
    ("x86", 32, "elf"): "i386-unknown-linux-gnu",
    ("AARCH64", 64, "macho"): "arm64-apple-macos",
    ("x86", 64, "macho"): "x86_64-apple-macos",
    ("x86", 64, "pe"): "x86_64-pc-windows-msvc",
    ("x86", 32, "pe"): "i386-pc-windows-msvc",
}


def target_triple(program_info: Any) -> str | None:
    """Ghidra `program_info`'dan (processor, address_size, executable_format) hedef üçlüsü."""
    if not isinstance(program_info, dict):
        return None
    processor = program_info.get("processor")
    bits = program_info.get("address_size")
    fmt = str(program_info.get("executable_format") or "").lower()
    if "elf" in fmt:
        family = "elf"
    elif "mach-o" in fmt:
        family = "macho"
    elif "portable executable" in fmt or fmt.startswith("pe"):
        family = "pe"
    else:
        return None
    if not isinstance(processor, str) or isinstance(bits, bool) or not isinstance(bits, int):
        return None
    return _TARGET_TRIPLES.get((processor, bits, family))


_TYPEDEF_FUNC_PTR_NAME_RE = re.compile(r"\(\*([A-Za-z_][A-Za-z0-9_]*)\)")


def _declared_names(lines: tuple[str, ...]) -> frozenset[str]:
    """Önsöz satırlarının tanımladığı adlar (`typedef … ad;`, `#define ad …`)."""
    names: set[str] = set()
    for line in lines:
        text = line.strip()
        if text.startswith("#define "):
            names.add(text.split()[1].split("(", 1)[0])
        elif text.startswith("typedef ") and text.endswith(";"):
            pointer = _TYPEDEF_FUNC_PTR_NAME_RE.search(text)
            if pointer:
                names.add(pointer.group(1))
            else:
                names.add(_C_IDENTIFIER_RE.findall(text[:-1])[-1])
    return frozenset(names)


def _compile_flags(triple: str | None) -> list[str]:
    """Projenin derleme bayrakları: hedef üçlüsü (biliniyorsa) + `-ffreestanding` (GK-B)."""
    flags = [f"--target={triple}"] if triple else []
    return [*flags, "-ffreestanding", C_STANDARD_FLAG, "-w", "-Iinclude"]


# ---------------------------------------------------------------------------
# GK-MÖ1: Mach-O'da içe aktarılan adın C adıyla yazılması
# ---------------------------------------------------------------------------
# Ghidra Mach-O'da içe aktarılan işlevi simge adıyla adlandırır (`_free`); C derleyicisi `_free`
# tanımlayıcısını `__free` simgesine çevirir: bağlanmaz. İçe aktarım tablosundaki (`static/symbols.json`,
# `U` türü) `_X` simgesi kodda C adıyla (`X`; `imza_tablosu.c_adi` tek tanım) yazılır. Yalnız Mach-O;
# çakışmada (C adı projede başka bir şeyin adı) dönüşüm yapılmaz, sayılır. Yorum, dizgi, önişlemci
# satırı, üye adı ve `struct` / `union` / `enum` etiketi değişmez (`// Function:` başlığı Ghidra'nın adı
# olarak kalır). Kural: docs/arge/2026-11-19_mythos/gerikurma/GK-MO1_on_kayit.md §2.
_SYMBOLS_JSON_CANDIDATES = ("symbols.json",)
_IMPORT_SYMBOL_TYPE = "U"
# `function_index.json`: dönüşen taslağın C adı (`birim` Ghidra adını korur) ve sayım alanı.
INDEX_C_NAME_FIELD = "c_adi"
INDEX_IMPORT_RENAME_COUNT = "macho_ice_aktarim_adi"
# Çakışma nedenleri.
IMPORT_CONFLICT_NO_C_NAME = "c_adi_yok"        # `c_adi` C tanımlayıcısı vermiyor
IMPORT_CONFLICT_RESERVED = "ayrilmis_ad"       # anahtar sözcük, `types.h` adı, Ghidra işlev adı
IMPORT_CONFLICT_CODE_NAME = "kodda_ad"         # projenin kodunda dönüşmeyen bir adın adı
_C_TAG_WORDS = frozenset({"struct", "union", "enum"})


@dataclass(frozen=True)
class ImportRenamePlan:
    """Mach-O içe aktarım adı dönüşümü: `_X` -> `X` ve çakışan adlar (`_X` -> neden)."""

    renames: dict[str, str] = field(default_factory=dict)
    conflicts: dict[str, str] = field(default_factory=dict)


def code_identifiers(content: str) -> list[tuple[str, int, int]]:
    """Koddaki tanımlayıcılar (ad, başlangıç, bitiş): yorum, dizgi, önişlemci satırı, üye adı
    (`.` / `->` sonrası) ve `struct` / `union` / `enum` etiketi dışında."""
    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group())

    code = _C_PREPROCESSOR_RE.sub(blank, _C_NONCODE_RE.sub(blank, content))
    found: list[tuple[str, int, int]] = []
    previous, previous_end = "", -1
    for match in _C_IDENTIFIER_RE.finditer(code):
        j = match.start() - 1
        while j >= 0 and code[j] in " \t\r\n":
            j -= 1
        member = j >= 0 and (code[j] == "." or (code[j] == ">" and j >= 1 and code[j - 1] == "-"))
        tag = previous in _C_TAG_WORDS and previous_end == j + 1
        if not member and not tag:
            found.append((match.group(), match.start(), match.end()))
        previous, previous_end = match.group(), match.end()
    return found


def import_symbols(symbols: Any) -> frozenset[str]:
    """`symbols.json`'dan içe aktarım tablosu: `U` (tanımsız) türlü simge adları."""
    records = symbols.get("symbols") if isinstance(symbols, dict) else symbols
    if not isinstance(records, list):
        return frozenset()
    return frozenset(
        str(record["name"]) for record in records
        if isinstance(record, dict) and record.get("type") == _IMPORT_SYMBOL_TYPE
        and isinstance(record.get("name"), str) and record["name"])


def plan_import_renames(
    file_contents: dict[str, str], imports: frozenset[str], fmt: str | None,
    reserved: frozenset[str], ghidra_names: frozenset[str] = frozenset(),
) -> ImportRenamePlan:
    """Hangi içe aktarım adı C adıyla yazılır (saf; GK-MÖ1 kuralı).

    - Biçim Mach-O değilse ya da tablo boşsa plan boştur (çıktı değişmez).
    - Aday: tabloda olup kodda belirteç olarak geçen `_X`; `X = imza_tablosu.c_adi(_X, biçim)`.
    - Çakışma: `X` ayrılmış bir adsa (`reserved`: anahtar sözcük, `types.h` adı; `ghidra_names`:
      Ghidra'nın taslak olmayan işlev adları) ya da kodda kendisi dönüşmeyen bir adsa aday düşer.
      Bir adayın düşmesi başka bir hedefi çakışmalı yapabilir: sabit noktaya kadar yinelenir.
    """
    from karadul.reconstruction.gerikurma import imza_tablosu

    if fmt != imza_tablosu.BICIM_MACHO or not imports:
        return ImportRenamePlan()
    code_names: set[str] = set()
    for content in file_contents.values():
        code_names.update(name for name, _start, _end in code_identifiers(content))
    candidates: dict[str, str] = {}
    conflicts: dict[str, str] = {}
    for symbol in sorted(imports & code_names):
        c_name = imza_tablosu.c_adi(symbol, fmt)
        if c_name is None or not _C_IDENTIFIER_RE.fullmatch(c_name):
            conflicts[symbol] = IMPORT_CONFLICT_NO_C_NAME
        elif c_name in reserved or c_name in ghidra_names:
            conflicts[symbol] = IMPORT_CONFLICT_RESERVED
        else:
            candidates[symbol] = c_name
    changed = True
    while changed:
        changed = False
        staying = code_names - set(candidates)
        for symbol, c_name in sorted(candidates.items()):
            if c_name in staying:
                conflicts[symbol] = IMPORT_CONFLICT_CODE_NAME
                del candidates[symbol]
                changed = True
                break
    return ImportRenamePlan(renames=candidates, conflicts=conflicts)


def rename_identifiers(content: str, renames: dict[str, str]) -> str:
    """Koddaki belirteçleri (`code_identifiers`) `renames`'e göre değiştir; öbür metin aynen kalır."""
    if not renames:
        return content
    parts: list[str] = []
    last = 0
    for name, start, end in code_identifiers(content):
        target = renames.get(name)
        if target is not None:
            parts.append(content[last:start])
            parts.append(target)
            last = end
    if last == 0:
        return content
    parts.append(content[last:])
    return "".join(parts)


# ---------------------------------------------------------------------------
# GK-EÖ1: ELF'te `_` önekli içe aktarılan veri adının C adıyla yazılması (bayrak arkasında)
# ---------------------------------------------------------------------------
# Ghidra ELF'te içe aktarılan veriyi (`stderr`; dinamik simge tablosunda tanımsız, işlev değil) türü
# bilinmediği için değer erişiminde erişim genişliği önekiyle yazar (`_stderr`); adresini `&stderr`
# diye yazar. `_stderr` C'de `_stderr` simgesine başvurur, kitaplıkta `stderr` var: bağlanmaz. Kural:
# `_X` -> `X` yalnız biçim ELF iken, `X` içe aktarım tablosunda (`symbols.json`, `U`) ve Ghidra'nın
# işlev adı değilken (veri), `_X` programın kendi adı değilken (simge tablosu, Ghidra veri / işlev adı:
# yerel `_x` statik değişkenine dokunulmaz) ve `X` kodda `&X` dışında geçmiyorken (aynı nesnenin adresi
# dışındaki her kullanım başka bir şey olabilir: çakışma). Tek alt çizgi soyulur (`___a` -> `__a`).
# Öntanım kapalı: `binary_reconstruction.elf_ice_veri_adi` (yalnız "c_adi" açık; alan yoksa kapalı).
# Kural: docs/arge/2026-11-19_mythos/gerikurma/GK-EO1_on_kayit.md §2.
ELF_DATA_NAME_SETTING = "elf_ice_veri_adi"
ELF_DATA_NAME_OFF = "kapali"
ELF_DATA_NAME_C = "c_adi"
ELF_DATA_NAME_MODES = (ELF_DATA_NAME_OFF, ELF_DATA_NAME_C)
FORMAT_ELF = "elf"              # `imza_tablosu.BICIM_ELF` (tek tanım orada; testle eşitliği sınanır)
_GHIDRA_DATA_JSON_CANDIDATES = ("ghidra_data.json",)
# `function_index.json` sayım alanı ve çakışma nedenleri.
INDEX_ELF_DATA_RENAME_COUNT = "elf_ice_veri_adi"
IMPORT_CONFLICT_PROGRAM_NAME = "program_adi"       # `_X` programın kendi adı
IMPORT_CONFLICT_PLAIN_USE = "adres_disi_kullanim"  # `X` kodda `&X` dışında geçiyor


def elf_import_data_names(imports: frozenset[str], function_names: frozenset[str]) -> frozenset[str]:
    """İçe aktarılan VERİ adları: içe aktarım tablosunda olup Ghidra'nın işlev adı olmayanlar."""
    return frozenset(imports - function_names)


def _address_only_names(file_contents: dict[str, str], names: frozenset[str]) -> frozenset[str]:
    """`names`'ten kodda yalnız `&X` biçiminde geçenler (ya da hiç geçmeyenler)."""
    other: set[str] = set()
    for content in file_contents.values():
        for name, start, _end in code_identifiers(content):
            if name not in names or name in other:
                continue
            j = start - 1
            while j >= 0 and content[j] in " \t\r\n":
                j -= 1
            if not (j >= 0 and content[j] == "&" and not (j >= 1 and content[j - 1] == "&")):
                other.add(name)
    return frozenset(names - other)


def plan_elf_data_renames(
    file_contents: dict[str, str], imports: frozenset[str], data_names: frozenset[str],
    fmt: str | None, reserved: frozenset[str], program_names: frozenset[str] = frozenset(),
) -> ImportRenamePlan:
    """Hangi `_X` içe aktarılan veri adı `X` diye yazılır (saf; GK-EÖ1 kuralı).

    - Biçim ELF değilse ya da veri kümesi boşsa plan boştur.
    - Aday: kodda belirteç olarak geçen `_X`; `X` `data_names`'te ve içe aktarım tablosunda (`imports`).
    - Düşer: `_X` programın kendi adı (`imports`, `program_names`: simge tablosu, Ghidra veri / işlev
      adları) -> `program_adi`; `X` ayrılmış ad (`reserved`) -> `ayrilmis_ad`; `X` kodda `&X` dışında
      geçiyor -> `adres_disi_kullanim`. Kaynak adlar program adı olmadığından zincir oluşmaz.
    """
    if fmt != FORMAT_ELF or not data_names:
        return ImportRenamePlan()
    code_names: set[str] = set()
    for content in file_contents.values():
        code_names.update(name for name, _start, _end in code_identifiers(content))
    candidates: dict[str, str] = {}
    conflicts: dict[str, str] = {}
    for symbol in sorted(code_names):
        target = symbol[1:]
        if not symbol.startswith("_") or target not in data_names or target not in imports:
            continue
        if symbol in imports or symbol in program_names:
            conflicts[symbol] = IMPORT_CONFLICT_PROGRAM_NAME
        elif target in reserved:
            conflicts[symbol] = IMPORT_CONFLICT_RESERVED
        else:
            candidates[symbol] = target
    clean = _address_only_names(file_contents, frozenset(candidates.values()) & frozenset(code_names))
    for symbol, target in sorted(candidates.items()):
        if target in code_names and target not in clean:
            conflicts[symbol] = IMPORT_CONFLICT_PLAIN_USE
            del candidates[symbol]
    return ImportRenamePlan(renames=candidates, conflicts=conflicts)

# Ghidra'nın thunk olarak işaretlediği fonksiyonlar (içe aktarım taslakları, başka
# fonksiyona atlama) programın kendi kodu değildir; raporun fonksiyon sayısı da
# (`ghidra_function_count`, P16a) onları saymaz. Proje ağacında ayrı ve etiketli
# bir dizinde tek dosyada (gerekirse parçalı) toplanırlar (P18).
# Dizin ve birleşik dosyanın gövdesi aynı ad (tek tanım çekirdekte: `cikti_agaci.TASLAK_DIZIN_ADI`;
# çekirdeğin `BIRLESIK_RE`'si de bu adı birleşik dosya gövdesi sayar).
_THUNK_DIR = _ca.TASLAK_DIZIN_ADI
_THUNK_FILE_STEM = _ca.TASLAK_DIZIN_ADI
_THUNK_BANNER = (
    "// ==========================================================\n"
    "// Thunk functions (Ghidra is_thunk): import stubs and jumps to\n"
    "// another function. Not the program's own code; kept apart so\n"
    "// the program-function count matches the analysis report.\n"
    "// ==========================================================\n\n"
)

# Adres eki bundan uzunsa (beklenmeyen başlık) özet eki kullanılır.
_MAX_ADDRESS_SUFFIX_LEN = 32
# Başlıkta adres yoksa kullanılan özet ekinin (sha1, onaltılık) uzunluğu.
_HASH_SUFFIX_LEN = 8

# Hata iletisinde örnek olarak adı yazılan fonksiyon sayısı.
_ERROR_EXAMPLE_LIMIT = 5

# ---------------------------------------------------------------------------
# Adres sırasına dayalı yerleşim (bayrak arkasında; öntanımlı kapalı)
# ---------------------------------------------------------------------------
# Sayılar (dolgu eşiği, hizalama) burada DEĞİL, `karadul/config.py`'de
# `BinaryReconstructionConfig.address_placement_*` alanlarında tanımlıdır.

# Yerleşim stratejilerinin adları (README, placement.json ve sonuç nesnesinde).
PLACEMENT_API_COMMUNITY = "api_community"      # API kuralları + çağrı grafı toplulukları
PLACEMENT_ADDRESS_PADDING = "address_padding"  # adres sırası + dolgu sınırı

# Adres yerleşimi istendiği hâlde eski yerleşime dönülmesinin nedenleri.
FALLBACK_INVALID_PARAMETERS = "invalid_parameters"   # 0 < eşik < hizalama değil
FALLBACK_NO_FUNCTION_DATA = "no_function_data"       # fonksiyon listesi (adres, boyut) okunamadı
FALLBACK_NO_ADDRESSED_UNIT = "no_addressed_unit"     # hiçbir birimin adresi listede yok
FALLBACK_NO_PADDING_SIGNAL = "no_padding_signal"     # [eşik, hizalama) aralığında hiç dolgu yok

# Adres dilimi gruplarının adı: `addr_<dilimin ilk fonksiyonunun adresi>`; adresi
# okunamayan ya da fonksiyon listesinde olmayan birimler tek grupta toplanır.
_ADDRESS_GROUP_PREFIX = "addr_"
_ADDRESS_UNKNOWN_GROUP = _ADDRESS_GROUP_PREFIX + "unknown"

# Ghidra'nın bellek bloğu izin dizgisinde ("r-x") yürütme izni.
_EXECUTE_PERMISSION = "x"

# Çalışma alanında (`static/`) fonksiyon listesinin ve bellek bloklarının yeri.
_FUNCTIONS_JSON_CANDIDATES = ("ghidra_functions.json", "ghidra_output/functions.json")
_PROGRAM_INFO_JSON_CANDIDATES = (
    "ghidra_combined_results.json", "ghidra_output/combined_results.json",
)
_PLACEMENT_REPORT_NAME = "placement.json"
_PLACEMENT_REPORT_SCHEMA = "karadul-placement/1"

# ÇA-B: adres <-> dosya dizini (proje kökünde; şema `cikti_agaci.SEMA`, tasarım §6).
FUNCTION_INDEX_NAME = "function_index.json"
# Dizine yazılacak ad o birimin kodundaki işlev tanımının adı değilse ad yazılmaz (ÇA-B hükmü 4).
INDEX_NAME_NOT_IN_CODE = "ad_kodda_yok"
# ÖL-10 tembel kip (OL10_TASARIM §4.1): `static/tembel_durum.json` + sıra dosyası (JSON Lines;
# satır `{"a": adres, "b": basamak, "s": sınıf, "d": durum}`). Decompile edilmemiş işlev dizinde
# `dosya: null`, `neden` = sıra dosyasındaki `d` (`ertelendi:secilmedi` …).
_LAZY_STATE_FILE = "tembel_durum.json"
_LAZY_QUEUE_FIELD = "sira_dosyasi"
_LAZY_QUEUE_DEFAULT = "tembel_sira.jsonl"
_LAZY_ADDRESS_FIELD = "a"
_LAZY_STATUS_FIELD = "d"
_LAZY_DECOMPILED = "decompile_edildi"
_GO_FUNCTIONS_JSON = "go_functions.json"


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_name_records(reconstructed: Path) -> dict[int, Any]:
    """Köken kaydından adres -> `cikti_agaci.AdKaydi` (ÇA-B; tasarım §1.3, CA-A notu 2).

    Ad haritasından (`out/naming_map.json`) DEĞİL: kurucu ondan önce koşar. Okunan, sırayla:
    c_namer katmanları `reconstructed/src/naming_map.json`, `src_iter<N>/naming_map.json` (N
    sayısal sırayla) `global` bölümü + kardeş `naming_provenance.json` `global` kaydı; birleştirici
    kararları aynı köken kayıtlarının ve `reconstructed/name_merger_provenance*.json`'ın
    `name_merger.decisions` bölümü. Kural `cikti_agaci.koken_kayitlari_kur`'da (saf).
    """
    from karadul.core.naming_labels import NAMING_PROVENANCE_FILE, PROVENANCE_GLOBAL
    from karadul.reconstruction import cikti_agaci as ca

    harita_adi = "naming_map.json"
    yineleme_oneki = "src_iter"
    maps = [reconstructed / "src" / harita_adi] if (reconstructed / "src" / harita_adi).is_file() else []
    iterations = sorted(
        (p for p in reconstructed.glob(f"{yineleme_oneki}*") if (p / harita_adi).is_file()),
        key=lambda p: (int(p.name[len(yineleme_oneki):])
                       if p.name[len(yineleme_oneki):].isdigit() else -1),
    )
    maps += [p / harita_adi for p in iterations]

    def section(data: Any, *keys: str) -> Any:
        for key in keys:
            data = data.get(key) if isinstance(data, dict) else None
        return data

    layers = [
        (section(_read_json(m), PROVENANCE_GLOBAL),
         section(_read_json(m.parent / NAMING_PROVENANCE_FILE), PROVENANCE_GLOBAL))
        for m in maps
    ]
    decision_paths = [m.parent / NAMING_PROVENANCE_FILE for m in maps]
    decision_paths += sorted(reconstructed.glob("name_merger_provenance*.json"))
    decisions = [section(_read_json(p), ca.KOKEN_BIRLESTIRICI, ca.KOKEN_KARARLAR)
                 for p in decision_paths]
    return ca.koken_kayitlari_kur(layers, decisions)


def _read_lazy_states(static_dir: Path | None) -> dict[int, str]:
    """Tembel kipte decompile edilmemiş işlevler: adres -> durum (`ertelendi:…`, `basarisiz`).

    `static/tembel_durum.json` yoksa (kip kapalı) boş sözlük: dizin bu kayıtları hiç yazmaz.
    """
    from karadul.reconstruction.cikti_agaci import adres_coz

    if static_dir is None:
        return {}
    state = _read_json(static_dir / _LAZY_STATE_FILE)
    if not isinstance(state, dict):
        return {}
    queue_name = state.get(_LAZY_QUEUE_FIELD)
    queue = static_dir / (queue_name if isinstance(queue_name, str) and queue_name
                          else _LAZY_QUEUE_DEFAULT)
    out: dict[int, str] = {}
    try:
        lines = queue.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        status = row.get(_LAZY_STATUS_FIELD)
        raw = row.get(_LAZY_ADDRESS_FIELD)
        address = raw if isinstance(raw, int) and not isinstance(raw, bool) else adres_coz(raw)
        if address is None or not isinstance(status, str) or status == _LAZY_DECOMPILED:
            continue
        out[address] = status
    return out


@dataclass(frozen=True)
class MemoryBlock:
    """Ghidra bellek bloğu: [start, end] (uç dahil), ad ve yürütme izni."""

    start: int
    end: int
    name: str
    executable: bool


@dataclass(frozen=True)
class FunctionGap:
    """Adres sırasındaki bir fonksiyon ve önündeki dolgu.

    `gap`: bir önceki fonksiyonun bitişinden bu fonksiyonun başına kadarki bayt
    (negatif: gövdeler örtüşüyor). Önceki fonksiyon başka bloktaysa, fonksiyon
    sıranın başındaysa ya da blok yürütülebilir değilse `None`: orada dolgu
    kuralı işlemez.
    """

    address: int
    size: int
    block: int | None        # `blocks` içindeki sıra; hiçbir blokta değilse None
    gap: int | None
    block_changed: bool      # önceki fonksiyon başka blokta (sıranın başı: False)


@dataclass(frozen=True)
class AddressSlice:
    """Adres sırasında bitişik bir fonksiyon dilimi."""

    start: int               # ilk fonksiyonun adresi
    end: int                 # son fonksiyonun bitişi (dışında)
    block: int | None
    functions: int


@dataclass
class AddressLayout:
    """Fonksiyon listesinin dilimlenmesi ve sayımları."""

    slice_of: dict[int, int]          # fonksiyon adresi -> `slices` içindeki sıra
    slices: list[AddressSlice]
    padding_cuts: int = 0             # dolgu eşiği geçildiği için konan sınır
    block_cuts: int = 0               # bellek bloğu değiştiği için konan sınır
    signal_gaps: int = 0              # [eşik, hizalama) aralığındaki dolgu
    measured_gaps: int = 0            # dolgusu ölçülen ardışık çift

    @property
    def has_padding_signal(self) -> bool:
        return self.signal_gaps > 0


def parse_memory_blocks(raw_blocks: Any) -> list[MemoryBlock]:
    """`program_info.memory_blocks` listesinden adreslenebilir blokları çıkar.

    Başlangıcı ya da bitişi düz onaltılık olmayan bloklar (Ghidra'nın yüklenmeyen
    "ad::ofset" blokları) ve bozuk kayıtlar atlanır. Sonuç başlangıç adresine göre
    sıralıdır.
    """
    blocks: list[MemoryBlock] = []
    if not isinstance(raw_blocks, list):
        return blocks
    for raw in raw_blocks:
        if not isinstance(raw, dict):
            continue
        start = _parse_hex(raw.get("start"))
        end = _parse_hex(raw.get("end"))
        if start is None or end is None or end < start:
            continue
        permissions = raw.get("permissions")
        blocks.append(MemoryBlock(
            start=start, end=end, name=str(raw.get("name", "")),
            executable=isinstance(permissions, str) and _EXECUTE_PERMISSION in permissions,
        ))
    blocks.sort(key=lambda b: (b.start, b.end, b.name))
    return blocks


def _parse_hex(value: Any) -> int | None:
    """Onaltılık adres dizgisini tam sayıya çevir; çevrilemiyorsa None."""
    if isinstance(value, bool) or not isinstance(value, str):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def definition_signatures(content: str) -> list[tuple[str, str]]:
    """Kaynak metinde dosya kapsamında tanımlanan fonksiyonlar: (ad, imza).

    İmza, tanımın `{`'den önceki başlığıdır (yorumlar atılmış, boşluklar tek boşluğa
    indirgenmiş): `int fclose(FILE *__stream)`. Son `)`'nin eşi olan `(` geriye doğru
    sayılarak bulunur (parametrede işlev göstericisi olabilir). Ad geçerli bir C
    tanımlayıcısı değilse ya da denetim sözcüğüyse tanım sayılmaz.
    """
    code = _C_PREPROCESSOR_RE.sub(" ", _C_NONCODE_RE.sub(" ", content))
    found: list[tuple[str, str]] = []
    depth = 0
    boundary = 0
    for match in _C_SCOPE_RE.finditer(code):
        ch = match.group()
        if ch == "{":
            if depth == 0:
                header = " ".join(code[boundary:match.start()].split())
                name = _definition_header_name(header)
                if name is not None:
                    found.append((name, header))
            depth += 1
        elif ch == "}":
            depth = max(depth - 1, 0)
            if depth == 0:
                boundary = match.end()
        elif depth == 0:
            boundary = match.end()
    return found


def _definition_header_name(header: str) -> str | None:
    """`... ad(parametreler)` biçiminde biten başlıktaki `ad`; değilse None."""
    if not header.endswith(")"):
        return None
    depth = 0
    for i in range(len(header) - 1, -1, -1):
        if header[i] == ")":
            depth += 1
        elif header[i] == "(":
            depth -= 1
            if depth == 0:
                match = _C_TRAILING_NAME_RE.search(header, 0, i)
                if match is None:
                    return None
                name = match.group(1)
                if not _C_IDENTIFIER_RE.fullmatch(name) or name in _C_CONTROL_WORDS:
                    return None
                return name
    return None


def _block_index(address: int, blocks: list[MemoryBlock]) -> int | None:
    """Adresi içeren bloğun sırası (bloklar başlangıca göre sıralı); yoksa None."""
    low, high = 0, len(blocks) - 1
    found: int | None = None
    while low <= high:
        mid = (low + high) // 2
        if blocks[mid].start <= address:
            found = mid
            low = mid + 1
        else:
            high = mid - 1
    if found is not None and address <= blocks[found].end:
        return found
    return None


def function_gaps(
    functions: dict[int, int], blocks: list[MemoryBlock],
) -> list[FunctionGap]:
    """Fonksiyonları (adres -> boyut) adres sırasına diz; her birinin önündeki dolguyu ver.

    Dolgu yalnız aynı bloktaki ardışık iki fonksiyon arasında ve blok
    yürütülebilirse ölçülür. Blok bilgisi yoksa (`blocks` boş) bütün fonksiyonlar
    tek, yürütülebilir blokta sayılır. Yürütülemeyen blok (Ghidra'nın dış
    fonksiyon yer tutucularını koyduğu `EXTERNAL`) gerçek kod taşımaz; oradaki
    aralıklar dolgu değildir.
    """
    out: list[FunctionGap] = []
    previous: FunctionGap | None = None
    for address in sorted(functions):
        size = functions[address]
        block = _block_index(address, blocks) if blocks else None
        gap: int | None = None
        changed = False
        if previous is not None:
            changed = block != previous.block
            measurable = block is None or blocks[block].executable
            if not changed and measurable:
                gap = address - (previous.address + previous.size)
        current = FunctionGap(address, size, block, gap, changed)
        out.append(current)
        previous = current
    return out


def slice_by_padding(
    functions: dict[int, int], blocks: list[MemoryBlock],
    threshold: int, alignment: int,
) -> AddressLayout:
    """Adres sırasındaki fonksiyonları bitişik dilimlere böl.

    Yeni dilim şu iki durumda başlar:
      * fonksiyon bir öncekinden farklı bellek bloğundadır (PLT, `.text`,
        `EXTERNAL` ... ayrı kalır);
      * önündeki dolgu `threshold` baytı bulur (yürütülebilir blokta).

    `alignment` dilimlemeyi değiştirmez; yalnız sinyal sayımının üst ucudur:
    `signal_gaps`, `threshold <= dolgu < alignment` olan çiftlerin sayısıdır.
    Bu bantta hiç dolgu yoksa ikilide dolgu sinyali yoktur (`has_padding_signal`).
    """
    layout = AddressLayout(slice_of={}, slices=[])
    members: list[FunctionGap] = []

    def close() -> None:
        if members:
            last = members[-1]
            layout.slices.append(AddressSlice(
                start=members[0].address, end=last.address + last.size,
                block=members[0].block, functions=len(members),
            ))
            members.clear()

    for item in function_gaps(functions, blocks):
        if item.block_changed:
            layout.block_cuts += 1
            close()
        elif item.gap is not None:
            layout.measured_gaps += 1
            if threshold <= item.gap < alignment:
                layout.signal_gaps += 1
            if item.gap >= threshold:
                layout.padding_cuts += 1
                close()
        layout.slice_of[item.address] = len(layout.slices)
        members.append(item)
    close()
    return layout


@dataclass
class _PlacementPlan:
    """`build()` için yerleşim kararı (yalnız adres yerleşimi istendiğinde kurulur)."""

    strategy: str                           # fiilen uygulanan strateji
    fallback_reason: str = ""               # eski yerleşime dönüldüyse nedeni
    unit_group: dict[str, str] = field(default_factory=dict)   # birim anahtarı -> grup adı
    report: dict[str, Any] = field(default_factory=dict)       # placement.json içeriği

    @property
    def by_address(self) -> bool:
        return self.strategy == PLACEMENT_ADDRESS_PADDING


# ---------------------------------------------------------------------------
# Sonuc dataclass
# ---------------------------------------------------------------------------


@dataclass
class CProjectBuildResult:
    success: bool
    files_written: int = 0
    subsystems_found: int = 0
    functions_merged: int = 0
    errors: list[str] = field(default_factory=list)
    # Değişmez denetimi: girdideki fonksiyon (kaynak dosya) sayısı; çıktıda
    # tam bir kez yer alan, hiç yer almayan ve birden çok yer alan sayıları.
    functions_total: int = 0
    functions_placed: int = 0
    functions_missing: int = 0
    functions_duplicated: int = 0
    # Fiilen uygulanan yerleşim stratejisi; adres yerleşimi istendiği hâlde eski
    # yerleşime dönüldüyse nedeni (dönülmediyse boş).
    placement_strategy: str = PLACEMENT_API_COMMUNITY
    placement_fallback_reason: str = ""
    # Ghidra'nın thunk işaretlediği birimler (`src/import_thunks/`); Ghidra fonksiyon
    # listesi okunamadıysa None (bilinmiyor; 0 yazılmaz).
    thunks_separated: int | None = None
    # ÇA-B: `function_index.json`'da dosyası olan işlev sayısı ve adı addan gelen dosya sayısı
    # (dizinin `sayim.fonksiyon` / `sayim.adi_addan_gelen_dosya`); dizin yazılamadıysa None.
    index_functions: int | None = None
    named_files: int | None = None


class _BuildLedger:
    """Bir kurulumda yazılan dosyaların ve fonksiyon yerleşiminin defteri.

    Yollar harf katlanmış (casefold) anahtarla tutulur: yalnız harf
    büyüklüğüyle ayrılan iki ad aynı dosya sayılır. Böylece güvence,
    kurulumun yapıldığı dosya sisteminin harf duyarlılığına bağlı kalmaz.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        # casefold(göreli yol) -> diske yazılan göreli yol
        self.files: dict[str, str] = {}
        # casefold(göreli yol) -> o yola her yazışta konan birimler
        self.file_units: dict[str, list[tuple[str, ...]]] = defaultdict(list)
        # birim anahtarı -> yazıldığı göreli yollar
        self.placements: dict[str, list[str]] = defaultdict(list)

    def write(self, path: Path, text: str, units: tuple[str, ...] = (),
              encoding: str | None = None) -> None:
        """Dosyayı yaz; `units` bu dosyaya konan fonksiyonların anahtarlarıdır.

        `encoding` verilmezse eski davranış (yerel öntanım); dizin dosyası UTF-8 ister (ÇA-B).
        """
        rel = path.relative_to(self.root).as_posix()
        key = rel.casefold()
        path.write_text(text, encoding=encoding)
        self.files[key] = rel
        if units:
            self.file_units[key].append(units)
            for unit in units:
                self.placements[unit].append(rel)

    @property
    def files_written(self) -> int:
        """Diskteki ayrı dosya sayısı (aynı yola iki yazış bir sayılır)."""
        return len(self.files)


# ---------------------------------------------------------------------------
# Ana builder sinifi
# ---------------------------------------------------------------------------


class CProjectBuilder:
    """Decompile edilmis C dosyalarindan organize IDE projesi olusturur."""

    # Tek dosyada max satir — asarsa bol
    MAX_LINES_PER_FILE = 5000
    # Bu satir sayisindan kucuk fonksiyonlar "kucuk" sayilir
    SMALL_FUNC_THRESHOLD = 10

    def __init__(self, config) -> None:
        self._config = config

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def build(
        self,
        source_dir: Path,
        output_dir: Path,
        workspace=None,
        algorithm_results=None,
    ) -> CProjectBuildResult:
        """Organize C projesi olustur.

        Args:
            source_dir: Decompile edilmis *.c dosyalarinin bulundugu dizin.
            output_dir: Proje cikti dizini.
            workspace: Karadul Workspace nesnesi (opsiyonel, call graph icin).
            algorithm_results: Algoritma tespit sonuclari (opsiyonel).

        Returns:
            CProjectBuildResult
        """
        errors: list[str] = []
        functions_merged = 0

        output_dir.mkdir(parents=True, exist_ok=True)
        ledger = _BuildLedger(output_dir)

        # -- C dosyalarini topla -------------------------------------------
        c_files = sorted(source_dir.rglob("*.c"))
        if not c_files:
            return CProjectBuildResult(success=False, errors=["C dosyasi bulunamadi"])

        # Her kaynak dosya bir birimdir (bir fonksiyon). Sözlükler birim
        # anahtarıyla tutulur: anahtar dosya gövdesidir (stem); aynı gövde alt
        # dizinlerde yinelenirse göreli yol anahtar olur, hiçbir dosya ötekini ezmez.
        file_contents: dict[str, str] = {}   # birim anahtarı -> content
        file_lines: dict[str, int] = {}      # birim anahtarı -> line count
        for cf, stem in self._unit_keys(c_files, source_dir):
            content = cf.read_text(errors="replace")
            file_contents[stem] = content
            file_lines[stem] = content.count("\n") + 1

        # -- GK-MÖ1: Mach-O içe aktarım adları C adıyla (hiçbir dosya yazılmadan) --
        # `types.h` burada bir kez kurulur (çakışma denetimi onun adlarını ister); 3. adım onu yazar.
        # Birimler dönüşmüş metinle sürer; satır sayısı değişmez. Mach-O değilse plan boştur.
        types_content = self._build_types_h(source_dir, workspace)
        import_plan = self._plan_import_renames(file_contents, workspace, types_content)
        renamed_units: dict[str, str] = {}
        if import_plan.renames:
            for stem in sorted(file_contents):
                for name, _sig in definition_signatures(file_contents[stem]):
                    if name in import_plan.renames:
                        renamed_units[stem] = import_plan.renames[name]
                file_contents[stem] = rename_identifiers(file_contents[stem], import_plan.renames)
        # -- GK-EÖ1: ELF içe aktarılan veri adı (`_X` -> `X`); bayrak kapalıyken plan boş, metin aynı --
        elf_data_plan = self._plan_elf_data_renames(file_contents, workspace, types_content)
        if elf_data_plan.renames:
            for stem in sorted(file_contents):
                file_contents[stem] = rename_identifiers(file_contents[stem], elf_data_plan.renames)

        # -- Call graph yukle -----------------------------------------------
        call_graph = self._load_call_graph(workspace)
        nodes: dict[str, dict] = call_graph.get("nodes", {}) if call_graph else {}
        edges: list[dict] = call_graph.get("edges", []) if call_graph else []
        program_name = call_graph.get("program", "unknown") if call_graph else "unknown"

        # -- Subsystem siniflandirma ----------------------------------------
        # func_name -> subsystem. Düğümler anahtar (adres) sırasıyla dolaşılır:
        # aynı adı taşıyan birden çok düğümde sonuç girdi sırasına bağlı kalmaz.
        func_subsystem: dict[str, str] = {}
        for _addr, node in sorted(nodes.items(), key=lambda item: item[0]):
            name = node.get("name", "")
            callees = node.get("callees", [])
            subsys = self._classify_subsystem(name, callees)
            func_subsystem[name] = subsys

        # Dosya stem'lerini de siniflandir (call graph'ta olmayanlari dahil)
        for stem in file_contents:
            if self._unit_name(stem) not in func_subsystem:
                func_subsystem[self._unit_name(stem)] = "misc"

        # -- Community-based fallback (misc fonksiyonlar icin) ---------------
        if call_graph:
            community_map = self._detect_communities(call_graph)
            for fname, subsys in list(func_subsystem.items()):
                if subsys == "misc" and fname in community_map:
                    func_subsystem[fname] = community_map[fname]

        # -- Entry point'leri ayir ------------------------------------------
        entry_stems: list[str] = []
        for stem in file_contents:
            name = self._unit_name(stem)
            if name in _ENTRY_NAMES or name.lower() in {"main", "_main", "entry"}:
                entry_stems.append(stem)

        # -- Adres sırasına dayalı yerleşim (bayrak kapalıyken plan None) ----
        # Plan yalnız `enable_address_placement` açıkken kurulur. Adres yerleşimi
        # uygulanırsa grup adını birimin adres dilimi verir; uygulanamazsa
        # (`fallback_reason`) yukarıdaki eski sınıflandırma geçerli kalır.
        # Giriş noktaları iki yerleşimde de `main.c`'ye yazılır; gruba girmez.
        placement = self._plan_address_placement(file_contents, entry_stems, workspace)
        by_address = placement is not None and placement.by_address

        # -- Thunk birimleri (Ghidra is_thunk) ayrı dizine -------------------
        # Giriş noktası thunk olsa da main.c'de kalır. Thunk bilgisi yoksa (None)
        # yerleşim eskisi gibidir.
        thunk_addresses = self._load_thunk_addresses(workspace)
        thunk_stems: list[str] = []
        if thunk_addresses is not None:
            thunk_stems = sorted(
                stem for stem, content in file_contents.items()
                if stem not in entry_stems
                and self._unit_address(content) in thunk_addresses
            )
        thunk_set = set(thunk_stems)
        # Thunk olan giriş noktaları main.c'de kalır ama thunk sayısına girer (rapor
        # Ghidra'nın is_thunk'ını sayıyor).
        entry_thunks = (
            sum(1 for stem in entry_stems
                if self._unit_address(file_contents[stem]) in thunk_addresses)
            if thunk_addresses is not None else 0
        )

        # -- Kucuk fonksiyon tespiti ----------------------------------------
        small_funcs: dict[str, list[str]] = defaultdict(list)  # subsystem -> [stem, ...]
        normal_funcs: dict[str, list[str]] = defaultdict(list)  # subsystem -> [stem, ...]

        for stem, content in file_contents.items():
            if stem in entry_stems or stem in thunk_set:
                continue  # entry point'ler ve thunk'lar ayri
            lines = file_lines[stem]
            name = self._unit_name(stem)
            if by_address:
                subsys = placement.unit_group[stem]
            else:
                subsys = func_subsystem.get(name, "misc")
            is_thunk = bool(_THUNK_RE.match(name))
            if is_thunk or lines < self.SMALL_FUNC_THRESHOLD:
                small_funcs[subsys].append(stem)
            else:
                normal_funcs[subsys].append(stem)

        # -- Dizin yapisi olustur -------------------------------------------
        src_dir = output_dir / "src"
        include_dir = output_dir / "include"
        analysis_dir = output_dir / "analysis"
        vscode_dir = output_dir / ".vscode"

        for d in [src_dir, include_dir, analysis_dir, vscode_dir]:
            d.mkdir(parents=True, exist_ok=True)

        active_subsystems: set[str] = set()
        for subsys in set(list(normal_funcs.keys()) + list(small_funcs.keys())):
            if normal_funcs.get(subsys) or small_funcs.get(subsys):
                active_subsystems.add(subsys)

        # Dosya adları proje genelinde ve harf duyarsız olarak benzersiz atanır.
        file_stems = self._assign_file_stems(
            [stem for stems in normal_funcs.values() for stem in stems],
            file_contents,
        )

        # -- Düzen (ÇA-C; `binary_reconstruction.cikti_agaci_duzeni`) ----------
        # Kümeleme bütün işlevlerde hesaplandı; her birimin `kume` düzenindeki yolu YAZIMDAN
        # ÖNCE kaydedilir (hüküm 5). `ad` düzeninde yol planı çekirdekten gelir (dizin dosyası
        # yazımdan önce kurulur); uygun adlı işlevler kümeden sonra çekilir. Plan ya da dizin
        # kurulamazsa hiçbir dosya yazılmadan `kume` düzenine düşülür (hüküm 7).
        layout, fallback_reason = self._tree_layout()
        if fallback_reason is not None:
            errors.append(
                f"cikti_agaci_duzeni: {fallback_reason}; {_ca.DUZEN_KUME} düzeni uygulandı")
        kume_paths = self._kume_paths(
            entry_stems, active_subsystems, normal_funcs, small_funcs, thunk_stems,
            file_stems, file_contents,
        )
        moved: dict[str, str] = {}          # birim -> `ad` düzeninde addan türemiş yol
        layout_index: dict[str, Any] | None = None
        if layout == _ca.DUZEN_AD:
            try:
                layout_index = self._build_function_index(
                    file_contents, None, workspace, program_name,
                    kume_paths=kume_paths, duzen=_ca.DUZEN_AD,
                )
                moved = self._moved_units(layout_index, kume_paths)
            except Exception as exc:  # noqa: BLE001 - plan kurulamazsa `kume`'ye düşülür, kayda geçer
                layout_index, moved = None, {}
                fallback_reason = f"ad_plani_kurulamadi:{type(exc).__name__}: {exc}"
                logger.error("cikti_agaci_duzeni=ad uygulanamadı: %s", exc)
                errors.append(
                    f"cikti_agaci_duzeni={_ca.DUZEN_AD} uygulanamadı, {_ca.DUZEN_KUME} "
                    f"düzenine düşüldü: {type(exc).__name__}: {exc}")
        leaving = set(moved)

        # -- 1. Entry point dosyasi -----------------------------------------
        if entry_stems:
            main_parts = []
            for stem in entry_stems:
                main_parts.append(f"// === {stem} ===\n")
                main_parts.append(file_contents[stem])
                main_parts.append("\n")
            ledger.write(
                src_dir / f"{_ENTRY_FILE_STEM}.c", "".join(main_parts),
                tuple(entry_stems),
            )

        # -- 2. Subsystem dizinleri ve dosyalari ----------------------------
        # `ad` düzeninde kendi yoluna çekilen birim (`leaving`) küme dizinine yazılmaz; bütün
        # birimleri çekilen küme dizini açılmaz. `kume` düzeninde `leaving` boştur.
        present_subsystems: set[str] = set()
        for subsys in sorted(active_subsystems):
            subsys_dir = src_dir / f"subsystem_{subsys}"
            stays = [stem for stem in normal_funcs.get(subsys, []) if stem not in leaving]
            smalls = small_funcs.get(subsys, [])
            kept_smalls = [stem for stem in smalls if stem not in leaving]
            if not stays and not kept_smalls:
                continue
            present_subsystems.add(subsys)
            subsys_dir.mkdir(exist_ok=True)

            # Normal (buyuk) fonksiyonlar: dosya başına bir fonksiyon. Fonksiyon
            # bölünmez; uzun fonksiyon da tek dosyaya yazılır.
            for stem in stays:
                ledger.write(
                    subsys_dir / f"{file_stems[stem]}.c", file_contents[stem],
                    (stem,),
                )

            # Kucuk fonksiyonlar (thunk + stub) -> tek dosyada birlestirilir
            if kept_smalls:
                functions_merged += len(kept_smalls)
                self._write_merged_files(
                    subsys_dir, smalls, file_contents, ledger, leaving=leaving,
                )

        # -- 2b. Thunk'lar: ayrı, etiketli dizinde tek dosya (parçalı olabilir) --
        if thunk_stems:
            thunk_dir = src_dir / _THUNK_DIR
            thunk_dir.mkdir(exist_ok=True)
            self._write_merged_files(
                thunk_dir, thunk_stems, file_contents, ledger,
                file_stem=_THUNK_FILE_STEM, banner=_THUNK_BANNER,
            )

        # -- 2c. `ad` düzeni: addan türemiş yollar (dosya başına bir işlev) ---
        # İçerik birimin kendisidir (iki düzende aynı); yalnız yol değişir (hüküm 3).
        for stem, rel in sorted(moved.items(), key=lambda item: item[1]):
            target = output_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            ledger.write(target, file_contents[stem], (stem,))

        # -- 3. types.h (içerik yukarıda kuruldu) -----------------------------
        ledger.write(include_dir / "types.h", types_content)

        # -- 4. Subsystem header'lari ----------------------------------------
        if layout_index is not None:
            # `ad` düzeni: dizin başına bir başlık (K-10 b; hüküm 9). Küme dizinleri bugünkü adını
            # korur; dil dizinlerinde ad grubun yolu, `/` yerine `__`. İçerik kuralı aynı (P18).
            final_paths = {stem: moved.get(stem, path) for stem, path in kume_paths.items()}
            for name, label, directory, units in self._directory_headers(final_paths):
                ledger.write(
                    include_dir / name,
                    self._build_subsystem_header(
                        label, units, file_contents, directory=directory),
                )
        else:
            for subsys in sorted(active_subsystems):
                header = self._build_subsystem_header(
                    subsys,
                    normal_funcs.get(subsys, []) + small_funcs.get(subsys, []),
                    file_contents,
                )
                ledger.write(include_dir / f"subsystem_{subsys}.h", header)
            if thunk_stems:
                ledger.write(
                    include_dir / f"{_THUNK_DIR}.h",
                    self._build_subsystem_header(_THUNK_DIR, thunk_stems, file_contents),
                )

        # -- 5. IDE dosyalari -------------------------------------------------
        all_c_sources = self._collect_source_paths(src_dir, output_dir)

        cmake = self._build_cmake(program_name, all_c_sources)
        ledger.write(output_dir / "CMakeLists.txt", cmake)

        makefile = self._build_makefile(program_name, all_c_sources)
        ledger.write(output_dir / "Makefile", makefile)

        compile_cmds = self._build_compile_commands(all_c_sources, output_dir)
        ledger.write(output_dir / "compile_commands.json", compile_cmds)

        vscode_settings = self._build_vscode_settings()
        ledger.write(vscode_dir / "settings.json", vscode_settings)

        cpp_props = self._build_cpp_properties(output_dir)
        ledger.write(vscode_dir / "c_cpp_properties.json", cpp_props)

        clangd = self._build_clangd_config()
        ledger.write(output_dir / ".clangd", clangd)

        # -- 6. Analysis dosyalari -------------------------------------------
        # call_graph.dot
        if call_graph:
            try:
                dot = self._build_call_graph_dot(nodes, edges)
                ledger.write(analysis_dir / "call_graph.dot", dot)
            except Exception as exc:
                errors.append(f"Call graph DOT hatasi: {exc}")

        # algorithms.md
        if algorithm_results and hasattr(algorithm_results, "algorithms"):
            algos_md = self._build_algorithm_report(algorithm_results)
            ledger.write(analysis_dir / "algorithms.md", algos_md)

        # xref_index.md
        if nodes:
            xref = self._build_xref_index(nodes)
            ledger.write(analysis_dir / "xref_index.md", xref)

        # subsystem_map.md (`ad` düzeninde işlev taşındıysa dizin dosyasından; hüküm 10)
        if moved and layout_index is not None:
            ledger.write(analysis_dir / "subsystem_map.md", self._build_index_map(layout_index))
        elif by_address:
            smap = self._build_address_map(placement, nodes)
            ledger.write(analysis_dir / "subsystem_map.md", smap)
        elif func_subsystem:
            smap = self._build_subsystem_map(func_subsystem, active_subsystems)
            ledger.write(analysis_dir / "subsystem_map.md", smap)

        # placement.json: yalnız adres yerleşimi istendiğinde (uygulansın ya da
        # eski yerleşime dönülsün); bayrak kapalıyken yazılmaz.
        if placement is not None:
            ledger.write(
                analysis_dir / _PLACEMENT_REPORT_NAME,
                json.dumps(placement.report, indent=2, ensure_ascii=False) + "\n",
            )

        # -- 7. README.md ----------------------------------------------------
        readme = self._build_readme(
            program_name=program_name,
            c_files_count=len(c_files),
            subsystems=sorted(present_subsystems),
            functions_merged=functions_merged,
            algorithm_results=algorithm_results,
            placement=placement,
            thunks=len(thunk_stems) if thunk_addresses is not None else None,
            entry_thunks=entry_thunks,
            layout_index=layout_index if moved else None,
        )
        ledger.write(output_dir / "README.md", readme)

        # -- 7b. function_index.json (ÇA-B; K-7: her düzende) ------------------
        # `kume` düzeninde adres -> dosya dizini yerleşim defterinden; `ad` düzeninde yazımdan
        # önce kurulan dizin (yol planı). Dizin yazılamazsa ağaç yine durur, neden hata listesine
        # yazılır. `kume`'ye düşüldüyse (hüküm 7) ya da düzen değeri bilinmiyorsa dizin
        # `duzen: "kume"` ve `dusus_nedeni` taşır.
        index: dict[str, Any] | None = None
        try:
            if layout_index is not None:
                index = layout_index
            else:
                index = self._build_function_index(
                    file_contents, ledger, workspace, program_name,
                )
                if fallback_reason is not None:
                    index = self._with_fallback_reason(index, fallback_reason)
            if import_plan.renames or import_plan.conflicts:
                index = self._with_import_renames(index, import_plan, renamed_units)
            if elf_data_plan.renames or elf_data_plan.conflicts:
                index = self._with_elf_data_renames(index, elf_data_plan)
            from karadul.reconstruction.cikti_agaci import dizin_metni
            ledger.write(
                output_dir / FUNCTION_INDEX_NAME, dizin_metni(index), encoding="utf-8",
            )
        except Exception as exc:  # noqa: BLE001 - dizin hatası ağacı düşürmez, kayda geçer
            logger.error("function_index.json yazılamadı: %s", exc)
            errors.append(f"{FUNCTION_INDEX_NAME} yazılamadı: {type(exc).__name__}: {exc}")
            index = None

        # -- 8. Değişmez denetimi --------------------------------------------
        # Girdideki her fonksiyon çıktıda tam bir kez yer almalı. İhlal sessiz
        # kalmaz: hata listesine yazılır ve kurulum başarısız sayılır. Dizin dosyası
        # yazıldıysa o da denetlenir: adresli her birim dizinde tam bir kez, yerleştiği
        # dosyayla.
        missing, duplicated, invariant_errors = self._check_placement(
            file_contents, ledger, src_dir, index,
        )
        for message in invariant_errors:
            logger.error("C project build: %s", message)
        errors.extend(invariant_errors)

        files_written = ledger.files_written
        logger.info(
            "C project built: %d dosya, %d subsystem, %d merged -> %s",
            files_written, len(present_subsystems), functions_merged, output_dir,
        )

        return CProjectBuildResult(
            success=files_written > 0 and not invariant_errors,
            files_written=files_written,
            subsystems_found=len(present_subsystems),
            functions_merged=functions_merged,
            errors=errors,
            functions_total=len(file_contents),
            functions_placed=len(file_contents) - len(missing) - len(duplicated),
            functions_missing=len(missing),
            functions_duplicated=len(duplicated),
            placement_strategy=(
                placement.strategy if placement is not None else PLACEMENT_API_COMMUNITY
            ),
            placement_fallback_reason=(
                placement.fallback_reason if placement is not None else ""
            ),
            thunks_separated=len(thunk_stems) if thunk_addresses is not None else None,
            index_functions=index["sayim"]["fonksiyon"] if index is not None else None,
            named_files=(
                index["sayim"]["adi_addan_gelen_dosya"] if index is not None else None
            ),
        )

    # ------------------------------------------------------------------
    # Adres sırasına dayalı yerleşim
    # ------------------------------------------------------------------

    def _address_placement_settings(self) -> tuple[int, int] | None:
        """Bayrak açıksa (dolgu eşiği, hizalama); kapalıysa None.

        Bayrak yalnız `True` ise açık sayılır: yapılandırma verilmemişse (`None`)
        ya da alan yoksa kapalıdır. Sayılar yalnız `karadul/config.py`'den okunur.
        """
        settings = getattr(self._config, "binary_reconstruction", None)
        if getattr(settings, "enable_address_placement", False) is not True:
            return None
        return (
            settings.address_placement_padding_threshold,
            settings.address_placement_alignment,
        )

    def _tree_layout(self) -> tuple[str, str | None]:
        """Çıktı ağacının düzeni (`binary_reconstruction.cikti_agaci_duzeni`; ÇA-C hükmü 4).

        Öntanım `kume` (bugünkü ağaç). Alan yoksa (yapılandırma yok ya da `config.py` yaması
        uygulanmamış) `kume`. Bilinmeyen değer: `kume` + nedeni (hata listesine yazılır).
        Döner: (uygulanacak düzen, bilinmeyen değerin nedeni ya da None).
        """
        settings = getattr(self._config, "binary_reconstruction", None)
        value = getattr(settings, "cikti_agaci_duzeni", _ca.DUZEN_KUME)
        if isinstance(value, str) and value in _ca.DUZENLER:
            return value, None
        return _ca.DUZEN_KUME, f"bilinmeyen_duzen:{value!r}"

    @staticmethod
    def _load_static_json(workspace, candidates: tuple[str, ...]) -> Any:
        """Çalışma alanının `static` dizininden ilk okunabilen JSON; yoksa None."""
        if not workspace:
            return None
        static_dir = workspace.get_stage_dir("static")
        for relative in candidates:
            path = static_dir / relative
            if path.exists():
                try:
                    return json.loads(path.read_text())
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning("Yerleşim girdisi okunamadı %s: %s", path, exc)
        return None

    def _load_function_sizes(self, workspace) -> dict[int, int]:
        """Ghidra fonksiyon listesinden adres -> boyut (bayt).

        Adresi ya da boyutu okunamayan kayıt atlanır. Aynı adres iki kez
        geçerse büyük boyut alınır (girdi sırasına bağlı kalmasın diye).
        """
        data = self._load_static_json(workspace, _FUNCTIONS_JSON_CANDIDATES)
        records = data.get("functions") if isinstance(data, dict) else None
        sizes: dict[int, int] = {}
        if not isinstance(records, list):
            return sizes
        for record in records:
            if not isinstance(record, dict):
                continue
            address = _parse_hex(record.get("address"))
            size = record.get("size")
            if address is None or isinstance(size, bool) or not isinstance(size, int):
                continue
            if size < 0:
                continue
            sizes[address] = max(size, sizes.get(address, 0))
        return sizes

    def _plan_import_renames(
        self, file_contents: dict[str, str], workspace, types_content: str,
    ) -> ImportRenamePlan:
        """GK-MÖ1 planı: biçim program bilgisinden, tablo `symbols.json`'dan (çalışma alanı)."""
        from karadul.reconstruction.gerikurma.bildirim import C_ANAHTAR_SOZCUKLER
        from karadul.reconstruction.gerikurma.imza_tablosu import bicim_oku

        program = self._load_static_json(workspace, _PROGRAM_INFO_JSON_CANDIDATES)
        info = program.get("program_info") if isinstance(program, dict) else None
        fmt = bicim_oku(info.get("executable_format") if isinstance(info, dict) else None)
        imports = import_symbols(self._load_static_json(workspace, _SYMBOLS_JSON_CANDIDATES))
        if not imports:
            return ImportRenamePlan()
        functions = self._load_static_json(workspace, _FUNCTIONS_JSON_CANDIDATES)
        records = functions.get("functions") if isinstance(functions, dict) else functions
        ghidra_names = frozenset(
            str(record["name"]) for record in (records if isinstance(records, list) else [])
            if isinstance(record, dict) and not record.get("is_thunk")
            and isinstance(record.get("name"), str))
        reserved = C_ANAHTAR_SOZCUKLER | frozenset(
            name for name, _start, _end in code_identifiers(types_content))
        plan = plan_import_renames(file_contents, imports, fmt, reserved, ghidra_names)
        if plan.renames or plan.conflicts:
            logger.info("Mach-O içe aktarım adı: %d ad C adıyla yazıldı, %d çakışma",
                        len(plan.renames), len(plan.conflicts))
        return plan

    def _elf_data_name_mode(self) -> str:
        """`binary_reconstruction.elf_ice_veri_adi` (GK-EÖ1); alan yoksa kapalı, bilinmeyen değer hata."""
        settings = getattr(self._config, "binary_reconstruction", None)
        value = getattr(settings, ELF_DATA_NAME_SETTING, ELF_DATA_NAME_OFF)
        if value not in ELF_DATA_NAME_MODES:
            raise ValueError(f"binary_reconstruction.{ELF_DATA_NAME_SETTING}: bilinmeyen değer {value!r} "
                             f"(geçerli: {', '.join(ELF_DATA_NAME_MODES)})")
        return value

    def _plan_elf_data_renames(
        self, file_contents: dict[str, str], workspace, types_content: str,
    ) -> ImportRenamePlan:
        """GK-EÖ1 planı (bayrak açıkken): biçim program bilgisinden, tablo `symbols.json`'dan, veri /
        işlev ayrımı ve programın kendi adları Ghidra'nın işlev listesinden ve veri dökümünden."""
        if self._elf_data_name_mode() != ELF_DATA_NAME_C:
            return ImportRenamePlan()
        from karadul.reconstruction.gerikurma.bildirim import C_ANAHTAR_SOZCUKLER
        from karadul.reconstruction.gerikurma.imza_tablosu import bicim_oku

        program = self._load_static_json(workspace, _PROGRAM_INFO_JSON_CANDIDATES)
        info = program.get("program_info") if isinstance(program, dict) else None
        fmt = bicim_oku(info.get("executable_format") if isinstance(info, dict) else None)
        imports = import_symbols(self._load_static_json(workspace, _SYMBOLS_JSON_CANDIDATES))
        data_dump = self._load_static_json(workspace, _GHIDRA_DATA_JSON_CANDIDATES)
        data_records = data_dump.get("kayitlar") if isinstance(data_dump, dict) else None
        functions = self._load_static_json(workspace, _FUNCTIONS_JSON_CANDIDATES)
        records = functions.get("functions") if isinstance(functions, dict) else functions
        if fmt != FORMAT_ELF or not imports or not isinstance(records, list) \
                or not isinstance(data_records, list):
            return ImportRenamePlan()   # işlev listesi ya da veri dökümü yoksa veri / program adı bilinmez
        function_names = frozenset(
            str(record["name"]) for record in records
            if isinstance(record, dict) and isinstance(record.get("name"), str))
        symbols = self._load_static_json(workspace, _SYMBOLS_JSON_CANDIDATES)
        symbol_records = symbols.get("symbols") if isinstance(symbols, dict) else symbols
        program_names = function_names | frozenset(
            str(record[key]) for record in (data_records + (symbol_records or []))
            if isinstance(record, dict)
            for key in ("ad", "ghidra_adi", "name") if isinstance(record.get(key), str))
        reserved = frozenset(name for name, _start, _end in code_identifiers(types_content)) \
            | C_ANAHTAR_SOZCUKLER
        plan = plan_elf_data_renames(
            file_contents, imports, elf_import_data_names(imports, function_names), fmt, reserved,
            program_names)
        if plan.renames or plan.conflicts:
            logger.info("ELF içe aktarılan veri adı: %d ad C adıyla yazıldı, %d çakışma",
                        len(plan.renames), len(plan.conflicts))
        return plan

    @staticmethod
    def _with_elf_data_renames(index: dict[str, Any], plan: ImportRenamePlan) -> dict[str, Any]:
        """Dizine GK-EÖ1 sayımı (kayıtlar değişmez: veri adı işlev birimi değildir)."""
        out = dict(index)
        out["sayim"] = {**index.get("sayim", {}), INDEX_ELF_DATA_RENAME_COUNT: {
            "c_adiyla_yazilan": len(plan.renames), "cakisan": len(plan.conflicts),
            "cakisma_nedeni": dict(sorted(Counter(plan.conflicts.values()).items())),
        }}
        return out

    @staticmethod
    def _with_import_renames(
        index: dict[str, Any], plan: ImportRenamePlan, renamed_units: dict[str, str],
    ) -> dict[str, Any]:
        """Dizine GK-MÖ1 kaydı: dönüşen taslağa `c_adi` (`birim` Ghidra adı kalır) ve sayım."""
        out = dict(index)
        entries = []
        for entry in index.get("fonksiyonlar", []):
            c_name = renamed_units.get(entry.get("birim")) if isinstance(entry, dict) else None
            entries.append({**entry, INDEX_C_NAME_FIELD: c_name} if c_name is not None else entry)
        out["fonksiyonlar"] = entries
        out["sayim"] = {**index.get("sayim", {}), INDEX_IMPORT_RENAME_COUNT: {
            "c_adiyla_yazilan": len(plan.renames), "cakisan": len(plan.conflicts),
            "cakisma_nedeni": dict(sorted(Counter(plan.conflicts.values()).items())),
        }}
        return out

    def _load_thunk_addresses(self, workspace) -> set[int] | None:
        """Ghidra fonksiyon listesinde `is_thunk` olan fonksiyonların adresleri.

        Liste yoksa ya da hiçbir kayıtta `is_thunk` alanı yoksa None (thunk bilgisi yok;
        birimler eskisi gibi yerleşir ve README bunu söyler).
        """
        data = self._load_static_json(workspace, _FUNCTIONS_JSON_CANDIDATES)
        records = data.get("functions") if isinstance(data, dict) else None
        if not isinstance(records, list):
            return None
        known = False
        thunks: set[int] = set()
        for record in records:
            if not isinstance(record, dict) or not isinstance(record.get("is_thunk"), bool):
                continue
            known = True
            address = _parse_hex(record.get("address"))
            if record["is_thunk"] and address is not None:
                thunks.add(address)
        return thunks if known else None

    def _load_memory_blocks(self, workspace) -> list[MemoryBlock]:
        """Ghidra'nın bellek blokları (`program_info.memory_blocks`); yoksa boş liste."""
        data = self._load_static_json(workspace, _PROGRAM_INFO_JSON_CANDIDATES)
        info = data.get("program_info") if isinstance(data, dict) else None
        return parse_memory_blocks(info.get("memory_blocks") if isinstance(info, dict) else None)

    @staticmethod
    def _unit_address(content: str) -> int | None:
        """Birimin başlığındaki adres (`// Address:` satırı); yoksa ya da bozuksa None."""
        match = _ADDRESS_HEADER_RE.search(content)
        return _parse_hex(match.group(1)) if match else None

    def _plan_address_placement(
        self, file_contents: dict[str, str], entry_stems: list[str], workspace,
    ) -> _PlacementPlan | None:
        """Adres yerleşimi planı; bayrak kapalıysa None.

        Dilimleme Ghidra'nın BÜTÜN fonksiyon listesinde yapılır (birimi olmayan
        fonksiyon da sırada yerini tutar; yoksa komşuları arasındaki aralık
        dolgu sanılırdı). Sonra her birim, başlığındaki adresle dilimine
        bağlanır. Adresi okunamayan ya da listede olmayan birimler
        `addr_unknown` grubuna gider. Giriş noktaları (`entry_stems`) gruba
        girmez: iki yerleşimde de `main.c`'ye yazılırlar.

        Eski yerleşime dönülen durumlar (`fallback_reason`): eşik/hizalama
        geçersiz, fonksiyon listesi yok, hiçbir birim adreslenemiyor, dolgu
        sinyali yok. Karar README'ye, `analysis/placement.json`'a ve günlüğe
        yazılır.
        """
        settings = self._address_placement_settings()
        if settings is None:
            return None
        threshold, alignment = settings
        entries = set(entry_stems)
        grouped_keys = sorted(key for key in file_contents if key not in entries)
        report: dict[str, Any] = {
            "schema": _PLACEMENT_REPORT_SCHEMA,
            "requested": PLACEMENT_ADDRESS_PADDING,
            "strategy": PLACEMENT_API_COMMUNITY,
            "fallback_reason": None,
            "padding_threshold": threshold,
            "alignment": alignment,
            "units": len(file_contents),
            "entry_units": len(file_contents) - len(grouped_keys),
        }

        def fallback(reason: str) -> _PlacementPlan:
            report["fallback_reason"] = reason
            logger.warning(
                "Adres yerleşimi istendi ama uygulanamadı (%s); eski yerleşim "
                "(API kuralları + çağrı grafı toplulukları) kullanılıyor", reason,
            )
            return _PlacementPlan(
                strategy=PLACEMENT_API_COMMUNITY, fallback_reason=reason, report=report,
            )

        valid = all(
            isinstance(v, int) and not isinstance(v, bool) for v in (threshold, alignment)
        )
        if not valid or not 0 < threshold < alignment:
            return fallback(FALLBACK_INVALID_PARAMETERS)

        sizes = self._load_function_sizes(workspace)
        if not sizes:
            return fallback(FALLBACK_NO_FUNCTION_DATA)
        blocks = self._load_memory_blocks(workspace)
        layout = slice_by_padding(sizes, blocks, threshold, alignment)

        unit_slice: dict[str, int] = {}
        unknown: list[str] = []
        for key in grouped_keys:
            address = self._unit_address(file_contents[key])
            if address is not None and address in layout.slice_of:
                unit_slice[key] = layout.slice_of[address]
            else:
                unknown.append(key)
        report.update({
            "functions": len(sizes),
            "memory_blocks_known": bool(blocks),
            "units_placed_by_address": len(unit_slice),
            "units_without_address": len(unknown),
            "measured_gaps": layout.measured_gaps,
            "signal_gaps": layout.signal_gaps,
            "padding_cuts": layout.padding_cuts,
            "block_cuts": layout.block_cuts,
        })
        if not unit_slice:
            return fallback(FALLBACK_NO_ADDRESSED_UNIT)
        if not layout.has_padding_signal:
            return fallback(FALLBACK_NO_PADDING_SIGNAL)

        # Grup adı dilimin ilk fonksiyonunun adresidir: koşudan koşuya kararlı,
        # eşit genişlikte yazıldığı için ad sırası adres sırasıdır.
        used = sorted(set(unit_slice.values()))
        width = max(len(f"{layout.slices[i].start:x}") for i in used)
        names = {
            i: f"{_ADDRESS_GROUP_PREFIX}{layout.slices[i].start:0{width}x}" for i in used
        }
        unit_group = {key: names[i] for key, i in unit_slice.items()}
        unit_group.update({key: _ADDRESS_UNKNOWN_GROUP for key in unknown})
        units_in: Counter = Counter(unit_slice.values())
        report["strategy"] = PLACEMENT_ADDRESS_PADDING
        report["groups"] = [
            {
                "name": names[i],
                "memory_block": (
                    blocks[layout.slices[i].block].name
                    if layout.slices[i].block is not None else None
                ),
                "start": f"{layout.slices[i].start:0{width}x}",
                "end": f"{layout.slices[i].end:0{width}x}",
                "functions": layout.slices[i].functions,
                "units": units_in[i],
            }
            for i in used
        ]
        if unknown:
            logger.warning(
                "Adres yerleşimi: %d birimin adresi fonksiyon listesinde yok; "
                "%s grubuna kondu", len(unknown), _ADDRESS_UNKNOWN_GROUP,
            )
        if not blocks:
            logger.warning(
                "Adres yerleşimi: bellek bloğu bilgisi yok; blok sınırı konmadı "
                "(PLT girişleri komşu koddan yalnız dolguyla ayrılır)"
            )
        logger.info(
            "Adres yerleşimi: %d fonksiyon, %d grup (%d dolgu sınırı, %d blok "
            "sınırı; eşik %d bayt)",
            len(sizes), len(used), layout.padding_cuts, layout.block_cuts, threshold,
        )
        return _PlacementPlan(
            strategy=PLACEMENT_ADDRESS_PADDING, unit_group=unit_group, report=report,
        )

    def _build_address_map(self, placement: _PlacementPlan, nodes: dict[str, dict]) -> str:
        """Adres yerleşiminde `subsystem_map.md`: grup başına bir satır.

        API kuralı etiketi (network, file_io ...) dizini belirlemez ama kaybolmaz:
        her grubun yanında, üyelerinin kural etiketlerinin sayımı yazılır.
        """
        api_label: dict[str, str] = {}
        for _addr, node in sorted(nodes.items(), key=lambda item: item[0]):
            name = node.get("name", "")
            api_label[name] = self._classify_subsystem(name, node.get("callees", []))
        labels: dict[str, Counter] = defaultdict(Counter)
        members: Counter = Counter()
        for key, group in placement.unit_group.items():
            members[group] += 1
            label = api_label.get(self._unit_name(key), "misc")
            if label != "misc":
                labels[group][label] += 1

        report = placement.report
        lines = [
            "# Subsystem Map\n",
            "Placement strategy: `%s`. Groups are runs of consecutive functions in "
            "address order; a new group starts where the memory block changes or "
            "the gap before a function is >= %d bytes." % (
                report["strategy"], report["padding_threshold"],
            ),
            "",
            "| Group | Memory block | Start | End | Functions | API labels |",
            "|-------|--------------|-------|-----|-----------|------------|",
        ]
        described = {g["name"]: g for g in report.get("groups", [])}
        for group in sorted(members):
            info = described.get(group, {})
            api = ", ".join(
                f"{label} {count}" for label, count in sorted(
                    labels[group].items(),
                    key=lambda item: (-item[1], _SUBSYSTEM_ORDER[item[0]]),
                )
            )
            lines.append("| %s | %s | %s | %s | %d | %s |" % (
                group, info.get("memory_block") or "-", info.get("start", "-"),
                info.get("end", "-"), members[group], api or "-",
            ))
        lines.append("")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Yardimci: edge endpoint ve dosya adi sanitization
    # ------------------------------------------------------------------

    @staticmethod
    def _get_edge_endpoints(edge: dict) -> tuple[str, str]:
        """Edge dict'inden kaynak ve hedef fonksiyon adlarini cek.

        Farkli kaynaklarda (Ghidra, IDA, vb.) edge key'leri degisebilir:
        from_name / source / from  ve  to_name / target / to.
        Bu metod hepsini tek noktadan handle eder.
        """
        src = edge.get("from_name", edge.get("source", edge.get("from", "")))
        dst = edge.get("to_name", edge.get("target", edge.get("to", "")))
        return src, dst

    @staticmethod
    def _sanitize_stem(stem: str) -> str:
        """Dosya adi icin guvenli karakter setine donustur.

        Go binary'lerde fonksiyon adlari '/' icerebilir (orn: runtime/internal/sys).
        Bu, workspace disina yazima (path traversal) yol acabilir.

        Baştaki ve sondaki `_` korunur: `_exit` ile `exit` ayrı fonksiyonlardır
        ve ayrı dosya adı almalıdır (eski kod `_` karakterlerini de siliyor,
        ikisini aynı dosyaya yazıyordu). Yalnız noktalar kırpılır (gizli dosya,
        `..`). Sonuç tek başına benzersizlik güvencesi vermez; onu
        `_assign_file_stems` sağlar.
        """
        safe = _UNSAFE_FILENAME_RE.sub('_', stem)
        safe = _DOT_RUN_RE.sub('.', safe).strip('.')
        if not any(ch.isalnum() for ch in safe):
            return 'unnamed'
        return safe

    # ------------------------------------------------------------------
    # Birim anahtarları ve çakışmasız dosya adları
    # ------------------------------------------------------------------

    @staticmethod
    def _unit_keys(c_files: list[Path], source_dir: Path) -> list[tuple[Path, str]]:
        """Her kaynak dosyaya benzersiz bir birim anahtarı ver.

        Anahtar dosya gövdesidir. Aynı gövde birden çok dizinde varsa en üst
        dizindeki gövdeyi, ötekiler göreli yolu (uzantısız) anahtar alır.
        Göreli yol `/` içerir, gövde içermez; anahtarlar çakışamaz.
        """
        stem_count = Counter(cf.stem for cf in c_files)
        keyed: list[tuple[Path, str]] = []
        for cf in c_files:
            if stem_count[cf.stem] == 1 or cf.parent == source_dir:
                key = cf.stem
            else:
                key = cf.relative_to(source_dir).with_suffix("").as_posix()
            keyed.append((cf, key))
        return keyed

    @staticmethod
    def _unit_name(key: str) -> str:
        """Birim anahtarından fonksiyon adını (dosya gövdesini) çıkar."""
        return key.rsplit("/", 1)[-1]

    @staticmethod
    def _disambiguator(key: str, content: str) -> str:
        """Çakışan dosya adını ayırt eden belirlenimci ek.

        Kaynak başlığındaki adres; başlık yoksa birim anahtarının özeti.
        """
        match = _ADDRESS_HEADER_RE.search(content)
        if match:
            address = _UNSAFE_FILENAME_RE.sub('_', match.group(1)).strip('._')
            if 0 < len(address) <= _MAX_ADDRESS_SUFFIX_LEN:
                return address
        digest = hashlib.sha1(key.encode("utf-8", "surrogatepass")).hexdigest()
        return digest[:_HASH_SUFFIX_LEN]

    def _assign_file_stems(
        self, keys: list[str], file_contents: dict[str, str],
    ) -> dict[str, str]:
        """Her birime proje genelinde benzersiz bir dosya adı gövdesi ata.

        Benzersizlik harf duyarsızdır (macOS ve Windows dosya sistemleri) ve
        kurucunun kendi dosya adlarını (`main`, `thunks_and_stubs`) dışlar.

        1. Adı temizlenince değişmeyen birimler, anahtar sırasıyla kendi
           adlarını alır.
        2. Kalanlar (adı değişen, kesilen ya da adı alınmış olanlar) temizlenmiş
           adı boşsa onu, değilse adres ekli hâlini alır; o da doluysa sıra
           numarası eklenir.

        Sonuç yalnız anahtar kümesine ve içeriğe bağlıdır; `keys` sırasına ve
        karma tohumuna bağlı değildir.
        """
        assigned: dict[str, str] = {}
        taken: set[str] = set()

        def is_free(candidate: str) -> bool:
            folded = candidate.casefold()
            return folded not in taken and not _RESERVED_FILE_STEM_RE.match(folded)

        def take(key: str, candidate: str) -> None:
            assigned[key] = candidate
            taken.add(candidate.casefold())

        pending: list[tuple[str, str]] = []
        for key in sorted(set(keys)):
            safe = self._sanitize_stem(key)
            if safe == key and len(safe) <= _MAX_FILE_STEM_LEN and is_free(safe):
                take(key, safe)
            else:
                pending.append((key, safe))

        for key, safe in pending:
            if len(safe) <= _MAX_FILE_STEM_LEN and is_free(safe):
                take(key, safe)
                continue
            suffix = self._disambiguator(key, file_contents.get(key, ""))
            base = safe[:_MAX_FILE_STEM_LEN - len(suffix) - 1]
            candidate = f"{base}_{suffix}"
            ordinal = 1
            while not is_free(candidate):
                ordinal += 1
                candidate = f"{base}_{suffix}_{ordinal}"
            take(key, candidate)

        return assigned

    @staticmethod
    def _header_address_text(content: str) -> str | None:
        """Birimin `// Address:` başlığındaki yazım: küçük harf, `0x`'siz (K-10 d)."""
        match = _ADDRESS_HEADER_RE.search(content)
        if match is None:
            return None
        text = match.group(1).lower()
        return text[2:] if text.startswith("0x") else text

    def _build_function_index(
        self, file_contents: dict[str, str], ledger: _BuildLedger | None, workspace,
        program_name: str, kume_paths: dict[str, str] | None = None,
        duzen: str = _ca.DUZEN_KUME,
    ) -> dict[str, Any]:
        """`function_index.json` (ÇA-B; tasarım §6).

        - `kume` düzeni (ÇA-B): her adresli birimin yolu yerleşim defterinin yazdığı dosya
          (birleşik dosyadakiler aynı yol).
        - `ad` düzeni (ÇA-C): `kume_paths` (birim -> `kume` düzenindeki yol; kümeleme bütün
          işlevlerde hesaplandıktan sonra, yazımdan önce) çekirdeğin `kume_yollari` girdisidir;
          yol planı çekirdekte (`dizin_kur(..., duzen="ad")`), `kume_yolu` alanı iki düzende de
          `kume` yoludur. Dizin yazımdan ÖNCE kurulur (yol planı odur); defter gerekmez.
        - `birim` ham dökümdeki birim anahtarı; `adres` başlıktaki yazım. Çakışma eki
          (`_<adres>`) çekirdeğin kuralıdır: sayısal adresin baş sıfırsız onaltılık yazımı; `adres`
          alanıyla metin olarak eşit olmak zorunda değildir, eşleme sayısal değerledir (hüküm 6).
        - Ad kaydı köken kaydından (`_read_name_records`); Go ana modülü ve kaynak dosyası
          `static/go_functions.json`'dan. Yol türetme / şema `cikti_agaci.dizin_kur`'da.
        - Kodda uygulanmış mı (hükmü 4): kaydın adı o birimin kodunda tanımlanan işlevin adı
          değilse ad dizine YAZILMAZ; kayıt `ad_yazilmadi: ad_kodda_yok` alır ve sayılır.
        - Tembel kipte decompile edilmemiş işlev `dosya: null` + `neden` (ÖL-10 durumu).
        - Adressiz birim dizine giremez (anahtar adres): `sayim.adressiz_birim`; aynı adresi
          taşıyan ikinci birim de giremez: `sayim.ayni_adresli_birim`.
        """
        from karadul.analyzers.ustveri.go_pclntab import ana_modul_bul
        from karadul.reconstruction import cikti_agaci as ca

        kume_yollari: dict[int, str] = {}
        units_by_address: dict[int, str] = {}
        header_text: dict[int, str] = {}
        unaddressed = same_address = 0
        for key in sorted(file_contents):
            address = self._unit_address(file_contents[key])
            if address is None:
                unaddressed += 1
                continue
            if kume_paths is not None:
                path = kume_paths.get(key)
            else:
                placed = ledger.placements.get(key) if ledger is not None else None
                path = placed[-1] if placed else None
            if path is None:
                continue   # yerleşmeyen birim: `_check_placement` eksik diye yazar
            if address in kume_yollari:
                same_address += 1
                continue
            kume_yollari[address] = path
            units_by_address[address] = key
            header_text[address] = self._header_address_text(file_contents[key]) or f"{address:x}"

        stage = getattr(workspace, "get_stage_dir", None) if workspace is not None else None
        reconstructed = stage("reconstructed") if stage else None
        static_dir = stage("static") if stage else None
        # Yalnız gerçek dizin okunur (çalışma alanı yoksa / yol değilse kayıt yok, uydurulmaz).
        reconstructed = reconstructed if isinstance(reconstructed, Path) else None
        static_dir = static_dir if isinstance(static_dir, Path) else None
        records = _read_name_records(reconstructed) if reconstructed is not None else {}

        not_in_code: set[int] = set()
        not_in_code_eligible = 0
        for address in sorted(records):
            key = units_by_address.get(address)
            if key is None:
                continue   # birimi yok: dizin `dosya: null` yazar (kod denetlenemez)
            defined = {name for name, _sig in definition_signatures(file_contents[key])}
            if records[address].ad not in defined:
                not_in_code.add(address)
                not_in_code_eligible += int(ca.uygun(records[address]))
        records = {a: r for a, r in records.items() if a not in not_in_code}

        go = _read_json(static_dir / _GO_FUNCTIONS_JSON) if static_dir is not None else None
        main_module = ana_modul_bul(go.get("buildinfo")) if isinstance(go, dict) else None
        go_extra: dict[int, dict[str, Any]] = {}
        for fn in (go.get("fonksiyonlar") or []) if isinstance(go, dict) else []:
            address = ca.adres_coz(fn.get("giris")) if isinstance(fn, dict) else None
            if address is not None:
                go_extra[address] = {"kaynak_dosya": fn.get("dosya"),
                                     "satir": fn.get("baslangic_satiri")}

        index = ca.dizin_kur(
            kume_yollari, records, main_module, program=program_name, duzen=duzen,
            birimler=units_by_address, go_ek=go_extra,
        )
        entries: list[tuple[int, dict[str, Any]]] = []
        present: set[int] = set()
        for entry in index["fonksiyonlar"]:
            address = int(entry["adres"], 16)
            present.add(address)
            if address in header_text:
                entry["adres"] = header_text[address]
            if address in not_in_code:
                entry["ad_yazilmadi"] = INDEX_NAME_NOT_IN_CODE
            entries.append((address, entry))
        lazy = 0
        for address, status in sorted(_read_lazy_states(static_dir).items()):
            if address in kume_yollari:
                continue   # gövdesi ağaçta: decompile edilmiş
            if address in present:
                for _a, entry in entries:
                    if _a == address and entry.get("dosya") is None:
                        entry["neden"] = status
                lazy += 1
                continue
            entries.append((address, {"adres": f"{address:x}", "birim": None, "dosya": None,
                                      "neden": status}))
            lazy += 1
        entries.sort(key=lambda item: item[0])
        index["fonksiyonlar"] = [entry for _a, entry in entries]
        index["sayim"].update({
            INDEX_NAME_NOT_IN_CODE: len(not_in_code),
            f"{INDEX_NAME_NOT_IN_CODE}_uygun": not_in_code_eligible,
            "tembel_dosyasiz": lazy,
            "adressiz_birim": unaddressed,
            "ayni_adresli_birim": same_address,
        })
        if duzen == ca.DUZEN_AD:
            # Uygun adlı işlev birleşik dosyaya girmez (tasarım §3.0): birleşik dosyadan kendi
            # dosyasına çıkan işlev sayısı (ÇA-C hükmü 11).
            index["sayim"]["birlesik_dosyadan_cikan"] = sum(
                1 for entry in index["fonksiyonlar"]
                if entry.get("birlesik") and entry.get("dosya") is not None
                and entry.get("dosya") != entry.get("kume_yolu"))
        return index

    # ------------------------------------------------------------------
    # Çıktı ağacı düzeni (ÇA-C): `kume` yolları, `ad` planı, düşüş
    # ------------------------------------------------------------------

    def _kume_paths(
        self, entry_stems: list[str], active_subsystems: set[str],
        normal_funcs: dict[str, list[str]], small_funcs: dict[str, list[str]],
        thunk_stems: list[str], file_stems: dict[str, str], file_contents: dict[str, str],
    ) -> dict[str, str]:
        """Her birimin `kume` düzenindeki yolu (proje köküne göre), dosya yazılmadan.

        `build`'in `kume` yazımıyla aynı kural: giriş `src/main.c`; büyük işlev
        `src/subsystem_<küme>/<gövde>.c`; küçük işlevler kümenin birleşik dosyası (parçalı
        olabilir); thunk'lar `src/import_thunks/` birleşik dosyası. `ad` düzeni bu yolları
        çekirdeğe `kume_yollari` olarak verir ve dizinin `kume_yolu` alanına yazar (hüküm 5).
        """
        src = _ca.KAYNAK_KOKU
        paths: dict[str, str] = {}
        for stem in entry_stems:
            paths[stem] = f"{src}/{_ENTRY_FILE_STEM}.c"
        for subsys in sorted(active_subsystems):
            base = f"{src}/subsystem_{subsys}"
            for stem in normal_funcs.get(subsys, []):
                paths[stem] = f"{base}/{file_stems[stem]}.c"
            smalls = small_funcs.get(subsys, [])
            if smalls:
                parts = self._merged_parts(smalls, file_contents)
                for name, part in zip(self._merged_file_names(_MERGED_FILE_STEM, parts), parts):
                    for stem in part:
                        paths[stem] = f"{base}/{name}"
        if thunk_stems:
            parts = self._merged_parts(thunk_stems, file_contents, _THUNK_BANNER)
            for name, part in zip(self._merged_file_names(_THUNK_FILE_STEM, parts), parts):
                for stem in part:
                    paths[stem] = f"{src}/{_THUNK_DIR}/{name}"
        return paths

    @staticmethod
    def _moved_units(index: dict[str, Any], kume_paths: dict[str, str]) -> dict[str, str]:
        """`ad` düzeninin dizininden: birim -> addan türemiş yol (yalnız yolu değişenler).

        Yol kuralı çekirdekte; burada yalnız planın yazılabilir olduğu denetlenir. Çekirdeğin
        göremediği birimler (adressiz ya da aynı adresli ikinci birim) `kume` yolunda kalır; addan
        türemiş bir yol onların dosyasına (harf duyarsız) inerse, yol taşınabilir kümede değilse ya
        da bir dosya yolu bir dizin yoluyla çakışırsa `ValueError` (kurucu `kume`'ye düşer).
        """
        moved: dict[str, str] = {}
        for entry in index.get("fonksiyonlar") or []:
            unit, path = entry.get("birim"), entry.get("dosya")
            if unit is None or path is None:
                continue
            kume = kume_paths.get(unit)
            if kume is None or entry.get("kume_yolu") != kume:
                raise ValueError(f"dizindeki kume_yolu kurucununkiyle aynı değil: {unit}")
            if path != kume:
                moved[unit] = path
        final = {unit: moved.get(unit, path) for unit, path in kume_paths.items()}
        files = Counter(path.casefold() for path in final.values())
        dirs: dict[str, set[str]] = defaultdict(set)
        for path in set(final.values()):
            parts = path.split("/")
            for i in range(1, len(parts)):
                prefix = "/".join(parts[:i])
                dirs[prefix.casefold()].add(prefix)
        bad_dirs = sorted(d for d, spellings in dirs.items() if len(spellings) > 1 or d in files)
        if bad_dirs:
            raise ValueError(f"dizin yolu çakışıyor: {bad_dirs[:_ERROR_EXAMPLE_LIMIT]}")
        for unit in sorted(moved):
            path = moved[unit]
            parts = path.split("/")
            if (len(parts) < 2 or parts[0] != _ca.KAYNAK_KOKU or not path.endswith(_ca.UZANTI)
                    or any(not p or p in (".", "..") or _UNSAFE_FILENAME_RE.search(p)
                           for p in parts)):
                raise ValueError(f"addan türemiş yol taşınabilir değil: {path!r}")
            if files[path.casefold()] > 1:
                raise ValueError(f"addan türemiş yol başka bir birimin dosyasına iniyor: {path!r}")
        return moved

    @staticmethod
    def _with_fallback_reason(index: dict[str, Any], reason: str) -> dict[str, Any]:
        """Dizine `dusus_nedeni` (`duzen` alanının hemen arkasına; hüküm 7)."""
        out: dict[str, Any] = {}
        for key, value in index.items():
            out[key] = value
            if key == "duzen":
                out["dusus_nedeni"] = reason
        return out

    @staticmethod
    def _directory_headers(
        final_paths: dict[str, str],
    ) -> list[tuple[str, str, str | None, list[str]]]:
        """`ad` düzeninde dizin başına bildirim başlığı (K-10 b; hüküm 9).

        Döner: (`include/` altındaki dosya adı, başlık etiketi, dil dizini ise `src/`'ye göre yolu
        ya da None, birimler). Küme dizini (`src/subsystem_<küme>`) ve thunk dizini bugünkü adını
        ve etiketini korur. Öbür dizinler: grubun yolu, `/` yerine `__`
        (`include/go__standart__net__http.h`). Adı (harf duyarsız) başka başlıkla çakışan dil
        dizininin başlığı `-<grubun sha1'inin ilk 4 hanesi>` eki alır (çakışan hepsi; sıradan
        bağımsız). `src/` kökü (giriş dosyası) bugünkü gibi başlık almaz.
        """
        by_dir: dict[str, list[str]] = defaultdict(list)
        for unit in sorted(final_paths):
            directory = final_paths[unit].rpartition("/")[0]
            if directory != _ca.KAYNAK_KOKU:
                by_dir[directory].append(unit)
        thunk_dir = f"{_ca.KAYNAK_KOKU}/{_THUNK_DIR}"
        subsystem_prefix = f"{_ca.KAYNAK_KOKU}/subsystem_"
        fixed: list[tuple[str, str, str | None, list[str]]] = []
        flat: list[tuple[str, str, list[str]]] = []
        for directory in sorted(by_dir):
            units = by_dir[directory]
            rest = directory[len(subsystem_prefix):]
            if directory == thunk_dir:
                fixed.append((f"{_THUNK_DIR}.h", _THUNK_DIR, None, units))
            elif directory.startswith(subsystem_prefix) and "/" not in rest:
                fixed.append((f"subsystem_{rest}.h", rest, None, units))
            else:
                group = directory[len(_ca.KAYNAK_KOKU) + 1:]
                flat.append((group.replace("/", "__"), group, units))
        taken = {name.casefold() for name, *_ in fixed} | {"types.h"}
        flat_names = Counter(f"{stem}.h".casefold() for stem, _g, _u in flat)
        out = list(fixed)
        for stem, group, units in flat:
            name = f"{stem}.h"
            if flat_names[name.casefold()] > 1 or name.casefold() in taken:
                digest = hashlib.sha1(group.encode("utf-8", "surrogatepass")).hexdigest()
                name = f"{stem}-{digest[:_ca.DIZIN_OZET_BOYU]}.h"
            # Etiket (koruma makrosunun kaynağı) başlığın dosya adıdır: başlıklar arasında tekil.
            out.append((name, name[:-len(".h")], f"{_ca.KAYNAK_KOKU}/{group}", units))
        return sorted(out, key=lambda item: item[0])

    def _build_index_map(self, index: dict[str, Any]) -> str:
        """`ad` düzeninde `analysis/subsystem_map.md`: dizin dosyasından (hüküm 10).

        Dizin (grup) başına bir bölüm: dosyadaki işlevlerin koddaki adı (ad yoksa birim adı),
        en çok 50; sonda özet tablosu (işlev, dosya, yol kaynağı). Yalnız dosyası olan kayıtlar.
        """
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for entry in index.get("fonksiyonlar") or []:
            if entry.get("dosya") is not None:
                groups[entry.get("grup") or "."].append(entry)

        def where(group: str) -> str:
            return _ca.KAYNAK_KOKU if group == "." else f"{_ca.KAYNAK_KOKU}/{group}"

        lines = [
            "# Subsystem Map\n",
            "Layout: `%s` (`binary_reconstruction.cikti_agaci_duzeni`), read from `%s`." % (
                index.get("duzen"), FUNCTION_INDEX_NAME),
            "A function whose recovered name passed the naming threshold sits in the directory",
            "of its Go package, Objective-C class or Swift module, or keeps its subsystem",
            "directory and takes its name as the file name; the others stay where the default",
            "layout puts them.",
            "",
        ]
        for group in sorted(groups):
            names = sorted(
                entry.get("ad") or self._unit_name(str(entry.get("birim") or ""))
                for entry in groups[group])
            lines.append(f"## {where(group)} ({len(names)} functions)\n")
            for name in names[:50]:
                lines.append(f"- `{name}`")
            if len(names) > 50:
                lines.append(f"- _... and {len(names) - 50} more_")
            lines.append("")
        lines.extend([
            "## Summary\n",
            "| Directory | Functions | Files | Path source |",
            "|-----------|-----------|-------|-------------|",
        ])
        for group in sorted(groups):
            entries = groups[group]
            sources = Counter(str(entry.get("yol_kaynagi")) for entry in entries)
            lines.append("| %s | %d | %d | %s |" % (
                where(group), len(entries), len({entry["dosya"] for entry in entries}),
                ", ".join(f"{s} {n}" for s, n in sorted(sources.items()))))
        lines.append("")
        return "\n".join(lines)

    def _check_placement(
        self, units: dict[str, str], ledger: _BuildLedger, src_dir: Path,
        index: dict[str, Any] | None = None,
    ) -> tuple[list[str], list[str], list[str]]:
        """Değişmezi denetle: her birim çıktıda tam bir kez yer alır.

        Defter çokluğu verir (bir birim kaç dosyaya kondu, bir yola kaç kez
        yazıldı); disk varlığı verir (dosya yerinde mi, içerik içinde mi).
        `src/` altında bu kurulumun yazmadığı kaynak dosya da ihlaldir: aynı
        fonksiyon eski bir kurulumdan kalan dosyada ikinci kez durabilir.

        `index` (ÇA-B, `function_index.json`) verilirse: adresli ve yerleşmiş her birim dizinde
        tam bir kez ve yerleştiği dosyayla yer alır; dizindeki her `dosya` bu kurulumun yazdığı
        bir kaynak dosyadır. Adressiz birim ve aynı adresi taşıyan ikinci birim dizine giremez
        (dizinde sayılır; ihlal değildir).

        Returns:
            (eksik birimler, birden çok yerleşen birimler, hata iletileri)
        """
        on_disk: set[str] = set()
        for file_key in sorted(ledger.file_units):
            try:
                text = (ledger.root / ledger.files[file_key]).read_text(errors="replace")
            except OSError:
                continue
            # Aynı yola birden çok yazış olduysa yalnız sonuncusu diskte kalır.
            for unit in ledger.file_units[file_key][-1]:
                if units.get(unit, "").rstrip() in text:
                    on_disk.add(unit)

        missing: list[str] = []
        duplicated: list[str] = []
        for key in sorted(units):
            placed = len(ledger.placements.get(key, ()))
            if placed > 1:
                duplicated.append(key)
            elif placed == 0 or key not in on_disk:
                missing.append(key)

        stray = sorted(
            rel for rel in (
                path.relative_to(ledger.root).as_posix()
                for path in src_dir.rglob("*.c")
            )
            if rel.casefold() not in ledger.file_units
        )

        def examples(names: list[str]) -> str:
            shown = ", ".join(names[:_ERROR_EXAMPLE_LIMIT])
            return shown + (", ..." if len(names) > _ERROR_EXAMPLE_LIMIT else "")

        messages: list[str] = []
        if missing:
            messages.append(
                "Değişmez ihlali: %d fonksiyon çıktıda yok (%s)"
                % (len(missing), examples(missing))
            )
        if duplicated:
            messages.append(
                "Değişmez ihlali: %d fonksiyon çıktıda birden çok kez var (%s)"
                % (len(duplicated), examples(duplicated))
            )
        if stray:
            messages.append(
                "Değişmez ihlali: src/ altında bu kurulumun yazmadığı %d kaynak "
                "dosya var (%s)" % (len(stray), examples(stray))
            )
        if index is not None:
            messages.extend(self._check_function_index(units, ledger, index, examples))
        return missing, duplicated, messages

    def _check_function_index(
        self, units: dict[str, str], ledger: _BuildLedger, index: dict[str, Any], examples,
    ) -> list[str]:
        """`_check_placement`'ın dizin kısmı: adresli ve yerleşmiş her birim dizinde tam bir kez."""
        by_address: dict[int, list[str | None]] = defaultdict(list)
        for entry in index.get("fonksiyonlar") or []:
            try:
                address = int(str(entry.get("adres")), 16)
            except ValueError:
                address = None
            if address is not None:
                by_address[address].append(entry.get("dosya"))
        written = set(ledger.files)
        expected: dict[int, str] = {}
        for key in sorted(units):
            address = self._unit_address(units[key])
            placed = ledger.placements.get(key)
            if address is None or not placed or address in expected:
                continue
            expected[address] = placed[-1]
        absent = sorted(f"{a:x}" for a in expected if not by_address.get(a))
        repeated = sorted(f"{a:x}" for a, paths in by_address.items() if len(paths) > 1)
        wrong = sorted(f"{a:x}" for a, path in expected.items()
                       if len(by_address.get(a, ())) == 1 and by_address[a][0] != path)
        foreign = sorted(
            f"{a:x}" for a, paths in by_address.items() for p in paths
            if p is not None and (a not in expected or p.casefold() not in written)
        )
        messages: list[str] = []
        for names, what in (
            (absent, "dizin dosyasında yok"),
            (repeated, "dizin dosyasında birden çok kez var"),
            (wrong, "dizin dosyasında yerleştiği dosyadan başka bir dosyayla"),
            (foreign, "dizin dosyasında bu kurulumun yerleştirmediği bir dosyayla"),
        ):
            if names:
                messages.append(
                    "Değişmez ihlali: %d adres %s (%s)" % (len(names), what, examples(names))
                )
        return messages

    # ------------------------------------------------------------------
    # Call graph yukleme
    # ------------------------------------------------------------------

    def _load_call_graph(self, workspace) -> dict | None:
        """Call graph JSON'u workspace'ten yukle. Iki olasi konumu dener."""
        if not workspace:
            return None
        static_dir = workspace.get_stage_dir("static")
        candidates = [
            static_dir / "ghidra_call_graph.json",
            static_dir / "ghidra_output" / "call_graph.json",
        ]
        for path in candidates:
            if path.exists():
                try:
                    return json.loads(path.read_text())
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning("Call graph okuma hatasi %s: %s", path, exc)
        return None

    # ------------------------------------------------------------------
    # Subsystem siniflandirma
    # ------------------------------------------------------------------

    def _classify_subsystem(self, func_name: str, callees: list[dict]) -> str:
        """Bir fonksiyonu callee API'lerine bakarak subsystem'e ata."""
        subsystem_scores: dict[str, int] = defaultdict(int)

        callee_names = [c.get("name", "") for c in callees]
        all_names = callee_names + [func_name]

        for name in all_names:
            # Basi _ ile baslayan external API'ler: _malloc -> malloc
            clean = name.lstrip("_")

            # Exact match
            if clean in _EXACT_RULES:
                subsystem_scores[_EXACT_RULES[clean]] += 2
                continue

            # Prefix match
            matched = False
            for prefix, subsys in _PREFIX_RULES:
                if clean.startswith(prefix) or name.startswith(prefix):
                    subsystem_scores[subsys] += 2
                    matched = True
                    break

            if not matched and name.startswith("_"):
                # _swift_retain gibi — original name ile prefix dene
                for prefix, subsys in _PREFIX_RULES:
                    if name[1:].startswith(prefix) or name.startswith("_" + prefix):
                        subsystem_scores[subsys] += 2
                        break

        if not subsystem_scores:
            return "misc"

        # Eşit puanda kural tablosundaki sıra kazanır; çağrılanların girdideki
        # sırası sonucu değiştirmez.
        return min(
            subsystem_scores,
            key=lambda subsys: (-subsystem_scores[subsys], _SUBSYSTEM_ORDER[subsys]),
        )

    # ------------------------------------------------------------------
    # Community detection (label propagation)
    # ------------------------------------------------------------------

    def _detect_communities(self, call_graph: dict) -> dict[str, str]:
        """Call graph'tan label propagation ile community tespit et.

        Undirected adjacency list olusturulur, her node kendi label'iyla
        baslar, iteratif olarak komsu cogunlugunun label'ini alir.
        3'ten az uyeli community'ler filtrelenir.

        Sonuç belirlenimcidir: yalnız kenar kümesine bağlıdır; kenarların
        girdideki sırasına ve PYTHONHASHSEED'e bağlı değildir. Düğümler ada
        göre sıralı dolaşılır; komşu etiketlerinde eşitlik `_pick_label` ile,
        eşit büyüklükteki toplulukların numarası etiket adıyla bozulur.

        Returns:
            {func_name: "group_N"} eslesmesi. Community'ye atanamayanlar
            sonucta yer almaz.
        """
        edges = call_graph.get("edges", [])
        if not edges:
            return {}

        # Adjacency list (undirected)
        adj: dict[str, set[str]] = defaultdict(set)
        for edge in edges:
            src, dst = self._get_edge_endpoints(edge)
            if src and dst and src != dst:
                adj[src].add(dst)
                adj[dst].add(src)

        if not adj:
            return {}

        # Her node kendi label'iyla baslar
        labels = {node: node for node in adj}

        # Iteratif: her node komsu cogunlugunun label'ini alir
        for _ in range(20):
            changed = False
            for node in sorted(adj):
                neighbor_labels = Counter(
                    labels.get(n, n) for n in adj[node] if n in labels
                )
                if neighbor_labels:
                    majority = self._pick_label(node, neighbor_labels)
                    if labels[node] != majority:
                        labels[node] = majority
                        changed = True
            if not changed:
                break

        # Label -> community ismi
        community_members: dict[str, list[str]] = defaultdict(list)
        for node, label in labels.items():
            community_members[label].append(node)

        # Kucuk community'leri (< 3 uye) filtrele
        # Numara büyüklük sırasıyla verilir; eşit büyüklükte etiket adı belirler
        # (yalnız büyüklükle sıralanınca eşitlikte girdi sırası belirliyordu).
        result: dict[str, str] = {}
        group_id = 0
        for label, members in sorted(
            community_members.items(), key=lambda x: (-len(x[1]), x[0]),
        ):
            if len(members) >= 3:
                group_name = "group_%d" % group_id
                for m in members:
                    result[m] = group_name
                group_id += 1

        return result

    @staticmethod
    def _pick_label(node: str, neighbor_labels: Counter) -> str:
        """Komşu etiketlerinden çoğunluğu seç; eşitliği belirlenimci boz.

        Eski kod `most_common(1)` ile eşitlikte sayaca ilk gireni alıyordu;
        sayaç bir `set` dolaşımıyla dolduğu için seçim PYTHONHASHSEED'e bağlıydı
        (aynı girdiyle koşudan koşuya farklı `subsystem_group_N` dizinleri).

        Eşitlik, (düğüm, etiket) çiftinin CRC32'siyle bozulur: sonuç her koşuda
        aynıdır, ama alfabetik olarak küçük etiketleri kayırmaz. "En küçük
        etiket" kuralı denendi ve seçilmedi: etiketi grafın bir ucundan yayıp
        toplulukları büyütüyordu (Debian coreutils/ls, 412 düğüm: en büyük
        topluluk o kuralla 336, CRC ile 60; eski kodda tohuma göre 69–288).
        """
        top = max(neighbor_labels.values())
        tied = [label for label, count in neighbor_labels.items() if count == top]
        if len(tied) == 1:
            return tied[0]
        return min(
            tied,
            key=lambda label: (zlib.crc32(f"{node}\0{label}".encode("utf-8", "surrogatepass")), label),
        )

    # ------------------------------------------------------------------
    # Dosya yazma yardimcilari
    # ------------------------------------------------------------------

    def _merged_parts(
        self, stems: list[str], file_contents: dict[str, str],
        banner: str = _MERGED_BANNER,
    ) -> list[list[str]]:
        """Birleşik dosyanın parçaları (birim listeleri, sırayla).

        Birleşik içerik MAX_LINES_PER_FILE satırı aşarsa parçalara ayrılır;
        kesim yalnız iki fonksiyonun arasından yapılır. Eski kod satır sayısına
        göre kesiyor, bir fonksiyonun gövdesini iki dosyaya bölebiliyordu
        (başlıksız `_partN.c` dosyaları).
        """
        banner_lines = banner.count("\n")
        parts: list[list[str]] = [[]]
        part_lines = banner_lines
        for stem in sorted(stems):
            # `_merge_small_functions` bloğu: ad satırı + içerik + boş satır
            lines = file_contents.get(stem, "").rstrip().count("\n") + 3
            if parts[-1] and part_lines + lines > self.MAX_LINES_PER_FILE:
                parts.append([])
                part_lines = banner_lines
            parts[-1].append(stem)
            part_lines += lines
        return parts

    @staticmethod
    def _merged_file_names(file_stem: str, parts: list[list[str]]) -> list[str]:
        """Parça başına dosya adı: tek parçada `<gövde>.c`, çok parçada `<gövde>_partN.c`."""
        return [f"{file_stem}_part{idx + 1}.c" if len(parts) > 1 else f"{file_stem}.c"
                for idx in range(len(parts))]

    def _write_merged_files(
        self, dest_dir: Path, stems: list[str],
        file_contents: dict[str, str], ledger: _BuildLedger,
        file_stem: str = _MERGED_FILE_STEM, banner: str = _MERGED_BANNER,
        leaving: frozenset[str] | set[str] = frozenset(),
    ) -> None:
        """Küçük fonksiyonları birleştirip `thunks_and_stubs*.c` olarak yaz.

        `file_stem` / `banner`: thunk dizini kendi dosya adını ve başlığını verir.

        `leaving` (ÇA-C, `ad` düzeni): kendi dosyasına çekilen birimler. Parçalama `kume`
        düzenindeki gibi bütün birimlerle yapılır, çekilen birim parçasından düşülür; böylece
        kalan birimlerin dosyası iki düzende aynıdır. Boş kalan parça yazılmaz.
        """
        parts = self._merged_parts(stems, file_contents, banner)
        for name, part in zip(self._merged_file_names(file_stem, parts), parts):
            kept = [stem for stem in part if stem not in leaving]
            if not kept:
                continue
            ledger.write(
                dest_dir / name,
                self._merge_small_functions(kept, file_contents, banner),
                tuple(kept),
            )

    def _merge_small_functions(
        self, stems: list[str], file_contents: dict[str, str],
        banner: str = _MERGED_BANNER,
    ) -> str:
        """Kucuk fonksiyonlari tek string'de birlestirilmis content olarak dondur."""
        parts = [banner]
        for stem in sorted(stems):
            content = file_contents.get(stem, "")
            parts.append(f"// --- {stem} ---\n")
            parts.append(content.rstrip())
            parts.append("\n\n")
        return "".join(parts)

    # ------------------------------------------------------------------
    # types.h
    # ------------------------------------------------------------------

    def _build_types_h(self, source_dir: Path, workspace) -> str:
        """types.h üret: bağımsız önsöz + Ghidra typedef'leri + kurtarılan tipler (GK-B).

        Başlık tek başına derlenir olmalı (her `.c` dosyası onu içerir): barındırılan sistem
        başlığı içermez, Ghidra'nın temel tip adlarını tanımlar, kurtarılan tipler
        `c_type_recoverer.repair_types_header` ile derlenir metne çevrilir (enum sabit adları,
        Ghidra tip gösterimleri, tanım sırası; tanımı Ghidra dökümünde olmayan tip uydurulmaz).
        Çalışma alanındaki program bilgisinden hedef üçlüsü de burada okunur; üç derleme
        dosyası üreticisi (`_build_makefile`, `_build_cmake`, `_build_compile_commands`) onu
        kullanır (`build` types.h'yi derleme dosyalarından önce yazar).
        """
        from karadul.reconstruction.c_type_recoverer import repair_types_header

        program = self._load_static_json(workspace, _PROGRAM_INFO_JSON_CANDIDATES)
        self._target_triple = target_triple(
            program.get("program_info") if isinstance(program, dict) else None)
        pointer_lines = (
            "// ---- Ghidra pointer-sized types ----",
            "typedef intptr_t  addr;",
            "typedef uintptr_t uaddr;",
            "",
        )
        lines = [
            "#ifndef _TYPES_H_",
            "#define _TYPES_H_",
            "",
            *FREESTANDING_PRELUDE_LINES,
            *GHIDRA_TYPEDEF_LINES,
            *pointer_lines,
        ]
        predeclared = _declared_names((*FREESTANDING_PRELUDE_LINES, *GHIDRA_TYPEDEF_LINES,
                                       *pointer_lines))
        ghidra_words = _declared_names(GHIDRA_TYPEDEF_LINES)

        # Mevcut types.h varsa icerigini ekle
        existing_types_h = None
        if workspace:
            typed_dir = workspace.get_stage_dir("reconstructed") / "typed"
            candidate = typed_dir / "types.h"
            if candidate.exists():
                existing_types_h = candidate
        if not existing_types_h and source_dir.parent.exists():
            candidate = source_dir.parent / "typed" / "types.h"
            if candidate.exists():
                existing_types_h = candidate

        self.types_h_stats = None
        if existing_types_h:
            lines.append("// ---- Recovered types from analysis ----")
            content = existing_types_h.read_text(errors="replace")
            # Kurtarılan tipler derlenir metne çevrilir: guard ve sistem başlığı atılır, enum
            # sabitleri tekil, Ghidra tip gösterimleri çözülür (GK-B).
            ghidra_types = self._load_static_json(
                workspace, ("ghidra_types.json", "ghidra_output/types.json"))
            content, self.types_h_stats = repair_types_header(
                content, ghidra_types, predeclared, ghidra_words)
            lines.append(content.strip())
            lines.append("")

        lines.append("#endif // _TYPES_H_")
        lines.append("")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Subsystem header'lari
    # ------------------------------------------------------------------

    def _build_subsystem_header(
        self, subsystem: str, unit_keys: list[str],
        file_contents: dict[str, str], directory: str | None = None,
    ) -> str:
        """Alt sistemin bildirim başlığı: her bildirim, alt sistemdeki tanımın kendisidir.

        B-B1 (P18): eski başlık bildirimi çağrı grafındaki Ghidra adından ya da dosya
        gövdesinden `void ad(void);` diye kuruyordu. Yeniden adlandırılan fonksiyonda
        başlık eski adı (`FUN_x`), C++ adında geçersiz C adı (`operator.new`), her
        fonksiyonda tanımdan farklı bir imza söylüyordu. Şimdi ad ve imza birimin
        tanımından kopyalanır; tanımı okunamayan birim bildirilmez, yorumla yazılır.
        Aynı ad farklı imzayla ikinci kez tanımlanmışsa ikinci bildirim yazılmaz
        (C'de çelişen bildirim), yorum olarak gösterilir.

        `directory` (ÇA-C, `ad` düzeninin dil dizinleri): başlık bir dizinin başlığıdır; koruma
        makrosu C tanımlayıcısı olmayan karakterlerden (`.`, `-`, `/`) arındırılır, açıklama
        satırı dizini anar. Verilmezse metin bugünkü gibidir. Bildirim kuralı iki durumda aynı.
        """
        if directory is None:
            guard = f"_SUBSYSTEM_{subsystem.upper()}_H_"
            about = f"// Forward declarations for subsystem: {subsystem}"
        else:
            guard = "_SUBSYSTEM_%s_H_" % re.sub(r"[^A-Za-z0-9_]", "_", subsystem).upper()
            about = f"// Forward declarations for directory: {directory}"
        lines = [
            f"#ifndef {guard}",
            f"#define {guard}",
            "",
            '#include "types.h"',
            "",
            about,
            "// Each declaration is copied from its definition in src/ (name and signature).",
            "",
        ]

        def order(key: str) -> tuple[int, int, str]:
            address = self._unit_address(file_contents.get(key, ""))
            return (address is None, address or 0, key)

        declared: dict[str, str] = {}
        for key in sorted(unit_keys, key=order):
            content = file_contents.get(key, "")
            match = _ADDRESS_HEADER_RE.search(content)
            where = f"  // @{match.group(1)}" if match else ""
            signatures = definition_signatures(content)
            if not signatures:
                lines.append(
                    f"// {key}: no C-declarable function definition found in source; not declared")
                continue
            for name, signature in signatures:
                if re.search(r"(?:::|~)\s*%s\s*\(" % re.escape(name), signature):
                    # Ghidra C++ adını nitelikli basıyor (`std::x`, `A::~A`): C bildirimi olamaz.
                    lines.append(
                        f"// qualified C++ name, not a C declaration: {signature};{where}")
                    continue
                if name not in declared:
                    declared[name] = signature
                    lines.append(f"{signature};{where}")
                elif declared[name] != signature:
                    lines.append(
                        f"// also defined with another signature (not declared twice): "
                        f"{signature};{where}"
                    )

        lines.extend(["", f"#endif // {guard}", ""])
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # IDE dosyalari
    # ------------------------------------------------------------------

    def _collect_source_paths(self, src_dir: Path, project_root: Path) -> list[str]:
        """src/ altindaki tum .c dosyalarinin relative path'lerini topla."""
        paths = []
        for f in sorted(src_dir.rglob("*.c")):
            paths.append(str(f.relative_to(project_root)))
        return paths

    def _target_comment(self) -> str:
        """Derleme dosyalarındaki hedef notu (üçlü nereden geldi / neden yok)."""
        triple = getattr(self, "_target_triple", None)
        if not triple:
            return ("target triple unknown (Ghidra program info missing or unmapped); "
                    "host target is used")
        note = " (ELF: Linux assumed; the ELF OS/ABI byte is not read)" if "linux" in triple else ""
        return f"target triple from Ghidra program info: {triple}{note}"

    def _build_cmake(self, program_name: str, sources: list[str]) -> str:
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", program_name)
        triple = getattr(self, "_target_triple", None)
        lines = [
            "cmake_minimum_required(VERSION 3.16)",
            f"# {self._target_comment()}",
            "# -ffreestanding: include/types.h needs no hosted system header",
            *([f"set(CMAKE_C_COMPILER_TARGET {triple})"] if triple else []),
            f'project({safe_name} C)',
            "",
            f"set(CMAKE_C_STANDARD {C_STANDARD_YEAR})",
            "set(CMAKE_EXPORT_COMPILE_COMMANDS ON)",
            "",
            f"# Include directories",
            "include_directories(include)",
            "",
            "# Source files",
            "file(GLOB_RECURSE SOURCES src/*.c)",
            "",
            f"add_executable({safe_name} ${{SOURCES}})",
            "",
            "# Warnings (relaxed — decompiled code triggers many)",
            f"target_compile_options({safe_name} PRIVATE -ffreestanding -w)",
            "",
        ]
        return "\n".join(lines)

    def _build_makefile(self, program_name: str, sources: list[str]) -> str:
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", program_name)
        flags = _compile_flags(getattr(self, "_target_triple", None))
        lines = [
            f"# {self._target_comment()}",
            "# -ffreestanding: include/types.h needs no hosted system header",
            f"TARGET = {safe_name}",
            "CC = clang",
            f"CFLAGS = {' '.join(flags)}",
            "",
            "SOURCES = $(shell find src -name '*.c')",
            "OBJECTS = $(SOURCES:.c=.o)",
            "",
            "$(TARGET): $(OBJECTS)",
            "\t$(CC) $(CFLAGS) -o $@ $^",
            "",
            "%.o: %.c",
            "\t$(CC) $(CFLAGS) -c -o $@ $<",
            "",
            "clean:",
            "\trm -f $(OBJECTS) $(TARGET)",
            "",
            ".PHONY: clean",
            "",
        ]
        return "\n".join(lines)

    def _build_compile_commands(self, sources: list[str], project_root: Path) -> str:
        entries = []
        root_str = str(project_root)
        flags = " ".join(_compile_flags(getattr(self, "_target_triple", None)))
        for src in sources:
            entries.append({
                "directory": root_str,
                "command": f"clang {flags} -c {src}",
                "file": src,
            })
        return json.dumps(entries, indent=2) + "\n"

    def _build_vscode_settings(self) -> str:
        settings = {
            "files.associations": {"*.c": "c", "*.h": "c"},
            "C_Cpp.default.cStandard": C_STANDARD,
            "editor.formatOnSave": False,
            "clangd.path": "clangd",
            "clangd.arguments": ["--compile-commands-dir=${workspaceFolder}"],
        }
        return json.dumps(settings, indent=2) + "\n"

    def _build_cpp_properties(self, project_root: Path) -> str:
        props = {
            "configurations": [{
                "name": "Mac",
                "includePath": ["${workspaceFolder}/include"],
                "defines": [],
                "compilerPath": "/usr/bin/cc",
                "cStandard": C_STANDARD,
                "intelliSenseMode": "macos-clang-arm64",
            }],
            "version": 4,
        }
        return json.dumps(props, indent=2) + "\n"

    def _build_clangd_config(self) -> str:
        return (
            "CompileFlags:\n"
            "  Add:\n"
            f"    - {C_STANDARD_FLAG}\n"
            "    - -w\n"
            "    - -Iinclude\n"
            "  Compiler: clang\n"
            "\n"
            "Diagnostics:\n"
            "  Suppress: '*'\n"
        )

    # ------------------------------------------------------------------
    # Analysis dosyalari
    # ------------------------------------------------------------------

    def _build_call_graph_dot(self, nodes: dict[str, dict], edges: list[dict]) -> str:
        """Call graph'tan Graphviz DOT dosyasi uret."""
        lines = [
            "digraph call_graph {",
            "  rankdir=LR;",
            '  node [shape=box, fontsize=10, style=filled, fillcolor="#f0f0f0"];',
            '  edge [color="#666666"];',
        ]

        # Node'lar (max 500)
        count = 0
        for addr, node in nodes.items():
            if count >= 500:
                break
            name = node.get("name", "unknown")
            address = node.get("address", addr)
            safe = name.replace('"', '\\"')
            label = f"{safe}\\n0x{address}"
            lines.append(f'  "{safe}" [label="{label}"];')
            count += 1

        # Edge'ler (max 2000)
        for edge in edges[:2000]:
            src, dst = self._get_edge_endpoints(edge)
            src = src.replace('"', '\\"')
            dst = dst.replace('"', '\\"')
            if src and dst:
                lines.append(f'  "{src}" -> "{dst}";')

        lines.append("}")
        return "\n".join(lines)

    def _build_algorithm_report(self, algo_result) -> str:
        """confidence > 0.6 olan algoritmalarin raporunu uret."""
        lines = ["# Detected Algorithms\n"]

        by_cat: dict[str, list] = {}
        for algo in algo_result.algorithms:
            if algo.confidence < 0.6:
                continue
            by_cat.setdefault(algo.category, []).append(algo)

        if not by_cat:
            lines.append("_No algorithms detected with confidence > 60%._\n")
            return "\n".join(lines)

        for cat, algos in sorted(by_cat.items()):
            lines.append(f"## {cat.replace('_', ' ').title()}\n")
            for algo in sorted(algos, key=lambda a: -a.confidence):
                conf_pct = f"{algo.confidence * 100:.0f}%"
                lines.append(f"### {algo.name} ({conf_pct})")
                lines.append(f"- **Function:** `{algo.function_name}`")
                lines.append(f"- **Detection:** {algo.detection_method}")
                if hasattr(algo, "evidence") and algo.evidence:
                    lines.append("- **Evidence:**")
                    for ev in algo.evidence:
                        lines.append(f"  - {ev}")
                lines.append("")

        return "\n".join(lines)

    def _build_xref_index(self, nodes: dict[str, dict]) -> str:
        """Fonksiyon cross-reference tablosu."""
        lines = [
            "# Cross-Reference Index\n",
            "| Function | Address | Callers | Callees |",
            "|----------|---------|---------|---------|",
        ]

        for addr in sorted(nodes.keys()):
            node = nodes[addr]
            name = node.get("name", "?")
            address = node.get("address", addr)
            caller_count = node.get("caller_count", 0)
            callee_count = node.get("callee_count", 0)
            callers = ", ".join(
                c.get("name", "?") for c in node.get("callers", [])[:5]
            )
            if caller_count > 5:
                callers += f" (+{caller_count - 5})"
            callees = ", ".join(
                c.get("name", "?") for c in node.get("callees", [])[:5]
            )
            if callee_count > 5:
                callees += f" (+{callee_count - 5})"
            lines.append(
                f"| `{name}` | 0x{address} | {callers or '-'} | {callees or '-'} |"
            )

        lines.append(f"\n_Total: {len(nodes)} functions._\n")
        return "\n".join(lines)

    def _build_subsystem_map(
        self, func_subsystem: dict[str, str], active_subsystems: set[str],
    ) -> str:
        """Subsystem <-> fonksiyon esleme raporu."""
        lines = ["# Subsystem Map\n"]

        # Subsystem basina fonksiyonlar
        by_subsys: dict[str, list[str]] = defaultdict(list)
        for func, subsys in func_subsystem.items():
            by_subsys[subsys].append(func)

        for subsys in sorted(active_subsystems):
            funcs = sorted(by_subsys.get(subsys, []))
            lines.append(f"## {subsys} ({len(funcs)} functions)\n")
            for f in funcs[:50]:
                lines.append(f"- `{f}`")
            if len(funcs) > 50:
                lines.append(f"- _... and {len(funcs) - 50} more_")
            lines.append("")

        # Ozet tablosu
        lines.append("## Summary\n")
        lines.append("| Subsystem | Count |")
        lines.append("|-----------|-------|")
        for subsys in sorted(active_subsystems):
            count = len(by_subsys.get(subsys, []))
            lines.append(f"| {subsys} | {count} |")
        lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # README
    # ------------------------------------------------------------------

    @staticmethod
    def _placement_readme_section(placement: _PlacementPlan) -> list[str]:
        """README'nin "Placement" bölümü: yalnız adres yerleşimi istendiğinde yazılır.

        Yöntemi ve sayıları anlatır. Grupların özgün kaynak dosyalarını
        yansıttığını İDDİA ETMEZ: bu, doğrulama ölçümü yapılmadan yazılmaz.
        """
        report = placement.report
        lines = ["", "## Placement", ""]
        if placement.by_address:
            # Dizin adı yalnız dizin gerçekten yazıldıysa geçer (README diskte olmayan yol anmaz).
            unknown = "- **Functions without a usable address:** %d" % report["units_without_address"]
            if report["units_without_address"]:
                unknown += " (in `subsystem_%s`)" % _ADDRESS_UNKNOWN_GROUP
            lines.extend([
                "Strategy: `%s`. Functions are grouped by their position in the "
                "binary:" % placement.strategy,
                "consecutive functions in address order form a group, and a new "
                "group starts",
                "where the memory block changes or the gap before a function is "
                ">= %d bytes." % report["padding_threshold"],
                "",
                "- **Groups:** %d (%d padding boundaries, %d memory-block boundaries)" % (
                    len(report["groups"]), report["padding_cuts"], report["block_cuts"],
                ),
                unknown,
                "",
                "The groups describe the layout of the binary. They are not a "
                "verified",
                "reconstruction of the original source files; the padding "
                "threshold is",
                "toolchain-specific. Details: `analysis/%s`." % _PLACEMENT_REPORT_NAME,
            ])
        else:
            lines.extend([
                "Address-order placement (`%s`) was requested but not applied: `%s`."
                % (report["requested"], placement.fallback_reason),
                "The directories below use the default grouping (API usage and "
                "call-graph",
                "communities). Details: `analysis/%s`." % _PLACEMENT_REPORT_NAME,
            ])
        return lines

    @staticmethod
    def _layout_readme_section(index: dict[str, Any]) -> tuple[list[str], list[str]]:
        """README'nin "Layout" bölümü ve dil ağaçlarının dizin satırları (`ad` düzeni; hüküm 10).

        Sayılar dizin dosyasının `sayim`'ından; yalnız diskte olan dil ağacı satırı yazılır.
        Dil dizinlerindeki dosyalar C'dir: dizin adı dosyanın dilini değil adın geldiği üst veriyi
        söyler (tasarım §11 e).
        """
        sayim = index.get("sayim") or {}
        sources = sayim.get("yol_kaynagi") or {}
        top = sorted({str(entry.get("grup")).split("/")[0]
                      for entry in index.get("fonksiyonlar") or []
                      if entry.get("dosya") is not None
                      and entry.get("yol_kaynagi") in (_ca.KAYNAK_GO, _ca.KAYNAK_OBJC,
                                                       _ca.KAYNAK_SWIFT)})
        lines = [
            "",
            "## Layout",
            "",
            "Layout: `%s` (`binary_reconstruction.cikti_agaci_duzeni`). A function whose "
            "recovered" % index.get("duzen"),
            "name passed the naming threshold is filed under its own name, in the directory of",
            "its Go package, Objective-C class or Swift module (C: in its subsystem directory).",
            "The other functions stay where the default layout puts them. Files under the",
            "language directories are C code: the directory tells where the name came from.",
            "",
            f"- **Files:** {sayim.get('dosya')} in {sayim.get('dizin')} directories",
            f"- **Files named after their function:** {sayim.get('adi_addan_gelen_dosya')}",
            f"- **Functions moved from the default layout:** {sayim.get('yolu_degisen')}",
            "- **Path source:** " + ", ".join(f"`{s}` {n}" for s, n in sorted(sources.items())),
            f"- **Find a function by address:** `{FUNCTION_INDEX_NAME}`",
        ]
        language = {
            _ca.DIL_GO: "  go/<class>/<package>/  -- Go functions by package",
            _ca.DIL_OBJC: "  objc/<Class>/         -- Objective-C methods by class",
            _ca.DIL_SWIFT: "  swift/<Module>/       -- Swift functions by module",
        }
        return lines, [language[name] for name in top if name in language]

    def _build_readme(
        self,
        program_name: str,
        c_files_count: int,
        subsystems: list[str],
        functions_merged: int,
        algorithm_results=None,
        placement: _PlacementPlan | None = None,
        thunks: int | None = None,
        entry_thunks: int = 0,
        layout_index: dict[str, Any] | None = None,
    ) -> str:
        # `placement` None ise (bayrak kapalı) metin eskisiyle bayt bayt aynıdır.
        # `layout_index` (ÇA-C): `ad` düzeninde işlev taşındıysa dizin dosyası; "Layout" bölümü
        # ve dil ağaçlarının satırları ondan yazılır. None ise metin bugünkü gibidir.
        by_address = placement is not None and placement.by_address
        lines = [
            f"# {program_name} -- Reverse Engineered Project",
            "",
            "Auto-generated by **Karadul** reverse engineering pipeline.",
            "Decompiled source organized for IDE browsing and analysis.",
            "",
            "## Statistics",
            "",
            f"- **Decompiled functions:** {c_files_count}",
        ]
        # Raporun fonksiyon sayısı program fonksiyonudur (thunk'lar ayrı, P16a); README
        # aynı ayrımı yapar. Thunk bilgisi yoksa bilinmiyor yazılır, sayı uydurulmaz.
        if thunks is None:
            lines.append("- **Thunks:** unknown (Ghidra function list with is_thunk not found)")
        else:
            lines.append(f"- **Program functions:** {c_files_count - thunks - entry_thunks}")
            note = f" (+{entry_thunks} entry-point thunk in `src/main.c`)" if entry_thunks else ""
            lines.append(
                f"- **Thunks (import stubs, `src/{_THUNK_DIR}/`):** {thunks}{note}")
        lines.extend([
            f"- **Subsystems detected:** {len(subsystems)}",
            f"- **Small functions merged:** {functions_merged}",
        ])

        if algorithm_results and hasattr(algorithm_results, "algorithms"):
            high_conf = sum(1 for a in algorithm_results.algorithms if a.confidence >= 0.6)
            lines.append(f"- **Algorithms detected:** {high_conf} (confidence >= 60%)")

        lines.extend([
            "",
            "## Subsystems",
            "",
        ])
        for s in subsystems:
            lines.append(f"- `{s}`")

        if placement is not None:
            lines.extend(self._placement_readme_section(placement))

        language_lines: list[str] = []
        if layout_index is not None:
            layout_lines, language_lines = self._layout_readme_section(layout_index)
            lines.extend(layout_lines)

        if by_address:
            group_lines = [
                "  subsystem_addr_<a>/   -- Consecutive functions in address order;",
                "                           <a> is the address of the group's first",
                "                           function (see Placement above)",
            ]
        else:
            group_lines = [
                "  subsystem_<name>/     -- Grouped by API usage (network, crypto, ...)",
                "                           or by call-graph community (group_N);",
                "                           subsystem_misc holds the uncategorized",
            ]

        lines.extend([
            "",
            "## Directory Structure",
            "",
            "```",
            "include/                -- Type definitions and subsystem headers",
            "src/",
            "  main.c                -- Entry point functions (when detected)",
            *group_lines,
            "    <function>.c        -- One function per file",
            "    thunks_and_stubs.c  -- Short functions and thunks, merged",
            f"  {_THUNK_DIR}/         -- Thunk functions (import stubs), merged into",
            f"    {_THUNK_FILE_STEM}.c     -- one file; not the program's own code",
            *language_lines,
            "analysis/",
            "  call_graph.dot  -- Graphviz call graph",
            "  algorithms.md   -- Detected algorithm patterns",
            "  xref_index.md   -- Function cross-reference table",
            "  subsystem_map.md-- Subsystem <-> function mapping",
            "```",
            "",
            "## IDE Setup",
            "",
            "- **VSCode:** Open folder, clangd extension auto-configures",
            "- **CLion:** Open CMakeLists.txt as project",
            "- **Other:** `compile_commands.json` provides clangd integration",
            "",
            "## Warning",
            "",
            "This is **auto-decompiled** code. Variable names, types and comments",
            "are heuristically generated and may not match the original source.",
            "",
        ])
        return "\n".join(lines)
