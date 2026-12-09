"""C Tip Recovery -- Ghidra decompile ciktisindaki generic tipleri gercek tiplere donustur.

Ghidra'nin urettigi ``undefined8``, ``long *``, ``void *`` gibi generic
tipleri, kullanim pattern'lerinden analiz ederek gercek struct, enum ve
vtable tanimlarina donusturur.

Capabilities:
    1. Struct Recovery  -- field access pattern'lerinden struct sentezle
    2. Enum Recovery    -- switch/case ve compare pattern'lerinden enum cikar
    3. VTable Recovery  -- function pointer array'lerinden vtable tanimla
    4. Type Propagation -- ``undefined*`` tiplerini baglama gore coz
    5. Ghidra Tip Duzeltme -- ``undefined8`` -> ``void*``/``long`` vb.

Kullanim:
    from karadul.reconstruction.c_type_recoverer import CTypeRecoverer
    from karadul.config import Config

    recoverer = CTypeRecoverer(Config())
    result = recoverer.recover(
        decompiled_dir=Path("decompiled"),
        functions_json=Path("functions.json"),
        output_dir=Path("recovered"),
    )
    print(f"Structs: {len(result.structs)}, Enums: {len(result.enums)}")
"""

from __future__ import annotations

import bisect
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from karadul.config import CPU_PERF_CORES, Config
from karadul.core.paket_koku import havuz_baslatici  # P0: işçi kök denetimi

# ---------------------------------------------------------------------------
# ProcessPoolExecutor worker'lari -- top-level (pickle edilebilir)
# ---------------------------------------------------------------------------


# C'nin kod DIŞI sözcük birimleri: dizgi sabiti, karakter sabiti, ``//`` ve
# ``/* */`` yorumu.  Tek desen soldan sağa taranır; böylece ``"/*"`` dizgisi
# yorum, ``/* " */`` yorumu dizgi başlatmaz.  Şüpheli durumda DOKUNMA yönünde
# kalınır: kapanmayan dizgi ya da karakter sabiti satır sonuna, kapanmayan
# blok yorum dosya sonuna kadar kod dışı sayılır.
_C_NONCODE_TOKEN = re.compile(
    r'"(?:\\.|[^"\\\n])*(?:"|(?=\n)|\Z)'
    r"|'(?:\\.|[^'\\\n])*(?:'|(?=\n)|\Z)"
    r"|//[^\n]*"
    r"|/\*.*?(?:\*/|\Z)",
    re.DOTALL,
)

# Ghidra'nın decompiler uyarısı: ``/* WARNING: ... */`` (ve eski kalıpla
# birlikte anılan ``/* DISPLAY WARNING ... */``).  binary_deobfuscator bunları
# çıktıda korur.
_GHIDRA_WARNING_HEAD = re.compile(r"/\*\s*(?:WARNING:|DISPLAY WARNING)")


def _blank_ghidra_warnings(content: str) -> str:
    """Decompiler uyarı yorumlarını aynı uzunlukta boşlukla ört (analiz için).

    Satır yapısı korunur.  Dizgi sabiti içindeki ``/* WARNING: ... */`` metni
    yorum değildir; ona dokunulmaz.
    """
    if "WARNING" not in content:
        return content

    def _sub(m: re.Match[str]) -> str:
        token = m.group(0)
        # Desen ``/*`` ile başlar: dizgi ya da ``//`` birimi eşleşmez.
        if _GHIDRA_WARNING_HEAD.match(token):
            return "".join("\n" if ch == "\n" else " " for ch in token)
        return token

    return _C_NONCODE_TOKEN.sub(_sub, content)


def mask_noncode(content: str) -> str:
    """Dizgi sabitlerinin İÇİNİ ve yorumların tamamını boşlukla ört.

    Uzunluk ve satırlar korunur; dizgi/karakter sınırlayıcıları (``"``, ``'``)
    kalır ki argüman konumları ve ``x = "..."`` biçimi görünür kalsın.  Tip
    desenleri bu metinde çalışır: ``sdscatlen(s,"8.0.2",5)`` satırı artık
    kayan nokta kanıtı değildir (TIP-06 / TIP-11).
    """

    def _sub(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok[0] == "'":
            # Karakter sabiti tip deseni taşıyamaz ('.' ya da '\\0'); XTRIDE'ın
            # ``x == 'a'`` -> char kuralı onu okur.  Olduğu gibi kalır.
            return tok
        if tok[0] == '"':
            body = "".join("\n" if ch == "\n" else " " for ch in tok[1:-1])
            end = tok[-1] if len(tok) > 1 and tok[-1] == tok[0] else (
                " " if len(tok) > 1 and tok[-1] != "\n" else tok[-1:])
            return tok[0] + body + end if len(tok) > 1 else tok
        return "".join("\n" if ch == "\n" else " " for ch in tok)

    return _C_NONCODE_TOKEN.sub(_sub, content)


_ASSIGN_HEAD = re.compile(r"(?<![\w.>])(?P<var>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<rhs>[^;]*)")
_FLOAT_LITERAL = re.compile(r"(?<![\w.])\d+\.\d+(?:[eE][+\-]?\d+)?[fF]?(?![\w.])")


def float_literal_target(code_line: str) -> str | None:
    """Sağ tarafında ÜST DÜZEYDE (çağrı argümanı değil) kayan nokta sabiti olan atamanın hedefi.

    ``code_line`` dizgi/yorumu örtülmüş satırdır (``mask_noncode``).  ``x = 2.5;``,
    ``dVar1 = (double)lVar2 * 0.5;`` -> hedef; ``x = f(y, 2.5);`` -> None (sabit
    çağrının argümanı, ``x``'in tipini söylemez); ``a == 1.5`` atama değil.
    """
    m = _ASSIGN_HEAD.search(code_line)
    if not m:
        return None
    rhs = m.group("rhs")
    depth = 0
    i = 0
    cast_close: set[int] = set()
    # Tür dönüşümü parantezleri (``(double)``) derinlik saymaz: ``(TİP)`` ardından
    # bir işlenen gelir.  Basit kural: yalnız tip sözcükleri ve ``*`` içeren
    # parantez çifti dönüşümdür.
    for cm in re.finditer(r"\(\s*(?:unsigned\s+|signed\s+|const\s+)*[A-Za-z_]\w*\s*\**\s*\)", rhs):
        cast_close.add(cm.start())
        cast_close.add(cm.end() - 1)
    top_level = []
    while i < len(rhs):
        ch = rhs[i]
        if ch == "(" and i not in cast_close:
            depth += 1
        elif ch == ")" and i not in cast_close:
            depth -= 1
        top_level.append(ch if depth == 0 and ch not in "()" else " ")
        i += 1
    if _FLOAT_LITERAL.search("".join(top_level)):
        return m.group("var")
    return None


def _parse_c_file_worker(c_file_path: str) -> dict[str, Any]:
    """Tek bir C dosyasini parse et, pattern'leri topla (process-safe).

    ProcessPoolExecutor icin top-level fonksiyon.  Shared state yerine
    sonuclari dict olarak dondurur; ana process merge eder.

    Returns:
        {
            "file": str,
            "field_accesses": [(base, offset_str, raw_type, func, line), ...],
            "vtable_entries": [(base, offset, func_name, source_func), ...],
            "switch_vars": {var: [int, ...]},
            "compare_vars": {var: [int, ...]},
            "string_context": {var: str},
            "type_usages": dict[str, list[str]],  -- var -> [tag, ...]
            "case_comments": {var: {int_val: "name"}},
            "errors": [str, ...],
        }
    """
    c_file = Path(c_file_path)
    errors: list[str] = []

    try:
        content = c_file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"file": c_file_path, "errors": [f"C dosyasi okunamadi: {c_file}: {exc}"],
                "field_accesses": [], "vtable_entries": [],
                "switch_vars": {}, "compare_vars": {},
                "string_context": {}, "type_usages": {},
                "case_comments": {}}

    # KISIT: decompiler uyarıları artık çıktıda korunuyor (silinmiyor) ama
    # ANALİZ girdisi değiller.  Aşağıdaki satır desenleri uyarı metnini kod
    # sanar: "Removing unreachable block (ram,0x...)" -> ``block`` çağrısı,
    # "Bad instruction - Truncating" -> ``instruction`` aritmetiği.  Yalnız
    # bu işçinin okuduğu kopyada boşlukla örtülür; dosyaya yazılmaz.
    content = _blank_ghidra_warnings(content)

    current_func = c_file.stem

    field_accesses: list[tuple] = []
    vtable_entries: list[tuple[str, int, str, str]] = []
    switch_vars: dict[str, list[int]] = {}
    compare_vars: dict[str, list[int]] = {}
    string_context: dict[str, str] = {}
    # type_usages: {fonksiyon: {değişken: [etiket, ...]}}.  TIP-06: Ghidra her
    # fonksiyonda uVar1, local_10, param_1 adlarını yeniden kullanır; etiketler
    # yalnız ada göre birleşince bir fonksiyonun kanıtı başka fonksiyona tip
    # olarak yazılıyordu.
    type_usages_by_func: dict[str, dict[str, list[str]]] = {}
    case_comments: dict[str, dict[int, str]] = {}

    # Pre-compiled type usage regex'leri (her process'te bir kez)
    _str_func_re = re.compile(
        r"(?:strcmp|strncmp|strlen|strcpy|strncpy|strcat|strncat"
        r"|printf|sprintf|snprintf|puts|fputs|strstr|strchr)\s*\(\s*(\w+)"
    )
    _bool_re = re.compile(r"if\s*\(\s*!?\s*(\w+)\s*\)")
    _alloc_re = re.compile(r"(\w+)\s*=\s*(?:malloc|calloc|realloc)\s*\(")
    # v1.7.2: Ek context-aware type usage regex'leri
    _deref_re = re.compile(r"\*\s*(\w+)\s*[;=,)\]]")  # *var -- pointer dereference
    _ptr_arith_re = re.compile(r"(\w+)\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)")  # var + offset (pointer arithmetic)
    _array_re = re.compile(r"(\w+)\s*\[\s*(?:\w+|\d+)\s*\]")  # var[idx] -- array/pointer
    _arith_re = re.compile(
        r"(\w+)\s*[+\-*/%]\s*(?:\w+|\d+)"  # var +/- ... arithmetic
    )
    # Kayan nokta sabiti ataması: ``float_literal_target`` (üst düzey sabit,
    # dizgi örtülü satır).  Eski desen satırın herhangi bir yerinde ``\d+.\d+``
    # görmekle yetiniyordu: ``x = f(x, "8.0.2", 5)`` -> ``double x`` (TIP-06).
    # v1.8: malloc/calloc/realloc return capture: var = (TYPE *)malloc(...)
    _malloc_cast_re = re.compile(
        r"(\w+)\s*=\s*\(\s*([a-zA-Z_][\w\s]*\*)\s*\)\s*(?:malloc|calloc|realloc)\s*\("
    )
    # v1.8: Pointer cast in dereference -- *(TYPE *)(var + offset) -- captures var & TYPE
    _cast_deref_re = re.compile(
        r"\*\(\s*(?P<type>[a-zA-Z_][\w\s]*\*)\s*\)\s*\(\s*(?P<var>\w+)\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)"
    )
    # v1.8: in_stack parameter detection
    _in_stack_param_re = re.compile(r"\b(in_stack_[0-9a-fA-F]+)\b")
    _cmp_re = re.compile(
        r"(\w+)\s*[<>]=?\s*(?:\w+|\d+)"  # var < N, var >= N -- signed comparison
    )
    _shift_re = re.compile(r"(\w+)\s*(?:<<|>>)\s*\d+")  # var << N -- bitwise
    _sizeof_cast_re = re.compile(
        r"(?:sizeof|__sizeof)\s*\(\s*(\w+)\s*\)"  # sizeof(var) -- struct hint
    )
    # Fonksiyon cagrisi: func(arg1, arg2, ...) -- arguman pozisyon takibi
    _func_call_re = re.compile(
        r"(\w+)\s*\(([^)]*)\)"  # func(args)
    )
    # Return statement: return var;
    _return_re = re.compile(r"\breturn\s+(\w+)\s*;")
    # Variable declaration: TYPE var_name;
    _var_decl_re = re.compile(
        r"^\s*(?P<type>(?:undefined[1248]?|int|long|short|char|uint\d+_t|"
        r"int\d+_t|float|double|void|bool|_Bool|ulong|uint|byte)"
        r"(?:\s*\*)*)\s+(?P<var>\w+)\s*[;=]"
    )

    # Fonksiyon başına bildirilen tipler: {fonksiyon: {değişken: tip}}.  Yapı
    # kurtarma ofseti tabanın bildirilen tipine göre ölçekler (TIP-07).
    declared_types: dict[str, dict[str, str]] = {}

    # Desenler dizgi ve yorumu örtülmüş kopyada çalışır (TIP-06); dizgi içeriği
    # gereken iki desen (``_STRING_ASSIGN``, ``_CASE_COMMENT``) ham satırı okur.
    code_lines = mask_noncode(content).split("\n")
    for raw_line, line in zip(content.split("\n"), code_lines):
        stripped = line.strip()
        type_usages = type_usages_by_func.setdefault(current_func, {})

        # Fonksiyon tanimlama tespiti.  KISIT: tanım satırı sütun 0'dan başlar
        # (Ghidra çıktısı).  Eski kod girintisi atılmış satıra bakıyordu:
        # "  return foo(x);" -> fonksiyon "foo", "else if (x)" -> "if"; sonraki
        # bütün erişim ve etiketler yanlış fonksiyona yazılıyordu.
        func_match = _FUNC_DEF.match(line)
        if func_match and _is_function_definition(func_match):
            current_func = func_match.group("fname")
            type_usages = type_usages_by_func.setdefault(current_func, {})
            fdecl = declared_types.setdefault(current_func, {})
            for ptype, pvar in _split_params(func_match.group("params")):
                fdecl.setdefault(pvar, ptype)
        else:
            dm_general = _DECL_GENERAL.match(line)
            if dm_general and dm_general.group("type").split()[0] not in _NOT_A_TYPE:
                gtype = (dm_general.group("type") + " " + dm_general.group("ptr")).strip()
                declared_types.setdefault(current_func, {}).setdefault(
                    dm_general.group("var"), CTypeRecoverer._normalize_type(gtype),
                )

        # 1. Field access (write)
        for m in _FIELD_ACCESS_WRITE.finditer(line):
            base = m.group("base")
            raw_type = m.group("type").strip()
            offset_str = m.group("offset")
            field_accesses.append((base, offset_str, raw_type, current_func, raw_line))

        # 2. Field access (read)
        for m in _FIELD_ACCESS_READ.finditer(line):
            base = m.group("base")
            raw_type = m.group("type").strip()
            offset_str = m.group("offset")
            field_accesses.append((base, offset_str, raw_type, current_func, raw_line))

        # 3. VTable assignment
        for m in _VTABLE_ASSIGN.finditer(line):
            base = m.group("base")
            offset_str = m.group("offset")
            offset = int(offset_str, 16) if offset_str.startswith(("0x", "0X")) else int(offset_str)
            func_name = m.group("func")
            vtable_entries.append((base, offset, func_name, current_func))

        # 4. Switch/case
        sw = _SWITCH_START.search(line)
        if sw:
            var = sw.group("var")
            if var not in switch_vars:
                switch_vars[var] = []

        for cm in _CASE_VALUE.finditer(line):
            val_str = cm.group("val")
            val = int(val_str, 16) if val_str.startswith(("0x", "0X")) else int(val_str)
            if switch_vars:
                last_var = list(switch_vars.keys())[-1]
                if val not in switch_vars[last_var]:
                    switch_vars[last_var].append(val)

        # 4b. Case yorumlarindan enum isimleri
        for ccm in _CASE_COMMENT.finditer(raw_line):
            comment_text = ccm.group("comment")
            if comment_text and switch_vars:
                comment_text = comment_text.strip().rstrip("*/").strip()
                if re.match(r'^[A-Za-z_]\w*$', comment_text):
                    val_str = ccm.group("val")
                    val = int(val_str, 16) if val_str.startswith(("0x", "0X")) else int(val_str)
                    last_var = list(switch_vars.keys())[-1]
                    if last_var not in case_comments:
                        case_comments[last_var] = {}
                    case_comments[last_var][val] = comment_text

        # 5. Comparison constants
        for cmp in _COMPARE_CONST.finditer(line):
            var = cmp.group("var")
            val_str = cmp.group("val")
            val = int(val_str, 16) if val_str.startswith(("0x", "0X")) else int(val_str)
            if var not in compare_vars:
                compare_vars[var] = []
            if val not in compare_vars[var]:
                compare_vars[var].append(val)

        # 6. String assigns
        for sm in _STRING_ASSIGN.finditer(raw_line):
            string_context[sm.group("var")] = sm.group("str")

        # 7. Type usage tracking ��� worker icinde filtrele (IPC azalt)
        # Not: `m` burada `Optional[Match[str]]` olarak yeniden type'lanir — yukari
        # kisimdaki `for m in ...finditer(...)` loop degiskenlerinden farkli.
        sm_opt: re.Match[str] | None = _str_func_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("string_func_arg")
        sm_opt = _bool_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("boolean_test")
        sm_opt = _alloc_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("alloc_result")

        # v1.7.2: Ek context tespiti
        sm_opt = _deref_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("pointer_deref")
        sm_opt = _ptr_arith_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("pointer_arithmetic")
        sm_opt = _array_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("array_access")
        sm_opt = _shift_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("bitwise_op")
        sm_opt = _cmp_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("comparison")
        sm_opt = _arith_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append("arithmetic")
        # v1.8: Float literal assignment (üst düzey sabit; dizgi örtülü)
        float_var = float_literal_target(stripped)
        if float_var:
            type_usages.setdefault(float_var, []).append("float_literal_assign")
        # v1.8: Typed malloc cast -- var = (double *)malloc(...)
        sm_opt = _malloc_cast_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            cast_type = sm_opt.group(2).strip()
            type_usages.setdefault(var, []).append(f"malloc_cast:{cast_type}")
        # v1.8: Pointer cast dereference -- *(double *)(param_1 + 0x10)
        for cm in _cast_deref_re.finditer(stripped):
            var = cm.group("var")
            cast_type = cm.group("type").strip()
            type_usages.setdefault(var, []).append(f"cast_deref:{cast_type}")
        # v1.8: in_stack parameter detection
        for ism in _in_stack_param_re.finditer(stripped):
            var = ism.group(1)
            type_usages.setdefault(var, []).append(f"in_stack_usage:{current_func}")
        # Return: hangi degisken return ediliyor?
        sm_opt = _return_re.search(stripped)
        if sm_opt:
            var = sm_opt.group(1)
            type_usages.setdefault(var, []).append(f"return_in:{current_func}")
        # Fonksiyon cagrisi arguman takibi
        for fm in _func_call_re.finditer(stripped):
            callee_name = fm.group(1)
            args_str = fm.group(2)
            if callee_name in ("if", "while", "for", "switch", "sizeof", "return"):
                continue
            arg_list = [a.strip() for a in args_str.split(",") if a.strip()]
            for arg_idx, arg_val in enumerate(arg_list):
                # Sadece basit degisken isimleri (orn: param_1, local_8)
                if re.match(r"^[a-zA-Z_]\w*$", arg_val):
                    # v1.7.2: caller fonksiyon ismini de ekle
                    type_usages.setdefault(arg_val, []).append(
                        f"call_arg:{callee_name}:{arg_idx}:{current_func}"
                    )
        # Variable declaration: tip bilgisini kaydet
        dm = _var_decl_re.match(stripped)
        if dm:
            var = dm.group("var")
            declared_type = dm.group("type").strip()
            type_usages.setdefault(var, []).append(f"declared:{declared_type}")

    return {
        "file": c_file_path,
        "field_accesses": field_accesses,
        "vtable_entries": vtable_entries,
        "switch_vars": switch_vars,
        "compare_vars": compare_vars,
        "string_context": string_context,
        "type_usages": {f: u for f, u in type_usages_by_func.items() if u},
        "case_comments": case_comments,
        "declared_types": declared_types,
        "errors": errors,
    }


# Bildirim satırı (yerel): "  uint64_t *puVar1;", "  long lVar2;", "  char local_28 [16];"
_DECL_GENERAL = re.compile(
    r"^[ \t]+(?P<type>(?:(?:const|unsigned|signed|struct|union|enum)\s+)*[A-Za-z_]\w*)"
    r"\s*(?P<ptr>(?:\*\s*)*)(?P<var>[A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*)*;\s*$"
)
# Tip olmayan ilk sözcükler ("return x;", "goto LAB_1;")
_NOT_A_TYPE = frozenset({
    "return", "goto", "case", "else", "do", "break", "continue", "typedef", "sizeof",
})


# ``_TYPE_SIZES``'ta olmayan yaygın tip adları (Ghidra ve libc typedef'leri)
_EXTRA_WIDTHS: dict[str, int] = {
    "bool": 1, "_Bool": 1, "uchar": 1, "sbyte": 1, "signed char": 1, "unsigned char": 1,
    "ushort": 2, "unsigned short": 2, "wchar16": 2,
    "unsigned int": 4, "pid_t": 4, "uid_t": 4, "gid_t": 4, "mode_t": 4, "socklen_t": 4,
    "wchar_t": 4, "wchar32": 4,
    "longlong": 8, "ulonglong": 8, "long long": 8, "unsigned long": 8, "size_t": 8,
    "ssize_t": 8, "off_t": 8, "time_t": 8, "intptr_t": 8, "uintptr_t": 8, "ptrdiff_t": 8,
}


def _same_width(old_type: str, new_type: str) -> bool:
    """Ghidra'nın ``undefinedN`` tipi yerine yazılacak tip aynı genişlikte mi.

    ``undefined1/2/4/8`` -> 1/2/4/8 bayt; düz ``undefined`` Ghidra'da 1 bayttır.
    Yeni tipin genişliği bilinmiyorsa (``struct``, tanınmayan ad) False.
    """
    old = old_type.strip()
    widths = {"undefined1": 1, "undefined2": 2, "undefined4": 4, "undefined8": 8,
              "undefined": 1}
    if old.endswith("*"):
        old_w: int | None = 8
    else:
        old_w = widths.get(old)
    new = re.sub(r"^(?:const|volatile)\s+", "", new_type.strip())
    if new.endswith("*") or ("*" in new and "(" not in new):
        new_w: int | None = 8
    elif new == "undefined":
        new_w = 1
    else:
        new_w = _TYPE_SIZES.get(new) or _EXTRA_WIDTHS.get(new)
    return old_w is not None and new_w is not None and old_w == new_w


def _is_function_definition(m: re.Match[str]) -> bool:
    """``_FUNC_DEF`` eşleşmesi gerçek bir tanım mı (sütun 0; denetim deyimi, return değil)."""
    head = m.string[m.start():m.start() + 1]
    if not head or not (head.isalpha() or head == "_"):
        return False
    if m.group("fname") in _C_CONTROL_KEYWORDS:
        return False
    first = m.group("rtype").split()
    return bool(first) and first[0] not in _NOT_A_TYPE


def _split_params(params: str) -> list[tuple[str, str]]:
    """İmza parametre listesi -> [(tip, ad)].  ``void``/boş -> []."""
    out: list[tuple[str, str]] = []
    params = params.strip()
    if not params or params == "void":
        return out
    for p in params.split(","):
        pm = re.match(r"^(?P<type>.*?[\s\*])(?P<var>[A-Za-z_]\w*)\s*$", p.strip())
        if pm and pm.group("type").strip():
            out.append((CTypeRecoverer._normalize_type(pm.group("type")), pm.group("var")))
    return out


# ---------------------------------------------------------------------------
# Metin sadakati -- tip değişimi yalnız KOD sözcüklerine, yalnız TİP konumunda
# ---------------------------------------------------------------------------
#
# İkilinin gerçek metni (dizgi ve karakter sabitleri) ve decompiler'ın
# yorumları tip değişiminin konusu DEĞİLDİR.  Eski kod tek bir ``\b...\b``
# deseniyle bütün dosya metnini değiştiriyordu: openssl'de ``"iv undefined\n"``
# dizgisi ``"iv uint64_t\n"`` oluyor, c_namer'ın ``undefined`` adını verdiği
# fonksiyon ``uint64_t`` adını alıyordu.

_C_WHITESPACE = " \t\r\n\f\v"

# Bu sözcüklerden SONRA gelen tip sözcüğü tip değil addır:
# ``struct undefined``, ``goto undefined``.
_NAME_INTRODUCING_KEYWORDS = frozenset({"struct", "union", "enum", "goto"})

# ``(W)`` parantezinden önce gelip de çağrı OLMAYAN sözcükler:
# ``return (undefined4)x``, ``sizeof(undefined8)``, ``case (undefined4)3:``.
# Başka bir tanımlayıcıdan sonra gelen ``(W)`` tek argümanlı çağrıdır
# (``f(undefined)``) ve tip konumu sayılmaz.
_CAST_PREFIX_KEYWORDS = frozenset({"return", "sizeof", "case"})

# ``(W)`` cast'inden sonra bir işlenen başlar: tanımlayıcı, sayı, ``(``,
# tekli işleç, dizgi ya da karakter sabiti, bileşik sabit.  ``;`` ``,`` ``)``
# ya da ikili işleç gelirse parantez içindeki sözcük bir DEĞERDİR, tip değil.
_CAST_OPERAND_START = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
    "(*&-+!~\"'{."
)

# ``W (*ad) [16]``, ``W (**) [16]``, ``W (*ad)(int)``: diziye ya da
# fonksiyona gösterici bildirgeci.  ``W(*p);`` (çağrı) buna UYMAZ.
_POINTER_DECLARATOR_RE = re.compile(r"\(\s*\*+\s*(?:[A-Za-z_]\w*)?\s*\)\s*[\[(]")

# ``W [16] ad`` (dizi dönüş tipi) ve ``(W [8])x`` (dizi cast'i).
_ARRAY_SUFFIX_RE = re.compile(r"(?:\[[^\[\]\n;]*\]\s*)+")


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _is_type_position(text: str, start: int, end: int) -> bool:
    """``text[start:end]`` sözcüğü bir TİP konumunda mı duruyor?

    Kural, Debian 13 arm64 geliştirme setinin 117 ikilisinin ham Ghidra
    çıktısındaki 133 398 ``undefined*`` geçişinden çıkarıldı (2026-11-10):
    sözcüğü izleyen belirteç hepsinde aşağıdaki beş biçimden biri.  Yalnız
    bunlar tip konumudur; kalan her yer (ad, değer, etiket) olduğu gibi
    bırakılır.  Yanlış yerde değiştirmek metni bozar; tip konumunu kaçırmak
    yalnız Ghidra'nın kendi tip adını yerinde bırakır.

    Tip konumu (W = tip sözcüğü):
      1. ``W ad``                     bildirim, parametre, dönüş tipi
      2. ``W *ad`` / ``W *)``         gösterici bildirimi ya da cast'i
      3. ``(W)işlenen``, ``sizeof(W)``  değer cast'i
      4. ``W [N] ad`` / ``(W [N])``   dizi dönüş tipi ya da dizi cast'i
      5. ``W (*ad) [N]`` / ``W (*)(...)``  diziye ya da fonksiyona gösterici

    Tip konumu DEĞİL:
      - ardından ``(`` gelen ad: fonksiyon tanımı ya da çağrısı
        (``int undefined(long a)``, ``undefined(x)``, ``undefined(*p);``)
      - çıplak ad: ``f(undefined, x)``, ``p = undefined;`` (fonksiyon
        göstericisi ya da değişken)
      - üye adı: ``a.undefined``, ``a->undefined``
      - etiket: ``undefined:``, ``goto undefined``; ``struct undefined``
      - bildirgeç adı: ``long undefined;``, ``char *undefined)``

    Bilinen belirsizlik: ``undefined * x`` hem gösterici bildirimi hem çarpma
    olabilir (C'nin typedef sorunu).  Ham Ghidra çıktısında bu biçim 73 014
    geçişin hepsinde göstericidir; tip sayılır.
    """
    n = len(text)

    # --- Önceki belirteç: üye erişimi ve ad tanıtan sözcükler ---
    i = start - 1
    while i >= 0 and text[i] in _C_WHITESPACE:
        i -= 1
    if i >= 0:
        prev = text[i]
        if prev == ".":
            return False
        if prev == ">" and i >= 1 and text[i - 1] == "-":
            return False
        if prev == "_" or prev.isalnum():
            j = i
            while j >= 0 and (text[j] == "_" or text[j].isalnum()):
                j -= 1
            if text[j + 1:i + 1] in _NAME_INTRODUCING_KEYWORDS:
                return False

    # --- Sonraki belirteç ---
    k = end
    while k < n and text[k] in _C_WHITESPACE:
        k += 1
    if k >= n:
        return False
    nxt = text[k]

    # 1. W ad
    if _is_ident_start(nxt):
        return True

    # 2. W *ad  /  W *)
    if nxt == "*":
        while k < n and (text[k] == "*" or text[k] in _C_WHITESPACE):
            k += 1
        return k < n and (_is_ident_start(text[k]) or text[k] == ")")

    # 3. (W)işlenen  /  sizeof(W)
    if nxt == ")":
        if i < 0 or text[i] != "(":
            return False
        p = i - 1
        while p >= 0 and text[p] in _C_WHITESPACE:
            p -= 1
        if p >= 0 and (text[p] == "_" or text[p].isalnum()):
            q = p
            while q >= 0 and (text[q] == "_" or text[q].isalnum()):
                q -= 1
            before = text[q + 1:p + 1]
            if before == "sizeof":
                return True
            if before not in _CAST_PREFIX_KEYWORDS:
                return False  # f(undefined): tek argümanlı çağrı
        k += 1
        while k < n and text[k] in _C_WHITESPACE:
            k += 1
        return k < n and text[k] in _CAST_OPERAND_START

    # 4. W [N] ad  /  (W [N])
    if nxt == "[":
        m = _ARRAY_SUFFIX_RE.match(text, k)
        if not m:
            return False
        k = m.end()
        return k < n and (_is_ident_start(text[k]) or text[k] == ")")

    # 5. W (*ad) [N]  /  W (*)(...)
    if nxt == "(":
        return _POINTER_DECLARATOR_RE.match(text, k) is not None

    return False


def _replace_type_words(content: str, replacements: dict[str, str]) -> str:
    """Tip sözcüklerini yalnız kod içinde ve yalnız tip konumunda değiştir.

    Dizgi sabitleri, karakter sabitleri ve yorumlar olduğu gibi kalır;
    tip konumu kuralı için bkz. ``_is_type_position``.
    """
    sorted_keys = sorted(replacements.keys(), key=len, reverse=True)
    if not sorted_keys:
        return content
    # Kod dışı birim ÖNCE denenir: içindeki sözcük hiç eşleşmez.
    combined = re.compile(
        r"(?P<noncode>" + _C_NONCODE_TOKEN.pattern + r")"
        r"|\b(?P<word>" + "|".join(re.escape(k) for k in sorted_keys) + r")\b",
        re.DOTALL,
    )

    def _sub(m: re.Match[str]) -> str:
        word = m.group("word")
        if word is None:
            return m.group(0)  # dizgi, karakter sabiti ya da yorum
        if not _is_type_position(content, m.start("word"), m.end("word")):
            return word
        return replacements.get(word, word)

    return combined.sub(_sub, content)


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _replace_first_in_code(text: str, old: str, new: str) -> str:
    """``old`` metninin KOD içindeki ilk geçişini ``new`` ile değiştir.

    Dizgi sabiti, karakter sabiti ya da yorumla kesişen geçişler atlanır.
    Kod dışı birim yoksa sonuç ``text.replace(old, new, 1)`` ile aynıdır.
    """
    if not old:
        return text
    pos = text.find(old)
    if pos == -1:
        return text
    spans = [(m.start(), m.end()) for m in _C_NONCODE_TOKEN.finditer(text)]
    starts = [s for s, _ in spans]
    # P16d: tanımlayıcı sınırı. ``undefined8 uVar1`` kalıbı ``undefined8 uVar15`` bildirimine
    # uymaz; eskiden ilk geçiş oysa tip başka değişkene yazılıyordu (ham Ghidra metninde 2e
    # katmanının bulduğu 69 kalıbın 69'u böyleydi).
    sol_sinir = _is_ident_char(old[0])
    sag_sinir = _is_ident_char(old[-1])
    while pos != -1:
        end = pos + len(old)
        if (sag_sinir and end < len(text) and _is_ident_char(text[end])) or (
            sol_sinir and pos > 0 and _is_ident_char(text[pos - 1])
        ):
            pos = text.find(old, pos + 1)
            continue
        # [pos, end) ile kesişebilecek tek aday: end'den önce başlayan son birim
        idx = bisect.bisect_left(starts, end) - 1
        if idx < 0 or spans[idx][1] <= pos:
            return text[:pos] + new + text[end:]
        pos = text.find(old, pos + 1)
    return text


def _noncode_multiset(content: str) -> dict[str, int]:
    """Dizgi sabitlerinin, karakter sabitlerinin ve yorumların çoklu kümesi."""
    counts: dict[str, int] = {}
    for m in _C_NONCODE_TOKEN.finditer(content):
        token = m.group(0)
        counts[token] = counts.get(token, 0) + 1
    return counts


def _apply_types_to_text(
    content: str,
    replacements: dict[str, str],
    per_func_replacements: dict[str, dict[str, str]] | None = None,
) -> tuple[str, bool]:
    """Bir C dosyasının metnine tip değişimini uygula (dosyaya yazmaz).

    Son koşul: tip değişiminden önce ve sonra metindeki dizgi sabitlerinin,
    karakter sabitlerinin ve yorumların çoklu kümesi AYNI olmalı.  Bozulursa
    özgün metin döndürülür; sessiz bozulma olmaz (çağıran sayar ve günlüğe
    yazar).

    Returns:
        (metin, geri_alındı).  ``geri_alındı`` True ise ``metin`` girdinin
        aynısıdır.
    """
    original = content

    # --- Per-function replacements (v1.7.2) ---
    # Her fonksiyon scope'unda variable-specific tip degisimi uygula.
    # Fonksiyon sinirlarini bul, scope icinde replace yap.
    if per_func_replacements:
        content = _apply_per_func_replacements(content, per_func_replacements)

    # undefined* tiplerini degistir + context-bazli replacements
    all_replacements = dict(_UNDEFINED_DEFAULTS)
    all_replacements.update(replacements)
    content = _replace_type_words(content, all_replacements)

    if _noncode_multiset(content) != _noncode_multiset(original):
        return original, True
    return content, False


def _apply_types_worker(
    input_path: str,
    output_path: str,
    replacements: dict[str, str],
    per_func_replacements: dict[str, dict[str, str]] | None = None,
) -> tuple[str, bool]:
    """C dosyasindaki generic tipleri kurtarilan tiplerle degistir (process-safe).

    ProcessPoolExecutor icin top-level fonksiyon.

    v1.7.2: per_func_replacements destegi eklendi.  Her fonksiyonun scope'u
    icinde degisken bazli tip degisimi yapilir.  Format:
        {func_name: {old_decl_pattern: new_decl_pattern, ...}}

    Tip değişimi yalnız kod sözcüklerine ve yalnız tip konumunda uygulanır;
    dizgi sabitleri, karakter sabitleri ve yorumlar değişmez
    (``_apply_types_to_text``).  Son koşul bozulursa dosya özgün metniyle
    (yalnız ``types.h`` include'u eklenerek) yazılır ve ``geri_alındı`` True
    döner.

    Returns:
        (output_path, geri_alındı).  Okuma hatasında ("", False).
    """
    try:
        content = Path(input_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", False

    content, reverted = _apply_types_to_text(
        content, replacements, per_func_replacements,
    )

    # types.h include ekle
    if not content.startswith("#include"):
        content = '#include "types.h"\n\n' + content
    elif '#include "types.h"' not in content:
        content = content.replace(
            "\n#include",
            '\n#include "types.h"\n#include',
            1,
        )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return output_path, reverted


# C kontrol anahtar kelimeleri -- fonksiyon tanimi ISMI olamazlar.
# "else if (x)" satirinda fname='if' olarak eslesir; tanim sanilmamali.
_C_CONTROL_KEYWORDS = frozenset({
    "if", "while", "for", "switch", "return",
    "sizeof", "do", "else", "case",
})


def _apply_per_func_replacements(
    content: str,
    per_func: dict[str, dict[str, str]],
) -> str:
    """Fonksiyon scope'lari icinde degisken bazli tip degisimi uygula.

    Strateji: Her fonksiyon tanimini bul, scope icinde (brace matching ile)
    variable declaration'lari degistir.  Global scope'a dokunmaz.

    per_func format:
        {func_name: {"undefined8 param_1": "void * param_1", ...}}
    """
    if not per_func:
        return content

    # KISIT: rtype sutun-0'da harf/altcizgi ile BASLAMAK zorunda ve newline
    # iceremez.  Eski desen (`[\w\s\*]+?`) bosluk-yalniz rtype'a izin verdigi
    # icin girintili her CAGRI satirini ("  setlocale(6,\"\");") tanim saniyordu.
    _func_def = re.compile(
        r"^(?P<rtype>[A-Za-z_][A-Za-z0-9_ \t\*]*?)[ \t\*]+"
        r"(?P<fname>FUN_[0-9a-fA-F]+|_\w+|[a-z_]\w*)"
        r"[ \t]*\((?P<params>[^)]*)\)",
        re.MULTILINE,
    )

    result_parts: list[str] = []
    last_end = 0

    for m in _func_def.finditer(content):
        fname = m.group("fname")
        # TUZAK: "else if (...)" satiri tanim degil -- fname='if' olur.
        if fname in _C_CONTROL_KEYWORDS:
            continue
        if fname not in per_func:
            continue

        func_replacements = per_func[fname]
        if not func_replacements:
            continue

        # Fonksiyon basini kaydet
        func_start = m.start()

        # KISIT: zaten yazilmis bolgeye dusen ic-ice eslesme atlanmazsa ayni
        # metin result_parts'a ikinci kez girer -- 160x sismenin kaynagi.
        # Ayni koruma: aho_replacer._resolve_overlaps (start >= last_end).
        if func_start < last_end:
            continue

        # Fonksiyon body sonu: opening brace'den kapanan brace'e
        body_start = content.find("{", m.end())
        if body_start == -1:
            continue

        # Brace matching
        depth = 0
        body_end = body_start
        for i in range(body_start, len(content)):
            if content[i] == "{":
                depth += 1
            elif content[i] == "}":
                depth -= 1
                if depth == 0:
                    body_end = i + 1
                    break
        else:
            body_end = len(content)

        # func_start'a kadar oldubu gibi al
        result_parts.append(content[last_end:func_start])

        # Fonksiyon header + body al, icinde replace yap
        # KISIT: değişim yalnız KOD içindeki ilk geçişe uygulanır.  Düz
        # ``str.replace(old, new, 1)`` ilk geçiş bir dizgi sabitinin ya da
        # yorumun içindeyse onu değiştirir, asıl bildirime hiç dokunmazdı.
        func_text = content[func_start:body_end]
        for old_str, new_str in func_replacements.items():
            func_text = _replace_first_in_code(func_text, old_str, new_str)

        result_parts.append(func_text)
        # KISIT: last_end ASLA geri gitmemeli -- brace matching hatali bir
        # body_end verirse sonraki dilim zaten yazilmis metni tekrar yazar.
        last_end = max(last_end, body_end)

    result_parts.append(content[last_end:])
    return "".join(result_parts)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Veri Yapilari
# ---------------------------------------------------------------------------


@dataclass
class StructField:
    """Bir struct field'i.

    Attributes:
        offset: Byte offset (struct icindeki konum).
        name: Field adi (orn: ``field_10``, ``name``).
        type: C tipi (orn: ``long``, ``char *``).
        size: Field boyutu (byte).
        confidence: Dış kaynağın (Ghidra, çözücü) verdiği güven.  Erişim
            deseninden kurulan alanda 0.0: kalibre edilmiş bir güven yoktur,
            kanıt ``evidence_count`` / ``evidence_functions``'tadır (TIP-07:
            eskiden her alana sabit 0,80 yazılıyordu).
        evidence_count: Bu ofsete görülen erişim sayısı (desen kaynaklı alan).
        evidence_functions: Erişimin görüldüğü fonksiyon sayısı.
    """

    offset: int
    name: str
    type: str
    size: int
    confidence: float = 0.8
    evidence_count: int = 0
    evidence_functions: int = 0


@dataclass
class RecoveredStruct:
    """Kurtarilan struct tanimi.

    Attributes:
        name: Struct adi (orn: ``recovered_struct_001``).
        fields: Field listesi (offset'e gore sirali).
        total_size: Toplam boyut (byte).
        source_functions: Hangi fonksiyonlarda tespit edildigi.
        alignment: Alignment (ARM64 icin 8).
    """

    name: str
    fields: list[StructField]
    total_size: int
    source_functions: list[str]
    alignment: int = 8
    # Desen kaynaklı yapı: kurulduğu tek (fonksiyon, değişken) ve değişkenin
    # o fonksiyondaki bildirimi (TIP-07: anahtar artık yalnız ad değil).
    source_variable: str = ""
    source_declared_type: str = ""


@dataclass
class RecoveredEnum:
    """Kurtarilan enum tanimi.

    Attributes:
        name: Enum adi.
        values: {isim: int_deger} eslesmesi.
        source_functions: Tespit edilen fonksiyonlar.
    """

    name: str
    values: dict[str, int]
    source_functions: list[str]


@dataclass
class RecoveredVTable:
    """Kurtarilan vtable (function pointer array).

    Attributes:
        name: VTable adi.
        methods: (offset, fonksiyon_adi, tahmini_signature) listesi.
        source_functions: Tespit edilen fonksiyonlar.
    """

    name: str
    methods: list[tuple[int, str, str]]  # (offset, func_name, signature)
    source_functions: list[str]


@dataclass
class CTypeRecoveryResult:
    """Tip recovery pipeline sonucu.

    Attributes:
        success: Islem basarili mi.
        structs: Kurtarilan struct'lar.
        enums: Kurtarilan enum'lar.
        vtables: Kurtarilan vtable'lar.
        type_replacements: eski_tip -> yeni_tip eslesmesi.
        types_header: Uretilen types.h dosya yolu.
        output_files: Tip duzeltilmis C dosyalari.
        total_types_recovered: Toplam kurtarilan tip sayisi.
        errors: Hata mesajlari.
        type_recovery_reverted: Tip değişimi geri alınan dosya sayısı.  Son
            koşul (dizgi sabitleri, karakter sabitleri ve yorumlar tip
            değişiminden önce ve sonra aynı) bozulduğu için özgün metniyle
            yazılan dosyalar.  Beklenen 0.
        reverted_files: Geri alınan dosyaların girdi yolları.
        struct_candidates: Kurulan ama koda bağlanmayan yapılar (K-1
            bekletmesi).  ``types.h``'ye ve ``structs``'a girmez; yalnız
            ``struct_candidates_file``'a yazılır.
        struct_candidates_file: Aday dosyası (``STRUCT_CANDIDATES_FILENAME``);
            aday yoksa None.
        struct_unscaled_accesses: Tabanın bildirimi bulunamadığı ya da öğe
            boyutu bilinmediği için yapı kanıtı sayılmayan erişim sayısı.
        struct_conflicts: Alanları üst üste bindiği ya da aynı ofsete farklı
            genişlikte erişildiği için yapı kurulmayan (fonksiyon, değişken).
    """

    success: bool
    structs: list[RecoveredStruct] = field(default_factory=list)
    struct_candidates: list[RecoveredStruct] = field(default_factory=list)
    struct_candidates_file: Path | None = None
    struct_unscaled_accesses: int = 0
    struct_conflicts: int = 0
    enums: list[RecoveredEnum] = field(default_factory=list)
    vtables: list[RecoveredVTable] = field(default_factory=list)
    type_replacements: dict[str, str] = field(default_factory=dict)
    types_header: Path | None = None
    output_files: list[Path] = field(default_factory=list)
    total_types_recovered: int = 0
    errors: list[str] = field(default_factory=list)
    type_recovery_reverted: int = 0
    reverted_files: list[Path] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Regex Pattern'leri -- Ghidra C Ciktisi Analizi
# ---------------------------------------------------------------------------

# Field access: *(TYPE *)(base + OFFSET) = ...
# Ornekler:
#   *(long *)(param_1 + 0x10) = value;
#   *(int *)(param_1 + 0x18) = 42;
#   *(char **)(param_1 + 0x20) = "hello";
#   *(undefined8 *)(param_1 + 8) = ...;
_FIELD_ACCESS_WRITE = re.compile(
    r"\*\(\s*"
    r"(?P<type>[a-zA-Z_][\w\s]*\*{0,2})\s*\*?\s*\)"   # cast type
    r"\(\s*"
    r"(?P<base>\w+)"                                     # base pointer
    r"\s*\+\s*"
    r"(?P<offset>0x[0-9a-fA-F]+|\d+)"                   # offset
    r"\s*\)"
    r"\s*="                                               # assignment
)

# Field access (okuma): ... = *(TYPE *)(base + OFFSET);
_FIELD_ACCESS_READ = re.compile(
    r"=\s*\*\(\s*"
    r"(?P<type>[a-zA-Z_][\w\s]*\*{0,2})\s*\*?\s*\)"
    r"\(\s*"
    r"(?P<base>\w+)"
    r"\s*\+\s*"
    r"(?P<offset>0x[0-9a-fA-F]+|\d+)"
    r"\s*\)"
)

# Direct struct-like access: base->field veya base[offset]
_ARROW_ACCESS = re.compile(
    r"(?P<base>\w+)->(?P<field>\w+)"
)

# Function pointer assignment: *(code **)(obj + OFFSET) = FUN_xxx;
_VTABLE_ASSIGN = re.compile(
    r"\*\(\s*code\s*\*{1,2}\s*\)\(\s*"
    r"(?P<base>\w+)"
    r"\s*\+\s*"
    r"(?P<offset>0x[0-9a-fA-F]+|\d+)"
    r"\s*\)\s*=\s*"
    r"(?P<func>FUN_[0-9a-fA-F]+|_\w+)"
)

# Switch statement: case N: ...
_SWITCH_START = re.compile(r"switch\s*\(\s*(?P<var>\w+)\s*\)")
_CASE_VALUE = re.compile(r"case\s+(?P<val>-?\d+|0x[0-9a-fA-F]+)\s*:")

# Case satiri + yorum: case 0x24: // kEnterKey
# Ghidra bazen case degerlerinin yanina enum/sabit ismini yorum olarak yazar.
_CASE_COMMENT = re.compile(
    r"case\s+(?P<val>-?\d+|0x[0-9a-fA-F]+)\s*:\s*"
    r"(?:/[/*]\s*(?P<comment>\w[\w\s,.*/-]*))?",
)

# Comparison: if (var == N) / if (var != N)
_COMPARE_CONST = re.compile(
    r"if\s*\(\s*(?P<var>\w+)\s*[!=]=\s*(?P<val>-?\d+|0x[0-9a-fA-F]+)\s*\)"
)

# Ghidra fonksiyon tanimi: return_type FUN_xxx(params...)
_FUNC_DEF = re.compile(
    r"^(?P<rtype>[\w\s\*]+?)\s+"
    r"(?P<fname>FUN_[0-9a-fA-F]+|_\w+|[a-z_]\w*)"
    r"\s*\((?P<params>[^)]*)\)",
    re.MULTILINE,
)

# String literal iceren satir
_STRING_ASSIGN = re.compile(
    r'(?P<var>\w+)\s*=\s*"(?P<str>[^"]*)"'
)

# undefined* tipleri
_UNDEFINED_TYPE = re.compile(r"\bundefined(?P<size>[1248])?\b")

# ---------------------------------------------------------------------------
# Tip boyut tablosu
# ---------------------------------------------------------------------------

_TYPE_SIZES: dict[str, int] = {
    "char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "byte": 1,
    "undefined1": 1,
    "short": 2,
    "uint16_t": 2,
    "int16_t": 2,
    "undefined2": 2,
    "int": 4,
    "uint": 4,
    "uint32_t": 4,
    "int32_t": 4,
    "float": 4,
    "undefined4": 4,
    "long": 8,
    "ulong": 8,
    "uint64_t": 8,
    "int64_t": 8,
    "double": 8,
    "undefined8": 8,
    # T-3b: düz ``undefined`` Ghidra'da 1 bayttır; projenin ``types.h``'si de
    # ``typedef uint8_t undefined;`` der (eski değer 8, işaretçi boyuyla karışmıştı).
    # ``eski`` kipte bayt eşitlik için 8 geri yazılır: ``tip_boyutlari``.
    "undefined": 1,
    "void *": 8,
    "char *": 8,
    "code *": 8,
    "long *": 8,
    "int *": 8,
}

# Ghidra undefined* -> gercek tip haritalamasi (baglam olmadan varsayilan)
_UNDEFINED_DEFAULTS: dict[str, str] = {
    "undefined1": "uint8_t",
    "undefined2": "uint16_t",
    "undefined4": "int32_t",
    "undefined8": "uint64_t",
    "undefined": "uint64_t",
}

# T-3 (2026-12-07): küresel eşlemenin kipi (``binary_reconstruction.tip_esleme``; ölçüm
# docs/arge/2026-11-19_mythos/gerikurma/T-3.md, tasarım T-3_TASARIM.md).
# "eski" (öntanım): ``_UNDEFINED_DEFAULTS`` aynen; çıktı bayt eşit.
# "genislik": düz ``undefined`` Ghidra'da 1 bayttır (projenin ``types.h``'si de
# ``typedef uint8_t undefined;`` der); eski satır onu ``uint64_t`` yapıyor, ``*(undefined *)``
# erişimini ve ``undefined *`` üstündeki işaretçi adımını 1 → 8 bayta çıkarıyordu. Bu kipte
# genişliği koruyan ``uint8_t`` yazılır; öbür dört satır değişmez.
# T-3b (2026-12-09): "genislik_isaret" = "genislik" + ``undefined4`` → ``uint32_t``. Projenin
# ``types.h``'si ``typedef uint32_t undefined4;`` der; DWARF tamsayılarının çoğu (110 / 150)
# işaretsiz. İşaret ayrı kip: "genislik"in ölçülmüş içeriği değişmez, iki karar ayrı verilir
# (ölçüm docs/arge/2026-11-19_mythos/gerikurma/T-3b.md).
TIP_ESLEME_ESKI = "eski"
TIP_ESLEME_GENISLIK = "genislik"
TIP_ESLEME_GENISLIK_ISARET = "genislik_isaret"
TIP_ESLEME_KIPLERI = (TIP_ESLEME_ESKI, TIP_ESLEME_GENISLIK, TIP_ESLEME_GENISLIK_ISARET)
_GENISLIK_DUZELTMESI: dict[str, str] = {"undefined": "uint8_t"}
_ISARET_DUZELTMESI: dict[str, str] = {"undefined4": "uint32_t"}


def tip_eslemesi(kip: str = TIP_ESLEME_ESKI) -> dict[str, str]:
    """Kipin küresel ``undefined*`` → C tipi eşlemesi (yeni sözlük; çağıran değiştirebilir)."""
    if kip == TIP_ESLEME_ESKI:
        return dict(_UNDEFINED_DEFAULTS)
    if kip == TIP_ESLEME_GENISLIK:
        return {**_UNDEFINED_DEFAULTS, **_GENISLIK_DUZELTMESI}
    if kip == TIP_ESLEME_GENISLIK_ISARET:
        return {**_UNDEFINED_DEFAULTS, **_GENISLIK_DUZELTMESI, **_ISARET_DUZELTMESI}
    raise ValueError(f"bilinmeyen tip_esleme kipi: {kip!r} (geçerli: {TIP_ESLEME_KIPLERI})")


def tip_esleme_kipi(config: Any) -> str:
    """Ayardan kip (``binary_reconstruction.tip_esleme``); alan yoksa ``eski``.

    T-3b: bilinmeyen dizgi açık hata verir (sessizce ``eski``ye düşmez; öbür bayraklar gibi,
    ör. ``xtride_typer.tip_kapisi_kipi``). Dizgi olmayan değer (sınama taklidi ``Mock`` ayarı)
    alan yokmuş gibi ``eski`` sayılır.
    """
    br = getattr(config, "binary_reconstruction", None)
    kip = getattr(br, "tip_esleme", TIP_ESLEME_ESKI) if br is not None else TIP_ESLEME_ESKI
    if not isinstance(kip, str):
        return TIP_ESLEME_ESKI
    if kip not in TIP_ESLEME_KIPLERI:
        raise ValueError(
            f"binary_reconstruction.tip_esleme: bilinmeyen değer {kip!r} "
            f"(geçerli: {TIP_ESLEME_KIPLERI})")
    return kip


# T-3b: ``_TYPE_SIZES``'ın kipe göre hâli. Düz ``undefined``'ın değerini okuyan iki yol var:
# ``_get_type_size`` (``*(undefined *)(taban + N)`` erişiminin alan boyu; yapı adayı ve çakışma
# işareti) ve ``_load_ghidra_types`` (Ghidra yapı üyesi ``undefined`` ve ``size <= 0``).
# ``_same_width`` ve ``_offset_scale`` bu değeri okumaz (ilki kendi 1'ini kullanır, ikincisi
# ``undefined``'ı ``_BYTE_POINTEES``'te bulup tabloya ulaşmadan 1 döner). S8'de iki yolun ateşlemesi 0 (T-3b.md); ``eski`` kipte yine de eski 8 yazılır ki
# bayrak kapalıyken çıktı her girdide bayt eşit kalsın. Öbür kiplerde ``types.h`` ile aynı 1.
_ESKI_BOYUT_DUZELTMESI: dict[str, int] = {"undefined": 8}


def tip_boyutlari(kip: str = TIP_ESLEME_ESKI) -> dict[str, int]:
    """Kipin tip boyu tablosu (yeni sözlük; çağıran değiştirebilir)."""
    if kip == TIP_ESLEME_ESKI:
        return {**_TYPE_SIZES, **_ESKI_BOYUT_DUZELTMESI}
    if kip in TIP_ESLEME_KIPLERI:
        return dict(_TYPE_SIZES)
    raise ValueError(f"bilinmeyen tip_esleme kipi: {kip!r} (geçerli: {TIP_ESLEME_KIPLERI})")

# K-1 bekletmesi (Berke, 2026-11-18): koda bağlanmayan yapı adayları
# ``types.h``'ye değil bu dosyaya yazılır.  Uzantı bilerek ``.h``/``.c`` değil:
# sonraki adımlar (c_comment_generator, c_algorithm_id, output_formatter) tip
# dizinini ``*.c``/``*.h`` diye tarar; aday dosyası koda karışmamalı.
STRUCT_CANDIDATES_FILENAME = "types_candidates.txt"


# ---------------------------------------------------------------------------
# GK-B: derlenir ``types.h`` metni (enum sabit adları, Ghidra tip gösterimleri)
# ---------------------------------------------------------------------------
# Ölçüm (docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md §1.2, §1.4): üretilen
# ``types.h`` tek başına 159–2 559 hata veriyordu; her ``.c`` dosyası onu içerdiği için hiçbir
# dosya derlenmiyordu. Hataların kaynağı üreticiydi, bilgi eksikliği değil: enum sabitleri
# enumlar arası çakışıyor (``VAL_0``) ya da geçersiz (``VAL_-3``); yapı üyelerinde Ghidra'nın
# tip gösterimi kalıyordu (kategori yolu ``/wchar.h/_union_27``, typedef gösterimi
# ``typedef __off_t long``, bit alanı ``dword:8(storage:1,bitOffset:0)``, işaretçi boyutu
# ``char *64``, adsız alan ``(unnamed)``). Buradaki işlevler bilgi UYDURMAZ: tanımı Ghidra'nın
# tip dökümünde (``static/ghidra_types.json``) olmayan tip ``int`` ile doldurulmaz; üyenin
# dökümdeki boyutu ``undefinedN`` ile (Ghidra: "N bayt, türü bilinmiyor") korunur ve tip adı
# "tanımsız tip" yorumuyla yazılır. Enum sabitinin değeri korunur.

_C_IDENTIFIER_FULL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_C_NON_IDENTIFIER_CHAR = re.compile(r"[^A-Za-z0-9_]")
# C11 anahtar sözcükleri + types.h'nin makro olarak tanımladığı ``bool``/``true``/``false``.
_C_RESERVED_WORDS = frozenset("""
    auto break case char const continue default do double else enum extern float for goto
    if inline int long register restrict return short signed sizeof static struct switch
    typedef union unsigned void volatile while _Alignas _Alignof _Atomic _Bool _Complex
    _Generic _Imaginary _Noreturn _Static_assert _Thread_local bool true false
""".split())
# Yalnız bu sözcüklerden oluşan taban tip C'nin kendi tipidir (``unsigned int``, ``long long``).
_C_SCALAR_WORDS = frozenset(
    "void char short int long float double signed unsigned _Bool const volatile".split())
# Ghidra'nın işaretçi yerleşik tipleri (hedefin işaretçi boyutunda; 64 bitlik çıktılar).
_GHIDRA_POINTER_WORDS = frozenset({"pointer", "pointer64"})
# Ghidra ``string``: sabit uzunluklu karakter dizisi; uzunluk alanın dökümdeki boyutudur.
_GHIDRA_STRING_WORDS = frozenset({"string"})
# Ghidra'nın bazı Mach-O tiplerinde gösterimin başına eklediği sınıf adı.
_GHIDRA_DATATYPE_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]*DataType: ")
_GHIDRA_BITFIELD = re.compile(r"(?P<base>[^:]+):(?P<bits>[0-9]+)\(storage:[0-9]+,bitOffset:[0-9]+\)")
_GHIDRA_ARRAY_SUFFIX = re.compile(r"\[([0-9]+)\]\Z")
_GHIDRA_POINTER_SUFFIX = re.compile(r"\*[0-9]*\Z")
# _write_types_header'ın vtable satırı (eski biçim): ``    ret (*)(params) ad;  /* … */``
_VTABLE_MEMBER_OLD = re.compile(
    r"(?P<ind>[ \t]*)(?P<ret>[^(\n]*)\(\*\)\((?P<params>[^()\n]*)\) (?P<name>[A-Za-z_][A-Za-z0-9_]*);(?P<rest>[^\n]*)")
# Yeni biçim vtable satırı: ``    ret (*ad)(params);  /* … */`` (ad yinelenmesin diye bakılır).
_VTABLE_MEMBER_NEW = re.compile(
    r"[ \t]*[^(\n]*\(\*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\)\([^()\n]*\);[^\n]*")
_RECOVERED_GUARD_LINES = frozenset({
    "#ifndef RECOVERED_TYPES_H", "#define RECOVERED_TYPES_H", "#endif /* RECOVERED_TYPES_H */",
})
# Barındırılan (hosted) sistem başlığı types.h'ye girmez: ana makine SDK'sının tanımları
# hedefin tipleriyle çakışıyordu (``__mbstate_t``; §1.4 madde 4).
_HOSTED_INCLUDE = re.compile(r"[ \t]*#[ \t]*include[ \t]*<[^>\n]*>[ \t]*")
_FORWARD_DECL = re.compile(r"typedef (?P<kind>struct|union) (?P<tag>\S+) (?P<name>\S+);")
_ENUM_ITEM = re.compile(r"[ \t]*(?P<name>\S+) = (?P<value>-?[0-9]+),?[ \t]*")
_ENUM_END = re.compile(r"\} (?P<name>\S+);")
_STRUCT_HEAD = re.compile(r"(?P<kind>struct|union) (?P<name>\S+) \{")
_STRUCT_MEMBER = re.compile(
    r"[ \t]*(?P<decl>[^;\n]*);[ \t]*(?P<note>/\* 0x(?P<off>[0-9A-Fa-f]+) \*/[^\n]*)?")
_STRUCT_SIZE_NOTE = re.compile(r"/\* Size: 0x(?P<hex>[0-9A-Fa-f]+) ")
_SECTION_COMMENTS = frozenset({
    "/* Forward declarations */", "/* ---- Enums ---- */", "/* ---- Structs ---- */",
    "/* ---- VTables ---- */",
})
# Ghidra'nın C'de karşılığı olmayan tek boyutu (``undefinedN``'de dizi yazılır).
_UNDEFINED_SCALAR_SIZES = frozenset({1, 2, 4, 8})


def c_identifier(name: str) -> str:
    """Adı geçerli bir C tanımlayıcısına çevir (``.conflict`` → ``_conflict``, ``-`` → ``M``).

    Eksi işareti ``M`` olur (``VAL_-3`` → ``VAL_M3``: değer bilgisi adda kalır); öbür geçersiz
    karakter ``_`` olur; rakamla başlayan ada ``_`` öneki gelir. Geçerli ad değişmez.
    """
    text = (name or "").replace("-", "M")
    text = _C_NON_IDENTIFIER_CHAR.sub("_", text)
    if not text:
        return "_"
    if text[0].isdigit():
        text = "_" + text
    return text


def c_enum_constant_names(
    enums: list[tuple[str, list[tuple[str, str]]]],
    reserved: frozenset[str] | set[str] = frozenset(),
) -> tuple[list[list[tuple[str, str]]], dict[str, int]]:
    """Enum sabit adlarını geçerli ve dosyada tekil yap; değerler (metin) aynen korunur.

    C'de enum sabitleri tek bir ad alanını paylaşır: iki enumda aynı ad (``VAL_0``) yeniden
    tanımdır. Kural: (1) geçersiz ad :func:`c_identifier` ile çevrilir; (2) birden çok enumda
    geçen ya da ``reserved`` içindeki (tip adı) bir ad, geçtiği HER enumda enum adıyla öneklenir
    (``recovered_enum_002_VAL_0``; hiçbir enum yalın adı sahiplenmez); (3) önekli ad yine
    çakışırsa ``_2``, ``_3`` … eki. Tek enumda geçen geçerli ad değişmez.

    Dönüş: (enum başına yeni (ad, değer) listesi, sayaç ``{"gecersiz", "cakisan", "ek"}``).
    """
    stats = {"gecersiz": 0, "cakisan": 0, "ek": 0}
    clean: list[list[tuple[str, str, str]]] = []
    seen: dict[str, int] = {}
    for _enum_name, items in enums:
        row = []
        for raw, value in items:
            name = raw if _C_IDENTIFIER_FULL.fullmatch(raw or "") else c_identifier(raw)
            if name != raw:
                stats["gecersiz"] += 1
            row.append((raw, name, value))
            seen[name] = seen.get(name, 0) + 1
        clean.append(row)
    used: set[str] = set(reserved)
    result: list[list[tuple[str, str]]] = []
    for (enum_name, _items), row in zip(enums, clean):
        out: list[tuple[str, str]] = []
        prefix = c_identifier(enum_name)
        for _raw, name, value in row:
            final = name
            if seen[name] > 1 or name in reserved or name in _C_RESERVED_WORDS:
                final = f"{prefix}_{name}"
                stats["cakisan"] += 1
            if final in used:
                base, n = final, 2
                while f"{base}_{n}" in used:
                    n += 1
                final = f"{base}_{n}"
                stats["ek"] += 1
            used.add(final)
            out.append((final, value))
        result.append(out)
    return result, stats


@dataclass
class GhidraTypeRef:
    """Ghidra'nın tip gösteriminin (dökümdeki ``type`` / ``base_type`` dizgisi) çözümü.

    Attributes:
        base: Taban tipin C yazımı (kategori yolu atılmış, ad C'ye çevrilmiş).
        pointers: ``*`` sayısı.
        dims: Dizi boyutları (dıştan içe).
        bits: Bit alanı genişliği (yoksa None).
        stated_typedef: ``typedef A B`` gösteriminde (A, B): Ghidra'nın kendi söylediği
            typedef (A'nın tabanı B). Yoksa None.
        raw: Gösterimin ilk satırı (yorum için).
    """

    base: str
    pointers: int = 0
    dims: list[int] = field(default_factory=list)
    bits: int | None = None
    stated_typedef: tuple[str, str] | None = None
    raw: str = ""


def _strip_category(name: str) -> str:
    """``/wchar.h/_union_27`` → ``_union_27`` (Ghidra'nın tip kategorisi yolu)."""
    return name.rsplit("/", 1)[-1] if name.startswith("/") else name


def _c_base_spelling(name: str) -> str:
    """Taban tip adının C yazımı: C'nin kendi tipi aynen, öbür ad :func:`c_identifier`."""
    words = name.split()
    if words and all(w in _C_SCALAR_WORDS for w in words):
        return " ".join(words)
    return c_identifier(name)


def parse_ghidra_type(raw: str) -> GhidraTypeRef:
    """Ghidra'nın tip gösterimini (ilk satırı) taban + işaretçi + dizi + bit alanına ayır."""
    text = (raw or "").split("\n", 1)[0].strip()
    head = _GHIDRA_DATATYPE_PREFIX.match(text)
    if head:
        text = text[head.end():].strip()
    bits = None
    bitfield = _GHIDRA_BITFIELD.fullmatch(text)
    if bitfield:
        text, bits = bitfield.group("base").strip(), int(bitfield.group("bits"))
    stated = None
    if text.startswith("typedef "):
        alias, _, target = text[len("typedef "):].strip().partition(" ")
        alias = _strip_category(alias)
        stated = (c_identifier(alias), target.strip())
        text = alias
    dims: list[int] = []
    while True:
        m = _GHIDRA_ARRAY_SUFFIX.search(text)
        if not m:
            break
        dims.insert(0, int(m.group(1)))
        text = text[:m.start()].rstrip()
    pointers = 0
    while True:
        m = _GHIDRA_POINTER_SUFFIX.search(text)
        if not m:
            break
        pointers += 1
        text = text[:m.start()].rstrip()
    base = _strip_category(text)
    if base in _GHIDRA_POINTER_WORDS:
        base, pointers = "void", pointers + 1
    return GhidraTypeRef(base=_c_base_spelling(base) if base else "", pointers=pointers,
                         dims=dims, bits=bits, stated_typedef=stated,
                         raw=(raw or "").split("\n", 1)[0].strip())


def _member_name(raw: str, offset: int, used: set[str], stats: dict[str, int]) -> str:
    """Üye adı: boş / ``(unnamed)`` → ``field_0x<ofset>``; geçersiz → C'ye çevrilir;
    yapı içinde yinelenen ad → ``<ad>_0x<ofset>`` (sayılır)."""
    name = (raw or "").strip()
    if not name or name == "(unnamed)":
        name = f"field_0x{offset:02x}"
        stats["adsiz_uye"] += 1
    elif not _C_IDENTIFIER_FULL.fullmatch(name):
        name = c_identifier(name)
        stats["gecersiz_uye_adi"] += 1
    if name in _C_RESERVED_WORDS:
        name += "_"
        stats["gecersiz_uye_adi"] += 1
    if name in used:
        base, n = f"{name}_0x{offset:02x}", 2
        name = base
        while name in used:
            name = f"{base}_{n}"
            n += 1
        stats["yinelenen_uye"] += 1
    used.add(name)
    return name


class _TypesHeaderModel:
    """CTypeRecoverer'ın ``types.h`` metni + Ghidra tip dökümü → derlenir metin."""

    def __init__(self, ghidra_types: Any, predeclared: frozenset[str]) -> None:
        self.predeclared = set(predeclared)
        self.stats: dict[str, int] = {
            "enum_sabiti_gecersiz": 0, "enum_sabiti_cakisan": 0, "enum_sabiti_ek": 0,
            "kategori_yolu": 0, "typedef_gosterimi": 0, "bit_alani": 0, "isaretci_boyutu": 0,
            "adsiz_uye": 0, "gecersiz_uye_adi": 0, "yinelenen_uye": 0,
            "tanimsiz_tip_uye": 0, "tamamlanmamis_tip_uye": 0, "dokumden_typedef": 0,
            "gosterimden_typedef": 0, "typedef_zaten_tanimli": 0, "tanimsiz_typedef": 0,
            "yinelenen_yapi": 0, "birlik": 0, "dokumden_yeniden_yazilan_yapi": 0,
            "vtable_uyesi": 0, "ghidra_temel_tip_kullanimi": 0, "kapali_tip_ad_cakismasi": 0,
            "yinelenen_enum_adi": 0, "sira_dongusu": 0,
        }
        self.undefined_names: dict[str, int] = {}
        data = ghidra_types if isinstance(ghidra_types, dict) else {}
        self.dump_structs: dict[str, list[dict]] = {}
        for entry in data.get("structures", []) or []:
            if isinstance(entry, dict) and entry.get("name"):
                self.dump_structs.setdefault(str(entry["name"]), []).append(entry)
        self.dump_typedefs = [e for e in (data.get("typedefs", []) or [])
                              if isinstance(e, dict) and e.get("name")]

    # -- çözüm -------------------------------------------------------------
    def _note_ref(self, ref: GhidraTypeRef) -> None:
        raw = ref.raw
        if raw.startswith("/") or "\n" in raw or " /" in raw:
            self.stats["kategori_yolu"] += 1
        if ref.stated_typedef is not None:
            self.stats["typedef_gosterimi"] += 1
        if ref.bits is not None:
            self.stats["bit_alani"] += 1
        if "*" in raw and any(ch.isdigit() for ch in raw.split("*", 1)[1][:3]):
            self.stats["isaretci_boyutu"] += 1


def repair_types_header(
    text: str,
    ghidra_types: Any,
    predeclared: frozenset[str] | set[str],
    ghidra_builtin_words: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, dict[str, Any]]:
    """CTypeRecoverer'ın ``types.h`` metnini derlenir hâle getir (GK-B).

    Args:
        text: ``reconstructed/typed/types.h`` metni (bu modülün ``_write_types_header``'ı).
        ghidra_types: ``static/ghidra_types.json`` içeriği (yoksa None): Ghidra'nın yapıları
            (alan boyutu ve türü: ``struct`` / ``union``) ve typedef'leri.
        predeclared: types.h'nin önsözünde zaten tanımlı adlar (``c_project_builder``).
        ghidra_builtin_words: önsözün tanımladığı Ghidra temel tip adları (sayım için).

    Returns:
        (metin, sayaçlar). Sayaçlar kalem başına etkilenen tanım sayısıdır; ayrıca
        ``tanimsiz_tipler`` = {tip adı: kaç üye/typedef}.

    Kurallar: yapılar Ghidra dökümünde varsa dökümden yeniden yazılır (alan boyutu oradadır);
    yoksa metindeki satır çözülür. Tanımı bilinmeyen tip uydurulmaz (yorum + ``undefinedN``).
    Tanımlar bağımlılık sırasıyla yazılır (değerle içerilen yapı önce tanımlanır).
    """
    model = _TypesHeaderModel(ghidra_types, frozenset(predeclared))
    builtin = set(ghidra_builtin_words)
    lines = text.splitlines()
    prologue: list[str] = []
    forward: list[tuple[str, str]] = []           # (tür, ad)
    enums: list[tuple[str, list[tuple[str, str]]]] = []
    structs: list[dict[str, Any]] = []
    vtables: list[list[str]] = []
    i, n = 0, len(lines)
    pending_comment: list[str] = []
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped in _RECOVERED_GUARD_LINES or _HOSTED_INCLUDE.fullmatch(line):
            i += 1
            continue
        if stripped in _SECTION_COMMENTS:
            i += 1
            continue
        fwd = _FORWARD_DECL.fullmatch(stripped)
        if fwd and fwd.group("tag") == fwd.group("name"):
            forward.append((fwd.group("kind"), fwd.group("name")))
            i += 1
            continue
        if stripped == "typedef enum {":
            items: list[tuple[str, str]] = []
            j = i + 1
            while j < n and not _ENUM_END.fullmatch(lines[j].strip()):
                m = _ENUM_ITEM.fullmatch(lines[j])
                if m:
                    items.append((m.group("name"), m.group("value")))
                j += 1
            if j < n:
                enums.append((_ENUM_END.fullmatch(lines[j].strip()).group("name"), items))
                i = j + 1
                continue
        if stripped.startswith("/* Size: 0x") or (stripped.startswith("/* Sources:")
                                                  and i + 1 < n and lines[i + 1].strip() == "typedef struct {"):
            # yapı ya da vtable başlık yorumu
            j = i
            comment: list[str] = []
            while j < n and not lines[j].strip().endswith("*/"):
                comment.append(lines[j])
                j += 1
            if j < n:
                comment.append(lines[j])
                j += 1
            if j < n and lines[j].strip() == "typedef struct {":
                body = [*comment, lines[j]]
                j += 1
                while j < n and not _ENUM_END.fullmatch(lines[j].strip()):
                    body.append(lines[j])
                    j += 1
                if j < n:
                    body.append(lines[j])
                    j += 1
                vtables.append(body)
                i = j
                continue
            head = _STRUCT_HEAD.fullmatch(lines[j].strip()) if j < n else None
            if head:
                members: list[str] = []
                k = j + 1
                while k < n and lines[k].strip() != "};":
                    members.append(lines[k])
                    k += 1
                size_note = _STRUCT_SIZE_NOTE.search(comment[0]) if comment else None
                structs.append({
                    "name": head.group("name"), "kind": head.group("kind"),
                    "comment": comment, "members": members,
                    "size": int(size_note.group("hex"), 16) if size_note else None,
                    "ghidra": any("ghidra_type_recovery" in c for c in comment),
                })
                i = k + 1
                continue
            pending_comment.extend(comment)
            i = j
            continue
        if stripped:
            prologue.append(line)
        i += 1
    prologue.extend(pending_comment)
    return _emit_types_header(model, builtin, prologue, forward, enums, structs, vtables)


def _emit_types_header(
    model: _TypesHeaderModel,
    builtin: set[str],
    prologue: list[str],
    forward: list[tuple[str, str]],
    enums: list[tuple[str, list[tuple[str, str]]]],
    structs: list[dict[str, Any]],
    vtables: list[list[str]],
) -> tuple[str, dict[str, Any]]:
    st = model.stats
    declared: set[str] = set(model.predeclared)

    # -- yapılar: yinelenenler atılır, tür dökümden -------------------------
    seen_structs: set[str] = set()
    kept: list[dict[str, Any]] = []
    dropped: list[str] = []
    for s in structs:
        cname = c_identifier(s["name"])
        if cname in seen_structs:
            st["yinelenen_yapi"] += 1
            dropped.append(s["name"])
            continue
        seen_structs.add(cname)
        dump = model.dump_structs.get(s["name"])
        s["dump"] = dump[0] if dump and s["ghidra"] else None
        kind = s["kind"]
        if s["dump"] is not None and s["dump"].get("kind") == "union":
            kind = "union"
        if kind == "union":
            st["birlik"] += 1
        s["kind"] = kind
        s["cname"] = cname
        kept.append(s)
    kinds = {s["cname"]: s["kind"] for s in kept}
    complete = set(kinds)                          # tanımı yazılacak yapılar
    for kind, name in forward:                     # tanımı olmayan ileri bildirimler (kapalı)
        kinds.setdefault(c_identifier(name), kind)
    for name, entries in model.dump_structs.items():
        kinds.setdefault(c_identifier(name), entries[0].get("kind") or "struct")
    # Kapalı (tanımsız) ama Ghidra'nın "yapı" dediği tipler yalnız metinde anılıyorsa bildirilir.
    tag_names: list[str] = []
    for name in kinds:
        if name in model.predeclared or name in _C_RESERVED_WORDS:
            st["kapali_tip_ad_cakismasi"] += 1
            continue
        tag_names.append(name)
        declared.add(name)

    # -- enumlar ----------------------------------------------------------
    enum_names: list[str] = []
    for ename, _items in enums:
        cname = c_identifier(ename)
        if cname in declared or cname in enum_names:
            base, k = cname, 2
            while f"{base}_{k}" in declared or f"{base}_{k}" in enum_names:
                k += 1
            cname = f"{base}_{k}"
            st["yinelenen_enum_adi"] += 1
        enum_names.append(cname)
    declared.update(enum_names)
    typedef_names = {c_identifier(t["name"]) for t in model.dump_typedefs}
    renamed, estats = c_enum_constant_names(
        enums, reserved=frozenset(declared | typedef_names | model.predeclared))
    st["enum_sabiti_gecersiz"] += estats["gecersiz"]
    st["enum_sabiti_cakisan"] += estats["cakisan"]
    st["enum_sabiti_ek"] += estats["ek"]
    constants = {name for items in renamed for name, _v in items}

    # -- typedef'ler: döküm + üye gösterimlerinin söylediği ---------------
    typedef_src: list[tuple[str, str, str]] = []   # (ad, taban gösterimi, kaynak)
    for t in model.dump_typedefs:
        typedef_src.append((str(t["name"]), str(t.get("base_type", "")), "dokum"))
    member_refs: dict[int, list[tuple[dict, GhidraTypeRef]]] = {}
    for idx, s in enumerate(kept):
        if s["dump"] is None:
            continue
        refs = []
        for fld in s["dump"].get("fields", []) or []:
            if not isinstance(fld, dict):
                continue
            ref = parse_ghidra_type(str(fld.get("type", "")))
            model._note_ref(ref)
            refs.append((fld, ref))
            if ref.stated_typedef is not None:
                typedef_src.append((ref.stated_typedef[0], ref.stated_typedef[1], "gosterim"))
        member_refs[idx] = refs
    typedef_defs: dict[str, GhidraTypeRef] = {}
    typedef_order: list[str] = []
    typedef_from: dict[str, str] = {}
    for name, base_raw, source in typedef_src:
        cname = c_identifier(name)
        if cname in typedef_defs:
            continue
        if cname in declared or cname in constants or cname in _C_RESERVED_WORDS:
            if source == "dokum":
                st["typedef_zaten_tanimli"] += 1
            continue
        ref = parse_ghidra_type(base_raw)
        if not ref.base:
            continue
        typedef_defs[cname] = ref
        typedef_order.append(cname)
        typedef_from[cname] = source

    def known(base: str) -> bool:
        words = base.split()
        return (bool(words) and all(w in _C_SCALAR_WORDS for w in words)) or base in declared \
            or base in typedef_defs

    # Tabanı bilinmeyen typedef yazılmaz (zincir sabit noktaya kadar çözülür).
    changed = True
    while changed:
        changed = False
        for name in list(typedef_order):
            ref = typedef_defs[name]
            # Kendine dayanan gösterim (`__compar_fn_t` → `__compar_fn_t *`): Ghidra'nın işlev
            # tanımı; imzası dökümde yok → tanımsız.
            if ref.base == name or not known(ref.base):
                typedef_order.remove(name)
                del typedef_defs[name]
                st["tanimsiz_typedef"] += 1
                model.undefined_names[ref.base] = model.undefined_names.get(ref.base, 0) + 1
                changed = True
    for name in typedef_order:
        st["dokumden_typedef" if typedef_from[name] == "dokum" else "gosterimden_typedef"] += 1
    declared.update(typedef_order)

    def final_struct(base: str, depth: int = 0) -> str | None:
        """Değerle kullanılan tipin sonunda vardığı yapı adı (typedef zinciri izlenir)."""
        if base in kinds:
            return base
        ref = typedef_defs.get(base)
        if ref is None or ref.pointers or depth > 32:
            return None
        return final_struct(ref.base, depth + 1)

    # -- yapı üyeleri ---------------------------------------------------------
    deps: dict[str, set[str]] = {}
    rendered: dict[str, list[str]] = {}
    for idx, s in enumerate(kept):
        used: set[str] = set()
        out: list[str] = []
        sdeps: set[str] = set()
        if s["dump"] is not None:
            st["dokumden_yeniden_yazilan_yapi"] += 1
            for fld, ref in member_refs.get(idx, []):
                offset = fld.get("offset", 0) if isinstance(fld.get("offset"), int) else 0
                size = fld.get("size", 0) if isinstance(fld.get("size"), int) else 0
                name = _member_name(str(fld.get("name") or ""), offset, used, st)
                out.append(_render_member(model, ref, name, offset, size, known, kinds, complete,
                                          final_struct, sdeps, typedef_defs, builtin))
        else:
            offsets = []
            parsed = []
            for line in s["members"]:
                m = _STRUCT_MEMBER.fullmatch(line)
                if not m or not m.group("note"):
                    parsed.append((None, line))
                    continue
                parsed.append((m, line))
                offsets.append(int(m.group("off"), 16))
            ordered = sorted(set(offsets))
            for m, line in parsed:
                if m is None:
                    out.append(line)
                    continue
                offset = int(m.group("off"), 16)
                later = [o for o in ordered if o > offset]
                end = later[0] if later else (s["size"] or 0)
                size = max(0, end - offset)
                decl = m.group("decl").strip()
                tname, _, mname = decl.rpartition(" ")
                dims = ""
                bracket = mname.find("[")
                if bracket >= 0:
                    mname, dims = mname[:bracket], mname[bracket:]
                ref = parse_ghidra_type(tname + dims)
                model._note_ref(ref)
                name = _member_name(mname, offset, used, st)
                out.append(_render_member(model, ref, name, offset, size, known, kinds, complete,
                                          final_struct, sdeps, typedef_defs, builtin,
                                          note=m.group("note")))
        sdeps.discard(("S", s["cname"]))
        deps[("S", s["cname"])] = sdeps
        rendered[s["cname"]] = out

    # -- sıra: typedef'ler ve yapılar tek kararlı topolojik sırada --------------
    # Typedef, tabanı typedef ise ondan sonra; değerle yapı dizisiyse yapının tanımından
    # sonra gelir. Yapı, değerle içerdiği yapıdan ve kullandığı typedef'ten sonra gelir.
    for name in typedef_order:
        ref = typedef_defs[name]
        tdeps: set[tuple[str, str]] = set()
        if ref.base in typedef_defs and ref.base != name:
            tdeps.add(("T", ref.base))
        if not ref.pointers and ref.dims:
            target = final_struct(ref.base)
            if target is not None and target in complete:
                tdeps.add(("S", target))
        deps[("T", name)] = tdeps
    nodes: list[tuple[str, str]] = [("T", name) for name in typedef_order]
    nodes += [("S", s["cname"]) for s in kept]
    by_name = {s["cname"]: s for s in kept}
    order: list[tuple[str, str]] = []
    done: set[tuple[str, str]] = set()
    remaining = list(nodes)
    while remaining:
        progressed = False
        rest: list[tuple[str, str]] = []
        for node in remaining:
            if deps.get(node, set()) <= done:
                order.append(node)
                done.add(node)
                progressed = True
            else:
                rest.append(node)
        remaining = rest
        if not progressed:
            st["sira_dongusu"] += len(remaining)
            order.extend(remaining)
            break

    # -- yazım ----------------------------------------------------------------
    st["ghidra_temel_tip_kullanimi"] = model.stats.get("ghidra_temel_tip_kullanimi", 0)
    lines: list[str] = []
    lines.extend(prologue)
    if dropped:
        lines.append(f"/* duplicate definitions dropped (kept the first): {', '.join(sorted(set(dropped)))} */")
    if model.undefined_names:
        names = ", ".join(sorted(model.undefined_names))
        lines.append("/* tanımsız tip (undefined type): no definition in Ghidra's type dump;")
        lines.append(f" * members keep their dumped size as undefinedN, not a type claim: {names} */")
    lines.append("")
    if tag_names:
        lines.append("/* Forward declarations */")
        for name in tag_names:
            lines.append(f"typedef {kinds[name]} {name} {name};")
        lines.append("")
    if enums:
        lines.append("/* ---- Enums ---- */")
        lines.append("")
        for cname, items in zip(enum_names, renamed):
            lines.append("typedef enum {")
            for k, (name, value) in enumerate(items):
                comma = "," if k < len(items) - 1 else ""
                lines.append(f"    {name} = {value}{comma}")
            lines.append(f"}} {cname};")
            lines.append("")
    if order:
        lines.append("/* ---- Typedefs (Ghidra type dump; 'stated' = Ghidra's typedef display in a")
        lines.append(" * member type) and structs, in dependency order ---- */")
        lines.append("")
        for kind, name in order:
            if kind == "T":
                ref = typedef_defs[name]
                src = "" if typedef_from[name] == "dokum" else "  /* stated */"
                lines.append(f"typedef {_declarator(ref.base, ref.pointers, name, ref.dims)};{src}")
                continue
            s = by_name[name]
            lines.append("")
            lines.extend(s["comment"])
            lines.append(f"{s['kind']} {s['cname']} {{")
            lines.extend(rendered[s["cname"]])
            lines.append("};")
        lines.append("")
    if vtables:
        lines.append("/* ---- VTables ---- */")
        lines.append("")
        for body in vtables:
            vt_used: set[str] = set()
            for line in body:
                m = _VTABLE_MEMBER_OLD.fullmatch(line)
                if m:
                    st["vtable_uyesi"] += 1
                    member = _unique_member(m.group("name"), vt_used, st)
                    line = (f"{m.group('ind')}{m.group('ret').rstrip()} (*{member})"
                            f"({m.group('params')});{m.group('rest')}")
                else:
                    new = _VTABLE_MEMBER_NEW.fullmatch(line)
                    if new:
                        member = _unique_member(new.group("name"), vt_used, st)
                        line = line[:new.start("name")] + member + line[new.end("name"):]
                lines.append(line)
            lines.append("")
    stats: dict[str, Any] = dict(st)
    stats["tanimsiz_tipler"] = dict(sorted(model.undefined_names.items()))
    return "\n".join(lines).rstrip() + "\n", stats


def _unique_member(name: str, used: set[str], stats: dict[str, int]) -> str:
    """Aynı yapıda yinelenen üye adına ``_2``, ``_3`` … eki (vtable'da aynı ofset iki kez)."""
    final, k = name, 2
    while final in used:
        final = f"{name}_{k}"
        k += 1
    if final != name:
        stats["yinelenen_uye"] += 1
    used.add(final)
    return final


def _declarator(base: str, pointers: int, name: str, dims: list[int], bits: int | None = None) -> str:
    stars = " " + "*" * pointers if pointers else ""
    arr = "".join(f"[{d}]" for d in dims)
    width = f" : {bits}" if bits is not None else ""
    return f"{base}{stars} {name}{arr}{width}"


def _render_member(
    model: _TypesHeaderModel,
    ref: GhidraTypeRef,
    name: str,
    offset: int,
    size: int,
    known,
    kinds: dict[str, str],
    complete: set[str],
    final_struct,
    sdeps: set[str],
    typedef_defs: dict[str, GhidraTypeRef],
    builtin: set[str],
    note: str | None = None,
) -> str:
    """Bir yapı üyesinin C satırı. Tanımı bilinmeyen tip uydurulmaz: boyut ``undefinedN``."""
    st = model.stats
    tail = note if note else f"/* 0x{offset:02X} */"
    base, pointers, dims = ref.base, ref.pointers, list(ref.dims)
    if base in builtin:
        st["ghidra_temel_tip_kullanimi"] = st.get("ghidra_temel_tip_kullanimi", 0) + 1
    if not pointers and base in _GHIDRA_STRING_WORDS and size > 0 and not dims:
        return f"    char {name}[{size}];  {tail} /* Ghidra string */"
    if known(base):
        if not pointers:
            target = final_struct(base)
            if target is not None:
                if target not in complete:
                    st["tamamlanmamis_tip_uye"] += 1
                    return _opaque_member(name, size, ref.raw, tail, "tamamlanmamış tip (incomplete type)")
                sdeps.add(("S", target))
        if base in typedef_defs:
            sdeps.add(("T", base))
        return f"    {_declarator(base, pointers, name, dims, ref.bits)};  {tail}"
    # tanımsız tip
    shown = base or ref.raw or "?"
    model.undefined_names[shown] = model.undefined_names.get(shown, 0) + 1
    st["tanimsiz_tip_uye"] += 1
    if pointers:
        return (f"    {_declarator('void', pointers, name, dims)};  {tail}"
                f" /* tanımsız tip (undefined type): {ref.raw} */")
    return _opaque_member(name, size, ref.raw, tail, "tanımsız tip (undefined type)")


def _opaque_member(name: str, size: int, raw: str, tail: str, why: str) -> str:
    """Türü yazılamayan üye: dökümdeki boyutu ``undefinedN`` ile korunur (tür iddiası değil)."""
    if size in _UNDEFINED_SCALAR_SIZES:
        return f"    undefined{size} {name};  {tail} /* {why}: {raw} */"
    if size > 0:
        return f"    undefined1 {name}[{size}];  {tail} /* {why}: {raw} */"
    return f"    /* {why}, size unknown, member omitted: {raw} {name}; */  {tail}"


# ---------------------------------------------------------------------------
# Ana Sinif
# ---------------------------------------------------------------------------


class CTypeRecoverer:
    """Ghidra decompile ciktisindaki generic tipleri gercek tiplere donusturur.

    Field access pattern'lerinden struct sentezler, switch/case'lerden enum
    cikarir, function pointer array'lerden vtable tanimlar. Sonucu ``types.h``
    ve tip-duzeltilmis C dosyalari olarak yazar.

    Args:
        config: Merkezi konfigurasyon.
        min_fields_for_struct: Struct olarak kabul edilecek minimum field sayisi.
        alignment: Struct alignment (byte). ARM64 icin 8.
        min_enum_values: Enum olarak kabul edilecek minimum deger sayisi.
    """

    def __init__(
        self,
        config: Config,
        min_fields_for_struct: int = 2,
        alignment: int = 8,
        min_enum_values: int = 3,
    ) -> None:
        self.config = config
        self.min_fields_for_struct = min_fields_for_struct
        self.alignment = alignment
        self.min_enum_values = min_enum_values

        # Ic state -- recover() baslangicinda sifirlanir
        # Anahtar (fonksiyon, değişken) -> {ofset: erişim}  (TIP-07)
        self._field_accesses: dict[tuple[str, str], dict[int, dict[str, Any]]] = {}
        self._unscaled_accesses = 0
        self._struct_conflicts = 0
        self._struct_binding_proposals: dict[str, dict[str, str]] = {}
        self._vtable_entries: dict[str, list[dict[str, Any]]] = {}
        self._switch_vars: dict[str, list[int]] = {}
        self._compare_vars: dict[str, list[int]] = {}
        self._string_context: dict[str, str] = {}  # var -> string
        self._func_signatures: dict[str, dict[str, Any]] = {}
        # (fonksiyon, değişken) -> [kullanım etiketi]  (TIP-06)
        self._type_usage: dict[tuple[str, str], list[str]] = {}
        # case yorum isimleri: {var: {int_val: "kEnterKey"}}
        self._case_comment_names: dict[str, dict[int, str]] = {}
        # v1.8: Ghidra pcode_high_vars -- {func_name: {var_name: resolved_type}}
        self._ghidra_high_vars: dict[str, dict[str, str]] = {}
        # P16d: aynı fonksiyonda aynı ada farklı tip (seçilmeyen kayıtlar)
        self.ghidra_high_var_duplicates: list[dict[str, str]] = []

        # FIX 2: _state_lock ve import threading kaldirildi (ProcessPool'da gereksiz)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def recover(
        self,
        decompiled_dir: Path,
        functions_json: Path,
        output_dir: Path,
        strings_json: Path | None = None,
        ghidra_types_json: Path | None = None,
        computation_structs: list[dict] | None = None,
        call_graph_json: Path | None = None,
        decompiled_json: Path | None = None,
    ) -> CTypeRecoveryResult:
        """Tam tip recovery pipeline'i calistir.

        1. Ghidra tip bilgisini yukle (varsa)
        1b. Ghidra pcode_high_vars tip bilgisini yukle (varsa) [v1.8]
        2. Tum C dosyalarini parse et
        3. Field access pattern'leri topla
        4. Struct'lari sentezle (Ghidra + pattern-based)
        5. Enum'lari sentezle (Ghidra + pattern-based)
        6. VTable'lari tespit et
        6b. Computation recovery struct'larini merge et (varsa)
        6c. Struct type application -- struct'lari degisken tiplerinde kullan
        7. types.h olustur
        8. C dosyalarindaki tipleri degistir (context-aware + call-graph propagation)

        Args:
            decompiled_dir: Ghidra decompile ciktisi dizini (``*.c`` dosyalari).
            functions_json: Fonksiyon metadata JSON dosyasi.
            output_dir: Cikti dizini.
            strings_json: String metadata JSON dosyasi (opsiyonel).
            ghidra_types_json: Ghidra tip recovery JSON dosyasi (opsiyonel).
                Varsa icindeki struct/enum tanimlari dogrudan sonuca eklenir.
            computation_structs: Computation recovery'den gelen rafine struct
                tanimlari.  Her dict ``{name, fields: [{offset, type, size,
                confidence}], total_size, source_functions, ...}`` formatinda.
            call_graph_json: Call graph JSON dosyasi (opsiyonel).
                Varsa inter-procedural type propagation yapilir.
            decompiled_json: Ghidra decompiled.json dosyasi (opsiyonel).
                Varsa pcode_high_vars icindeki resolved tipler kullanilir.
                Her fonksiyonun degiskenleri icin Ghidra'nin P-Code analysis'inden
                gelen tip bilgisi dogrudan uygulanir (v1.8).

        Returns:
            CTypeRecoveryResult: Sonuc.
        """
        errors: list[str] = []

        # Reset state
        self._reset_state()

        # Girdi dogrulama
        decompiled_dir = Path(decompiled_dir)
        if not decompiled_dir.exists():
            return CTypeRecoveryResult(
                success=False,
                errors=[f"Decompiled dizini bulunamadi: {decompiled_dir}"],
            )

        c_files = sorted(decompiled_dir.glob("*.c"))
        if not c_files:
            return CTypeRecoveryResult(
                success=False,
                errors=[f"Dizinde C dosyasi bulunamadi: {decompiled_dir}"],
            )

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # 0. Ghidra tip bilgisini yukle (varsa)
        ghidra_structs: list[RecoveredStruct] = []
        ghidra_enums: list[RecoveredEnum] = []
        if ghidra_types_json:
            ghidra_types_json = Path(ghidra_types_json)
            if ghidra_types_json.exists():
                ghidra_structs, ghidra_enums = self._load_ghidra_types(
                    ghidra_types_json, errors,
                )
                logger.info(
                    "Ghidra tip bilgisi yuklendi: %d struct, %d enum",
                    len(ghidra_structs), len(ghidra_enums),
                )

        # 0a. Ghidra pcode_high_vars tip bilgisini yukle (v1.8)
        if decompiled_json:
            decompiled_json = Path(decompiled_json)
            if decompiled_json.exists():
                self._load_ghidra_high_vars(decompiled_json, errors)
                logger.info(
                    "Ghidra pcode_high_vars yuklendi: %d fonksiyon",
                    len(self._ghidra_high_vars),
                )

        # 0b. Fonksiyon metadata yukle
        func_meta = self._load_functions_json(functions_json, errors)

        # 0c. String context yukle
        if strings_json and Path(strings_json).exists():
            self._load_strings_json(Path(strings_json), errors)

        # 1. Tum C dosyalarini parse et (paralel -- ProcessPool, GIL bypass)
        # FIX 4: pool.map yerine pool.submit + as_completed(timeout=300)
        # FIX 5: pool.submit per-task gonderim yapar (efektif chunksize=1),
        #   bu da eski sabit chunksize=64'ten daha granular kontrol saglar.
        from concurrent.futures import (
            BrokenExecutor,
            ProcessPoolExecutor,
            as_completed,
        )
        num_workers = os.cpu_count() or CPU_PERF_CORES
        logger.info(
            "C dosyalari parse ediliyor: %d dosya (%d process)",
            len(c_files), num_workers,
        )
        file_paths = [str(f) for f in c_files]
        # Sonuçlar işçilerin bitiş sırasıyla gelir ama dosya yolu sırasıyla (c_files sıralı)
        # birleştirilir. Birleştirme sıraya bağlıdır: ilk görülen alan tipi ve satır örneği kalır,
        # yapı/enum numarası (recovered_struct_NNN) ilk görülme sırasıdır. Bitiş sırasıyla
        # birleştirilince types.h koşudan koşuya değişiyordu (Debian tree, aynı girdi: üç koşu
        # üç farklı types.h).
        parsed: dict[str, dict[str, Any]] = {}
        with ProcessPoolExecutor(max_workers=num_workers, **havuz_baslatici()) as pool:
            futs = {
                pool.submit(_parse_c_file_worker, fp): fp
                for fp in file_paths
            }
            try:
                for fut in as_completed(futs, timeout=1200):
                    try:
                        result = fut.result(timeout=300)
                    except TimeoutError:
                        errors.append(f"Parse timeout: {futs[fut]}")
                        continue
                    except Exception as exc:
                        errors.append(f"Parse worker hatasi ({futs[fut]}): {exc}")
                        continue
                    parsed[futs[fut]] = result
            except TimeoutError:
                errors.append(
                    "Parse asamasi toplam timeout (1200s) asildi, "
                    "bazi dosyalar islenmemis olabilir"
                )
            except BrokenExecutor as exc:
                errors.append(f"ProcessPool crash: {exc}")
        for fp in file_paths:
            result = parsed.get(fp)
            if result is None:
                continue
            if result["errors"]:
                errors.extend(result["errors"])
            self._merge_parse_result(result)

        # 2. Struct'lari sentezle (pattern-based)
        pattern_structs = self._synthesize_structs()
        logger.info("Pattern-based struct sentezlendi: %d adet", len(pattern_structs))

        # 3. Enum'lari sentezle (pattern-based)
        pattern_enums = self._synthesize_enums()
        logger.info("Pattern-based enum sentezlendi: %d adet", len(pattern_enums))

        # 4. Ghidra + pattern-based sonuclari birlestir
        structs = ghidra_structs + pattern_structs
        enums = ghidra_enums + pattern_enums

        # 4b. Computation Recovery struct'larini merge et (varsa)
        _comp_merged = 0
        if computation_structs:
            existing_names = {s.name for s in structs}
            for cs in computation_structs:
                struct_name = cs.get("name", "")
                raw_fields = cs.get("fields", [])
                if not struct_name or not raw_fields:
                    continue
                # Ayni isimli struct zaten varsa atlayalim --
                # Ghidra/pattern kaynaklisi daha guvenilir.
                if struct_name in existing_names:
                    logger.debug(
                        "Computation struct '%s' zaten mevcut, atlaniyor",
                        struct_name,
                    )
                    continue
                # ConstraintStruct dict'ini RecoveredStruct'a donustur
                fields = []
                for rf in raw_fields:
                    fields.append(StructField(
                        offset=rf.get("offset", 0),
                        name=rf.get("name", f"field_{rf.get('offset', 0):02x}"),
                        type=rf.get("type", "undefined8"),
                        size=rf.get("size", 8),
                        confidence=rf.get("confidence", 0.6),
                    ))
                rec_struct = RecoveredStruct(
                    name=struct_name,
                    fields=sorted(fields, key=lambda f: f.offset),
                    total_size=cs.get("total_size", 0),
                    source_functions=cs.get("source_functions", []),
                    alignment=cs.get("alignment", 8),
                )
                structs.append(rec_struct)
                existing_names.add(struct_name)
                _comp_merged += 1
            if _comp_merged:
                logger.info(
                    "Computation struct merge: %d adet eklendi", _comp_merged,
                )

        # 5. VTable'lari tespit et
        vtables = self._synthesize_vtables()
        logger.info("VTable tespit edildi: %d adet", len(vtables))

        # 5b. Call graph yukle (varsa)
        call_graph_data: dict[str, Any] = {}
        if call_graph_json:
            call_graph_json = Path(call_graph_json)
            if call_graph_json.exists():
                call_graph_data = self._load_call_graph(call_graph_json, errors)
                logger.info(
                    "Call graph yuklendi: %d node",
                    len(call_graph_data),
                )

        # 6. Type propagation -- context-aware + call-graph + struct application
        type_replacements, per_func_replacements = self._propagate_types_v2(
            func_meta, structs, call_graph_data,
        )
        logger.info(
            "Tip degisimi: %d global, %d fonksiyon-bazli",
            len(type_replacements), len(per_func_replacements),
        )

        # 7. C dosyalarindaki tipleri degistir (paralel -- ProcessPool)
        # (types.h artık tip değişiminden SONRA yazılır: hangi yapının koda
        # gerçekten bağlandığı ancak çıktı dosyalarından okunabilir.)
        # FIX 4: fut.result(timeout=120) + crash recovery
        num_workers = os.cpu_count() or CPU_PERF_CORES
        logger.info(
            "Tip degisimi uygulaniyor: %d dosya (%d process)",
            len(c_files), num_workers,
        )
        apply_args = [
            (
                str(f),
                str(output_dir / f.name),
                type_replacements,
                per_func_replacements,
            )
            for f in c_files
        ]
        output_files: list[Path] = []
        reverted_files: list[Path] = []
        with ProcessPoolExecutor(max_workers=num_workers, **havuz_baslatici()) as pool:
            futs_apply = [pool.submit(_apply_types_worker, *args) for args in apply_args]
            for i, apply_fut in enumerate(futs_apply):
                try:
                    r, reverted = apply_fut.result(timeout=600)
                    if r:
                        output_files.append(Path(r))
                    if reverted:
                        # Son koşul bozuldu: dosya özgün metniyle yazıldı.
                        # Sessiz geçilmez; sayaç ve günlük.
                        reverted_files.append(Path(apply_args[i][0]))
                        logger.warning(
                            "Tip değişimi geri alındı (dizgi sabiti, karakter "
                            "sabiti ya da yorum değişecekti): %s",
                            apply_args[i][0],
                        )
                except TimeoutError:
                    errors.append(f"Apply timeout: {apply_args[i][0]}")
                except BrokenExecutor as exc:
                    errors.append(f"Apply ProcessPool crash: {exc}")
                    break
                except Exception as exc:
                    errors.append(f"Apply worker hatasi ({apply_args[i][0]}): {exc}")

        # 8. K-1 bekletmesi: Karadul'un kurduğu yapılardan (desen + hesaplama)
        # yalnız çıktı kodunda gerçekten kullanılanlar types.h'ye girer.
        # Ghidra'nın kendi yapıları (ghidra_types.json) Karadul iddiası değil;
        # Ghidra kodu onları adıyla kullanır, types.h'de kalır.
        ghidra_ids = {id(s) for s in ghidra_structs}
        claimed = [s for s in structs if id(s) not in ghidra_ids]
        bound_names = self._find_bound_struct_names(
            output_files, {s.name for s in claimed},
        )
        bound = [s for s in claimed if s.name in bound_names]
        candidates = [s for s in claimed if s.name not in bound_names]
        header_structs = [s for s in structs if id(s) in ghidra_ids or s.name in bound_names]

        types_header = output_dir / "types.h"
        self._write_types_header(types_header, header_structs, enums, vtables)
        logger.info("types.h yazildi: %s", types_header)
        candidates_file = output_dir / STRUCT_CANDIDATES_FILENAME
        if candidates:
            self._write_candidates_file(candidates_file, candidates)
        else:
            candidates_file.unlink(missing_ok=True)

        total = len(header_structs) + len(enums) + len(vtables)

        logger.info(
            "CTypeRecovery tamamlandi: %d struct types.h'de (%d ghidra + %d "
            "koda bağlı), %d yapı adayı bağlanmadı (types.h dışında), "
            "%d enum (%d ghidra + %d pattern), %d vtable, %d tip degisimi, "
            "%d dosyada tip değişimi geri alındı",
            len(header_structs), len(ghidra_structs), len(bound), len(candidates),
            len(enums), len(ghidra_enums), len(pattern_enums),
            len(vtables), len(type_replacements), len(reverted_files),
        )

        return CTypeRecoveryResult(
            success=True,
            structs=header_structs,
            struct_candidates=candidates,
            struct_candidates_file=candidates_file if candidates else None,
            struct_unscaled_accesses=self._unscaled_accesses,
            struct_conflicts=self._struct_conflicts,
            enums=enums,
            vtables=vtables,
            type_replacements=type_replacements,
            types_header=types_header,
            output_files=output_files,
            total_types_recovered=total,
            errors=errors,
            type_recovery_reverted=len(reverted_files),
            reverted_files=reverted_files,
        )

    @staticmethod
    def _find_bound_struct_names(
        output_files: list[Path], names: set[str],
    ) -> set[str]:
        """Çıktı C dosyalarının KODUNDA (dizgi ve yorum dışı) geçen yapı adları."""
        if not names:
            return set()
        found: set[str] = set()
        ident = re.compile(r"[A-Za-z_]\w*")
        for path in output_files:
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            code = _C_NONCODE_TOKEN.sub(" ", text)
            found.update(names.intersection(ident.findall(code)))
        return found

    # ------------------------------------------------------------------
    # v1.10.0 M3 T8: TypeForge merge hook (opsiyonel, harici kaynak)
    # ------------------------------------------------------------------

    def recover_types_with_typeforge(
        self,
        binary: Path,
        existing_structs: list[RecoveredStruct],
        llvm_ir: Path | None = None,
    ) -> tuple[list[RecoveredStruct], dict[str, Any]]:
        """TypeForge adapter'i calistir ve mevcut listeyi guncelle.

        Feature flag (``binary_reconstruction.enable_typeforge``) kapali
        veya TypeForge kurulu degilse, mevcut liste DEGISMEDEN dondurulur.
        Bu metot ``recover()`` akisindan BAGIMSIZ -- caller istege bagli
        cagirir, pipeline'a opsiyonel ek katmandir.

        Args:
            binary: Hedef binary dosyasi.
            existing_structs: Daha onceki recovery'den (Ghidra/pattern/
                computation) gelen struct listesi.
            llvm_ir: Opsiyonel LLVM IR dosyasi (TypeForge icin).

        Returns:
            (structs, stats_dict):
                - structs: TypeForge ile merge edilmis yeni struct listesi.
                - stats_dict: ``{added, replaced, kept_existing,
                  filtered_low_conf, skipped_reason}`` -- skipped_reason
                  TypeForge atlandiginda dolu, aksi halde ''.
        """
        br = getattr(self.config, "binary_reconstruction", None)
        if br is None or not getattr(br, "enable_typeforge", False):
            return existing_structs, {"skipped_reason": "feature_flag_off"}

        # Lazy import -- test ortaminda TypeForge olmasa bile bu dosya import edilebilir.
        from karadul.analyzers.typeforge_adapter import TypeForgeAdapter
        from karadul.reconstruction.c_type_recoverer_ext import (
            merge_typeforge_structs,
        )

        adapter = TypeForgeAdapter(self.config)
        if not adapter.is_available():
            return existing_structs, {"skipped_reason": "typeforge_not_installed"}

        result = adapter.analyze_binary(Path(binary), llvm_ir=llvm_ir)
        if result.errors and not result.structs:
            return existing_structs, {
                "skipped_reason": "typeforge_error",
                "errors": result.errors,
            }

        min_conf = float(getattr(br, "typeforge_min_confidence", 0.85))
        merged, stats = merge_typeforge_structs(
            existing_structs, result, min_confidence=min_conf,
        )
        return merged, {
            "added": stats.added,
            "replaced": stats.replaced,
            "kept_existing": stats.kept_existing,
            "filtered_low_conf": stats.filtered_low_conf,
            "duration_seconds": result.duration_seconds,
            "skipped_reason": "",
        }

    # ------------------------------------------------------------------
    # State Management
    # ------------------------------------------------------------------

    def _reset_state(self) -> None:
        """Ic state'i sifirla (her recover() cagirisinda)."""
        self._field_accesses.clear()
        self._unscaled_accesses = 0
        self._struct_conflicts = 0
        self._vtable_entries.clear()
        self._switch_vars.clear()
        self._compare_vars.clear()
        self._string_context.clear()
        self._func_signatures.clear()
        self._type_usage.clear()
        self._case_comment_names.clear()
        self._ghidra_high_vars.clear()
        self.ghidra_high_var_duplicates.clear()

    def _merge_parse_result(self, result: dict[str, Any]) -> None:
        """ProcessPool worker'dan donen parse sonucunu ic state'e merge et.

        FIX 1: _field_accesses artik dict[str, dict[int, dict]] --
        key=offset int, O(1) lookup (eskiden list scan O(N*M) idi).
        """
        # Field accesses.  TIP-07 onarımı:
        # - Anahtar (fonksiyon, değişken).  Ghidra her fonksiyonda param_1,
        #   lVar3 adlarını yeniden kullanır; yalnız ada göre birleştirmek
        #   ilgisiz fonksiyonların erişimlerini tek yapıya yığıyordu.
        # - Ofset, tabanın o fonksiyondaki bildirilen tipine göre ölçeklenir:
        #   ``uint64_t *p; *(int *)(p + 1)`` bayt 8'dir, 1 değil.  Bildirimi
        #   bulunamayan ya da öğe boyutu bilinmeyen taban kanıt sayılmaz.
        declared = result.get("declared_types", {})
        boyutlar = tip_boyutlari(tip_esleme_kipi(self.config))   # T-3b: kipe göre "undefined"
        for base, offset_str, raw_type, func, line in result["field_accesses"]:
            decl = declared.get(func, {}).get(base)
            scale = self._offset_scale(decl)
            if scale is None:
                self._unscaled_accesses += 1
                continue
            offset = self._parse_int(offset_str) * scale
            c_type = self._normalize_type(raw_type)
            c_type = self._deref_cast_type(c_type)
            size = self._get_type_size(c_type, boyutlar)

            key = (func, base)
            if key not in self._field_accesses:
                self._field_accesses[key] = {}

            # Kanıt: erişim sayısı ve fonksiyonlar.  Sabit bir "güven" yazılmaz
            # (TIP-07: her alana 0,80 veriliyordu, kanıtla ilgisi yoktu).
            if offset in self._field_accesses[key]:
                existing = self._field_accesses[key][offset]
                if c_type != "undefined8" and existing["type"] == "undefined8":
                    existing["type"] = c_type
                    existing["size"] = size
                elif c_type != "undefined8" and size != existing["size"]:
                    # Aynı ofsete farklı genişlikte erişim: tek alan değil.
                    existing["conflict"] = True
                existing["count"] += 1
                existing["sources"].add(func)
            else:
                self._field_accesses[key][offset] = {
                    "offset": offset, "type": c_type, "size": size,
                    "count": 1,
                    "sources": {func},
                    "line_sample": line.strip()[:120],
                    "declared": decl,
                }

        # VTable entries
        for base, offset, func_name, source_func in result["vtable_entries"]:
            if base not in self._vtable_entries:
                self._vtable_entries[base] = []
            self._vtable_entries[base].append({
                "offset": offset, "func": func_name,
                "source_func": source_func,
            })

        # Switch vars
        for var, vals in result["switch_vars"].items():
            if var not in self._switch_vars:
                self._switch_vars[var] = []
            for v in vals:
                if v not in self._switch_vars[var]:
                    self._switch_vars[var].append(v)

        # Compare vars
        for var, vals in result["compare_vars"].items():
            if var not in self._compare_vars:
                self._compare_vars[var] = []
            for v in vals:
                if v not in self._compare_vars[var]:
                    self._compare_vars[var].append(v)

        # Case comments
        for var, val_names in result["case_comments"].items():
            if var not in self._case_comment_names:
                self._case_comment_names[var] = {}
            self._case_comment_names[var].update(val_names)

        # String context
        self._string_context.update(result["string_context"])

        # Type usages: anahtar (fonksiyon, değişken) (TIP-06)
        for func, usages in result["type_usages"].items():
            for var, tags in usages.items():
                self._type_usage.setdefault((func, var), []).extend(tags)

    # ------------------------------------------------------------------
    # Girdi Yukleme
    # ------------------------------------------------------------------

    def _load_functions_json(
        self, path: Path, errors: list[str],
    ) -> dict[str, dict[str, Any]]:
        """functions.json'dan fonksiyon metadata yukle.

        Returns:
            {func_name: {return_type, params, calling_convention, ...}}
        """
        path = Path(path)
        if not path.exists():
            errors.append(f"functions.json bulunamadi: {path}")
            return {}

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"functions.json parse hatasi: {exc}")
            return {}

        result: dict[str, dict[str, Any]] = {}

        # functions.json birden fazla formatta olabilir
        if isinstance(data, list):
            for entry in data:
                name = entry.get("name") or entry.get("function_name", "")
                if name:
                    result[name] = entry
        elif isinstance(data, dict):
            # {func_name: {info}} veya {functions: [...]}
            if "functions" in data and isinstance(data["functions"], list):
                for entry in data["functions"]:
                    name = entry.get("name") or entry.get("function_name", "")
                    if name:
                        result[name] = entry
            else:
                result = data

        self._func_signatures = result
        logger.debug("Fonksiyon metadata yuklendi: %d adet", len(result))
        return result

    def _load_strings_json(self, path: Path, errors: list[str]) -> None:
        """strings.json'dan string context yukle."""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"strings.json parse hatasi: {exc}")
            return

        if isinstance(data, list):
            for entry in data:
                addr = entry.get("address", "")
                value = entry.get("value") or entry.get("string", "")
                if addr and value:
                    self._string_context[str(addr)] = value
        elif isinstance(data, dict):
            # {address: string_value} veya {strings: [...]}
            strings_list = data.get("strings", data)
            if isinstance(strings_list, dict):
                self._string_context.update(
                    {str(k): str(v) for k, v in strings_list.items()}
                )

        logger.debug("String context yuklendi: %d adet", len(self._string_context))

    def _load_ghidra_types(
        self, path: Path, errors: list[str],
    ) -> tuple[list[RecoveredStruct], list[RecoveredEnum]]:
        """ghidra_types.json'dan Ghidra'nin tespit ettigi struct/enum bilgisini yukle.

        Ghidra, binary'den struct layout'larini ve enum degerlerini cikarabilir.
        Bu bilgi pattern-based recovery'ye EK olarak kullanilir -- Ghidra'nin
        verdigi tipler daha yuksek guvenilirlige sahiptir cunku Ghidra DWARF
        debug info, Objective-C metadata ve data-type archive'lardan faydalanir.

        Beklenen JSON formati::

            {
                "structures": [
                    {"name": "MyStruct", "size": 24, "fields": [
                        {"name": "x", "type": "int", "offset": 0, "size": 4}, ...
                    ]}, ...
                ],
                "enums": [
                    {"name": "MyEnum", "values": [
                        {"name": "VAL_A", "value": 0}, ...
                    ]}, ...
                ]
            }

        Args:
            path: ghidra_types.json dosya yolu.
            errors: Hata mesajlari listesi (append edilir).

        Returns:
            (structs, enums) tuple'i.
        """
        structs: list[RecoveredStruct] = []
        enums: list[RecoveredEnum] = []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"ghidra_types.json parse hatasi: {exc}")
            return structs, enums

        if not isinstance(data, dict):
            return structs, enums

        boyutlar = tip_boyutlari(tip_esleme_kipi(self.config))   # T-3b: kipe göre "undefined"

        # -- Struct'lari yukle --
        for entry in data.get("structures", []):
            name = entry.get("name", "")
            if not name:
                continue

            raw_fields = entry.get("fields", [])
            size = entry.get("size", 0)

            # Bos veya anlamsiz struct'lari atla (1 byte, 0 field)
            if size < 2 and not raw_fields:
                continue

            fields: list[StructField] = []
            for fld in raw_fields:
                fld_name = fld.get("name", "")
                fld_type = fld.get("type", "undefined8")
                fld_offset = fld.get("offset", 0)
                fld_size = fld.get("size", 0)

                if not fld_name:
                    fld_name = f"field_0x{fld_offset:02x}"

                # Ghidra bazen cok satirli tip yaziyor (embedded struct tanimi).
                # Ilk satiri al, kalanini kes.
                if "\n" in fld_type:
                    fld_type = fld_type.split("\n", 1)[0].strip()

                # "undefined *" gibi tipleri normalize et
                fld_type = fld_type.replace("undefined *", "void *")

                if fld_size <= 0:
                    fld_size = boyutlar.get(fld_type, 8)

                fields.append(StructField(
                    offset=fld_offset,
                    name=fld_name,
                    type=fld_type,
                    size=fld_size,
                    confidence=0.95,  # Ghidra'dan gelen -- yuksek guven
                ))

            # Fields yoksa bile bos struct kaydedilebilir (opaque type)
            # ama en az 1 field'li olanlari alalim
            if not fields:
                continue

            structs.append(RecoveredStruct(
                name=name,
                fields=sorted(fields, key=lambda f: f.offset),
                total_size=size if size > 0 else (
                    fields[-1].offset + fields[-1].size if fields else 0
                ),
                source_functions=["ghidra_type_recovery"],
                alignment=self.alignment,
            ))

        # -- Enum'lari yukle --
        for entry in data.get("enums", []):
            name = entry.get("name", "")
            if not name:
                continue

            raw_values = entry.get("values", [])
            if not raw_values:
                continue

            values: dict[str, int] = {}
            if isinstance(raw_values, list):
                for val_entry in raw_values:
                    val_name = val_entry.get("name", "")
                    val_int = val_entry.get("value", 0)
                    if val_name:
                        values[val_name] = val_int
            elif isinstance(raw_values, dict):
                # {name: int} formati
                values = {str(k): int(v) for k, v in raw_values.items()}

            if values:
                enums.append(RecoveredEnum(
                    name=name,
                    values=values,
                    source_functions=["ghidra_type_recovery"],
                ))

        logger.debug(
            "Ghidra tip bilgisi yuklendi: %d struct, %d enum",
            len(structs), len(enums),
        )
        return structs, enums

    # ------------------------------------------------------------------
    # v1.8: Ghidra pcode_high_vars Yukleme
    # ------------------------------------------------------------------

    def _load_ghidra_high_vars(
        self, decompiled_json: Path, errors: list[str],
    ) -> None:
        """decompiled.json icindeki pcode_high_vars tip bilgisini yukle.

        Ghidra P-Code analysis, her fonksiyondaki degiskenlere tip atar.
        Bu tipler C ciktisindakinden daha zengindir cunku Ghidra'nin ic
        datatype engine'inden gelir.  ``undefined*`` olmayanlar dogrudan
        per-function replacement olarak kullanilabilir.

        Beklenen format (decompiled.json icinde)::

            {
                "functions": [
                    {
                        "name": "_func",
                        "pcode_high_vars": [
                            {"name": "param_1", "type": "double *", "size": 8, ...},
                            {"name": "iVar1", "type": "int", "size": 4, ...},
                        ]
                    }, ...
                ]
            }

        Sonuc self._ghidra_high_vars'a yazilir:
            {func_name: {var_name: resolved_type}}
        """
        try:
            data = json.loads(decompiled_json.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"decompiled.json parse hatasi: {exc}")
            return

        functions = []
        if isinstance(data, dict):
            functions = data.get("functions", [])
        elif isinstance(data, list):
            functions = data

        _SKIP_TYPES = {"undefined", "undefined1", "undefined2",
                       "undefined4", "undefined8", "undefined *",
                       "undefined1 *", "undefined4 *", "undefined8 *"}

        from karadul.ghidra.headless import high_var_sort_key

        for func_entry in functions:
            if not isinstance(func_entry, dict):
                continue
            func_name = func_entry.get("name", "")
            if not func_name:
                continue
            high_vars = func_entry.get("pcode_high_vars", [])
            if not high_vars or not isinstance(high_vars, list):
                continue

            # P16d: listenin sırası anlamsız (Ghidra'nın simge eşlemi; eski dökümlerde koşudan
            # koşuya değişiyordu) ama eski kod sıraya bağlıydı: aynı ad iki kez geçerse listede
            # SONUNCU kazanıyordu, sözlük sırası da tip değişimlerinin uygulanma sırasıydı.
            # Kural: kayıtlar depolama yerine göre kararlı sıraya konur (``high_var_sort_key``,
            # üretimdeki sıra); aynı ad birden çok kez geçerse bu sıradaki İLK çözülmüş tip
            # seçilir, farklı tipli öbürleri ``ghidra_high_var_duplicates``'e ve günlüğe yazılır.
            resolved: dict[str, str] = {}
            for hv in sorted((h for h in high_vars if isinstance(h, dict)), key=high_var_sort_key):
                var_name = hv.get("name", "")
                var_type = hv.get("type", "")
                if not var_name or not var_type:
                    continue
                # Typedef'leri temizle: "typedef size_t __darwin_size_t" -> "size_t"
                if var_type.startswith("typedef "):
                    parts = var_type.split()
                    if len(parts) >= 2:
                        var_type = parts[1]
                # undefined* tipleri atla -- bunlari zaten diger katmanlar halleder
                if var_type in _SKIP_TYPES:
                    continue
                # undefined1[N] gibi array tipleri de atla
                if var_type.startswith("undefined"):
                    continue
                if var_name in resolved:
                    if resolved[var_name] != var_type:
                        self.ghidra_high_var_duplicates.append({
                            "function": func_name, "name": var_name,
                            "chosen_type": resolved[var_name], "dropped_type": var_type,
                            "dropped_storage": str(hv.get("storage", "")),
                        })
                    continue
                resolved[var_name] = var_type

            if resolved:
                self._ghidra_high_vars[func_name] = resolved

        if self.ghidra_high_var_duplicates:
            logger.warning(
                "Ghidra pcode_high_vars: %d yinelenen ad farklı tiple geldi; depolama sırasında "
                "ilk tip seçildi (ilki: %s)",
                len(self.ghidra_high_var_duplicates), self.ghidra_high_var_duplicates[0],
            )
        logger.debug(
            "Ghidra pcode_high_vars: %d fonksiyon, %d toplam resolved degisken",
            len(self._ghidra_high_vars),
            sum(len(v) for v in self._ghidra_high_vars.values()),
        )

    # ------------------------------------------------------------------
    # C Dosyasi Parse (v1.5.6: _parse_c_file_worker + _merge_parse_result)
    # Eski _parse_c_file ve _record_field_access v1.5.6'da kaldirildi.
    # FIX 2: _track_type_usage da kaldirildi -- worker icinde yapiliyor.
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Struct Sentezi
    # ------------------------------------------------------------------

    def _synthesize_structs(self) -> list[RecoveredStruct]:
        """Toplanan field access pattern'lerinden struct tanimlari olustur.

        FIX 1: _field_accesses artik dict[str, dict[int, dict]] --
        .values() ile access listesini aliyoruz.
        """
        structs: list[RecoveredStruct] = []
        counter = 0

        for (func_name, base_var), accesses_by_offset in self._field_accesses.items():
            # dict.values() -> list gibi iterate et
            accesses = list(accesses_by_offset.values())

            # VTable offset'lerini belirle (struct'tan dislamak icin degil,
            # vtable pointer field olarak isaretlemek icin) -- aynı fonksiyon.
            vtable_offsets: set[int] = {
                e["offset"] for e in self._vtable_entries.get(base_var, [])
                if e.get("source_func") == func_name
            }

            # Non-vtable field sayisi yeterli mi?
            non_vtable_count = sum(
                1 for a in accesses if a["offset"] not in vtable_offsets
            )
            if non_vtable_count < self.min_fields_for_struct:
                continue

            # Offset'e gore sirala
            sorted_accesses = sorted(accesses, key=lambda a: a["offset"])

            # TIP-07 / ARAYUZ-18: üst üste binen alanlar (ofset < önceki alanın
            # sonu) ya da aynı ofsete farklı genişlikte erişim tek bir yapı
            # yerleşimi değildir (birlik, dizi ya da yanlış ölçek).  Yapı
            # kurulmaz; sayaçta görünür.
            overlap = any(a.get("conflict") for a in sorted_accesses) or any(
                b["offset"] < a["offset"] + a["size"]
                for a, b in zip(sorted_accesses, sorted_accesses[1:])
            )
            if overlap:
                self._struct_conflicts += 1
                continue

            # Field'lari olustur (padding ile)
            fields: list[StructField] = []
            prev_end = 0

            for acc in sorted_accesses:
                offset = acc["offset"]
                size = acc["size"]
                c_type = acc["type"]

                # Onceki field'in bitisi ile bu field arasinda bosluk varsa padding ekle
                if offset > prev_end:
                    gap = offset - prev_end
                    fields.append(StructField(
                        offset=prev_end,
                        name=f"padding_0x{prev_end:02x}",
                        type=f"char[{gap}]" if gap > 1 else "char",
                        size=gap,
                        confidence=0.0,
                    ))

                # VTable offset'indeki field'lari function pointer olarak isaretle
                if offset in vtable_offsets:
                    field_name = f"func_ptr_0x{offset:02x}"
                    c_type = "void (*)(void *)"
                else:
                    # Field ismi: string context'ten veya generic
                    field_name = self._infer_field_name(base_var, offset, c_type)

                fields.append(StructField(
                    offset=offset,
                    name=field_name,
                    type=c_type,
                    size=size,
                    confidence=0.0,
                    evidence_count=acc["count"],
                    evidence_functions=len(acc["sources"]),
                ))

                prev_end = offset + size

            if not fields:
                continue

            # Toplam boyut: son field offset + size, alignment'a yuvarla
            raw_size = fields[-1].offset + fields[-1].size
            total_size = self._align_up(raw_size, self.alignment)

            # Son padding
            if total_size > raw_size:
                fields.append(StructField(
                    offset=raw_size,
                    name=f"padding_0x{raw_size:02x}",
                    type=f"char[{total_size - raw_size}]",
                    size=total_size - raw_size,
                    confidence=0.0,
                ))

            # Kaynak fonksiyonlar
            all_sources: set[str] = set()
            for acc in sorted_accesses:
                all_sources.update(acc["sources"])

            counter += 1
            struct = RecoveredStruct(
                name=f"recovered_struct_{counter:03d}",
                fields=fields,
                total_size=total_size,
                source_functions=sorted(all_sources),
                alignment=self.alignment,
                source_variable=base_var,
                source_declared_type=sorted_accesses[0].get("declared") or "",
            )
            structs.append(struct)

        return structs

    def _infer_field_name(
        self, base_var: str, offset: int, c_type: str,
    ) -> str:
        """Field icin anlamli isim cikar.

        String pointer ise ve context varsa anlamli isim kullan.
        """
        # String pointer -> "name", "path", vb.
        if "char *" in c_type or "char**" in c_type:
            # String context'ten ipucu ara
            for var, s in self._string_context.items():
                # Basit heuristic: var ismi base_var ile eslesiyor mu
                if base_var in var or var in base_var:
                    # Kisa string'lerden field adi cikar
                    clean = re.sub(r"[^a-zA-Z0-9_]", "_", s.lower())[:20]
                    if clean and clean[0].isalpha():
                        return clean
            return f"str_0x{offset:02x}"

        if "code *" in c_type or "code **" in c_type:
            return f"func_ptr_0x{offset:02x}"

        if c_type in ("int", "int32_t", "uint32_t"):
            return f"field_0x{offset:02x}"

        if c_type in ("long", "uint64_t", "int64_t"):
            return f"field_0x{offset:02x}"

        if c_type == "bool" or c_type == "_Bool":
            return f"flag_0x{offset:02x}"

        if c_type == "float" or c_type == "double":
            return f"val_0x{offset:02x}"

        return f"field_0x{offset:02x}"

    # ------------------------------------------------------------------
    # Enum Sentezi
    # ------------------------------------------------------------------

    def _synthesize_enums(self) -> list[RecoveredEnum]:
        """Switch/case ve comparison pattern'lerinden enum tanimlari olustur.

        Case comment'lerden gelen isimler (// kEnterKey) varsa,
        enum ismi ve degerleri icin onlari kullanir.
        """
        enums: list[RecoveredEnum] = []
        counter = 0

        # switch/case'lerden
        for var, case_values in self._switch_vars.items():
            if len(case_values) < self.min_enum_values:
                continue

            counter += 1
            # Case comment'lerden gelen isimler varsa, onlari kullan
            comment_names = self._case_comment_names.get(var)
            values = self._name_enum_values(var, sorted(case_values), comment_names)

            # Enum ismi: comment isimlerinden ortak prefix cikar
            enum_name = self._infer_enum_name_from_comments(comment_names, counter)

            enums.append(RecoveredEnum(
                name=enum_name,
                values=values,
                source_functions=[var],
            ))

        # Comparison pattern'lerinden (switch'le cakismiyorsa)
        existing_vars = set(self._switch_vars.keys())
        for var, cmp_values in self._compare_vars.items():
            if var in existing_vars:
                continue
            if len(cmp_values) < self.min_enum_values:
                continue

            counter += 1
            comment_names = self._case_comment_names.get(var)
            values = self._name_enum_values(var, sorted(cmp_values), comment_names)
            enum_name = self._infer_enum_name_from_comments(comment_names, counter)

            enums.append(RecoveredEnum(
                name=enum_name,
                values=values,
                source_functions=[var],
            ))

        return enums

    @staticmethod
    def _infer_enum_name_from_comments(
        comment_names: dict[int, str] | None,
        fallback_counter: int,
    ) -> str:
        """Case comment isimlerinden enum adi cikar.

        Ornek:
            {0x24: "kEnterKey", 0x25: "kReturnKey"} -> "KeyCode"
            {0: "MODE_IDLE", 1: "MODE_ACTIVE"} -> "Mode"
            None veya {} -> "recovered_enum_NNN"
        """
        if not comment_names:
            return f"recovered_enum_{fallback_counter:03d}"

        names = list(comment_names.values())
        if not names:
            return f"recovered_enum_{fallback_counter:03d}"

        # k_ prefix'li sabitlerde ortak suffix bul
        # kEnterKey, kReturnKey -> "Key" -> enum ismi "KeyCode" veya "Key"
        # MODE_IDLE, MODE_ACTIVE -> "MODE" prefix -> enum ismi "Mode"
        first = names[0]

        # k-prefix pattern: kXxxYyy -> "k" prefix ile baslayan C-style
        if first.startswith("k") and len(first) > 1 and first[1].isupper():
            # kEnterKey, kReturnKey: ortak suffix bul
            suffixes = []
            for n in names:
                if n.startswith("k") and len(n) > 1:
                    # camelCase parcala
                    parts = re.findall(r'[A-Z][a-z]*', n[1:])
                    if parts:
                        suffixes.append(parts[-1])
            if suffixes:
                from collections import Counter
                common_suffix = Counter(suffixes).most_common(1)[0][0]
                return common_suffix

        # UPPER_SNAKE_CASE: MODE_IDLE, MODE_ACTIVE -> ortak prefix
        if "_" in first and first == first.upper():
            prefixes = [n.split("_")[0] for n in names if "_" in n]
            if prefixes:
                from collections import Counter
                common_prefix = Counter(prefixes).most_common(1)[0][0]
                # UPPER -> Title case
                return common_prefix.capitalize()

        return f"recovered_enum_{fallback_counter:03d}"

    def _name_enum_values(
        self, var: str, int_values: list[int],
        comment_names: dict[int, str] | None = None,
    ) -> dict[str, int]:
        """Enum degerlerine isim ver.

        Comment'lerden gelen isimler varsa onlari kullan,
        yoksa string context varsa anlamli isimler, yoksa generic STATE_N.
        """
        values: dict[str, int] = {}

        # Comment'lerden gelen isimler varsa oncelikle onlari kullan
        if comment_names:
            for val in int_values:
                if val in comment_names:
                    values[comment_names[val]] = val
                else:
                    # Bu deger icin comment yok, generic isim ver
                    values[f"VAL_{val}"] = val
            return values

        # String context'ten ipucu: degisken adi + "state", "mode", "type" vb.
        prefix = "STATE"
        var_lower = var.lower()
        if "state" in var_lower or "status" in var_lower:
            prefix = "STATE"
        elif "mode" in var_lower:
            prefix = "MODE"
        elif "type" in var_lower or "kind" in var_lower:
            prefix = "TYPE"
        elif "flag" in var_lower:
            prefix = "FLAG"
        elif "error" in var_lower or "err" in var_lower:
            prefix = "ERR"
        else:
            prefix = "VAL"

        for val in int_values:
            name = f"{prefix}_{val}"
            values[name] = val

        return values

    # ------------------------------------------------------------------
    # VTable Sentezi
    # ------------------------------------------------------------------

    def _synthesize_vtables(self) -> list[RecoveredVTable]:
        """Function pointer array pattern'lerinden vtable tanimlari olustur."""
        vtables: list[RecoveredVTable] = []
        counter = 0

        for base_var, entries in self._vtable_entries.items():
            if len(entries) < 2:
                continue

            # Offset'e gore sirala
            sorted_entries = sorted(entries, key=lambda e: e["offset"])

            # Tum offset'ler 8'in katlari mi? (ARM64 pointer boyutu)
            all_aligned = all(e["offset"] % 8 == 0 for e in sorted_entries)
            if not all_aligned:
                continue

            methods: list[tuple[int, str, str]] = []
            all_sources: set[str] = set()

            for i, entry in enumerate(sorted_entries):
                offset = entry["offset"]
                func_name = entry["func"]
                all_sources.add(entry["source_func"])

                # Fonksiyon metadata varsa signature cikar
                sig = self._get_func_signature(func_name)
                methods.append((offset, func_name, sig))

            counter += 1
            vtables.append(RecoveredVTable(
                name=f"vtable_{counter:03d}",
                methods=methods,
                source_functions=sorted(all_sources),
            ))

        return vtables

    def _get_func_signature(self, func_name: str) -> str:
        """Fonksiyon icin tahmini C signature uret."""
        meta = self._func_signatures.get(func_name)
        if meta:
            ret = meta.get("return_type", "void")
            params = meta.get("params") or meta.get("parameters", [])
            if isinstance(params, list):
                param_strs = []
                for p in params:
                    if isinstance(p, dict):
                        ptype = p.get("type", "void*")
                        pname = p.get("name", "")
                        param_strs.append(f"{ptype} {pname}".strip())
                    elif isinstance(p, str):
                        param_strs.append(p)
                param_str = ", ".join(param_strs) or "void"
            else:
                param_str = "void*"
            return f"{ret} (*)({param_str})"

        # Metadata yoksa generic signature
        return "void (*)(void*)"

    # ------------------------------------------------------------------
    # Type Propagation (v1.7.2: context-aware + call-graph + struct)
    # ------------------------------------------------------------------

    def _propagate_types_v2(
        self,
        func_meta: dict[str, dict[str, Any]],
        structs: list[RecoveredStruct],
        call_graph: dict[str, Any],
    ) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
        """Context-aware type propagation (v1.8).

        8 katmanli strateji:
        1. Global undefined -> varsayilan tip (mevcut davranis)
        2a. Per-variable context-aware tip cikarimi (kullanim pattern'i analizi)
        2b. Call-graph inter-procedural tip propagasyonu
        2c. Struct tipi atamasi (field access pattern eslesmesi)
        2d. Return type propagation
        2e. Ghidra pcode_high_vars type application (P-Code resolved types)
        2f. in_stack Fortran parameter typing (pass-by-reference)
        2g. Arithmetic/cast type inference (float literals, typed malloc, cast deref)

        Returns:
            (global_replacements, per_func_replacements) tuple.
            global_replacements: {eski_tip: yeni_tip}
            per_func_replacements: {func_name: {"undefined8 var": "type var"}}
        """
        # 1. Global defaults (kip: ``binary_reconstruction.tip_esleme``; "eski" = mevcut davranis).
        # İşçi (``_apply_types_to_text``) bu sözlüğü ``_UNDEFINED_DEFAULTS``'un ÜSTÜNE yazar:
        # kipin satırları böylece işçiye argümanla taşınır.
        global_replacements: dict[str, str] = {}
        global_replacements.update(tip_eslemesi(tip_esleme_kipi(self.config)))

        # 2. Per-function replacements
        per_func: dict[str, dict[str, str]] = {}

        # Struct lookup: field offset pattern -> struct ismi
        struct_signatures = self._build_struct_signatures(structs)

        # --- 2a. Context-aware variable type inference ---
        # TIP-06: etiketler (fonksiyon, değişken) anahtarlı; tip, kanıtın
        # görüldüğü fonksiyonun KENDİ bildirimine yazılır.  Eskiden etiketler
        # yalnız ada göre birleşiyor, tip ``_find_var_function``'ın bulduğu ilk
        # ``return_in:`` fonksiyonuna yazılıyordu (kanıt bir fonksiyondan,
        # bildirim başka fonksiyondan).
        for (func_name, var), tags in self._type_usage.items():
            inferred = self._infer_type_from_context(var, tags, func_meta)
            if not inferred:
                continue
            for tag in tags:
                if not tag.startswith("declared:"):
                    continue
                declared_type = tag[len("declared:"):]
                # Sadece undefined* tipleri degistir -- zaten dogru tiplere dokunma.
                # Genişlik uyumu: undefined4'e işaretçi yazılmaz.
                if not declared_type.startswith("undefined"):
                    continue
                if not _same_width(declared_type, inferred):
                    continue
                per_func.setdefault(func_name, {})[
                    f"{declared_type} {var}"] = f"{inferred} {var}"

        # --- 2b. Call-graph type propagation ---
        if call_graph and func_meta:
            cg_inferred = self._propagate_via_call_graph(
                func_meta, call_graph,
            )
            # cg_inferred: {func_name: {param_name: type}}
            for func_name, param_types in cg_inferred.items():
                if func_name not in per_func:
                    per_func[func_name] = {}
                for param_name, param_type in param_types.items():
                    # Fonksiyon header'daki parametre tipini degistir
                    # Ghidra: "undefined8 param_1" -> "int param_1"
                    old_decl = f"undefined8 {param_name}"
                    new_decl = f"{param_type} {param_name}"
                    if old_decl not in per_func[func_name] and _same_width(
                            "undefined8", param_type):
                        per_func[func_name][old_decl] = new_decl
                    # undefined4 de olabilir
                    old_decl4 = f"undefined4 {param_name}"
                    if old_decl4 not in per_func[func_name]:
                        size = _TYPE_SIZES.get(param_type, 8)
                        if size == 4:
                            per_func[func_name][old_decl4] = new_decl

        # --- 2c. Struct type application: YAZILMAZ (K-1, TIP-07) ---
        # Eski davranış ``undefined8 param_1`` bildirimini ``recovered_struct_N *``
        # yapıyor, erişim metnine (``*(int *)(param_1 + 8)``) dokunmuyordu.  C'de
        # bu, tamsayı aritmetiğini işaretçi aritmetiğine çevirir: ``param_1 + 8``
        # artık 8 * sizeof(yapı) bayt ileri demektir, kodun anlamı değişir.
        # Erişimleri alan erişimine çevirmeden bağlama doğru olamaz; yapı
        # kurtarma ölçülüp doğrulanana kadar (K-1) yapılar aday dosyasında
        # kalır.  ``_apply_struct_types`` yalnız aday dosyasına not düşer.
        self._struct_binding_proposals = self._apply_struct_types(struct_signatures)

        # --- 2d. Return type propagation ---
        # Fonksiyon return tipi bilinen ise, o fonksiyonu cagiran yerde
        # donusu alan degiskenin tipini ayarla
        ret_inferred = self._propagate_return_types(func_meta)
        for func_name, var_types in ret_inferred.items():
            if func_name not in per_func:
                per_func[func_name] = {}
            for var_name, var_type in var_types.items():
                old_decl = f"undefined8 {var_name}"
                new_decl = f"{var_type} {var_name}"
                if old_decl not in per_func[func_name]:
                    per_func[func_name][old_decl] = new_decl

        # --- 2e. Ghidra pcode_high_vars type application (v1.8) ---
        # Ghidra'nin P-Code analysis'inden gelen resolved tipler dogrudan
        # per-func replacement olarak kullanilir.  Bu en yuksek oncelikli
        # katmandir cunku Ghidra'nin kendi datatype engine'inden gelir.
        _ghidra_applied = 0
        for func_name, var_types in self._ghidra_high_vars.items():
            if func_name not in per_func:
                per_func[func_name] = {}
            for var_name, resolved_type in var_types.items():
                # Tum undefined varyantlari icin dene
                for undef in ("undefined8", "undefined4", "undefined",
                              "undefined8 *", "undefined4 *"):
                    old_decl = f"{undef} {var_name}"
                    if old_decl not in per_func[func_name]:
                        # Boyut uyumu: Ghidra'nın yüksek değişken tipi C
                        # bildirimindeki ``undefinedN`` ile aynı genişlikte
                        # değilse yazılmaz (P09: ``undefined8 uVar22`` ->
                        # ``uint`` ve ``undefined4`` -> işaretçi geçiyordu).
                        if not _same_width(undef, resolved_type):
                            continue
                        per_func[func_name][old_decl] = f"{resolved_type} {var_name}"
                        _ghidra_applied += 1
        if _ghidra_applied:
            logger.info(
                "Ghidra pcode_high_vars: %d tip degisimi uygulandi",
                _ghidra_applied,
            )

        # --- 2f. in_stack Fortran parameter typing (v1.8) ---
        # Fortran-compiled functions pass ALL parameters by reference (pointer).
        # in_stack_XXXXXX params are extra arguments beyond register-passed ones.
        # For Fortran subs (trailing _), assign void * to all in_stack params.
        _instack_applied = 0
        for (func_name, var), tags in self._type_usage.items():
            if not var.startswith("in_stack_"):
                continue
            # in_stack kullanim context'inden daha spesifik tip cikar.  Kanıt
            # yoksa yalnız Fortran adlı (sonu ``_``) fonksiyonda "başvuruyla
            # geçirme" varsayımı (void *) uygulanır; C fonksiyonunda yığından
            # gelen argüman işaretçi değildir.
            inferred_type = self._infer_in_stack_type(
                var, tags, fortran=func_name.endswith("_"),
            )
            if not inferred_type:
                continue
            per_func.setdefault(func_name, {})
            # Yalnız Ghidra'nın bilinmeyen tipi (aynı genişlik).  ``long`` Ghidra'nın
            # somut tipidir; kanıtsız ezilmez (TIP-11 kuralı).
            for undef in ("undefined8",):
                old_decl = f"{undef} {var}"
                if old_decl not in per_func[func_name] and _same_width(undef, inferred_type):
                    per_func[func_name][old_decl] = f"{inferred_type} {var}"
                    _instack_applied += 1
        if _instack_applied:
            logger.info(
                "in_stack Fortran param: %d tip degisimi uygulandi",
                _instack_applied,
            )

        # --- 2g. Arithmetic/cast type inference from tags (v1.8) ---
        # float_literal_assign, malloc_cast, cast_deref tags
        _arith_applied = 0
        for (func_name, var), tags in self._type_usage.items():
            tag_set = set(tags)

            # malloc_cast:TYPE -- typed malloc cast
            for tag in tags:
                if tag.startswith("malloc_cast:"):
                    cast_type = tag.split(":", 1)[1]
                    if func_name not in per_func:
                        per_func[func_name] = {}
                    old_decl = f"undefined8 {var}"
                    if old_decl not in per_func[func_name]:
                        per_func[func_name][old_decl] = f"{cast_type} {var}"
                        _arith_applied += 1
                    break

            # float_literal_assign -> double
            if "float_literal_assign" in tag_set:
                if func_name not in per_func:
                    per_func[func_name] = {}
                old_decl = f"undefined8 {var}"
                if old_decl not in per_func[func_name]:
                    per_func[func_name][old_decl] = f"double {var}"
                    _arith_applied += 1

        if _arith_applied:
            logger.info(
                "Arithmetic/cast: %d tip degisimi uygulandi",
                _arith_applied,
            )

        return global_replacements, per_func

    def _infer_type_from_context(
        self,
        var: str,
        tags: list[str],
        func_meta: dict[str, dict[str, Any]],
    ) -> str | None:
        """Degiskenin kullanim context'inden tip cikar.

        Oncelik sirasi (yuksekten dusuge):
        1. string function argument -> char *
        2. typed malloc cast -> cast type (e.g. double *)
        3. alloc result -> void *
        4. float literal assignment -> double
        5. call_arg: callee param type propagation
        6. cast_deref: pointer cast type propagation
        7. pointer dereference / pointer arithmetic / array access -> void *
        8. comparison / arithmetic with signed results -> int / int32_t
        9. bitwise operations -> uint32_t / uint64_t
        10. boolean test -> int (C'de bool int'tir)

        Returns:
            Cikarilan tip string'i veya None (tip cikarilamadiysa).
        """
        tag_set = set(tags)
        tag_counts: dict[str, int] = {}
        for t in tags:
            base_tag = t.split(":")[0] if ":" in t else t
            tag_counts[base_tag] = tag_counts.get(base_tag, 0) + 1

        # Kuvvetli sinyaller (tek basina yeterli)
        if "string_func_arg" in tag_set:
            return "char *"

        # v1.8: Typed malloc cast -- var = (double *)malloc(...)
        for tag in tags:
            if tag.startswith("malloc_cast:"):
                return tag.split(":", 1)[1]

        if "alloc_result" in tag_set:
            return "void *"

        # v1.8: Float literal assignment -> double
        if "float_literal_assign" in tag_set:
            return "double"

        # call_arg tag'lerinden callee'nin parametre tipini al
        for tag in tags:
            if tag.startswith("call_arg:"):
                parts = tag.split(":")
                if len(parts) >= 3:
                    callee_name = parts[1]
                    try:
                        arg_idx = int(parts[2])
                    except (ValueError, IndexError):
                        continue
                    callee_meta = func_meta.get(callee_name)
                    if callee_meta:
                        params = callee_meta.get("params") or callee_meta.get("parameters", [])
                        if isinstance(params, list) and arg_idx < len(params):
                            p = params[arg_idx]
                            if isinstance(p, dict):
                                ptype = p.get("type", "")
                                # Sadece concrete tip ise kabul et, undefined degil
                                if ptype and not ptype.startswith("undefined"):
                                    return ptype

        # v1.8: Cast dereference -- *(double *)(param_1 + 0x10)
        # En cok kullanilan cast type, degiskenin isaret ettigi struct icindeki
        # veri tipini gosterir.  Degiskenin kendisi pointer olmali.
        cast_types: dict[str, int] = {}
        for tag in tags:
            if tag.startswith("cast_deref:"):
                ct = tag.split(":", 1)[1]
                # Pointer kismini cikar -- *(T *)(var+off) => var is T-containing struct ptr
                cast_types[ct] = cast_types.get(ct, 0) + 1
        if cast_types:
            # Pointer tipleri var -> degisken pointer'dir
            # Pointer olmayan tipler -> struct field tipleri
            # Degisken icin: var en az bir pointer olarak kullaniliyor -> void *
            # (daha spesifik tip struct apply tarafindan atanir)
            return "void *"

        # Pointer sinyalleri
        pointer_tags = {"pointer_deref", "pointer_arithmetic", "array_access"}
        if tag_set & pointer_tags:
            return "void *"

        # Karsilastirma -> signed integer (buyuk ihtimal)
        if "comparison" in tag_set and "bitwise_op" not in tag_set:
            return "int"

        # Bitwise islem -> unsigned
        if "bitwise_op" in tag_set:
            return "uint32_t"

        # Aritmetik -> int
        if tag_counts.get("arithmetic", 0) >= 2:
            return "int"

        return None

    @staticmethod
    def _infer_in_stack_type(var: str, tags: list[str], fortran: bool = True) -> str | None:
        """in_stack degiskeni icin en spesifik tipi cikar.

        Fortran pass-by-reference kurali: tum parametreler pointer.
        Ancak kullanim context'inden daha spesifik tip cikarabiliriz:

        - cast_deref:double * -> double * (double'a isaret ediyor)
        - cast_deref:int * -> int * (int'e isaret ediyor)
        - string_func_arg -> char * (string pointer)
        - pointer_arithmetic/array_access -> void * (genel pointer)
        - arithmetic/comparison -> int * (deger uzerinde islem -> pointer to int)
        - Hicbir sinyal yoksa -> void * (genel Fortran pointer)
        """
        # cast_deref tag'lerinden en cok kullanilan tipi bul
        cast_counts: dict[str, int] = {}
        for tag in tags:
            if tag.startswith("cast_deref:"):
                ct = tag.split(":", 1)[1]
                # *(int *)(in_stack + offset) -> in_stack is struct-like pointer
                # Ama genel olarak: "most common cast" kullan
                cast_counts[ct] = cast_counts.get(ct, 0) + 1

        if cast_counts:
            # En cok kullanilan cast tipi
            best_cast = max(cast_counts, key=cast_counts.get)  # type: ignore[arg-type]
            # "int *" -> in_stack_X is "int *" (pointer to int)
            return best_cast

        tag_set = set(tags)

        if "string_func_arg" in tag_set:
            return "char *"
        if fortran and "float_literal_assign" in tag_set:
            return "double *"
        if tag_set & {"pointer_deref", "pointer_arithmetic", "array_access"}:
            return "void *"
        if fortran and tag_set & {"arithmetic", "comparison"}:
            return "int *"

        # Varsayilan: Fortran pass-by-reference -> void *.  Fortran değilse kanıt yok.
        return "void *" if fortran else None

    def _propagate_via_call_graph(
        self,
        func_meta: dict[str, dict[str, Any]],
        call_graph: dict[str, Any],
    ) -> dict[str, dict[str, str]]:
        """Call graph uzerinden inter-procedural tip propagasyonu.

        Strateji: Callee'nin bilinen parametre tipleri -> caller'daki argumanlara
        atanir.  Ayrica callee'nin return tipi -> caller'daki atama hedefine.

        Ornekler:
        - callee(int x, char *y) biliniyorsa ve caller'da
          callee(param_1, param_2) cagiriyorsa -> param_1: int, param_2: char*
        - Benzer sekilde type_usages'taki call_arg tag'leri zaten bunu yapiyor
          ama bu metod daha sistematik: tum call_graph edge'lerini tarar.

        Args:
            func_meta: {func_name: {return_type, params, ...}}
            call_graph: Normalized call graph data.

        Returns:
            {func_name: {param_name: inferred_type}}
        """
        result: dict[str, dict[str, str]] = {}

        # Bilinen fonksiyon tipleri (non-undefined parametrelere sahip olanlar)
        known_funcs: dict[str, list[dict]] = {}
        for fname, meta in func_meta.items():
            params = meta.get("params") or meta.get("parameters", [])
            if isinstance(params, list):
                concrete_params = []
                for p in params:
                    if isinstance(p, dict):
                        ptype = p.get("type", "")
                        pname = p.get("name", "")
                        if ptype and not ptype.startswith("undefined") and pname:
                            concrete_params.append({"name": pname, "type": ptype})
                if concrete_params:
                    known_funcs[fname] = concrete_params

        if not known_funcs:
            return result

        # Call graph'tan caller -> callee iliskilerini cikar
        # ve type_usages'taki call_arg tag'lerinden propagate et
        for (var_func, var), tags in self._type_usage.items():
            for tag in tags:
                if not tag.startswith("call_arg:"):
                    continue
                parts = tag.split(":")
                if len(parts) < 3:
                    continue
                callee_name = parts[1]
                try:
                    arg_idx = int(parts[2])
                except (ValueError, IndexError):
                    continue
                # v1.7.2: 4. bolumden caller ismi
                caller_func = parts[3] if len(parts) >= 4 and parts[3] else None

                if callee_name not in known_funcs:
                    continue

                known_params = known_funcs[callee_name]
                if arg_idx >= len(known_params):
                    continue

                param_type = known_params[arg_idx]["type"]

                # Caller fonksiyonu: etiketin anahtarı (TIP-06)
                if not caller_func:
                    caller_func = var_func

                if caller_func not in result:
                    result[caller_func] = {}
                if var not in result[caller_func]:
                    result[caller_func][var] = param_type

        return result

    def _build_struct_signatures(
        self, structs: list[RecoveredStruct],
    ) -> dict[frozenset[int], str]:
        """Struct'larin field offset set'lerini signature olarak kullan.

        Returns:
            {frozenset(offsets): struct_name}
        """
        signatures: dict[frozenset[int], str] = {}
        for s in structs:
            offsets = frozenset(
                f.offset for f in s.fields
                if not f.name.startswith("padding_")
            )
            if len(offsets) >= 2:
                signatures[offsets] = s.name
        return signatures

    def _apply_struct_types(
        self,
        struct_signatures: dict[frozenset[int], str],
    ) -> dict[str, dict[str, str]]:
        """Degiskenlerin field access pattern'lerini struct signature'lari ile esle.

        Bir degisken (orn: param_1) uzerinde *(TYPE*)(param_1 + 0x10),
        *(TYPE*)(param_1 + 0x18), *(TYPE*)(param_1 + 0x20) gibi erisimler
        yapilmissa ve bu offset seti bir struct'in offset setine uyuyorsa,
        o degiskenin tipi struct_name * olarak atanir.

        Returns:
            {func_name: {"undefined8 param_1": "struct_name * param_1"}}
        """
        result: dict[str, dict[str, str]] = {}

        for (func_key, base_var), accesses_by_offset in self._field_accesses.items():
            offsets = frozenset(accesses_by_offset.keys())
            if len(offsets) < 2:
                continue

            # Struct signature eslesmesi: subset veya exact match
            best_match: str | None = None
            best_score: float = 0.0
            for sig_offsets, struct_name in struct_signatures.items():
                # offsets, sig_offsets'in bir subset'i veya tam eslesmesi mi?
                common = offsets & sig_offsets
                if len(common) < 2:
                    continue
                score = len(common) / max(len(sig_offsets), 1)
                if score > best_score:
                    best_score = score
                    best_match = struct_name

            if not best_match or best_score < 0.5:
                continue

            # Anahtar zaten fonksiyonu taşır (TIP-07): başka fonksiyondaki aynı
            # adlı değişkene öneri yapılmaz.
            func_names: set[str] = {func_key}

            for func_name in func_names:
                if func_name not in result:
                    result[func_name] = {}
                # param_1 gibi degiskenler icin undefined8 -> struct_name *
                old_decl = f"undefined8 {base_var}"
                new_decl = f"{best_match} * {base_var}"
                if old_decl not in result[func_name]:
                    result[func_name][old_decl] = new_decl

        return result

    def _propagate_return_types(
        self,
        func_meta: dict[str, dict[str, Any]],
    ) -> dict[str, dict[str, str]]:
        """Bilinen fonksiyon return tiplerini, o fonksiyonu cagirip sonucunu
        bir degiskene atayan caller fonksiyonlarindaki degiskenlere propag et.

        Ornek:
            _malloc -> return void*
            caller'da: local_8 = _malloc(0x100)
            type_usages'ta: local_8 -> call_arg:... + alloc_result
            -> local_8 tipi void* olmali

        Returns:
            {caller_func: {var_name: return_type}}
        """
        result: dict[str, dict[str, str]] = {}

        # Bilinen return tipleri
        known_returns: dict[str, str] = {}
        for fname, meta in func_meta.items():
            ret = meta.get("return_type", "")
            if ret and not ret.startswith("undefined") and ret != "void":
                known_returns[fname] = ret

        if not known_returns:
            return result

        # type_usages'tan call_arg tag'lerini tara
        # Bir degisken bir fonksiyona arguman olarak gecilmis VE
        # alloc_result tag'i de varsa -> return tipi atanir
        # Ama daha genel: "var = func()" pattern'ini bulmak lazim
        # Worker'da bu patttern'i yakalamiyoruz dogrudan.
        # Ama alloc_result zaten "var = malloc/calloc/realloc" yapiyor.
        # Daha gelismis pattern icin: type_usages'ta "return_in:func" var.

        # Simdilik: alloc_result olanlar icin -> void *
        # Bu zaten _infer_type_from_context'te yapiliyor.
        # Ek olarak: fonksiyon return tipini propagate et.
        # type_usages'taki tum degiskenleri tara,
        # "call_arg:FUNC:0" gibi tag'lere sahip olanlari
        # FUNC'in return tipinden cikar.
        # ANCAK bu cok genisc -- su an icin sadece basit case'leri halledelim.

        return result

    def _load_call_graph(
        self, path: Path, errors: list[str],
    ) -> dict[str, Any]:
        """Call graph JSON yukle ve normalize et.

        Returns:
            {func_name: {"callees": [callee_name, ...], "callers": [...]}}
        """
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"call_graph.json parse hatasi: {exc}")
            return {}

        result: dict[str, dict[str, list[str]]] = {}

        if isinstance(data, dict):
            nodes = data.get("nodes", {})
            if isinstance(nodes, dict):
                for addr, node_info in nodes.items():
                    name = node_info.get("name", "")
                    if not name:
                        continue
                    callees = []
                    for c in node_info.get("callees", []):
                        if isinstance(c, dict):
                            callees.append(c.get("name", ""))
                        elif isinstance(c, str):
                            callees.append(c)
                    callers = []
                    for c in node_info.get("callers", []):
                        if isinstance(c, dict):
                            callers.append(c.get("name", ""))
                        elif isinstance(c, str):
                            callers.append(c)
                    result[name] = {
                        "callees": [c for c in callees if c],
                        "callers": [c for c in callers if c],
                    }

        return result

    # ------------------------------------------------------------------
    # Cikti: types.h
    # ------------------------------------------------------------------

    def _write_types_header(
        self,
        path: Path,
        structs: list[RecoveredStruct],
        enums: list[RecoveredEnum],
        vtables: list[RecoveredVTable],
    ) -> None:
        """Kurtarilan tipleri types.h olarak yaz."""
        lines: list[str] = []
        lines.append("/* =============================================================")
        lines.append(" * types.h -- Recovered type definitions")
        lines.append(" * Generated by Karadul CTypeRecoverer")
        lines.append(" * =============================================================")
        lines.append(" */")
        lines.append("")
        lines.append("#ifndef RECOVERED_TYPES_H")
        lines.append("#define RECOVERED_TYPES_H")
        lines.append("")
        lines.append("#include <stdint.h>")
        lines.append("#include <stdbool.h>")
        lines.append("")

        # Forward declarations
        if structs:
            lines.append("/* Forward declarations */")
            for s in structs:
                lines.append(f"typedef struct {s.name} {s.name};")
            lines.append("")

        # Enums. Sabit adları geçerli ve dosyada tekil (GK-B): enumlar arası çakışan ad
        # (``VAL_0``) ve eksi değerden üretilen geçersiz ad (``VAL_-3``) derlenmiyordu.
        if enums:
            lines.append("/* ---- Enums ---- */")
            lines.append("")
            ordered = [
                (enum.name, [(name, str(val)) for name, val in
                             sorted(enum.values.items(), key=lambda kv: kv[1])])
                for enum in enums
            ]
            renamed, _stats = c_enum_constant_names(
                ordered, reserved=frozenset(s.name for s in structs))
            for (enum_name, _items), items in zip(ordered, renamed):
                lines.append(f"typedef enum {{")
                for i, (name, val) in enumerate(items):
                    comma = "," if i < len(items) - 1 else ""
                    lines.append(f"    {name} = {val}{comma}")
                lines.append(f"}} {enum_name};")
                lines.append("")

        # Structs
        if structs:
            lines.append("/* ---- Structs ---- */")
            lines.append("")
            for struct in structs:
                lines.extend(self._format_struct_lines(struct))

        # VTables
        if vtables:
            lines.append("/* ---- VTables ---- */")
            lines.append("")
            for vt in vtables:
                lines.append(f"/* Sources: {', '.join(vt.source_functions[:5])} */")
                lines.append(f"typedef struct {{")
                vt_used: set[str] = set()
                vt_stats = {"yinelenen_uye": 0}
                for offset, func_name, sig in vt.methods:
                    # İşlev işaretçisi üyesi: ``ret (*ad)(params);`` (GK-B: eski
                    # ``ret (*)(params) ad;`` biçimi C değildi; aynı ofset iki kez gelebilir).
                    member = _unique_member(f"method_0x{offset:02X}", vt_used, vt_stats)
                    m = _VTABLE_MEMBER_OLD.fullmatch(f"    {sig} {member};")
                    if m:
                        decl = (f"{m.group('ret').rstrip()} (*{member})"
                                f"({m.group('params')})")
                    else:
                        decl = f"{sig} {member}"
                    lines.append(f"    {decl};  /* {func_name} */")
                lines.append(f"}} {vt.name};")
                lines.append("")

        lines.append("#endif /* RECOVERED_TYPES_H */")
        lines.append("")

        path.write_text("\n".join(lines), encoding="utf-8")

    @staticmethod
    def _format_struct_lines(struct: RecoveredStruct) -> list[str]:
        """Bir yapının C tanımı.

        Alan açıklaması ofset ve (desen kaynaklı alanda) kanıt sayısıdır.  Sabit
        bir güven değeri yazılmaz (TIP-07: her alana "confidence: 0.80"
        basılıyordu; kanıtla ilgisi yoktu).
        """
        lines = [
            f"/* Size: 0x{struct.total_size:X} ({struct.total_size} bytes)",
            f" * Sources: {', '.join(struct.source_functions[:5])}",
            " */",
            f"struct {struct.name} {{",
        ]
        for f in struct.fields:
            note = f"/* 0x{f.offset:02X} */"
            if f.evidence_count:
                note += (
                    f" /* erişim: {f.evidence_count}, fonksiyon: "
                    f"{f.evidence_functions} */"
                )
            # Array tip ise ozel format (char[16] gibi)
            if f.type.endswith("]") and "[" in f.type:
                base_type, arr_part = f.type.split("[", 1)
                lines.append(f"    {base_type} {f.name}[{arr_part};  {note}")
            else:
                lines.append(f"    {f.type} {f.name};  {note}")
        lines.append("};")
        lines.append("")
        return lines

    def _write_candidates_file(
        self, path: Path, candidates: list[RecoveredStruct],
    ) -> None:
        """Koda bağlanmayan yapı adaylarını ayrı dosyaya yaz (K-1 bekletmesi).

        Dosya derlenmez, hiçbir kaynak dosya onu içermez; uzantısı bu yüzden
        ``.h`` değil (bkz. ``STRUCT_CANDIDATES_FILENAME``).
        """
        lines = [
            "/* =============================================================",
            " * doğrulanmamış aday, koda bağlanmadı",
            " * Karadul CTypeRecoverer yapı adayları (kod erişim desenlerinden).",
            " * Bu dosya derlenmez; hiçbir kaynak dosya onu içermez. Yapı",
            " * kurtarma ölçülüp doğrulanana kadar (karar K-1, 2026-11-18)",
            " * bu tanımlar types.h'ye ve koda yazılmaz.",
            " * Her aday tek bir (fonksiyon, değişken)'in erişimlerinden kurulur;",
            " * ofsetler değişkenin bildirilen tipine göre bayta çevrilmiştir.",
            " * Koda bağlamak için bildirim değişikliği yetmez: erişim metni",
            " * (*(T *)(p + N)) alan erişimine çevrilmeden C anlamı değişir.",
            f" * Aday sayısı: {len(candidates)}",
            " * ============================================================= */",
            "",
        ]
        for struct in candidates:
            if struct.source_variable:
                fn = struct.source_functions[0] if struct.source_functions else "?"
                decl = struct.source_declared_type or "?"
                lines.append(
                    f"/* Kaynak: {fn} / {struct.source_variable} "
                    f"(bildirim: {decl}) */"
                )
            lines.extend(self._format_struct_lines(struct))
        path.write_text("\n".join(lines), encoding="utf-8")

    # ------------------------------------------------------------------
    # Cikti: Tip Degistirme (C Dosyalari)
    # ------------------------------------------------------------------

    # v1.5.6: Eski _apply_type_replacements kaldirildi.
    # Yeni: _apply_types_worker (top-level, ProcessPool uyumlu).

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    # Bayt işaretçisi sayılan öğe tipleri: ``p + N`` = N bayt.
    _BYTE_POINTEES = frozenset({
        "char", "uchar", "byte", "undefined", "undefined1", "void", "uint8_t",
        "int8_t", "bool", "_Bool", "sbyte", "signed char", "unsigned char",
    })
    # Tamsayı taban (Ghidra bayt aritmetiği): ``long p; p + N`` = N bayt.
    # Yalnız işaretçi genişliğinde (8 bayt) tamsayılar; 4 baytlık tamsayı
    # 64 bitte adres taşıyamaz.
    _BYTE_ADDRESS_INTS = frozenset({
        "long", "ulong", "undefined8", "uint64_t", "int64_t", "longlong",
        "ulonglong", "int64_t", "size_t", "ssize_t", "intptr_t", "uintptr_t",
        "long long", "unsigned long",
    })

    @classmethod
    def _offset_scale(cls, declared: str | None) -> int | None:
        """``*(T *)(base + N)`` için N'nin bayt çarpanı; bilinemiyorsa None.

        Taban bildirimi işaretçiyse çarpan öğe boyutudur (C işaretçi
        aritmetiği); 8 baytlık tamsayıysa 1 (Ghidra'nın bayt aritmetiği).
        Bildirim yok, öğe boyutu bilinmiyor (``struct X *``) ya da taban
        işaretçi taşıyamayacak bir tipse None: o erişim yapı kanıtı sayılmaz.
        """
        if not declared:
            return None
        t = cls._normalize_type(declared)
        t = re.sub(r"^(?:const|volatile) ", "", t)
        if t.endswith("*"):
            pointee = t[:-1].strip()
            pointee = re.sub(r"^(?:const|volatile) ", "", pointee)
            if pointee in cls._BYTE_POINTEES:
                return 1
            if pointee.endswith("*"):
                return 8
            size = _TYPE_SIZES.get(pointee)
            return size if size and pointee != "undefined" else None
        if t in cls._BYTE_ADDRESS_INTS:
            return 1
        return None

    @staticmethod
    def _parse_int(s: str) -> int:
        """Hex veya decimal string'i int'e cevir."""
        s = s.strip()
        if s.startswith("0x") or s.startswith("0X"):
            return int(s, 16)
        return int(s)

    @staticmethod
    def _normalize_type(raw: str) -> str:
        """Ghidra tip string'ini normalize et.

        Fazla bosluk, gereksiz qualifier'lari temizle.
        """
        t = raw.strip()
        # Coklu boslugu teke indir
        t = re.sub(r"\s+", " ", t)
        # Trailing * normalize
        t = re.sub(r"\s*\*", " *", t).strip()
        # "long long" -> "int64_t"
        t = t.replace("long long", "int64_t")
        return t

    @staticmethod
    def _deref_cast_type(cast_type: str) -> str:
        """Cast tipinden dereference sonrasi gercek field tipini cikar.

        ``*(T *)(addr)`` pattern'inde:
        - Cast = ``T *`` -> dereference -> field tipi = ``T``
        - Cast = ``char **`` -> dereference -> field tipi = ``char *``
        - Cast = ``int *`` -> dereference -> field tipi = ``int``

        Yani trailing bir ``*`` cikarilir (dis dereference operatorune karsilik gelir).
        """
        t = cast_type.strip()
        if t.endswith("*"):
            t = t[:-1].rstrip()
        # Eger tip hala * ile bitiyorsa (orn: char ** -> char *) kalsin
        return t if t else cast_type

    @staticmethod
    def _get_type_size(c_type: str, boyutlar: dict[str, int] | None = None) -> int:
        """C tipi icin byte boyutunu dondur (``boyutlar``: kipin tablosu, T-3b; yoksa ``_TYPE_SIZES``)."""
        tablo = _TYPE_SIZES if boyutlar is None else boyutlar
        # Pointer tiplerini kontrol et
        if c_type.endswith("*"):
            return 8  # ARM64 pointer = 8 byte
        # Exact match
        if c_type in tablo:
            return tablo[c_type]
        # Pointer iceren tipler
        if "*" in c_type:
            return 8
        # Bilinmeyen -> 8 (varsayilan ARM64)
        return 8

    @staticmethod
    def _align_up(value: int, alignment: int) -> int:
        """Degeri alignment'a yukari yuvarla."""
        if alignment <= 0:
            return value
        remainder = value % alignment
        if remainder == 0:
            return value
        return value + (alignment - remainder)
