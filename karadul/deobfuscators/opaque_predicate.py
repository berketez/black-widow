"""Opaque predicate tespit ve eliminasyon modulu.

Opaque predicate'lar: Her zaman true veya false olan ama compiler'in
analiz edemeyecegi kadar karmasik ifadeler. Obfuscator'lar dead code
eklemek icin kullanir.

Ornek:
    if (x * (x + 1) % 2 == 0) {  // HER ZAMAN TRUE
        // gercek kod
    } else {
        // dead code (asla calistirilmaz)
    }

Tespit stratejileri:
1. Pattern matching (bilinen opaque predicate formulleri)
2. Constant folding (sabit deger kullanan branch'ler)
3. Z3 SMT solver ile dogrulama (opsiyonel, z3 kurulu ise)

OP-1 (2026-12-02) — iddia kuralları. S8'de bu modülün yazdığı 1 219 yorumun
(``DEAD CODE`` 541, ``simplified`` 678) 1 219'u yanlış eşleşmeydi: kalıpların
başında sözcük sınırı yoktu (``DAT_00222a00 != 0`` adın son ``0``'ı ile
``0 != 0`` sanılıyordu) ve kalıp koşulun yalnız bir parçasını kapsıyordu
(``uVar2 - 1 == 1`` → ``1 == 1``; ``x >> 4 == 2`` → ``4 == 2``). Şimdi:

* Yorum (iddia) yalnız kalıp ``if`` / ``while`` koşulunun TAMAMINI kapsıyorsa
  yazılır (dış ayraçlar soyulur; ayraçlar dengeli olmalı). ``true_or`` /
  ``false_and`` için ``true`` / ``false`` üst düzey ``||`` / ``&&`` zincirinin
  bir işleneni olmalı (``a != a || b`` ölü kod DEĞİLDİR).
* Her kalıpta belirteç bütünlüğü: tanımlayıcının / sayının ortasından, alan
  erişiminden (``.``, ``->``), dizinden ya da çağrıdan eşleşme başlamaz/bitmez.
* Tipe bağlı kalıplar tip metinden belli değilse iddia etmez, yorum yazmayan
  ADAY sayacına iner (``candidates``): ``x == x`` / ``x != x`` kayan noktalı
  sayıda NaN yüzünden sabit değildir; ``2*(x/2) <= x`` işaretli negatif ``x``'te
  yanlıştır.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


# Belirteç sınırları (OP-1). Solda: sözcük karakteri, '.' ya da '->' ('>')
# varsa eşleşme bir tanımlayıcının / sayının / alan adının ortasındadır.
# Sağda: sözcük karakteri, dizin '[', çağrı '(', alan erişimi '.' / '->' varsa
# eşleşen belirteç bütün ifade değildir (``*p != p[1]`` → ``p != p`` değil).
_SOL = r"(?<![\w.>])"
_SAG = r"(?![\w\[(.]|->)"

# Tam sayı olduğu metinden belli işlenen: C tam sayı sabiti ya da Ghidra'nın
# tam sayı / işaretçi geçicisi (ad öneki Ghidra'nın tip önekidir: i int,
# u işaretsiz / tanımsız, l long, s short, b byte / bool, c char, p… işaretçi;
# f / d kayan noktalı olduğu için listede YOK). Kural Ghidra'nın ham çıktısında
# (ad değişikliğinden önce) koşar.
_TAM_SAYI_ISLENEN = re.compile(
    r"0[xX][0-9a-fA-F]+|\d+|(?:[iulsbc]|p[a-z]*)(?:Var\d+|Stack_[0-9a-fA-F]+)"
)
# İşaretsiz olduğu metinden belli işlenen (``2*(x/2) <= x`` için).
_ISARETSIZ_ISLENEN = re.compile(r"0[xX][0-9a-fA-F]+|\d+|u(?:Var\d+|Stack_[0-9a-fA-F]+)")

# Zincir kalıpları: kalıp bir işlenen + işleç; koşulun tamamı zincirden bakılır.
_ZINCIR_KALIPLARI = {"true_or": ("||", "true"), "false_and": ("&&", "false")}


def _c_tam_sayi(metin: str) -> Optional[int]:
    """Ondalık C sabitinin değeri (``0`` ile başlayan çok haneli sabit sekizlik)."""
    try:
        if len(metin) > 1 and metin.startswith("0"):
            return int(metin, 8)
        return int(metin, 10)
    except ValueError:
        return None


def _ust_duzey_tara(metin: str):
    """Dizgi / karakter sabitlerini atlayarak (konum, karakter, derinlik) üret."""
    derinlik = 0
    i = 0
    n = len(metin)
    while i < n:
        ch = metin[i]
        if ch in "\"'":
            j = i + 1
            while j < n and metin[j] != ch:
                j += 2 if metin[j] == "\\" else 1
            i = j + 1
            continue
        if ch in "([{":
            derinlik += 1
        elif ch in ")]}":
            derinlik -= 1
        yield i, ch, derinlik
        i += 1


def _dengeli(metin: str) -> bool:
    son = 0
    for _, _, d in _ust_duzey_tara(metin):
        if d < 0:
            return False
        son = d
    return son == 0


def _butun_kosul(kosul: str) -> Optional[str]:
    """Koşulu dış ayraçlarından soy; ayraçlar dengesizse (kesik koşul) None."""
    s = kosul.strip()
    if not s or not _dengeli(s):
        return None
    while s.startswith("("):
        kapanis = None
        for i, ch, d in _ust_duzey_tara(s):
            if ch == ")" and d == 0:
                kapanis = i
                break
        if kapanis != len(s) - 1:
            break
        s = s[1:-1].strip()
    return s


def _ust_duzey_bol(metin: str, islec: str) -> list[str]:
    """Metni üst düzeydeki (ayraç dışındaki) ``||`` ya da ``&&``'den böl."""
    parcalar: list[str] = []
    bas = 0
    atla = -1
    for i, _ch, d in _ust_duzey_tara(metin):
        if i <= atla:
            continue
        if d == 0 and metin.startswith(islec, i):
            parcalar.append(metin[bas:i])
            bas = i + len(islec)
            atla = i + len(islec) - 1
    parcalar.append(metin[bas:])
    return [p.strip() for p in parcalar]


def _ust_duzey_dusuk_oncelik(metin: str) -> bool:
    """Üst düzeyde ``?:``, virgül ya da atama var mı (zincir hükmünü bozar)."""
    for i, ch, d in _ust_duzey_tara(metin):
        if d != 0:
            continue
        if ch in "?,":
            return True
        if ch == "=":
            onceki = metin[i - 1] if i > 0 else ""
            sonraki = metin[i + 1] if i + 1 < len(metin) else ""
            if sonraki == "=" or onceki == "=":
                continue  # '==' işlecinin bir yarısı
            if onceki == "!":
                continue  # '!='
            if onceki in "<>" and (i < 2 or metin[i - 2] != onceki):
                continue  # '<=' / '>=' ('<<=' / '>>=' atamadır)
            return True
    return False


@dataclass
class OpaquePredicateMatch:
    """Tespit edilen opaque predicate."""
    expression: str
    always_true: bool  # True ise always-true, False ise always-false
    pattern_name: str
    confidence: float
    line_number: int = 0
    can_simplify: bool = True
    # OP-1: aday kayıtta iddianın neden yazılmadığı (tip metinden belli değil).
    reason: str = ""


@dataclass
class OpaquePredResult:
    """Opaque predicate analiz sonucu.

    ``matches`` / ``total_found`` yalnız İDDİA edilen (yorum yazılan) eşleşmedir.
    ``candidates`` / ``total_candidates``: kalıp koşulun tamamını kapsıyor ama
    hüküm tipe bağlı ve tip metinden belli değil; yorum yazılmaz (OP-1).
    """
    total_found: int = 0
    total_eliminated: int = 0
    matches: list[OpaquePredicateMatch] = field(default_factory=list)
    dead_code_lines: int = 0
    total_candidates: int = 0
    candidates: list[OpaquePredicateMatch] = field(default_factory=list)


class OpaquePredicateDetector:
    """Opaque predicate tespit ve eliminasyon motoru.

    C kodu icindeki always-true/always-false kosullari bulur
    ve dead code'u isaretler/kaldirir.
    """

    # Bilinen always-true pattern'leri.
    # OP-1: her kalıp _SOL / _SAG belirteç sınırıyla; iddia için kalıp koşulun
    # TAMAMINA uymalı (``_hukum``), tipe bağlı olanlar ayrıca tip kapısından geçer.
    ALWAYS_TRUE_PATTERNS = [
        # x * (x + 1) % 2 == 0 (ardisik iki sayi carpimi her zaman cift;
        # 2^n modüler aritmetikte de çift kalır, işaretten bağımsız)
        (re.compile(_SOL + r"(\w+)\s*\*\s*\(\s*\1\s*\+\s*1\s*\)\s*%\s*2\s*==\s*0" + _SAG),
         "consecutive_product_even"),
        # KALDIRILDI: x*x >= 0 signed overflow'da false olabilir
        # (x=46341 -> x*x = -2147479015 signed int32'de, Codex dogrulamasi)
        # (x | 1) != 0 (OR 1 her zaman != 0). Solda tanımlayıcı ya da ')' varsa
        # ayraç bir çağrının / dönüşümün parçasıdır: ``f(x | 1) != 0`` değil.
        (re.compile(r"(?<![\w\])])\(\s*\w+\s*\|\s*1\s*\)\s*!=\s*0" + _SAG),
         "or_one_nonzero"),
        # (x & 1) == (x & 1) (kendisiyle karsilastirma; bit işleci yalnız tam sayıda)
        (re.compile(r"(?<![\w\])])\(\s*(\w+\s*[&|^]\s*\w+)\s*\)\s*==\s*\(\s*\1\s*\)" + _SAG),
         "self_compare"),
        # x == x (kendisiyle esitlik — SADECE integer baglaminda guvenilir)
        # IEEE 754 NaN == NaN = false, bu yuzden float/double icin opaque degil.
        # OP-1: tip metinden belli değilse aday (yorum yok).
        (re.compile(_SOL + r"(\w+)\s*==\s*\1" + _SAG),
         "self_equality"),
        # 2 * (x / 2) <= x (yalnız işaretsiz x; x = -3 → -2 <= -3 yanlış)
        (re.compile(_SOL + r"2\s*\*\s*\(\s*(\w+)\s*/\s*2\s*\)\s*<=\s*\1" + _SAG),
         "int_division_property"),
        # true || anything (true üst düzey || zincirinin bir işleneni olmalı)
        (re.compile(_SOL + r"true\s*\|\|"),
         "true_or"),
        # 1 == 1, 0 == 0 (sabit karsilastirma)
        (re.compile(_SOL + r"(\d+)\s*==\s*\1" + _SAG),
         "constant_self_compare"),
    ]

    # Bilinen always-false pattern'leri
    ALWAYS_FALSE_PATTERNS = [
        # x * (x + 1) % 2 != 0
        (re.compile(_SOL + r"(\w+)\s*\*\s*\(\s*\1\s*\+\s*1\s*\)\s*%\s*2\s*!=\s*0" + _SAG),
         "consecutive_product_odd"),
        # KALDIRILDI: x*x < 0 signed overflow'da true olabilir
        # (x=46341 -> x*x = -2147479015 signed int32'de, Codex dogrulamasi)
        # x != x (kendisiyle esitsizlik — SADECE integer baglaminda guvenilir)
        # IEEE 754 NaN != NaN = true, bu yuzden float/double icin bu NaN check'i.
        # OP-1: tip metinden belli değilse aday (yorum yok).
        (re.compile(_SOL + r"(\w+)\s*!=\s*\1" + _SAG),
         "self_inequality"),
        # false && anything (false, ||'siz koşulun üst düzey && zincirinde)
        (re.compile(_SOL + r"false\s*&&"),
         "false_and"),
        # 0 == 1, 1 == 2 (farkli sabit karsilastirma; C değeri farklı olmalı:
        # 01 == 1 sekizlikte eşittir)
        (re.compile(_SOL + r"(\d+)\s*==\s*(?!\1\b)(\d+)" + _SAG),
         "different_constants"),
    ]

    def __init__(self, use_z3: bool = False):
        """
        Args:
            use_z3: Z3 SMT solver kullanarak ek dogrulama yap (yavas ama kesin).
        """
        self._use_z3 = use_z3
        self._z3_available = False

        if use_z3:
            try:
                import z3  # noqa: F401
                self._z3_available = True
            except ImportError:
                logger.info("z3-solver bulunamadi, pattern-based tespit kullanilacak")

    def detect_in_code(self, code: str) -> OpaquePredResult:
        """C kodundaki opaque predicate'lari tespit et.

        Args:
            code: C kaynak kodu.

        Returns:
            OpaquePredResult: Bulunan opaque predicate'lar.
        """
        result = OpaquePredResult()
        lines = code.split("\n")

        for line_no, line in enumerate(lines, 1):
            # if/while/for kosullarini bul
            cond_match = re.search(r"\b(?:if|while)\s*\((.+?)\)\s*\{", line)
            if not cond_match:
                continue

            condition = cond_match.group(1)
            # OP-1: hüküm koşulun TAMAMI üstünden; kesik (dengesiz) koşulda hüküm yok.
            whole = _butun_kosul(condition)
            if whole is None:
                continue

            for always_true, patterns in ((True, self.ALWAYS_TRUE_PATTERNS),
                                          (False, self.ALWAYS_FALSE_PATTERNS)):
                verdict = self._hukum(whole, patterns)
                if verdict is None:
                    continue
                name, claimed, reason = verdict
                # NaN-sensitive pattern'ler icin dusuk confidence
                confidence = 0.60 if name in ("self_equality", "self_inequality") else 0.85
                match = OpaquePredicateMatch(
                    expression=condition.strip(),
                    always_true=always_true,
                    pattern_name=name,
                    confidence=confidence,
                    line_number=line_no,
                    can_simplify=claimed,
                    reason=reason,
                )
                if claimed:
                    result.matches.append(match)
                    result.total_found += 1
                else:
                    result.candidates.append(match)
                    result.total_candidates += 1

        return result

    @staticmethod
    def _tip_kapisi(name: str, m: re.Match) -> Optional[str]:
        """Tipe bağlı kalıbın iddia kapısı.

        Dönüş: ``None`` → iddia edilebilir; ``""`` → eşleşme hüküm değil (ör.
        iki sabit aslında eşit); başka metin → aday (tip metinden belli değil).
        """
        if name in ("self_equality", "self_inequality"):
            if _TAM_SAYI_ISLENEN.fullmatch(m.group(1)):
                return None
            return "tip_bilinmiyor_nan"
        if name == "int_division_property":
            if _ISARETSIZ_ISLENEN.fullmatch(m.group(1)):
                return None
            return "isaret_bilinmiyor"
        if name == "different_constants":
            sol, sag = _c_tam_sayi(m.group(1)), _c_tam_sayi(m.group(2))
            if sol is None or sag is None or sol == sag:
                return ""
            return None
        return None

    def _hukum(self, whole: str, patterns) -> Optional[tuple[str, bool, str]]:
        """Koşulun tamamı için (kalıp adı, iddia mı, aday nedeni) ya da None.

        İlk iddia eden kalıp kazanır; hiçbiri iddia etmezse ilk aday döner.
        """
        candidate: Optional[tuple[str, bool, str]] = None
        for pattern, name in patterns:
            if name in _ZINCIR_KALIPLARI:
                if self._zincir_iddiasi(name, whole):
                    return name, True, ""
                continue
            m = pattern.fullmatch(whole)
            if m is None:
                continue
            reason = self._tip_kapisi(name, m)
            if reason is None:
                return name, True, ""
            if reason and candidate is None:
                candidate = (name, False, reason)
        return candidate

    @staticmethod
    def _zincir_iddiasi(name: str, whole: str) -> bool:
        """``true || …`` / ``false && …``: sabit, üst düzey zincirin işleneni mi."""
        islec, sabit = _ZINCIR_KALIPLARI[name]
        if _ust_duzey_dusuk_oncelik(whole):
            return False
        if islec == "&&" and len(_ust_duzey_bol(whole, "||")) > 1:
            return False  # a || false && b → a || (false && b): ölü değil
        parcalar = _ust_duzey_bol(whole, islec)
        # Kalıp ``sabit <islec>`` ister: sabit son işlenen olamaz.
        return any(p == sabit for p in parcalar[:-1])

    def eliminate_in_code(self, code: str) -> tuple[str, OpaquePredResult]:
        """Opaque predicate'lari tespit edip kodu basitlestir.

        Always-true: Sadece true branch kalir.
        Always-false: Sadece else branch kalir (varsa).

        Args:
            code: C kaynak kodu.

        Returns:
            (simplified_code, result): Basitlestirilmis kod ve rapor.
        """
        result = self.detect_in_code(code)

        if not result.matches:
            return code, result

        # Satirlari isle
        lines = code.split("\n")
        modified = False

        for match in sorted(result.matches, key=lambda m: -m.line_number):
            if match.line_number <= 0 or match.line_number > len(lines):
                continue

            line = lines[match.line_number - 1]

            if match.always_true:
                # if(ALWAYS_TRUE) -> kosula gerek yok, true branch'i birak
                # Satira yorum ekle
                comment = f"  /* OPAQUE_PRED: always-true ({match.pattern_name}) — simplified */"
                lines[match.line_number - 1] = line + comment
                modified = True
                result.total_eliminated += 1
            else:
                # if(ALWAYS_FALSE) -> dead code, false branch'i isaretler
                comment = f"  /* OPAQUE_PRED: always-false ({match.pattern_name}) — DEAD CODE */"
                lines[match.line_number - 1] = line + comment
                modified = True
                result.total_eliminated += 1

        if modified:
            code = "\n".join(lines)

        return code, result

    def detect_in_directory(self, directory) -> OpaquePredResult:
        """Bir dizindeki tum C dosyalarini tara."""
        from pathlib import Path
        combined = OpaquePredResult()

        c_files = sorted(Path(directory).glob("*.c"))
        for c_file in c_files:
            try:
                code = c_file.read_text(errors="replace")
                result = self.detect_in_code(code)
                combined.total_found += result.total_found
                combined.matches.extend(result.matches)
            except Exception as e:
                logger.debug("Opaque predicate scan hatasi (%s): %s", c_file.name, e)

        return combined
