"""GK-E1 — K2 öykünme motorunun ilk dilimi (A-41, A-46, A-47; tasarım ``GK-E_ON_TASARIM.md`` §9).

İki işlevi Ghidra'nın P-code YORUMLAYICISINDA (``ghidra.pcode.emu.PcodeEmulator``; program
yok, yalnız dil + bayt) aynı girdilerle yürütür ve gözlenebilirleri kanal kanal karşılaştırır.
K2 bu dilimde damga yazmaz (A-47): çıktılar ``fark_var`` (karşı örnek girdiyle; kesin kanal),
``fark_var_arayuz`` (yalnız argüman / dönüş yazmacında fark; arayüz bilinmeden kesin değil),
``fark_yok`` (kanıt satırı; "eşdeğer" demek DEĞİLDİR) ve ``hükümsüz`` (nedeniyle).

A-46'nın beş koşulu:
1. yalnız yorumlama: JVM bayt koduna / yerel koda çeviren öykünücü, QEMU / Unicorn, hata
   ayıklayıcı içe aktarılmaz (durağan test);
2. tek işlev, yalıtılmış: öykünme yalnız işlevin girişinden başlar;
3. çağrı ve sistem çağrısı yürütülmez: ``bl`` / ``blr`` / birim dışına ``b`` / ``br`` olaydır;
   ``svc`` / ``hvc`` / ``smc`` görülünce komut yürütülmeden ``hükümsüz``;
4. bütçe: çalıştırma başına adım ve bellek sayfası, çift başına süre; aşım ``hükümsüz``;
5. bu modül süreç başlatmaz (``subprocess`` yok); JVM'i ürünün yolu başlatır
   (``karadul.ghidra.headless._ensure_pyghidra_started``).

Saf kısımlar (komut sınıflaması, üreteç, hüküm) Ghidra'sız sınanır.
"""
from __future__ import annotations

import collections
import hashlib
import struct
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from karadul.reconstruction.gerikurma import goruntu as G
from karadul.reconstruction.gerikurma import imza_tablosu as IT
from karadul.reconstruction.gerikurma import karsilastir_komut as kk
from karadul.reconstruction.gerikurma import yerlestir as Y

# ---------------------------------------------------------------- sabitler (ön kayıtta)
N_GIRDI = 64
K2_TOHUM = 20261130
ADIM_BUTCESI = 5_000            # çalıştırma başına yürütülen komut
SAYFA_BUTCESI = 64              # çalıştırma başına dokunulan 4 KB'lik sayfa (kod / sabit dışı)
SURE_BUTCESI_SN = 600.0         # çift başına duvar saati: YALNIZ askıda kalma emniyeti (GK-E5; tetiklenirse hükümsüz)
ORTUSME_ARALIGI = 4             # her 4 girdiden biri (i % 4 == 3) örtüşen işaretçi taşır
# GK-E4a (ön kayıt ``GK-E4a_on_kayit.md``): yönlendirilmiş girdi üreteci (G-6) ve kapsam kapısı (G-8).
# Dört anahtar da kapalıyken motor GK-E3'ün davranışını verir (yalnız 64 taban girdisi; kapsam kayıttır).
YAPILI_BELLEK = True            # taban girdilerinden sonra yapılı bellek girdileri (kip × yazmaç düzeni)
YONLU_KIYAS = True              # karşılaştırılan değerin kaynağına sabit ve komşuları (c − 1, c, c + 1)
TUZAK_ONARIMI = True            # bellek tuzağına götüren kaynağa geçerli bölge işaretçisi
KAPSAM_KAPISI = True            # ``fark_yok`` ancak kapsam ölçütü tutuyorsa; tutmuyorsa ``hükümsüz`` (kapsam)
N_YAPILI = 16                   # yapılı bellek girdisi sayısı
N_YONLU = 128                   # çift başına yönlendirilmiş girdi üst sınırı
HEDEF_DENEME = 2                # bir (taraf, karşılaştırma noktası, hedef) için en çok girdi
TUZAK_DENEME = 2                # bir kaynağın işaretçi onarımı için en çok girdi
ARALIK_SINIRI = 16              # küçük aralık karşılaştırmasında (``x − c <= n``) denenen değer sayısı
ARALIK_UST = 64                 # aralık taraması yalnız n bu değeri geçmiyorsa
KAYNAK_ARAMA = 96               # kaynak aranırken geriye doğru bakılan yükleme sayısı
IZ_NOKTA_SINIRI = 3             # bir çalıştırmada aynı karşılaştırma noktasından kaydedilen olay
IZ_SINIRI = 512                 # bir çalıştırmada kaydedilen karşılaştırma / yükleme olayı
KUCUK_SABIT_UST = 0xFFFFFF      # doğrusal eşleşmede (kaynak ± c) denenen işlev sabitlerinin üst sınırı (imm12 << 12)
KUCUK_SABIT_SAYISI = 32
TUZAK_ALT, TUZAK_UST = -256, 4096   # tuzak adresi − kaynak değeri bu aralıktaysa kaynak "işaretçi" sayılır
# GK-E5 (a) — belirlenimci bütçe (ön kayıt §1). Ek girdiler duvar saatiyle değil yürütülen adımla kesilir:
# hüküm ve koşulan girdi sayısı makinenin yüküne bağlı olmaz. Anahtar kapalıyken GK-E4a'nın süre payı
# (ESKI_SURE_BUTCESI_SN × YONLU_SURE_PAYI = 30 sn) aynen geçerlidir: önce → sonra kıyası aynı kodla yapılır.
ADIM_BUTCELI = True
CIFT_ADIM_BUTCESI = 300_000     # ek girdilerde iki tarafın yürüttüğü toplam adım (atlanan girdiler dahil)
ESKI_SURE_BUTCESI_SN = 60.0     # yalnız ADIM_BUTCELI kapalıyken: GK-E4a'nın çift başına duvar saati
YONLU_SURE_PAYI = 0.5           # yalnız ADIM_BUTCELI kapalıyken: süre bütçesinin bu payı dolunca ek girdi koşulmaz
SURE_NEDENI = "bütçe: süre"     # emniyet kesicisinin hükümsüz nedeni (tek tanım)
KAPSAM_AYRINTISI = False        # açıkken kapsam kaydına yürütülen komut ofsetleri de girer (inceleme araçları)
SON_KARSI_ORNEK = None          # son çiftin kesin karşı örneği (girdi, gözlem a, gözlem b); inceleme araçları okur
# kapsam kapısının eşikleri: iki tarafın küçüğü. Ön kaydın seçim kuralının GELİŞTİRME kümesindeki çıktısı
# (ızgarada tanıklarda en az ``fark_yok`` bırakan en gevşek nokta; Ölçüm 1'de geçen pay 192 / 192);
# DONDURULDU (GK-E4a; sınama tanıkları üretilmeden önce). Seçim tek tanığa dayanıyor (zstd ``ZSTD_isRLE``,
# koşullu payı 0,71): ``GK-E4a.md`` "eşik seçimi".
KAPSAM_KOMUT_ESIGI = 0.3
KAPSAM_DAL_ESIGI = 0.75
# Çağrıyla yenilenmeyen dış veri: yığın koruyucu bekçisi (ABI gereği süreç başında bir kez kurulur,
# program yazmaz). Yenilenirse korumalı her işlev ilk çağrıdan sonra ``__stack_chk_fail``'e gider.
YENILENMEYEN_DIS_ADLAR = ("___stack_chk_guard", "__stack_chk_guard")
# GK-E2 (kalem 5): bir tarafta ``b çağrılan``, öbüründe ``bl çağrılan`` + hemen dönüş (araya
# gözlenebilir bir şey girmeden, dönüş değeri çağrınınki) aynı olay sayılır.
KUYRUK_CAGRI_KURALI = True
# GK-E3 (ön kayıt ``GK-E3_on_kayit.md`` §2): iki kabul yönlü kural (A-48). Yalnız karar verici
# oldukları girdide sayılır (``CiftHukmu.kural``); kapalıyken motor GK-E2'nin davranışını verir.
DONMEZ_CAGRI_KURALI = True      # D-tablo (belgeli dönmez içe aktarım) + D-son (özgünün son sözcüğü ``bl X``)
BELLEK_TUZAGI_KURALI = True     # iki taraf da bellek tuzağı: sınıf farkı fark sayılmaz (ayrı kanıt satırı)
KURAL_D_TABLO, KURAL_D_SON, KURAL_TUZAK = "dönmez_tablo", "dönmez_son", "iki_taraf_tuzak"
# GK-E5b (ön kayıt ``GK-E5b_on_kayit.md``): kabul yönlü kurallar, her biri ayrı anahtar; ÖNTANIM KAPALI
# (kapalıyken motor GK-E5'in davranışını verir). Ateşlemeler ``KURAL_SAYACI``'nda sayılır (karşılaştırmaya
# girmeyen girdiler dahil) ve çiftin ``kural`` kaydına yazılır.
YEREL_DONMEZ_KURALI = False     # (c-i): özgün görüntüde dönmezliği yapısal olarak gösterilen YEREL işleve çağrı /
#                                 kuyruk dalı izin sonudur (``goruntu.donmez_tara``); yalnız ürün yolunda
KURAL_D_YEREL = "dönmez_yerel"
ARAYUZ_B_KURALI = False         # (d) b-1: belgeli, değişken argümansız içe aktarılana çağrıda argüman DIŞI
#                                 yazmaçtaki fark kanal b kaydı olmaz (imza tablosu; ``belgeli_arguman_yazmaclari``)
KURAL_ARAYUZ_B = "arayüz_b_belgeli"
ARAYUZ_YEREL_KURALI = False     # (d) b-2: YEREL çağrılanın (ve çağırdıklarının) giriş değerini okumadığı özgün
#                                 koddan gösterilen yazmaçtaki fark kanal b kaydı olmaz (``goruntu.canlilik_tara``;
#                                 komutun kullanım / tanım kümesi P-code'dan: ``Oykunucu.kullanim``); yalnız ürün yolunda
KURAL_ARAYUZ_YEREL = "arayüz_b_yerel"
# GK-E5b kurallarının kayıt adları (ölçüm: hangi çiftte ateşledi)
E5B_KURALLARI = (KURAL_D_YEREL, KURAL_ARAYUZ_B, KURAL_ARAYUZ_YEREL)
YEREL_HEDEF_ONEKI = "değer:"    # adsız (yerel / dolaylı) çağrı hedefinin kimliği: ``değer:<adres>`` (``_kimlik``)
# (d) b-1: tek tamsayı yazmacına sığan parametre tipleri (işaretçiler ayrıca kabul edilir). Listede olmayan tip
# adı (yapı, 128 bit, kayan …) kuralı kapatır: parametrenin kaç yazmaç tuttuğu bilinmeden "argüman dışı" denemez.
TEK_YAZMAC_TIPLERI = frozenset({
    "_Bool", "char", "signed char", "unsigned char", "short", "unsigned short", "int", "unsigned int", "long",
    "unsigned long", "long long", "unsigned long long", "size_t", "ssize_t", "off_t", "mode_t", "uid_t", "gid_t",
    "pid_t", "time_t", "nl_item", "nfds_t", "clockid_t", "wchar_t", "va_list", "jmp_buf"})
KURAL_SAYACI: collections.Counter = collections.Counter()
DIL_KIMLIGI = "AARCH64:LE:64:v8A"
COZME_TABANI = 0x6000_0000      # GK-E5b (d) b-2: komutların yalnız ÇÖZÜLDÜĞÜ ayrı yorumlayıcıdaki adres (yürütme yok)
IPUCU_UZAYI = 0xD503201F        # ``(w & 0xFFFFF01F)`` bu değerse komut ipucudur (nop, bti, pac / aut ipuçları …)
GHIDRA_DIZINI = Path.home() / "Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC"

FARK_VAR = "fark_var"
FARK_VAR_ARAYUZ = "fark_var_arayuz"
FARK_YOK = "fark_yok"
FARK_YOK_TUZAK = "fark_yok:iki_taraf_tuzak"     # GK-E3: bellek tuzağı kuralıyla kapanan girdi var (zayıf kanıt)
HUKUMSUZ = "hükümsüz"

MASKE64 = (1 << 64) - 1
MASKE128 = (1 << 128) - 1

# karışım: (sınıf, pay / 100)
KARISIM = (("sifir", 8), ("bir", 8), ("eksi_bir", 6), ("kucuk", 14), ("sinir", 14),
           ("sabit", 14), ("isaretci", 26), ("rastgele", 10))
SINIR_DEGERLERI = (0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000,
                   0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASKE64)
KAYAN_DEGERLER = (0.0, -0.0, 1.0, -1.0, 0.5, 2.0, 3.0, -2.5, 100.0, 1e-300, 1e300,
                  float("inf"), float("-inf"), float("nan"), 5e-324)

ARGUMAN_X = tuple(f"x{i}" for i in range(8))
ARGUMAN_V = tuple(f"d{i}" for i in range(8))
KORUNAN = tuple(f"x{i}" for i in range(19, 30)) + ("sp",) + tuple(f"d{i}" for i in range(8, 16))
BOZULAN_X = tuple(f"x{i}" for i in range(2, 18))          # x18 platform yazmacı: dokunulmaz
BOZULAN_Q = tuple(f"q{i}" for i in (*range(1, 8), *range(16, 32)))

# ---------------------------------------------------------------- komut sınıflaması (tek yer)
# Olay sınıfları (yürütülmez ya da özel işlenir)
OLAY_BL, OLAY_BLR, OLAY_B, OLAY_BR = "bl", "blr", "b", "br"
SISTEM_CAGRISI, TUZAK_BRK, TUZAK_UDF, ISLEMSIZ, GUVENILIR = "sistem_çağrısı", "brk", "udf", "işlemsiz", "güvenilir"


def _fp(ad: str, deger: int, maske: int = 0xFF20FC00) -> list[tuple[int, int, str]]:
    # tek (00) ve çift (01) duyarlık
    return [(maske, deger, ad), (maske, deger | 0x00400000, ad)]


GUVENILIR_KUME: tuple[tuple[int, int, str], ...] = (
    (0x1F000000, 0x10000000, "adr/adrp"),
    (0x1F800000, 0x11000000, "toplama/çıkarma (anlık)"),
    (0x1F800000, 0x12000000, "mantık (anlık)"),
    (0x1F800000, 0x12800000, "geniş taşıma"),
    (0x1F800000, 0x13000000, "bit alanı"),
    (0x1F800000, 0x13800000, "extr"),
    (0x7C000000, 0x14000000, "b/bl"),
    (0x7E000000, 0x34000000, "cbz/cbnz"),
    (0x7E000000, 0x36000000, "tbz/tbnz"),
    (0xFF000010, 0x54000000, "b.koşul"),
    (0xFFFFFC1F, 0xD61F0000, "br"),
    (0xFFFFFC1F, 0xD63F0000, "blr"),
    (0xFFFFFC1F, 0xD65F0000, "ret"),
    (0xFFFFFFFF, 0xD503201F, "nop"),
    (0x3B000000, 0x39000000, "yükleme/saklama (işaretsiz ofset)"),
    (0x3B200C00, 0x38000000, "yükleme/saklama (ölçeksiz)"),
    (0x3B200C00, 0x38000400, "yükleme/saklama (sonra artır)"),
    (0x3B200C00, 0x38000C00, "yükleme/saklama (önce artır)"),
    (0x3B200C00, 0x38200800, "yükleme/saklama (yazmaç ofset)"),
    (0x3B000000, 0x18000000, "değişmez yükleme"),
    (0x3A000000, 0x28000000, "çiftli yükleme/saklama"),
    (0x1F000000, 0x0A000000, "mantık (yazmaç)"),
    (0x1F200000, 0x0B000000, "toplama/çıkarma (kaydırmalı)"),
    (0x1F200000, 0x0B200000, "toplama/çıkarma (genişletmeli)"),
    (0x1FE0FC00, 0x1A000000, "eldeli toplama/çıkarma"),
    (0x3FE00410, 0x3A400000, "koşullu karşılaştırma"),
    (0x3FE00800, 0x1A800000, "koşullu seçim"),
    (0x7F000000, 0x1B000000, "çarpma (3 kaynak)"),
    (0x7FE0F800, 0x1AC00800, "bölme"),
    (0x7FE0F000, 0x1AC02000, "değişken kaydırma"),
    (0x7FFFE000, 0x5AC00000, "bit sırası / sayım (rbit, rev, clz, cls)"),
    *_fp("kayan: taşıma (fmov yazmaç)", 0x1E204000, 0xFF3FFC00),
    *_fp("kayan: çarpma", 0x1E200800),
    *_fp("kayan: bölme", 0x1E201800),
    *_fp("kayan: toplama", 0x1E202800),
    *_fp("kayan: çıkarma", 0x1E203800),
    *_fp("kayan: karşılaştırma", 0x1E202000, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202008, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202010, 0xFF20FC07),
    *_fp("kayan: karşılaştırma", 0x1E202018, 0xFF20FC07),
    *_fp("kayan: koşullu karşılaştırma", 0x1E200400, 0xFF200C00),
    *_fp("kayan: koşullu seçim", 0x1E200C00, 0xFF200C00),
    *_fp("kayan: anlık taşıma", 0x1E201000, 0xFF201FE0),
    (0x7F3FFC00, 0x1E380000, "kayan → tamsayı (fcvtzs)"),
    (0x7F3FFC00, 0x1E390000, "kayan → tamsayı (fcvtzu)"),
    (0x7F3FFC00, 0x1E220000, "tamsayı → kayan (scvtf)"),
    (0x7F3FFC00, 0x1E230000, "tamsayı → kayan (ucvtf)"),
    (0x7F3FFC00, 0x1E260000, "kayan ↔ genel taşıma (fmov)"),
    (0x7F3FFC00, 0x1E270000, "kayan ↔ genel taşıma (fmov)"),
)

# küme içinde olsa da dışarıda sayılanlar (ön getirme)
_ON_GETIRME = ((0xFFC00000, 0xF9800000), (0xFFE00C00, 0xF8800000), (0xFFE00C00, 0xF8A00800),
               (0xFF000000, 0xD8000000))


def disarida_aile(w: int) -> str:
    """Küme dışı komutun ailesi (sayım için)."""
    if any((w & m) == d for m, d in _ON_GETIRME):
        return "ön getirme"
    if (w & 0x1E000000) == 0x0E000000 or (w & 0xBF000000) == 0x0C000000 or (w & 0xBF000000) == 0x0D000000:
        return "SIMD (vektör)"
    if (w & 0x5F000000) == 0x1F000000:
        return "kayan: çarp-topla (fma)"
    if (w & 0x5F200C00) == 0x1E200800:
        op = (w >> 12) & 0xF
        return "kayan: fmax / fmin ailesi" if 4 <= op <= 7 else "kayan: 2 kaynak (diğer)"
    if (w & 0x5F207C00) == 0x1E204000:
        op = (w >> 15) & 0x3F
        if op >= 8:
            return "kayan: yuvarlama (frint)"
        if 4 <= op <= 7:
            return "kayan: kesinlik dönüşümü (fcvt)"
        return "kayan: fabs / fneg / fsqrt"
    if (w & 0x5F200000) == 0x1E200000 or (w & 0x5F200000) == 0x1E000000:
        return "kayan: yuvarlamalı / sabit noktalı dönüşüm ve diğer"
    if (w & 0x3F000000) == 0x08000000 or (w & 0x3B200C00) == 0x38200000 or (w & 0x3B200C00) == 0x19000000:
        return "atomik / özel erişim"
    if (w & 0xFFFFF01F) == 0xD503301F:
        return "bariyer"
    if (w & 0xFFFFF01F) == 0xD503201F:
        return "işaretçi doğrulama / ipucu"
    if (w & 0xFE000000) == 0xD6000000:
        return "işaretçi doğrulamalı dal"
    if (w & 0xFFC00000) == 0xD5000000 or (w & 0xFF000000) == 0xD4000000:
        return "sistem"
    return "diğer"


def komut_sinifi(w: int) -> str:
    """Komut sözcüğünün sınıfı: olay, tuzak, işlemsiz, güvenilir ya da ``dışarıda:<aile>``."""
    if (w & 0xFC000000) == 0x94000000:
        return OLAY_BL
    if (w & 0xFC000000) == 0x14000000:
        return OLAY_B
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return OLAY_BLR
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return OLAY_BR
    if (w & 0xFFE0001C) == 0xD4000000 and w & 3:
        return SISTEM_CAGRISI                       # svc / hvc / smc
    if (w & 0xFFE0001F) == 0xD4200000:
        return TUZAK_BRK
    if (w & 0xFFFF0000) == 0:
        return TUZAK_UDF
    if w in (0xD503233F, 0xD50323BF) or (w & 0xFFFFFF3F) == 0xD503241F:
        return ISLEMSIZ                             # paciasp / autiasp / bti
    if any((w & m) == d for m, d in _ON_GETIRME):
        return "dışarıda:ön getirme"
    for m, d, _ in GUVENILIR_KUME:
        if (w & m) == d:
            return GUVENILIR
    return "dışarıda:" + disarida_aile(w)


# ---------------------------------------------------------------- kapsam kaydı (GK-E2 kalem 6; saf)
def kosullu_tur(w: int) -> str:
    """Koşullu dal (``dal``: b.koşul, cbz / cbnz, tbz / tbnz) ya da koşullu seçim / karşılaştırma
    (``seçim``: csel / csinc / csinv / csneg, ccmp / ccmn, fcsel, fccmp); değilse boş."""
    if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) in (0x34000000, 0x36000000):
        return "dal"
    if (w & 0x1FE00000) in (0x1A800000, 0x1A400000) or (w & 0x5F200C00) in (0x1E200C00, 0x1E200400):
        return "seçim"
    return ""


def kosul_degeri(kosul: int, n: int, z: int, c: int, v: int) -> bool:
    """AArch64 koşul kodunun NZCV bayraklarıyla değeri."""
    n, z, c, v = bool(n), bool(z), bool(c), bool(v)
    taban = (z, c, n, v, c and not z, n == v, n == v and not z, True)[kosul >> 1]
    return (not taban) if (kosul & 1 and kosul != 0xF) else taban


def kapsam_ozeti(baytlar: bytes, taban: int, kosulan: set, yonler: dict) -> dict:
    """Gövdedeki komutların yürütülen payı ve koşullu dal / seçimlerin iki yönü görülen payı."""
    n = len(baytlar) // 4
    kosullu = [taban + 4 * i for i in range(n)
               if kosullu_tur(int.from_bytes(baytlar[4 * i:4 * i + 4], "little"))]
    iki = sum(1 for a in kosullu if len(yonler.get(a, ())) == 2)
    return {"komut": round(len(kosulan) / n, 4) if n else None, "komut_sayisi": n,
            "dal": round(iki / len(kosullu), 4) if kosullu else None, "dal_sayisi": len(kosullu)}


# ---------------------------------------------------------------- üreteç (belirlenimci)
def _h(*parca) -> int:
    return int.from_bytes(hashlib.blake2b(repr(parca).encode(), digest_size=8).digest(), "little")


def bolge_isaretcisi(j: int, ofset: int = 0) -> int:
    return Y.BOLGE_TABANI + (j % Y.BOLGE_SAYISI) * Y.BOLGE_BOYU + Y.BOLGE_BOYU // 2 + ofset


def sabitleri_topla(baytlar: bytes) -> tuple[int, ...]:
    """Koddaki anlık sabitler (add / sub / cmp, movz / movn, koşullu karşılaştırma)."""
    s: set[int] = set()
    for i in range(0, len(baytlar) - 3, 4):
        w = int.from_bytes(baytlar[i:i + 4], "little")
        if (w & 0x1F800000) == 0x11000000:
            s.add(((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0))
        elif (w & 0x1F800000) == 0x12800000:
            deger = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            opc = (w >> 29) & 3
            if opc == 0:
                s.add((~deger) & (MASKE64 if w >> 31 else 0xFFFFFFFF))
            elif opc == 2:
                s.add(deger)
        elif (w & 0x3FE00410) == 0x3A400000 and (w >> 11) & 1:
            s.add((w >> 16) & 0x1F)
    return tuple(sorted(s))


def karisim(tohum: int, anahtar: tuple, sabitler: tuple[int, ...]) -> int:
    """Karışımdan 64 bitlik değer (sınıf seçimi ve değer ayrı özetten)."""
    secim = _h(tohum, anahtar, "s") % 100
    v = _h(tohum, anahtar, "v")
    for sinif, pay in KARISIM:
        if secim < pay:
            break
        secim -= pay
    if sinif == "sifir":
        return 0
    if sinif == "bir":
        return 1
    if sinif == "eksi_bir":
        return MASKE64
    if sinif == "kucuk":
        k = 2 + v % 15
        return (-k) & MASKE64 if (v >> 8) & 1 else k
    if sinif == "sinir":
        return SINIR_DEGERLERI[v % len(SINIR_DEGERLERI)]
    if sinif == "sabit" and sabitler:
        return (sabitler[v % len(sabitler)] + (v >> 16) % 3 - 1) & MASKE64
    if sinif == "isaretci" or sinif == "sabit":
        return bolge_isaretcisi(v % Y.BOLGE_SAYISI, ((v >> 8) % 64) * 8)
    return v


def kayan_karisim(tohum: int, anahtar: tuple, sabitler: tuple[int, ...]) -> int:
    """v yazmacı için 128 bitlik değer: çift ya da tek duyarlıklı kayan sayı (üst bitler sıfır)."""
    v = _h(tohum, anahtar, "f")
    secim = v % 4
    if secim == 3 and sabitler:
        x = float(sabitler[(v >> 8) % len(sabitler)])
    else:
        x = KAYAN_DEGERLER[(v >> 8) % len(KAYAN_DEGERLER)]
    if (v >> 40) & 1:
        try:
            return struct.unpack("<I", struct.pack("<f", x))[0]
        except OverflowError:
            return 0x7F800000
    return struct.unpack("<Q", struct.pack("<d", x))[0]


@dataclass(frozen=True)
class Girdi:
    dizin: int
    tohum: int
    yazmaclar: tuple[tuple[str, int], ...]      # (ad, değer): x0–x30, sp, q0–q31
    ortusme: str = ""                           # "x0=x1" / "x1=x0+8" …
    # GK-E4a: yapılı bellek ve yönlendirme (hepsi boşken girdi GK-E1'in taban girdisidir)
    kip: str = ""                               # tembel belleğin kipi: "" (karışım) / sifir / tek:<bayt> / …
    bellek: tuple = ()                          # ((devir, 8 bayt hizalı adres), sözcük): içeriği yönlendirilen bellek
    donus: tuple = ()                           # ((çağrı sırası, "x0" | "x1"), değer): yönlendirilen çağrı dönüşü
    koken: str = "taban"                        # taban / yapılı / kıyas / aralık / tuzak


def girdiler_uret(sabitler: tuple[int, ...], n: int = N_GIRDI, tohum: int = K2_TOHUM) -> list[Girdi]:
    """Çiftin iki tarafına birebir aynı verilen N girdi (G-6: bir kısmı örtüşen işaretçi taşır)."""
    sonuc = []
    ciftler = ((0, 1), (0, 2), (1, 2), (2, 3))
    for i in range(n):
        t = _h(tohum, "girdi", i)
        x = [karisim(tohum, ("x", i, r), sabitler) for r in range(8)]
        ortusme = ""
        if i % ORTUSME_ARALIGI == ORTUSME_ARALIGI - 1:
            a, b = ciftler[(i // ORTUSME_ARALIGI) % len(ciftler)]
            x[a] = bolge_isaretcisi(0)
            kayma = 0 if (i // ORTUSME_ARALIGI) % 2 == 0 else 8
            x[b] = x[a] + kayma
            ortusme = f"x{b}=x{a}" + (f"+{kayma}" if kayma else "")
        yaz = [(f"x{r}", x[r]) for r in range(8)]
        yaz += [(f"x{r}", _h(tohum, "r", i, r)) for r in range(8, 30)]
        yaz += [("x30", Y.DONUS_ADRESI), ("sp", Y.YIGIN_UST)]
        yaz += [(f"q{r}", kayan_karisim(tohum, ("v", i, r), sabitler)) for r in range(8)]
        yaz += [(f"q{r}", (_h(tohum, "q", i, r) << 64 | _h(tohum, "q2", i, r)) & MASKE128) for r in range(8, 32)]
        sonuc.append(Girdi(i, t, tuple(yaz), ortusme))
    return sonuc


def bellek_sozcugu(tohum: int, devir: int, adres: int, sabitler: tuple[int, ...]) -> int:
    """Tembel belleğin 8 baytlık hizalı sözcüğü: (girdi tohumu, çağrı devri, adres)'ten."""
    return karisim(tohum, ("bellek", devir, adres & ~7), sabitler)


# ---- GK-E4a: yapılı bellek (G-6). Kip, tembel belleğin her sözcüğünün nasıl doldurulacağını söyler.
UTF8_ORNEGI = "é€😀aß".encode("utf-8")                       # geçerli 2 / 3 / 4 / 1 / 2 baytlık diziler (12 bayt)
METIN_ORNEGI = b"select Ab_1 from t9 where x=42;\x00"       # yazdırılabilir metin + sonlandırıcı (32 bayt)
YAPILI_KIPLER = ("sifir", "tek:41", "tek:ff", "isaretci", "kucuk", "utf8", "metin", "")
_YAPILI_KUCUK = (1, 0, 2, 16, 3, 8)


def kip_sozcugu(kip: str, tohum: int, devir: int, adres: int, sabitler: tuple[int, ...]) -> int:
    """Tembel belleğin 8 baytlık hizalı sözcüğü, girdinin kipine göre (boş kip = GK-E1'in karışımı)."""
    adres &= ~7
    if not kip:
        return karisim(tohum, ("bellek", devir, adres), sabitler)
    if kip == "sifir":
        return 0
    if kip.startswith("tek:"):                  # tek tip bayt dizisi
        return int.from_bytes(bytes([int(kip[4:], 16)]) * 8, "little")
    if kip == "isaretci":                       # her sözcük geçerli bir bölge işaretçisi (iç işaretçi)
        v = _h(tohum, "kip_i", devir, adres)
        return bolge_isaretcisi(v % Y.BOLGE_SAYISI, ((v >> 8) % 32) * 8)
    if kip == "kucuk":                          # iki 32 bitlik küçük alan (sayaç, tür, bayrak)
        v = _h(tohum, "kip_k", devir, adres)
        return (v % 3) | (((v >> 8) % 3) << 32)
    dizi = UTF8_ORNEGI if kip == "utf8" else METIN_ORNEGI
    return int.from_bytes(bytes(dizi[(adres + k) % len(dizi)] for k in range(8)), "little")


def donus_uygula(etki: list[tuple[str, int]], kip: str, donus: dict, tohum: int, sira: int) -> list[tuple[str, int]]:
    """Çağrı etkisine girdinin kipini ve yönlendirilmiş dönüş değerlerini uygular (x0 = etki[0], x1 = etki[1])."""
    x0, x1 = etki[0][1], etki[1][1]
    if kip == "sifir":
        x0 = x1 = 0
    elif kip == "isaretci":
        x0 = bolge_isaretcisi(_h(tohum, "kip_d", sira) % Y.BOLGE_SAYISI)
    x0 = donus.get((sira, "x0"), x0)
    x1 = donus.get((sira, "x1"), x1)
    return [("x0", x0), ("x1", x1)] + list(etki[2:])


def _girdi_kur(i: int, tohum: int, x: list[int], sabitler: tuple[int, ...], **ek) -> Girdi:
    yaz = [(f"x{r}", x[r]) for r in range(8)]
    yaz += [(f"x{r}", _h(tohum, "r", i, r)) for r in range(8, 30)]
    yaz += [("x30", Y.DONUS_ADRESI), ("sp", Y.YIGIN_UST)]
    yaz += [(f"q{r}", kayan_karisim(tohum, ("v", i, r), sabitler)) for r in range(8)]
    yaz += [(f"q{r}", (_h(tohum, "q", i, r) << 64 | _h(tohum, "q2", i, r)) & MASKE128) for r in range(8, 32)]
    return Girdi(i, _h(tohum, "girdi", i), tuple(yaz), **ek)


def yapili_girdiler(sabitler: tuple[int, ...], tohum: int = K2_TOHUM, bas: int = N_GIRDI,
                    n: int = N_YAPILI) -> list[Girdi]:
    """Yapılı bellek girdileri: kip × yazmaç düzeni. Düzen 0: sekiz argüman sekiz ayrı bölgeyi gösterir;
    düzen 1: x0 / x1 işaretçi, kalanı küçük tamsayı (uzunluk, sayaç, bayrak)."""
    sonuc = []
    for k in range(n):
        kip = YAPILI_KIPLER[k % len(YAPILI_KIPLER)]
        if (k // len(YAPILI_KIPLER)) % 2 == 0:
            x = [bolge_isaretcisi(r) for r in range(8)]
        else:
            x = [bolge_isaretcisi(0), bolge_isaretcisi(1)] + [_YAPILI_KUCUK[(r + k) % len(_YAPILI_KUCUK)]
                                                              for r in range(6)]
        sonuc.append(_girdi_kur(bas + k, tohum, x, sabitler, kip=kip, koken="yapılı"))
    return sonuc


def cagri_etkisi(tohum: int, sira: int, sabitler: tuple[int, ...]) -> list[tuple[str, int]]:
    """Çağrı olayından sonra yazmaçlar: dönüş x0 / x1 / v0 ve bozulan çağrıda korunmayanlar."""
    yaz = [("x0", karisim(tohum, ("dönüş", sira, "x0"), sabitler)),
           ("x1", karisim(tohum, ("dönüş", sira, "x1"), sabitler)),
           ("q0", kayan_karisim(tohum, ("dönüş", sira, "v0"), sabitler))]
    yaz += [(r, _h(tohum, "boz", sira, r)) for r in BOZULAN_X if r not in ("x0", "x1")]
    yaz += [(r, (_h(tohum, "boz", sira, r) << 64 | _h(tohum, "boz2", sira, r)) & MASKE128) for r in BOZULAN_Q]
    return yaz


# ---------------------------------------------------------------- gözlem
@dataclass(frozen=True)
class Olay:
    tur: str                                    # çağrı | kuyruk | tuzak | dönüş
    hedef: str = ""                             # çağrı hedefinin kimliği ya da tuzak türü
    argumanlar: tuple[tuple[str, int], ...] = ()
    yazmalar: tuple[tuple[int, int], ...] = ()  # çerçeve dışı yazmalar (adres, bayt); önceki olaydan beri


@dataclass
class Gozlem:
    olaylar: list[Olay] = field(default_factory=list)
    son: str = ""                               # dönüş | tuzak | hükümsüz
    neden: str = ""
    donus: tuple[tuple[str, int], ...] = ()     # x0, x0_32, x1, x1_32, v0, v0_64, v0_32
    korunan: tuple[tuple[str, int], ...] = ()
    adim: int = 0
    disarida: tuple[str, ...] = ()              # küme dışı komut aileleri (hükümsüz nedeni)
    son_cagri: tuple[int, int, int] | None = None   # son çağrının yapay dönüşü (x0, x1, q0)
    kosulan: set = field(default_factory=set)   # gövdede yürütülen komut adresleri (kapsam kaydı)
    yonler: dict = field(default_factory=dict)  # koşullu dal / seçim adresi → görülen yönler
    # GK-E3: kuralların okuduğu alanlar (hükmü kendi başına değiştirmez)
    ozgun: bool = False                         # ürün yolunun özgün tarafı (D-son yalnız ona güvenir)
    donmez_dolayli: bool = False                # ``dönmez`` olayı ``blr``'den (D-son kapsamı dışı)
    okunan: set = field(default_factory=set)    # okunan tembel / görüntü verisi sözcükleri (8 bayt hizalı)
    tuzak_sozcugu: int | None = None            # bellek tuzağının adresi (8 bayt hizalı)
    tuzak_adresi: int | None = None             # GK-E4a: bellek tuzağının tam adresi (işaretçi onarımı)
    donmez_yerel: bool = False                  # GK-E5b (c-i): iz, yerel dönmez işleve çağrıda kesildi


def donus_kayitlari(x0: int, x1: int, q0: int) -> tuple[tuple[str, int], ...]:
    return (("x0", x0), ("x0_32", x0 & 0xFFFFFFFF), ("x1", x1), ("x1_32", x1 & 0xFFFFFFFF),
            ("v0", q0), ("v0_64", q0 & MASKE64), ("v0_32", q0 & 0xFFFFFFFF))


# ---------------------------------------------------------------- hüküm (saf)
@dataclass(frozen=True)
class Fark:
    kanal: str                                  # a | b | c | d | e
    olay: int                                   # farkın ilk görüldüğü olay dizini (dönüş = olay sayısı)
    ayrinti: str = ""


@dataclass(frozen=True)
class KuralBaglami:
    """GK-E3 kurallarının çiftten aldığı bilgi: nesne biçimi (``macho`` / ``elf``) ve nesne ↔ nesne
    kipinde iki nesnede TANIMLI simge adları (D-tablo yalnız içe aktarıma uygulanır)."""
    bicim: str | None = None
    tanimli: frozenset = frozenset()
    # GK-E5b (d) b-2: (özgün adres, yazmaç) → çağrılan giriş değerini okuyabilir mi (yalnız ürün yolu; yoksa None)
    yerel_canli: object = None


def gozlem_karsilastir(a: Gozlem, b: Gozlem, baglam: KuralBaglami | None = None,
                       kurallar: list | None = None) -> list[Fark]:
    """Aynı girdideki iki gözlemin kanal kanal farkları (ilk kesin fark ve bütün arayüz farkları).

    GK-E3: dönmez çağrı kuralı (D-tablo, D-son) yalnız karar vericiyse uygulanır: kuralsız
    karşılaştırma kuralın noktasında ya da sonrasında bir fark verirdi; o zaman noktadan önceki
    farklar kalır. Bellek tuzağı kuralı son olaydaki tuzak sınıfı farkını kapatır. Uygulanan kural
    ``kurallar``'a eklenir."""
    if DONMEZ_CAGRI_KURALI:
        k, kural = _donmez_noktasi(a, b, baglam)
        if k is not None:
            ham = _farklar(a, b, False, None, baglam)
            if any(f.olay >= k for f in ham):
                if kurallar is not None:
                    kurallar.append(kural)
                return [f for f in ham if f.olay < k]
    return _farklar(a, b, BELLEK_TUZAGI_KURALI, kurallar, baglam)


def _farklar(a: Gozlem, b: Gozlem, tuzak: bool, kurallar: list | None,
             baglam: KuralBaglami | None = None) -> list[Fark]:
    farklar: list[Fark] = []
    for i, (oa, ob) in enumerate(zip(a.olaylar, b.olaylar)):
        if (oa.tur, oa.hedef) != (ob.tur, ob.hedef) and not kuyruk_cagri_es(a, b, i):
            if tuzak and tuzak_es(a, b, i):
                if kurallar is not None:
                    kurallar.append(KURAL_TUZAK)
                return farklar
            return farklar + [Fark("a", i, f"{oa.tur}:{oa.hedef} ↔ {ob.tur}:{ob.hedef}")]
        if oa.yazmalar != ob.yazmalar:
            return farklar + [Fark("c", i, f"{len(oa.yazmalar)} ↔ {len(ob.yazmalar)} bayt")]
        ya, yb = dict(oa.argumanlar), dict(ob.argumanlar)
        fark = [r for r in ya if ya[r] != yb.get(r)]
        if fark and ARAYUZ_B_KURALI and oa.tur in _CAGRI_TURLERI:
            # GK-E5b (d) b-1: belgeli içe aktarılan argüman dışı yazmaçları okumaz; yalnız argüman farkı kayıttır
            arguman = belgeli_arguman_yazmaclari(oa.hedef, baglam)
            if arguman is not None and any(r not in arguman for r in fark):
                KURAL_SAYACI[KURAL_ARAYUZ_B] += 1
                fark = [r for r in fark if r in arguman]
        if (fark and ARAYUZ_YEREL_KURALI and oa.tur in _CAGRI_TURLERI and baglam is not None
                and baglam.yerel_canli is not None and oa.hedef.startswith(YEREL_HEDEF_ONEKI)):
            # GK-E5b (d) b-2: yerel çağrılan bu yazmacın giriş değerini hiçbir yoldan okumuyorsa fark kayıt olmaz
            adres = int(oa.hedef[len(YEREL_HEDEF_ONEKI):], 16)
            kalan = [r for r in fark if baglam.yerel_canli(adres, r)]
            if len(kalan) != len(fark):
                KURAL_SAYACI[KURAL_ARAYUZ_YEREL] += 1
                fark = kalan
        if fark:
            farklar.append(Fark("b", i, f"{oa.hedef}:" + ",".join(fark)))
    if len(a.olaylar) != len(b.olaylar) or a.son != b.son:
        i = min(len(a.olaylar), len(b.olaylar))
        uzun = a.olaylar if len(a.olaylar) > len(b.olaylar) else b.olaylar
        fazla = f"; fazla: {uzun[i].tur}:{uzun[i].hedef}" if i < len(uzun) else ""
        return farklar + [Fark("a", i, f"olay sayısı {len(a.olaylar)} ↔ {len(b.olaylar)}; son {a.son} ↔ {b.son}"
                                       + fazla)]
    n = len(a.olaylar)
    if a.son == "dönüş":
        ka, kb = dict(a.korunan), dict(b.korunan)
        fark = [r for r in ka if ka[r] != kb.get(r)]
        if fark:
            return farklar + [Fark("e", n, ",".join(fark))]
        da, db = dict(a.donus), dict(b.donus)
        fark = [r for r in da if da[r] != db.get(r)]
        if fark:
            farklar.append(Fark("d", n, ",".join(fark)))
    return farklar


KESIN_KANALLAR = frozenset("ace")


def _cagri_donusu_mu(g: Gozlem) -> bool:
    """Dönüş yazmaçları son çağrının yapay dönüşüyle aynı mı (``bl`` + hemen dönüş)."""
    if g.son_cagri is None:
        return False
    d = dict(g.donus)
    return (d.get("x0"), d.get("x1"), d.get("v0")) == g.son_cagri


def kuyruk_cagri_es(a: Gozlem, b: Gozlem, i: int) -> bool:
    """GK-E2 kuralı (dar): ``i``. olay bir tarafta ``kuyruk X``, öbüründe ``çağrı X``; iki izde de
    ondan sonra yalnız ``dönüş`` var; çağrı tarafının dönüşü araya çerçeve dışı yazma girmeden ve
    dönüş yazmaçları (x0, x1, v0) çağrının yapay dönüşüyle aynı. Hedefler aynı olmalı."""
    if not KUYRUK_CAGRI_KURALI:
        return False
    oa, ob = a.olaylar[i], b.olaylar[i]
    if {oa.tur, ob.tur} != {"kuyruk", "çağrı"} or oa.hedef != ob.hedef:
        return False
    if not (len(a.olaylar) == len(b.olaylar) == i + 2 and a.son == b.son == "dönüş"):
        return False
    if a.olaylar[i + 1].tur != "dönüş" or b.olaylar[i + 1].tur != "dönüş":
        return False
    cagri = a if oa.tur == "çağrı" else b
    return not cagri.olaylar[i + 1].yazmalar and _cagri_donusu_mu(cagri)


# ---------------------------------------------------------------- GK-E3 kuralları (saf; ön kayıt §2)
_CAGRI_TURLERI = ("çağrı", "kuyruk")
_KAYAN_TIPLER = ("float", "double")


def _belgeli_yazmaclar(ad: str, bicim: str) -> tuple[str, ...] | None:
    """Belgeli dönmez kaydın parametre yazmaçları (``x0``…``x(n−1)``); değişken argümanlı, kayan
    parametreli ya da takma ad kayıtta ``None`` (16 argüman yazmacının hepsi karşılaştırılır)."""
    kayit = IT.ara(ad, kk._NESNE_IMZA_BICIMI.get(bicim))
    if kayit is None or kayit.degisken or kayit.temel is not None or kayit.parametre_sayisi > len(ARGUMAN_X):
        return None
    if any(t in p for p in kayit.parametreler for t in _KAYAN_TIPLER):
        return None
    return ARGUMAN_X[:kayit.parametre_sayisi]


def belgeli_arguman_yazmaclari(hedef: str, baglam: KuralBaglami | None) -> tuple[str, ...] | None:
    """GK-E5b (d) b-1: ``hedef`` belgeli, değişken argümansız bir İÇE AKTARILAN işlevse argüman yazmaçları
    (``x0``…``x(n−1)``); kural uygulanamıyorsa ``None`` (biçim bilinmiyor, ad nesnede tanımlı, tabloda yok,
    değişken argümanlı / takma ad / kayan parametreli / 8'den çok parametreli, tek yazmaçlık olmayan tip)."""
    if baglam is None or not baglam.bicim or hedef in baglam.tanimli:
        return None
    yazmaclar = _belgeli_yazmaclar(hedef, baglam.bicim)
    if yazmaclar is None:
        return None
    kayit = IT.ara(hedef, kk._NESNE_IMZA_BICIMI.get(baglam.bicim))
    if kayit is None or not all("*" in p or p in TEK_YAZMAC_TIPLERI for p in kayit.parametreler):
        return None
    return yazmaclar


def donmez_tablo_es(oa: Olay, ob: Olay, baglam: KuralBaglami | None) -> bool:
    """D-tablo: iki tarafta aynı belgeli dönmez içe aktarıma çağrı / kuyruk; yazmalar ve belgeli
    parametreler eşit (GK-D4'ün listesi: ``karsilastir_komut.belgeli_donmez_ad``; tek tanım)."""
    if baglam is None or not baglam.bicim:
        return False
    if oa.tur not in _CAGRI_TURLERI or ob.tur not in _CAGRI_TURLERI or oa.hedef != ob.hedef:
        return False
    if oa.yazmalar != ob.yazmalar or oa.hedef in baglam.tanimli:
        return False
    if not kk.belgeli_donmez_ad(oa.hedef, baglam.bicim):
        return False
    yazmaclar = _belgeli_yazmaclar(oa.hedef, baglam.bicim)
    if yazmaclar is None:
        return oa.argumanlar == ob.argumanlar
    da, db = dict(oa.argumanlar), dict(ob.argumanlar)
    return all(r in da and da[r] == db.get(r) for r in yazmaclar)


def donmez_son_es(a: Gozlem, b: Gozlem, i: int) -> bool:
    """D-son: bir tarafın (ürün yolunda yalnız özgün) izi ``i``. olayda ``çağrı X`` + ``dönmez`` (doğrudan
    ``bl``, gövdenin son sözcüğü) ile biter; öbürü ``i``. olayda ``çağrı X`` / ``kuyruk X``; 16 argüman
    yazmacı ve çerçeve dışı yazmalar birebir eşit; X ``öz+`` değil."""
    for s, t in ((a, b), (b, a)):
        if not (s.ozgun or not t.ozgun):
            continue
        if s.son != "dönmez" or s.donmez_dolayli or len(s.olaylar) != i + 2 or i >= len(t.olaylar):
            continue
        os_, ot = s.olaylar[i], t.olaylar[i]
        if os_.tur != "çağrı" or s.olaylar[i + 1].tur != "dönmez":
            continue
        if ot.tur not in _CAGRI_TURLERI or ot.hedef != os_.hedef or os_.hedef.startswith("öz+"):
            continue
        if ot.argumanlar == os_.argumanlar and ot.yazmalar == os_.yazmalar:
            return True
    return False


def _donmez_noktasi(a: Gozlem, b: Gozlem, baglam: KuralBaglami | None) -> tuple[int | None, str]:
    """Olaylar eşitken ilk D-tablo / D-son noktası (D-tablo önce)."""
    for i, (oa, ob) in enumerate(zip(a.olaylar, b.olaylar)):
        if donmez_tablo_es(oa, ob, baglam):
            return i, KURAL_D_TABLO
        if donmez_son_es(a, b, i):
            return i, KURAL_D_SON
        if (oa.tur, oa.hedef) != (ob.tur, ob.hedef) or oa.yazmalar != ob.yazmalar:
            return None, ""
    return None, ""


def tuzak_es(a: Gozlem, b: Gozlem, i: int) -> bool:
    """Bellek tuzağı kuralı: iki iz de ``i``. (son) olayda farklı sınıflı bellek tuzağıyla biter, tuzak
    olayının yazmaları eşit ve okuma kümesi koşulu tutar (her tarafın okuduğu sözcükler öbürünün
    okuduklarıyla tuzak sözcüğünün birleşiminde)."""
    if not BELLEK_TUZAGI_KURALI:
        return False
    if not (a.son == b.son == "tuzak" and len(a.olaylar) == len(b.olaylar) == i + 1):
        return False
    oa, ob = a.olaylar[i], b.olaylar[i]
    if oa.tur != "tuzak" or ob.tur != "tuzak" or oa.hedef == ob.hedef:
        return False
    if oa.hedef not in BELLEK_TUZAKLARI or ob.hedef not in BELLEK_TUZAKLARI:
        return False
    if oa.yazmalar != ob.yazmalar or a.tuzak_sozcugu is None or b.tuzak_sozcugu is None:
        return False
    return a.okunan <= (b.okunan | {b.tuzak_sozcugu}) and b.okunan <= (a.okunan | {a.tuzak_sozcugu})


@dataclass
class CiftHukmu:
    hukum: str
    neden: str = ""
    kanal: str = ""
    girdi: int | None = None                    # karşı örnek girdinin dizini
    olay: int | None = None
    ayrinti: str = ""
    arayuz: list = field(default_factory=list)  # [(girdi, kanal, ayrıntı)] — fark_var_arayuz kayıtları
    girdi_sayisi: int = 0
    adim: int = 0
    sure_sn: float = 0.0
    disarida: tuple[str, ...] = ()
    kapsam: dict = field(default_factory=dict)  # GK-E2 kalem 6: kayıt (kapı değil)
    kural: dict = field(default_factory=dict)   # GK-E3: kural adı → karar verdiği girdi sayısı

    def sozluk(self) -> dict:
        return {"hukum": self.hukum, "neden": self.neden, "kanal": self.kanal, "girdi": self.girdi,
                "olay": self.olay, "ayrinti": self.ayrinti, "arayuz": self.arayuz[:8],
                "arayuz_sayisi": len(self.arayuz), "girdi_sayisi": self.girdi_sayisi, "adim": self.adim,
                "sure_sn": round(self.sure_sn, 3), "disarida": list(self.disarida), "kapsam": self.kapsam,
                "kural": dict(self.kural)}


class HukumBirikimi:
    """Girdiler sırayla eklenir; ilk hükümsüz ya da ilk kesin fark hükmü verir (belirlenimci)."""

    def __init__(self, baglam: KuralBaglami | None = None) -> None:
        self.arayuz: list = []
        self.girdi = 0
        self.adim = 0
        self.bitti: CiftHukmu | None = None
        self.baglam = baglam
        self.kural: dict[str, int] = {}

    def ekle(self, dizin: int, a: Gozlem, b: Gozlem | None) -> CiftHukmu | None:
        self.adim += a.adim + (b.adim if b else 0)
        for g in (a, b):
            if g is not None and g.son == HUKUMSUZ:
                self.bitti = CiftHukmu(HUKUMSUZ, g.neden, girdi=dizin, disarida=g.disarida)
                return self.bitti
        self.girdi += 1
        kurallar: list[str] = []
        farklar = gozlem_karsilastir(a, b, self.baglam, kurallar)
        for k in kurallar:
            self.kural[k] = self.kural.get(k, 0) + 1
        for f in farklar:
            if f.kanal in KESIN_KANALLAR:
                self.bitti = CiftHukmu(FARK_VAR, f"kanal {f.kanal}", f.kanal, dizin, f.olay, f.ayrinti)
                self.bitti.kural = dict(self.kural)
                return self.bitti
            self.arayuz.append((dizin, f.kanal, f.ayrinti))
        return None

    def sonuc(self) -> CiftHukmu:
        h = self.bitti
        if h is None:
            if self.arayuz:
                d, k, ayr = self.arayuz[0]
                h = CiftHukmu(FARK_VAR_ARAYUZ, f"kanal {k}", k, d, None, ayr)
            elif self.kural.get(KURAL_TUZAK):
                h = CiftHukmu(FARK_YOK_TUZAK, f"{self.girdi} girdi, fark bulunamadı; "
                                              f"{self.kural[KURAL_TUZAK]} girdi iki taraf bellek tuzağıyla kapandı")
            else:
                h = CiftHukmu(FARK_YOK, f"{self.girdi} girdi, fark bulunamadı")
        h.kural = dict(self.kural)
        h.arayuz = self.arayuz
        h.girdi_sayisi = self.girdi
        h.adim = self.adim
        return h


# ---------------------------------------------------------------- GK-E4a: yönlendirilmiş üreteç (saf)
# Yöntem (SMT yok, yeni bağımlılık yok): öykünme sırasında her karşılaştırmanın işlenenleri okunur; işlenenin
# değeri o çalıştırmaya verilen kaynaklarda (argüman yazmacı, tembel bellekten yüklenen sözcük, çağrı dönüşü)
# aranır ("girdi ↔ durum eşleşmesi"); bulunan kaynağa öbür işlenen ve komşuları yazılarak yeni girdi kurulur.
# Yeni girdi iki tarafa birebir aynı verilir; gözlem modeli değişmez. Yanlış kaynak eşleşmesi yalnız bütçe
# harcar, hüküm üretmez.
def _maske(g: int) -> int:
    return (1 << g) - 1


def _isaret_genislet(v: int, bit: int, g: int) -> int:
    v &= _maske(bit)
    return (v | (_maske(g) ^ _maske(bit))) if (v >> (bit - 1)) & 1 else v


def bit_maskesi(sf: int, n: int, immr: int, imms: int) -> int | None:
    """AArch64 mantık anlığının (N, immr, imms) açılımı; geçersiz kodlamada ``None``."""
    birlesik = (n << 6) | (~imms & 0x3F)
    if birlesik == 0:
        return None
    boy = 1 << (birlesik.bit_length() - 1)
    if boy > (64 if sf else 32):
        return None
    s, r = imms & (boy - 1), immr & (boy - 1)
    if s == boy - 1:
        return None
    oge = (1 << (s + 1)) - 1
    oge = ((oge >> r) | (oge << (boy - r))) & ((1 << boy) - 1)
    deger = 0
    for k in range(0, 64 if sf else 32, boy):
        deger |= oge << k
    return deger


def kiyas_coz(w: int) -> tuple | None:
    """Karşılaştırma benzeri komutun çözümü: ``(tür, genişlik, Rn, ikinci)`` ya da ``None``.

    tür ``kiyas`` (ikinci = ("imm", değer) | ("reg", Rm, genişletme)): cmp / cmn / subs / adds (anlık),
    cmp (yazmaç), ccmp / ccmn; ``sifir``: cbz / cbnz; ``bit`` (ikinci = bit): tbz / tbnz;
    ``maske`` (ikinci = maske): tst (anlık)."""
    g = 64 if w >> 31 else 32
    if (w & 0x7E000000) == 0x34000000:
        return ("sifir", g, w & 31, None)
    if (w & 0x7E000000) == 0x36000000:
        return ("bit", 64, w & 31, ((w >> 31) << 5) | ((w >> 19) & 31))
    rn = (w >> 5) & 31
    if (w & 0x1F800000) == 0x11000000 and (w >> 29) & 1:
        if rn == 31:                                # sp ile karşılaştırma: kaynak aranmaz
            return None
        imm = ((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0)
        return ("kiyas", g, rn, ("imm", imm if (w >> 30) & 1 else (-imm) & _maske(g)))
    if (w & 0x1F200000) == 0x0B000000 and ((w >> 29) & 3) == 3:
        if (w >> 10) & 0x3F:                        # kaydırmalı işlenen
            return None
        return ("kiyas", g, rn, ("reg", (w >> 16) & 31, None))
    if (w & 0x1F200000) == 0x0B200000 and ((w >> 29) & 3) == 3:
        if (w >> 10) & 7 or rn == 31:
            return None
        return ("kiyas", g, rn, ("reg", (w >> 16) & 31, (w >> 13) & 7))
    if (w & 0x1FE00410) == 0x1A400000 and (w >> 29) & 1:
        if (w >> 11) & 1:
            imm = (w >> 16) & 31
            return ("kiyas", g, rn, ("imm", imm if (w >> 30) & 1 else (-imm) & _maske(g)))
        if (w >> 30) & 1:
            return ("kiyas", g, rn, ("reg", (w >> 16) & 31, None))
        return None
    if (w & 0x1F800000) == 0x12000000 and ((w >> 29) & 3) == 3:
        m = bit_maskesi(w >> 31, (w >> 22) & 1, (w >> 16) & 0x3F, (w >> 10) & 0x3F)
        return None if m is None or rn == 31 else ("maske", g, rn, m)
    return None


def islenen_genislet(v: int, secenek: int | None) -> int:
    """Genişletmeli yazmaç işleneninin değeri (uxtb … sxtx)."""
    if secenek is None or secenek in (3, 7):
        return v
    bit = (8, 16, 32)[secenek & 3]
    return _isaret_genislet(v, bit, 64) if secenek & 4 else v & _maske(bit)


KIYAS_HEDEFLERI = {"kiyas": ("0", "-1", "+1"), "sifir": ("0", "n"), "bit": ("b0", "b1"), "maske": ("m0", "m1")}


def kiyas_etiketi(tur: str, g: int, a: int, b: int, ek) -> str:
    """Karşılaştırma olayının değer düzeyi kapsam etiketi (G-8: eşitlik ve ±1)."""
    if tur == "kiyas":
        d = (a - b) & _maske(g)
        return "0" if d == 0 else "+1" if d == 1 else "-1" if d == _maske(g) else ("<" if a < b else ">")
    if tur == "sifir":
        return "0" if a == 0 else "n"
    if tur == "bit":
        return "b1" if (a >> ek) & 1 else "b0"
    return "m1" if a & ek else "m0"


@dataclass
class Iz:
    """Bir çalıştırmanın üretece verdiği kayıt (yalnız gövdedeki komutlar)."""
    kiyas: list = field(default_factory=list)       # (pc, tür, genişlik, a, b, ek, b_yazmaç_mı)
    yukleme: list = field(default_factory=list)     # (devir, adres, boyut, değer): tembel bellekten taze yükleme
    donus: list = field(default_factory=list)       # (çağrı sırası, x0, x1)


def yonlendir(girdi: Girdi, kaynak: tuple, bit: int, deger: int, sabitler: tuple[int, ...], koken: str) -> Girdi:
    """``girdi``'nin kopyası; ``kaynak``'ın alt ``bit`` biti ``deger`` olur (öbür her şey aynı kalır)."""
    m = _maske(bit)
    deger &= m
    if kaynak[0] == "x":
        ad = f"x{kaynak[1]}"
        yaz = tuple((r, (v & ~m & MASKE64) | deger) if r == ad else (r, v) for r, v in girdi.yazmaclar)
        return replace(girdi, yazmaclar=yaz, koken=koken)
    if kaynak[0] == "donus":
        d = dict(girdi.donus)
        anahtar = (kaynak[1], kaynak[2])
        d[anahtar] = (d.get(anahtar, 0) & ~m & MASKE64) | deger if bit < 64 else deger
        return replace(girdi, donus=tuple(sorted(d.items())), koken=koken)
    _, devir, adres, _boyut = kaynak
    d = dict(girdi.bellek)
    for k in range(bit // 8):
        a = adres + k
        anahtar = (devir, a & ~7)
        soz = d.get(anahtar)
        if soz is None:
            soz = kip_sozcugu(girdi.kip, girdi.tohum, devir, a, sabitler)
        kay = 8 * (a & 7)
        d[anahtar] = (soz & ~(0xFF << kay) & MASKE64) | (((deger >> (8 * k)) & 0xFF) << kay)
    return replace(girdi, bellek=tuple(sorted(d.items())), koken=koken)


def girdi_imzasi(g: Girdi) -> tuple:
    return (g.tohum, g.yazmaclar[:8], g.kip, g.bellek, g.donus)


class Uretec:
    """Kapsam geri beslemeli, belirlenimci girdi üreteci (çift başına bir tane; iki tarafın izini alır)."""

    def __init__(self, sabitler: tuple[int, ...], n_yonlu: int = N_YONLU) -> None:
        self.sabitler = sabitler
        self.kucuk = tuple(c for c in sabitler if 0 < c <= KUCUK_SABIT_UST)[:KUCUK_SABIT_SAYISI]
        self.n_yonlu = n_yonlu
        self.isabet: dict[tuple, set] = {}                  # (taraf, pc) → görülen etiketler
        self.tur: dict[tuple, str] = {}                     # (taraf, pc) → karşılaştırma türü
        self.deneme: collections.Counter = collections.Counter()
        self.kuyruk: collections.deque = collections.deque()
        self.imzalar: set = set()
        self.uretilen = 0
        self.sayim: collections.Counter = collections.Counter()

    # ---- kaynak arama
    def _adaylar(self, girdi: Girdi, iz: Iz) -> list[tuple[tuple, int, int]]:
        """(kaynak, değer, bit) — en yakın yükleme önce, sonra çağrı dönüşleri, sonra argüman yazmaçları."""
        adaylar, gorulen = [], set()
        for devir, adres, boyut, v in reversed(iz.yukleme[-KAYNAK_ARAMA:]):
            k = ("bellek", devir, adres, boyut)
            if k not in gorulen:
                gorulen.add(k)
                adaylar.append((k, v, 8 * boyut))
        for sira, x0, x1 in reversed(iz.donus):
            adaylar.append((("donus", sira, "x0"), x0, 64))
            adaylar.append((("donus", sira, "x1"), x1, 64))
        yaz = dict(girdi.yazmaclar[:8])
        adaylar.extend((("x", r), yaz[f"x{r}"], 64) for r in range(8))
        return adaylar

    def kaynak_bul(self, girdi: Girdi, iz: Iz, deger: int, g: int) -> list[tuple[tuple, int, int]]:
        """``deger``'i (g bit) taşıyan kaynaklar: ``(kaynak, bit, fark)``; işlenen = kaynak + fark (mod 2^bit).
        Önce birebir (ve işaret genişletmeli) eşleşme; yoksa işlevin küçük sabitleriyle doğrusal eşleşme."""
        deger &= _maske(g)
        adaylar = self._adaylar(girdi, iz)
        bulunan = []
        for kaynak, sv, sb in adaylar:
            bit = min(sb, g)
            alt = sv & _maske(bit)
            if alt == deger or (bit < g and _isaret_genislet(alt, bit, g) == deger):
                bulunan.append((kaynak, bit, 0))
                if len(bulunan) >= 2:
                    return bulunan
        if bulunan:
            return bulunan
        for kaynak, sv, sb in adaylar:
            bit = min(sb, g)
            if bit < 16:
                continue
            for c in self.kucuk:
                if ((sv - c) & _maske(bit)) == deger:
                    return [(kaynak, bit, -c)]
                if ((sv + c) & _maske(bit)) == deger:
                    return [(kaynak, bit, c)]
        return []

    # ---- öneri
    def _ekle(self, yeni: Girdi, tur: str) -> bool:
        imza = girdi_imzasi(yeni)
        if imza in self.imzalar or self.uretilen + len(self.kuyruk) >= self.n_yonlu:
            return False
        self.imzalar.add(imza)
        self.kuyruk.append(yeni)
        self.sayim["öneri:" + tur] += 1
        return True

    def _hedefe(self, girdi: Girdi, iz: Iz, islenen: int, g: int, hedef: int, koken: str) -> bool:
        """``islenen``'in kaynağını bulup işlenen ``hedef`` olacak biçimde yeni girdi önerir."""
        for kaynak, bit, fark in self.kaynak_bul(girdi, iz, islenen, g)[:1]:
            return self._ekle(yonlendir(girdi, kaynak, bit, hedef - fark, self.sabitler, koken), koken)
        return False

    def gozle(self, taraf: str, girdi: Girdi, iz: Iz, gozlem: Gozlem) -> None:
        """Bir tarafın bir çalıştırmasını işler: değer düzeyi kapsamı günceller, eksik hedeflere girdi önerir."""
        self.imzalar.add(girdi_imzasi(girdi))
        ilk: dict[int, tuple] = {}
        for olay in iz.kiyas:
            pc, tur, g, a, b, ek, _ = olay
            self.isabet.setdefault((taraf, pc), set()).add(kiyas_etiketi(tur, g, a, b, ek))
            self.tur[(taraf, pc)] = tur
            ilk.setdefault(pc, olay)
        if YONLU_KIYAS:
            for pc, (_, tur, g, a, b, ek, b_yazmac) in ilk.items():
                gorulen = self.isabet[(taraf, pc)]
                for h in KIYAS_HEDEFLERI[tur]:
                    anahtar = (taraf, pc, h)
                    if h in gorulen or self.deneme[anahtar] >= HEDEF_DENEME:
                        continue
                    if tur == "kiyas":
                        d = {"0": 0, "-1": -1, "+1": 1}[h]
                        tamam = self._hedefe(girdi, iz, a, g, b + d, "kıyas")
                        if not tamam and b_yazmac:
                            tamam = self._hedefe(girdi, iz, b, g, a - d, "kıyas")
                    elif tur == "sifir":
                        dolu = bolge_isaretcisi(_h("sıfır", pc) % Y.BOLGE_SAYISI) if g == 64 else 1
                        tamam = self._hedefe(girdi, iz, a, g, 0 if h == "0" else dolu, "kıyas")
                    elif tur == "bit":
                        tamam = self._hedefe(girdi, iz, a, 64, a ^ (1 << ek), "kıyas")
                    else:
                        tamam = self._hedefe(girdi, iz, a, g, (a & ~ek) if h == "m0" else (a | ek), "kıyas")
                    if tamam:
                        self.deneme[anahtar] += 1
                # küçük aralık denetimi (``switch`` tablosu, numaralı tür): 0 … n arası değerler bir kez taranır
                anahtar = (taraf, pc, "aralık")
                if tur == "kiyas" and not b_yazmac and 1 < b <= ARALIK_UST and not self.deneme[anahtar]:
                    adim = max(1, (b + 1) // ARALIK_SINIRI)
                    for v in range(0, b + 1, adim):
                        if self._hedefe(girdi, iz, a, g, v, "aralık"):
                            self.deneme[anahtar] += 1
                    self.deneme[anahtar] += 1
        if TUZAK_ONARIMI and gozlem.son == "tuzak" and gozlem.tuzak_adresi is not None:
            self.sayim["tuzakla_biten:" + taraf] += 1
            for kaynak, sv, sb in self._adaylar(girdi, iz):
                if sb == 64 and TUZAK_ALT <= gozlem.tuzak_adresi - sv < TUZAK_UST:
                    if self.deneme[("tuzak", kaynak)] < TUZAK_DENEME:
                        hedef = bolge_isaretcisi(_h("tuzak", kaynak) % Y.BOLGE_SAYISI)
                        if self._ekle(yonlendir(girdi, kaynak, 64, hedef, self.sabitler, "tuzak"), "tuzak"):
                            self.deneme[("tuzak", kaynak)] += 1
                    break

    def sonraki(self, dizin: int) -> Girdi | None:
        if not self.kuyruk or self.uretilen >= self.n_yonlu:
            return None
        self.uretilen += 1
        g = self.kuyruk.popleft()
        self.sayim["koşulan:" + g.koken] += 1
        return replace(g, dizin=dizin)

    def ozet(self) -> dict:
        nokta = collections.Counter()
        tam = collections.Counter()
        for (taraf, pc), gorulen in self.isabet.items():
            nokta[taraf] += 1
            tam[taraf] += all(h in gorulen for h in KIYAS_HEDEFLERI[self.tur[(taraf, pc)]])
        return {"yonlu": self.uretilen, "sayim": dict(sorted(self.sayim.items())),
                "kiyas_noktasi": dict(nokta), "kiyas_tam": dict(tam)}


# Ölçüm betiklerinin "önce → sonra" ve adım adım katkı koşuları için (tek tanım): adım → dört anahtar
URETEC_ADIMLARI = {                 # (YAPILI_BELLEK, YONLU_KIYAS, TUZAK_ONARIMI, KAPSAM_KAPISI)
    "once": (False, False, False, False),       # GK-E3'ün motoru
    "yapili": (True, False, False, False),
    "kiyas": (True, True, False, False),
    "tuzak": (True, True, True, False),         # üretecin tamamı, kapı kapalı
    "kapi": (True, True, True, True),           # öntanım
}


def uretec_ayarla(adim: str) -> None:
    global YAPILI_BELLEK, YONLU_KIYAS, TUZAK_ONARIMI, KAPSAM_KAPISI
    YAPILI_BELLEK, YONLU_KIYAS, TUZAK_ONARIMI, KAPSAM_KAPISI = URETEC_ADIMLARI[adim]


def kapsam_karari(kapsam: dict) -> str:
    """Kapsam kapısı (G-8; saf): ``fark_yok`` için iki tarafta komut kapsamı ve iki yönü görülen koşullu
    (dal + koşullu seçim; A-47) payı eşiğin üstünde olmalı. Tutmuyorsa nedeni döner; tutuyorsa boş."""
    eksik = []
    for olcu, esik in (("komut", KAPSAM_KOMUT_ESIGI), ("dal", KAPSAM_DAL_ESIGI)):
        degerler = [kapsam[t][olcu] for t in ("a", "b") if kapsam.get(t, {}).get(olcu) is not None]
        if degerler and min(degerler) < esik:
            eksik.append(f"{olcu} {min(degerler):.2f} < {esik:.2f}")
    return "; ".join(eksik)


# ---------------------------------------------------------------- bellek sınıfları
KOD, SABIT, CERCEVE, TEMBEL, BOS, ESLENMEMIS = "kod", "sabit", "çerçeve", "tembel", "boş_sayfa", "eşlenmemiş"
BELLEK_TUZAKLARI = frozenset((BOS, ESLENMEMIS))     # GK-E3: bellek erişim tuzakları (salt okunur yazma ayrı)


def bellek_sinifi(adres: int, yer: Y.Yerlesim, sabitler: list[tuple[int, int]], goruntu=None) -> str:
    if adres < Y.BOS_SAYFA_SINIRI:
        return BOS
    if yer.taban <= adres < yer.son:
        return KOD
    if goruntu is not None:
        s = goruntu.sinif(adres)
        if s is not None:
            return s
    if Y.SABIT_TABANI <= adres < Y.GOT_SINIRI:
        for bas, son in sabitler:
            if bas <= adres < son:
                return SABIT
        return ESLENMEMIS
    if Y.YIGIN_ALT <= adres < Y.YIGIN_UST:
        return CERCEVE
    if (Y.DIS_TABANI <= adres < Y.DIS_SINIRI or Y.YEREL_VERI_TABANI <= adres < Y.YEREL_VERI_SINIRI
            or Y.BOLGE_TABANI <= adres < Y.BOLGE_SINIRI or Y.YIGIN_UST <= adres < Y.GELEN_ARGUMAN_SINIRI):
        return TEMBEL
    return ESLENMEMIS


# ---------------------------------------------------------------- Ghidra (PyGhidra) tarafı
class OykunucuYok(RuntimeError):
    """PyGhidra / Ghidra yok: öykünme yapılamaz (uydurma sonuç verilmez)."""


class _Durdur(Exception):
    pass


def oykunucu_var() -> bool:
    try:
        import pyghidra  # noqa: F401
    except Exception:
        return False
    return GHIDRA_DIZINI.is_dir()


_DIL = None
_GERI_SINIFI = None


def _baslat():
    """JVM'i ürünün yoluyla başlatır (``_ensure_pyghidra_started``); dili ve geri çağrı sınıfını kurar."""
    global _DIL, _GERI_SINIFI
    if _DIL is not None:
        return _DIL
    if not oykunucu_var():
        raise OykunucuYok("PyGhidra ya da Ghidra yok")
    from karadul.ghidra.headless import _ensure_pyghidra_started
    _ensure_pyghidra_started(GHIDRA_DIZINI, heap_mb=2048)
    import jpype
    from jpype import JImplements, JOverride
    from ghidra.program.util import DefaultLanguageService
    from ghidra.program.model.lang import LanguageID

    @JImplements("ghidra.pcode.emu.PcodeEmulationCallbacks", deferred=False)
    class Geri:
        """Bütün yöntemler açıkça yazılı (JPype vekili arayüzün default yöntemini çağıramıyor)."""

        def __init__(self) -> None:
            self.kosu = None

        @JOverride
        def emulatorCreated(self, *a): pass
        @JOverride
        def sharedStateCreated(self, *a): pass
        @JOverride
        def threadCreated(self, *a): pass
        @JOverride
        def getInject(self, *a): return None
        @JOverride
        def beforeExecuteInject(self, *a): pass
        @JOverride
        def afterExecuteInject(self, *a): pass
        @JOverride
        def beforeDecodeInstruction(self, *a): pass
        @JOverride
        def beforeExecuteInstruction(self, *a): pass
        @JOverride
        def afterExecuteInstruction(self, *a): pass
        @JOverride
        def beforeStepOp(self, *a): pass
        @JOverride
        def afterStepOp(self, *a): pass

        @JOverride
        def beforeLoad(self, thread, op, space, offset, size):
            self.kosu.yukleme(int(thread.getArithmetic().toLong(offset, _AMAC_YUKLE)), int(size))

        @JOverride
        def afterLoad(self, *a): pass

        @JOverride
        def beforeStore(self, thread, op, space, offset, size, value):
            self.kosu.saklama(int(thread.getArithmetic().toLong(offset, _AMAC_SAKLA)), int(size),
                              bytes(int(x) & 0xFF for x in value))

        @JOverride
        def afterStore(self, *a): pass
        @JOverride
        def afterBranch(self, *a): pass
        @JOverride
        def handleMissingUserop(self, *a): return False
        @JOverride
        def dataWritten(self, *a): pass
        @JOverride
        def delegateDataWritten(self, *a): pass

        @JOverride
        def readUninitialized(self, *a):
            return 0 if len(a) == 6 else a[2]

        @JOverride
        def delegateReadUninitialized(self, *a):
            return 0 if len(a) == 6 else a[2]

        @JOverride
        def wrapFor(self, thread):
            return jpype.JClass("ghidra.pcode.emu.PcodeEmulationCallbacks$Wrapper")(thread, self)

    from ghidra.pcode.exec import PcodeArithmetic
    global _AMAC_YUKLE, _AMAC_SAKLA, _NEDEN_BAK
    _AMAC_YUKLE = PcodeArithmetic.Purpose.LOAD
    _AMAC_SAKLA = PcodeArithmetic.Purpose.STORE
    _NEDEN_BAK = PcodeArithmetic.Purpose.INSPECT.reason()
    _GERI_SINIFI = Geri
    _DIL = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(DIL_KIMLIGI))
    return _DIL


_AMAC_YUKLE = _AMAC_SAKLA = _NEDEN_BAK = None


class _Kosu:
    """Tek çalıştırma (bir taraf, bir girdi): bellek modeli, olaylar, bütçe."""

    def __init__(self, oyk: "Oykunucu", yer: Y.Yerlesim, cozucu, girdi: Girdi, sabitler: tuple[int, ...],
                 iz: Iz | None = None):
        self.o = oyk
        self.iz = iz
        self.bellek = dict(girdi.bellek)        # GK-E4a: yönlendirilmiş bellek sözcükleri
        self.donus = dict(girdi.donus)
        self._sozcukler: dict[tuple[int, int], int] = {}
        self.yer = yer
        self.cozucu = cozucu
        self.girdi = girdi
        self.sabitler = sabitler
        self.sabit_araliklari = [(a, a + len(b)) for a, b in cozucu.sabit_bolgeler()]
        self.yenilenmeyen = [(a, a + Y.DIS_ADIMI) for a in (cozucu.ad_adresi(ad) for ad in YENILENMEYEN_DIS_ADLAR)
                             if a is not None]
        self.devir = 0
        self.cerceve: dict[int, int] = {}       # birimin çerçeveye yazdığı baytlar
        self.dis_yazilan: dict[int, int] = {}        # bu devirde birimin çerçeve dışına yazdığı baytlar
        self.kesit: dict[int, int] = {}         # önceki olaydan beri çerçeve dışı yazmalar
        self.sayfalar: set[int] = set()
        self.tuzak = ""
        self.tuzak_adresi: int | None = None    # GK-E3: bellek tuzağının adresi
        self.okunan: set[int] = set()           # GK-E3: okunan tembel / görüntü verisi sözcükleri
        self.asim = ""
        # GK-E2: özgün görüntü (ürün yolu); yoksa nesne ↔ nesne kipi
        self.goruntu = getattr(cozucu, "goruntu", None)
        self.kopya_mi = getattr(cozucu, "kopya_mi", None)
        self.kopya = ""                         # adayın değişmez veri kopyası gözlenebilire ulaştı
        self.yuklu_sayfa: set[int] = set()

    def sozcuk(self, devir: int, adres8: int) -> int:
        """Tembel belleğin sözcüğü: yönlendirilmişse o, değilse girdinin kipine göre."""
        anahtar = (devir, adres8)
        v = self._sozcukler.get(anahtar)
        if v is None:
            v = self.bellek.get(anahtar)
            if v is None:
                v = kip_sozcugu(self.girdi.kip, self.girdi.tohum, devir, adres8, self.sabitler)
            self._sozcukler[anahtar] = v
        return v

    def _sinif(self, adres: int, boyut: int) -> str:
        s1 = bellek_sinifi(adres, self.yer, self.sabit_araliklari, self.goruntu)
        s2 = bellek_sinifi(adres + boyut - 1, self.yer, self.sabit_araliklari, self.goruntu)
        if s1 != s2:
            return BOS if BOS in (s1, s2) else ESLENMEMIS
        return s1

    def _sayfa(self, adres: int) -> None:
        self.sayfalar.add(adres >> 12)
        if len(self.sayfalar) > SAYFA_BUTCESI:
            self.asim = "bütçe: bellek sayfası"
            raise _Durdur(self.asim)

    def gor_sayfa(self, adres: int) -> None:
        """Özgün görüntünün sayfasını (yamalı) öykünücü belleğine ilk erişimde yazar."""
        sayfa = adres >> 12
        if sayfa in self.yuklu_sayfa:
            return
        self.yuklu_sayfa.add(sayfa)
        for bas, b in self.goruntu.sayfa_parcalari(adres):
            if not (self.yer.taban <= bas < self.yer.son):
                self.o._bellek_yaz(bas, b)

    def _gor_hukumsuz(self, adres: int, boyut: int) -> None:
        if self.goruntu.hukumsuz_mu(adres, boyut):
            self.asim = "yeniden yerleştirme gerektiren veri"
            raise _Durdur(self.asim)

    def kopya_denetle(self, deger: int) -> None:
        if self.kopya_mi is not None and not self.kopya and self.kopya_mi(deger):
            self.kopya = "değişmez veri kopyası gözlenebilire ulaştı"

    def yukleme(self, adres: int, boyut: int) -> None:
        s = self._sinif(adres, boyut)
        if s in (BOS, ESLENMEMIS):
            self.tuzak = f"{s}:okuma"
            self.tuzak_adresi = adres
            raise _Durdur(self.tuzak)
        if s in (KOD, SABIT):
            return
        if s in (G.KOD, G.SABIT):
            self._gor_hukumsuz(adres, boyut)
            self.gor_sayfa(adres)
            self.gor_sayfa(adres + boyut - 1)
            return
        if s != CERCEVE:
            self.okunan.update((adres & ~7, (adres + boyut - 1) & ~7))
        if s == G.VERI:
            self._gor_hukumsuz(adres, boyut)
        self._sayfa(adres)
        kaynak = self.cerceve if s == CERCEVE else self.dis_yazilan
        if all(adres + k in kaynak for k in range(boyut)):
            return
        b = bytearray(boyut)
        taze = s in (TEMBEL, G.VERI)            # bütün baytlar tembel bellekten mi (yönlendirilebilir kaynak)
        devir = self.devir
        for k in range(boyut):
            a = adres + k
            if a in kaynak:
                b[k] = kaynak[a]
                taze = False
            elif s == G.VERI and self.devir == 0:
                b[k] = self.goruntu.baytlar(a, 1)[0]    # yazılabilir görüntü: ilk değer (devir 0)
                taze = False
            elif s in (TEMBEL, G.VERI):
                devir = 0 if any(x <= a < y for x, y in self.yenilenmeyen) else self.devir
                b[k] = (self.sozcuk(devir, a & ~7) >> (8 * (a & 7))) & 0xFF
        self.o._bellek_yaz(adres, bytes(b))
        if taze and self.iz is not None and len(self.iz.yukleme) < IZ_SINIRI:
            self.iz.yukleme.append((devir, adres, boyut, int.from_bytes(b, "little")))

    def saklama(self, adres: int, boyut: int, deger: bytes) -> None:
        s = self._sinif(adres, boyut)
        if s in (BOS, ESLENMEMIS):
            self.tuzak = f"{s}:yazma"
            self.tuzak_adresi = adres
            raise _Durdur(self.tuzak)
        if s in (KOD, SABIT, G.KOD, G.SABIT):
            self.tuzak = "salt_okunur:yazma"
            raise _Durdur(self.tuzak)
        self._sayfa(adres)
        if s != CERCEVE and boyut == 8:
            self.kopya_denetle(int.from_bytes(deger, "little"))
        for k in range(boyut):
            if s == CERCEVE:
                self.cerceve[adres + k] = deger[k]
            else:
                self.dis_yazilan[adres + k] = deger[k]
                self.kesit[adres + k] = deger[k]

    def kesit_al(self) -> tuple[tuple[int, int], ...]:
        k = tuple(sorted(self.kesit.items()))
        self.kesit = {}
        return k

    def cagri_sonrasi(self) -> None:
        self.devir += 1
        self.dis_yazilan = {}                        # çerçeve dışı bellek "bilinmiyor"


class Oykunucu:
    """PcodeEmulator üstünde tek işlev çalıştırıcısı (her çalıştırmada taze makine)."""

    def __init__(self) -> None:
        self.dil = _baslat()
        import jpype
        self._jpype = jpype
        self._jbayt = jpype.JArray(jpype.JByte)
        self._uzay = self.dil.getDefaultSpace()
        self._yazmac = {}
        self.geri = _GERI_SINIFI()
        from ghidra.pcode.emu import PcodeEmulator
        self._Emu = PcodeEmulator
        self.emu = None
        self.th = None
        self._kullanim: dict[int, tuple[frozenset, frozenset] | None] = {}   # GK-E5b (d) b-2: sözcük → kullanım
        self._cozme_emu = None
        self._cozme_th = None

    def _r(self, ad: str):
        r = self._yazmac.get(ad)
        if r is None:
            r = self._yazmac[ad] = self.dil.getRegister(ad)
        return r

    def _bellek_yaz(self, adres: int, b: bytes) -> None:
        self.emu.getSharedState().setVar(self._uzay.getAddress(adres), len(b), True, self._jbayt(b))

    def yaz(self, ad: str, deger: int) -> None:
        r = self._r(ad)
        n = r.getNumBytes()
        self.th.getState().setVar(r, self._jbayt((deger & ((1 << (8 * n)) - 1)).to_bytes(n, "little")))

    def oku(self, ad: str) -> int:
        v = self.th.getState().getVar(self._r(ad), _NEDEN_BAK)
        return int.from_bytes(bytes(int(x) & 0xFF for x in v), "little")

    # ---- GK-E5b (d) b-2: komutun argüman yazmaçlarındaki kullanım / tanım kümesi (P-code'dan; YALNIZ çözme)
    def kullanim(self, w: int) -> tuple[frozenset, frozenset] | None:
        """Komut sözcüğünün OKUDUĞU ve TÜMÜYLE YAZDIĞI argüman yazmaçları (x0–x7, d0–d7), Ghidra'nın P-code'undan.
        Komut yürütülmez: ayrı bir yorumlayıcıda çözülür, P-code işlemlerinin girdi / çıktı değişkenleri okunur.
        Komut içi P-code dalı varsa (koşullu yazma) sıra bilgisi kullanılmaz: örtüşen her girdi okuma sayılır,
        yazma sayılmaz. Çözülemeyen ya da P-code'u olmayan / gerçeklenmemiş komut ``None`` (çağıran "okur" sayar).
        Kısmi yazma (yazmacın 64 bitini kaplamayan çıktı) yazma sayılmaz."""
        if w in self._kullanim:
            return self._kullanim[w]
        sonuc = None
        try:
            sonuc = self._kullanim_coz(w)
        except Exception:      # noqa: BLE001 — Java istisnası: çözülemedi
            try:
                self._cozme_th.dropInstruction()
            except Exception:  # noqa: BLE001
                pass
        self._kullanim[w] = sonuc
        return sonuc

    def _kullanim_coz(self, w: int) -> tuple[frozenset, frozenset] | None:
        from ghidra.program.model.pcode import PcodeOp
        if self._cozme_emu is None:
            self._cozme_emu = self._Emu(self.dil, self.geri)
            self._cozme_th = self._cozme_emu.newThread()
            self._arg_araliklari = [(ad, int(self._r(ad).getOffset())) for ad in ARGUMAN_X + ARGUMAN_V]
        adres = COZME_TABANI + 4 * len(self._kullanim)          # her sözcük ayrı adreste (çözücü önbelleğine karşı)
        self._cozme_emu.getSharedState().setVar(self._uzay.getAddress(adres), 4, True,
                                                self._jbayt(w.to_bytes(4, "little")))
        th = self._cozme_th
        th.overrideCounter(self._uzay.getAddress(adres))
        th.overrideContextWithDefault()
        th.stepPcodeOp()                                        # ilk adım: komutu çözer, çerçeveyi kurar (yürütmez)
        ops = list(th.getInstruction().getPcode())
        th.dropInstruction()
        if not ops:
            # P-code'u boş komut: yalnız ipucu uzayında (nop, bti, paciasp / autiasp …) "etkisiz" sayılır; bu
            # komutlar argüman yazmacına dokunmaz. Başka boş komut (ön getirme, sistem) çözülemedi sayılır.
            return (frozenset(), frozenset()) if (w & 0xFFFFF01F) == IPUCU_UZAYI else None
        if any(int(op.getOpcode()) == PcodeOp.UNIMPLEMENTED for op in ops):
            return None
        dalli = any(int(op.getOpcode()) in (PcodeOp.BRANCH, PcodeOp.CBRANCH) and op.getInput(0).isConstant()
                    for op in ops)
        okunan: set[str] = set()
        yazilan: set[str] = set()

        def ortusen(vn, tam: bool) -> list[str]:
            if vn is None or not vn.isRegister():
                return []
            bas, son = int(vn.getOffset()), int(vn.getOffset()) + int(vn.getSize())
            return [ad for ad, o in self._arg_araliklari
                    if ((bas <= o and o + 8 <= son) if tam else (bas < o + 8 and o < son))]

        for op in ops:
            for vn in op.getInputs():
                okunan.update(r for r in ortusen(vn, False) if dalli or r not in yazilan)
            if not dalli:
                yazilan.update(ortusen(op.getOutput(), True))
        return frozenset(okunan), frozenset(yazilan)

    def _kimlik(self, adres: int, yer: Y.Yerlesim, cozucu) -> str:
        if yer.taban <= adres < yer.son:
            return f"öz+{adres - yer.taban:#x}"
        ad = cozucu.ad_bul(adres)
        return ad if ad is not None else f"{YEREL_HEDEF_ONEKI}{adres:#x}"

    def calistir(self, yer: Y.Yerlesim, cozucu, girdi: Girdi, sabitler: tuple[int, ...],
                 bitis: float | None = None, iz: Iz | None = None) -> Gozlem:
        """Bir tarafı bir girdiyle çalıştırır. Çağrı ve sistem çağrısı hiçbir zaman yürütülmez.
        ``iz`` verilirse gövdedeki karşılaştırmaların işlenenleri, tembel bellek yüklemeleri ve çağrı
        dönüşleri kaydedilir (GK-E4a üreteci; yürütmeyi değiştirmez)."""
        g = Gozlem()
        kosu = _Kosu(self, yer, cozucu, girdi, sabitler, iz)
        cozumler: dict[int, tuple | None] = {}
        iz_sayac: dict[int, int] = {}
        g.ozgun = yer.ozgun
        g.okunan = kosu.okunan
        self.geri.kosu = kosu
        self.emu = self._Emu(self.dil, self.geri)
        self._bellek_yaz(yer.taban, yer.baytlar)
        for adres, icerik in cozucu.sabit_bolgeler():
            if icerik:
                self._bellek_yaz(adres, icerik)
        self.th = self.emu.newThread()
        for ad, deger in girdi.yazmaclar:
            self.yaz(ad, deger)
        self.th.overrideCounter(self._uzay.getAddress(yer.taban))
        self.th.overrideContextWithDefault()
        cagri = 0
        siniflar: dict[int, str] = {}

        def bitir(son: str, neden: str = "") -> Gozlem:
            if kosu.kopya and son != HUKUMSUZ:
                son, neden = HUKUMSUZ, kosu.kopya
            g.son, g.neden = son, neden
            return g

        def olay_ekle(tur: str, hedef: str) -> None:
            arg = tuple((r, self.oku(r)) for r in ARGUMAN_X) + tuple((r, self.oku(r)) for r in ARGUMAN_V)
            for _, deger in arg[:8]:
                kosu.kopya_denetle(deger)
            g.olaylar.append(Olay(tur, hedef, arg, kosu.kesit_al()))

        def cagri_uygula() -> None:
            nonlocal cagri
            etki = cagri_etkisi(girdi.tohum, cagri, sabitler)
            if girdi.kip or kosu.donus:
                etki = donus_uygula(etki, girdi.kip, kosu.donus, girdi.tohum, cagri)
            if iz is not None:
                iz.donus.append((cagri, etki[0][1], etki[1][1]))
            g.son_cagri = (etki[0][1], etki[1][1], etki[2][1])
            for ad, deger in etki:
                self.yaz(ad, deger)
            q = [(f"q{i}", self.oku(f"q{i}")) for i in range(8, 16)]
            for ad, deger in q:                 # v8–v15'in yalnız alt 64 biti korunur
                self.yaz(ad, (deger & MASKE64) | (_h(girdi.tohum, "boz_ust", cagri, ad) << 64))
            cagri += 1
            kosu.cagri_sonrasi()

        def yerel_donmez(hedef: int) -> bool:
            # GK-E5b (c-i): hedef özgün görüntüde yapısal olarak dönmez bulunan yerel işlev mi
            return bool(YEREL_DONMEZ_KURALI and kosu.goruntu is not None and kosu.goruntu.yerel_donmez(hedef))

        def donmez_yerel_bitir(hedef: int) -> Gozlem:
            # çağrı da kuyruk dalı da aynı olaydır ("çağrı X" + "dönmez"): X dönmediği için sonrası yürümez
            olay_ekle("çağrı", self._kimlik(hedef, yer, cozucu))
            g.olaylar.append(Olay("dönmez", "", (), kosu.kesit_al()))
            g.donmez_yerel = True
            KURAL_SAYACI[KURAL_D_YEREL] += 1
            return bitir("dönmez")

        def donus_kaydet() -> None:
            g.donus = donus_kayitlari(self.oku("x0"), self.oku("x1"), self.oku("q0"))
            kosu.kopya_denetle(g.donus[0][1])
            kosu.kopya_denetle(g.donus[2][1])
            g.korunan = tuple((r, self.oku(r)) for r in KORUNAN)
            g.olaylar.append(Olay("dönüş", "", (), kosu.kesit_al()))

        try:
            while True:
                pc = int(self.th.getCounter().getOffset())
                if pc == Y.DONUS_ADRESI:
                    donus_kaydet()
                    return bitir("dönüş")
                if g.adim >= ADIM_BUTCESI:
                    return bitir(HUKUMSUZ, "bütçe: adım")
                if bitis is not None and g.adim % 256 == 0 and time.monotonic() > bitis:
                    return bitir(HUKUMSUZ, SURE_NEDENI)
                govde = yer.taban <= pc < yer.son
                if govde:
                    w = int.from_bytes(yer.baytlar[pc - yer.taban:pc - yer.taban + 4], "little")
                    g.kosulan.add(pc)
                elif yer.ozgun and kosu.goruntu is not None and kosu.goruntu.sinif(pc) == G.KOD:
                    # özgün taraf: gövdenin dışındaki kod (soğuk parça, paylaşılan kuyruk) özgün görüntüde sürer
                    if kosu.goruntu.hukumsuz_mu(pc, 4):
                        return bitir(HUKUMSUZ, "yeniden yerleştirme gerektiren veri")
                    kosu.gor_sayfa(pc)
                    w = int.from_bytes(kosu.goruntu.baytlar(pc, 4), "little")
                else:
                    return bitir(HUKUMSUZ, "birim dışına sapma")
                s = siniflar.get(pc)
                if s is None:
                    s = siniflar[pc] = komut_sinifi(w)
                g.adim += 1
                if s == SISTEM_CAGRISI:
                    return bitir(HUKUMSUZ, "sistem çağrısı (yürütülmedi)")
                if s in (TUZAK_BRK, TUZAK_UDF):
                    g.olaylar.append(Olay("tuzak", s, (), kosu.kesit_al()))
                    return bitir("tuzak", s)
                if s.startswith("dışarıda:"):
                    g.disarida = (s[9:],)
                    return bitir(HUKUMSUZ, "küme dışı komut: " + s[9:])
                if s == ISLEMSIZ:
                    self.th.overrideCounter(self._uzay.getAddress(pc + 4))
                    continue
                if s in (OLAY_BL, OLAY_BLR):
                    if s == OLAY_BLR and (w >> 5) & 31 == 31:
                        return bitir(HUKUMSUZ, "dolaylı çağrı xzr üstünden")
                    hedef = Y.dal26_hedef(w, pc) if s == OLAY_BL else self.oku(f"x{(w >> 5) & 31}")
                    if yerel_donmez(hedef):
                        return donmez_yerel_bitir(hedef)
                    olay_ekle("çağrı", self._kimlik(hedef, yer, cozucu))
                    cagri_uygula()
                    if govde and pc + 4 >= yer.son:
                        # dönüş adresi birimin dışında: derleyici çağrılanı dönmez saydı (abort,
                        # __stack_chk_fail …); iz çağrıda biter
                        g.olaylar.append(Olay("dönmez", "", (), kosu.kesit_al()))
                        g.donmez_dolayli = s == OLAY_BLR
                        return bitir("dönmez")
                    self.yaz("x30", pc + 4)
                    self.th.overrideCounter(self._uzay.getAddress(pc + 4))
                    continue
                if s in (OLAY_B, OLAY_BR):
                    if s == OLAY_BR and (w >> 5) & 31 == 31:
                        return bitir(HUKUMSUZ, "dolaylı dal xzr üstünden")
                    hedef = Y.dal26_hedef(w, pc) if s == OLAY_B else self.oku(f"x{(w >> 5) & 31}")
                    surer = (yer.ozgun and s == OLAY_B and hedef not in yer.kuyruk_hedefleri
                             and kosu.goruntu is not None and kosu.goruntu.sinif(hedef) == G.KOD)
                    if not yer.taban <= hedef < yer.son and not surer:
                        if yerel_donmez(hedef):
                            return donmez_yerel_bitir(hedef)
                        olay_ekle("kuyruk", self._kimlik(hedef, yer, cozucu))
                        cagri_uygula()
                        donus_kaydet()
                        return bitir("dönüş")
                if iz is not None and govde:
                    if pc not in cozumler:
                        cozumler[pc] = kiyas_coz(w)
                    kc = cozumler[pc]
                    if kc is not None and iz_sayac.get(pc, 0) < IZ_NOKTA_SINIRI and len(iz.kiyas) < IZ_SINIRI:
                        iz_sayac[pc] = iz_sayac.get(pc, 0) + 1
                        tur_c, gen, rn, ikinci = kc
                        a_ = (self.oku(f"x{rn}") if rn != 31 else 0) & _maske(gen)
                        if tur_c == "kiyas":
                            if ikinci[0] == "imm":
                                iz.kiyas.append((pc, tur_c, gen, a_, ikinci[1], None, False))
                            else:
                                b_ = islenen_genislet(self.oku(f"x{ikinci[1]}") if ikinci[1] != 31 else 0, ikinci[2])
                                iz.kiyas.append((pc, tur_c, gen, a_, b_ & _maske(gen), None, True))
                        else:
                            iz.kiyas.append((pc, tur_c, gen, a_, 0, ikinci, False))
                tur_k = kosullu_tur(w) if govde else ""
                if tur_k == "seçim":
                    kosul = (w >> 12) & 0xF
                    g.yonler.setdefault(pc, set()).add(kosul_degeri(
                        kosul, self.oku("NG"), self.oku("ZR"), self.oku("CY"), self.oku("OV")))
                try:
                    self.th.stepInstruction()
                    if tur_k == "dal":
                        g.yonler.setdefault(pc, set()).add(int(self.th.getCounter().getOffset()) != pc + 4)
                except Exception as e:     # noqa: BLE001 — Java istisnası
                    try:
                        self.th.dropInstruction()
                    except Exception:      # noqa: BLE001
                        pass
                    if kosu.asim:
                        return bitir(HUKUMSUZ, kosu.asim)
                    if kosu.tuzak:
                        if kosu.tuzak_adresi is not None:
                            g.tuzak_sozcugu = kosu.tuzak_adresi & ~7
                            g.tuzak_adresi = kosu.tuzak_adresi
                        g.olaylar.append(Olay("tuzak", kosu.tuzak.split(":")[0], (), kosu.kesit_al()))
                        return bitir("tuzak", kosu.tuzak)
                    return bitir(HUKUMSUZ, "öykünücü hatası: " + type(e).__name__)
        finally:
            self.geri.kosu = None
            self.th = None
            self.emu = None


def _cozucu_baglami(cozucu) -> KuralBaglami:
    """Ürün yolu: biçim özgün ikiliden (içe aktarılan adlar özgünün saplama adlarıdır)."""
    nesne = getattr(getattr(cozucu, "goruntu", None), "nesne", None)
    return KuralBaglami(getattr(nesne, "bicim", None) or None)


def canlilik_bagla(baglam: KuralBaglami, oyk, cozucu) -> KuralBaglami:
    """GK-E5b (d) b-2: ürün yolunda (özgün görüntü + P-code çözücüsü varken) bağlama canlılık sorgusunu ekler.
    Nesne ↔ nesne kipinde, biçim bilinmiyorsa ya da çözücü yoksa bağlam değişmez (kural ateşlemez)."""
    goruntu = getattr(cozucu, "goruntu", None)
    kullanim = getattr(oyk, "kullanim", None)
    if goruntu is None or not baglam.bicim or kullanim is None:
        return baglam
    ice = KuralBaglami(baglam.bicim)

    def yerel_canli(adres: int, yazmac: str) -> bool:
        return goruntu.yerel_canli(adres, yazmac, kullanim, lambda ad: belgeli_arguman_yazmaclari(ad, ice))

    return replace(baglam, yerel_canli=yerel_canli)


def cift_hukmu(oyk: Oykunucu, ya: Y.Yerlesim, yb: Y.Yerlesim, cozucu, n: int = N_GIRDI,
               tohum: int = K2_TOHUM, baglam: KuralBaglami | None = None) -> CiftHukmu:
    """İki tarafı aynı N girdiyle sırayla yürütür; ilk kesin fark ya da ilk hükümsüz hükmü verir."""
    t0 = time.monotonic()
    for y in (ya, yb):
        if y.hukumsuz:
            return CiftHukmu(HUKUMSUZ, "yerleştirme: " + y.hukumsuz)
    sabitler = tuple(sorted(set(sabitleri_topla(ya.baytlar)) | set(sabitleri_topla(yb.baytlar))))
    bitis = t0 + (SURE_BUTCESI_SN if ADIM_BUTCELI else ESKI_SURE_BUTCESI_SN)
    baglam = baglam if baglam is not None else _cozucu_baglami(cozucu)
    if ARAYUZ_YEREL_KURALI:
        baglam = canlilik_bagla(baglam, oyk, cozucu)
    b = HukumBirikimi(baglam)
    kosulan: tuple[set, set] = (set(), set())
    yonler: tuple[dict, dict] = ({}, {})
    yonlu = YONLU_KIYAS or TUZAK_ONARIMI
    uretec = Uretec(sabitler) if yonlu else None
    global SON_KARSI_ORNEK
    SON_KARSI_ORNEK = None
    sayac0 = dict(KURAL_SAYACI)                     # GK-E5b: bu çiftteki ateşlemeler (fark alınır)

    def kapsam_ekle(gozlemler) -> None:
        for k, gz in enumerate(gozlemler):
            if gz is not None:
                kosulan[k].update(gz.kosulan)
                for a, y in gz.yonler.items():
                    yonler[k].setdefault(a, set()).update(y)

    def kos(girdi: Girdi, tek_taraf: bool) -> tuple[Gozlem, Gozlem | None]:
        iz_a, iz_b = (Iz(), Iz()) if uretec is not None else (None, None)
        ga = oyk.calistir(ya, cozucu, girdi, sabitler, bitis, iz_a)
        gb = None if (tek_taraf and ga.son == HUKUMSUZ) else oyk.calistir(yb, cozucu, girdi, sabitler, bitis, iz_b)
        if uretec is not None and ga.son != HUKUMSUZ and gb is not None and gb.son != HUKUMSUZ:
            uretec.gozle("a", girdi, iz_a, ga)
            uretec.gozle("b", girdi, iz_b, gb)
        return ga, gb

    # 1. taban girdileri (GK-E1): ilk hükümsüz ya da ilk kesin fark hükmü verir
    bitti = False
    for girdi in girdiler_uret(sabitler, n, tohum):
        ga, gb = kos(girdi, True)
        kapsam_ekle((ga, gb))
        if b.ekle(girdi.dizin, ga, gb) is not None:
            bitti = True
            SON_KARSI_ORNEK = (girdi, ga, gb)
            break
    # 2. ek girdiler (GK-E4a): yapılı bellek, sonra üretecin kuyruğu. Ek girdide iki taraf da aynı nedenle
    #    hükümsüzse girdi atlanır (yeni yol küme dışı komuta ya da bütçeye vardı). Tek taraf hükümsüzse
    #    taraflar ayrışmıştır ama fark gösterilememiştir: kalan girdiler yine koşar (karşı örnek çıkarsa
    #    ``fark_var`` / arayüz hükmü geçerlidir), çıkmazsa çift ``fark_yok`` değil ``hükümsüz``dür.
    ek = {"yapili": 0, "atlanan": 0, "tek_taraf": 0, "ek_adim": 0, "butce_doldu": False}
    sure_asimi = False                              # GK-E5: emniyet kesicisi ek girdilerde tetiklendi
    tek_taraf: CiftHukmu | None = None
    kokenler: dict[int, tuple[str, str]] = {}       # ek girdinin dizini → (köken, kip): karşı örnek kaydı
    if not bitti and (YAPILI_BELLEK or yonlu):
        sira = collections.deque(yapili_girdiler(sabitler, tohum, n) if YAPILI_BELLEK else ())
        dizin = n + N_YAPILI
        yonlu_bitis = t0 + ESKI_SURE_BUTCESI_SN * YONLU_SURE_PAYI
        while True:
            if ADIM_BUTCELI:
                # GK-E5 (a): yeni ek girdi ancak yürütülen adım bütçenin altındaysa başlar (duvar saatinden
                # bağımsız); duvar saati yalnız emniyettir ve tetiklenirse hüküm hükümsüzdür.
                if ek["ek_adim"] >= CIFT_ADIM_BUTCESI:
                    ek["butce_doldu"] = True
                    break
                if time.monotonic() > bitis:
                    sure_asimi = True
                    break
            elif time.monotonic() >= yonlu_bitis:
                break
            if sira:
                girdi = sira.popleft()
                ek["yapili"] += 1
            else:
                girdi = uretec.sonraki(dizin) if uretec is not None else None
                if girdi is None:
                    break
                dizin += 1
            kokenler[girdi.dizin] = (girdi.koken, girdi.kip)
            ga, gb = kos(girdi, False)
            ek["ek_adim"] += ga.adim + gb.adim
            if ga.son == HUKUMSUZ or gb.son == HUKUMSUZ:
                if ga.neden.startswith(SURE_NEDENI) or gb.neden.startswith(SURE_NEDENI):
                    sure_asimi = ADIM_BUTCELI
                    break
                if ga.son == gb.son and ga.neden == gb.neden:
                    ek["atlanan"] += 1
                else:
                    ek["tek_taraf"] += 1
                    if tek_taraf is None:
                        tek = ga if ga.son == HUKUMSUZ else gb
                        tek_taraf = CiftHukmu(HUKUMSUZ, "tek taraf hükümsüz (ek girdi): " + tek.neden,
                                              girdi=girdi.dizin, disarida=tek.disarida)
                continue
            kapsam_ekle((ga, gb))
            if b.ekle(girdi.dizin, ga, gb) is not None:
                SON_KARSI_ORNEK = (girdi, ga, gb)
                break
    h = b.sonuc()
    if sure_asimi and h.hukum != FARK_VAR:
        # GK-E5 (a): emniyet tetiklendi; girdi dizisi yarıda kaldı. Kısaltılmış fark_yok / arayüz hükmü
        # dönmez (yalnız emniyetten önce bulunmuş kesin karşı örnek geçerli kalır).
        kesik = CiftHukmu(HUKUMSUZ, f"{SURE_NEDENI} (emniyet kesicisi; {h.girdi_sayisi} girdi)")
        kesik.kural, kesik.arayuz, kesik.girdi_sayisi, kesik.adim = h.kural, h.arayuz, h.girdi_sayisi, h.adim
        h = kesik
    if tek_taraf is not None and h.hukum in (FARK_YOK, FARK_YOK_TUZAK):
        tek_taraf.kural, tek_taraf.arayuz, tek_taraf.girdi_sayisi, tek_taraf.adim = h.kural, h.arayuz, h.girdi_sayisi, h.adim
        h = tek_taraf
    h.kapsam = {"a": kapsam_ozeti(ya.baytlar, ya.taban, kosulan[0], yonler[0]),
                "b": kapsam_ozeti(yb.baytlar, yb.taban, kosulan[1], yonler[1])}
    if uretec is not None or ek["yapili"]:
        h.kapsam["uretec"] = {**ek, **(uretec.ozet() if uretec is not None else {})}
    if h.girdi in kokenler:                         # karşı örnek bir ek girdi: kökeni kayda girer
        h.kapsam["karsi_ornek"] = {"koken": kokenler[h.girdi][0], "kip": kokenler[h.girdi][1]}
    if KAPSAM_AYRINTISI:
        for k, (t, y) in enumerate((("a", ya), ("b", yb))):
            h.kapsam[t]["kosulan"] = sorted(a - y.taban for a in kosulan[k])
    if KAPSAM_KAPISI and h.hukum in (FARK_YOK, FARK_YOK_TUZAK):
        eksik = kapsam_karari(h.kapsam)
        if eksik:
            kapi = CiftHukmu(HUKUMSUZ, f"kapsam: {eksik} ({h.hukum}, {h.girdi_sayisi} girdi)")
            kapi.kapsam, kapi.kural, kapi.arayuz = h.kapsam, h.kural, h.arayuz
            kapi.girdi_sayisi, kapi.adim = h.girdi_sayisi, h.adim
            h = kapi
    for ad, sayi in KURAL_SAYACI.items():           # GK-E5b: anahtarlar kapalıyken sayaç boş, kayıt değişmez
        if sayi - sayac0.get(ad, 0):
            h.kural[ad] = sayi - sayac0.get(ad, 0)
    h.sure_sn = time.monotonic() - t0
    return h


def nesne_cifti(oyk: Oykunucu, nesne_a, ad_a: str, nesne_b, ad_b: str, n: int = N_GIRDI,
                tohum: int = K2_TOHUM) -> CiftHukmu:
    """Nesne ↔ nesne kipi: iki işlevi ortak çözücüyle aynı adrese yerleştirip karşılaştırır."""
    cozucu = Y.NesneCozucu()
    ya = Y.yerlestir(nesne_a, ad_a, Y.KOD_TABANI, cozucu)
    yb = Y.yerlestir(nesne_b, ad_b, Y.KOD_TABANI, cozucu)
    return cift_hukmu(oyk, ya, yb, cozucu, n, tohum, nesne_baglami(nesne_a, nesne_b))


def nesne_baglami(nesne_a, nesne_b) -> KuralBaglami:
    """Nesne ↔ nesne kipi: ortak biçim ve iki nesnede tanımlı simge adları (D-tablo içe aktarım ister)."""
    bicim = nesne_a.bicim if nesne_a.bicim == nesne_b.bicim else None
    return KuralBaglami(bicim or None, frozenset(s.ad for n in (nesne_a, nesne_b) for s in n.simgeler
                                                 if not s.tanimsiz))


def urun_cifti(oyk: Oykunucu, aday_nesne, aday_ad: str, goruntu, ad_adresi: dict[str, int], onek: str,
               adres: int, boyut: int, n: int = N_GIRDI, tohum: int = K2_TOHUM) -> tuple[CiftHukmu, "Y.UrunCozucu"]:
    """Ürün yolu (GK-E2): aday nesnedeki işlev (taraf a) ↔ özgün bağlı ikilideki işlev (taraf b).

    Aday, özgün görüntünün ardına yerleşir; başvuruları her çift için taze bir ``UrunCozucu`` ile
    özgün adreslere çözülür (görüntü paylaşılır). Özgün taraf Ghidra'nın adres + boyutuyla başlar;
    iki taraf da yalnız P-code yorumlayıcısında yürür."""
    cozucu = Y.UrunCozucu(goruntu, ad_adresi, onek)
    ya = Y.yerlestir(aday_nesne, aday_ad, Y.aday_tabani(goruntu), cozucu)
    yb = Y.ozgun_yerlesim(cozucu, adres, boyut)
    return cift_hukmu(oyk, ya, yb, cozucu, n, tohum), cozucu
