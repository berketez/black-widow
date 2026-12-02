"""GK-VA1: değişken argümanlı işlevin makine kodundan tanınması (saf; Ghidra'sız sınanır).

Ad ve imza veritabanı kullanılmaz: yalnız işlevin AArch64 komutları okunur (doğrusal; Capstone ile
çözülür). Hiçbir hedef ikili çalıştırılmaz.

İki ABI, iki ölçüt (ön kayıt ``docs/arge/2026-11-19_mythos/gerikurma/GK-VA1_on_kayit.md`` §1):

* **AAPCS64 (Linux) — L = L1 ∧ L2.** L1: ilk çağrıdan önce, girişten beri yazılmamış ``x_k … x7``
  (1 ≤ k ≤ 7) yığına 64 bit olarak, yazmaç sırasıyla bitişik ve artan yuvalara yazılır (yazmaç
  saklama alanı). L2: 32 bitlik ``−8·(8−k)`` sabiti kurulur (``va_list.__gr_offs``). ``k``
  adlandırılmış genel amaçlı parametre sayısıdır. Yalnız L1 tutan işlev "aday"dır (karar vermez).
* **Apple arm64 — A1.** İşlev, giriş ``sp``'sine göre kayması ``c ≥ 0`` olan adresi (gelen yığın
  argüman alanı = ``va_start``) bir yazmaca kurar ve bu değer kaçar: belleğe yazılır ya da izleyen
  çağrıda bir argüman yazmacında durur. Adlandırılmış yazmaç parametresi sayısı çağrılandan çıkmaz
  (değişken argümanların hepsi yığında): çağıranların kurduğu yazmaç argümanı sayısıdır.

Çağrı yeri kanıtı (Apple; seçenek c): ``cagri_yerleri`` her çağrıdan önce giden argüman alanına
(``[sp + 8·i]``) bitişik yazılan yuvaları sayar. Yuva "giden"dir ancak işlev onu hiç okumuyor ve
adresini almıyorsa (çağrılan gelen yuvayı ezebilir: derleyici çağrıdan sonra o yuvaya güvenmez).
Sayı yalnız yazmalar aynı düz akışta (önceki çağrıdan ya da girişten beri dal görmeden) ise
"kesin"dir; değilse belirsizdir ve **argüman uydurulmaz**.
"""
from __future__ import annotations

from dataclasses import dataclass

ABI_APPLE = "apple_arm64"
ABI_AAPCS64 = "aapcs64"
ABILER: tuple[str, ...] = (ABI_APPLE, ABI_AAPCS64)

#: Bir işlevde okunan en çok komut (ölçütün baktığı pencere; tek yerde).
EN_FAZLA_KOMUT = 512
#: Argüman yazmacı sayısı (x0 … x7) ve yuva boyu (bayt).
ARG_YAZMAC_N = 8
YUVA = 8
#: ``va_list.__vr_offs``'un adlandırılmış kayan nokta parametresi yokkenki değeri (−16·8).
VR_OFFS_ADSIZ = -16 * ARG_YAZMAC_N
_MASKE32 = 0xFFFFFFFF
_SP = 31
_FP = 29
#: Çağrıda korunmayan genel amaçlı yazmaçlar (x0 … x18).
_CAGRIDA_EZILEN = frozenset(range(19))


def gr_offs(k: int) -> int:
    """``k`` adlandırılmış genel amaçlı parametre için ``va_list.__gr_offs`` (AAPCS64)."""
    return -YUVA * (ARG_YAZMAC_N - k)


@dataclass(frozen=True)
class Tani:
    """Tek işlevin tanıma sonucu."""

    degisken: bool
    abi: str
    adli_gp: int | None = None       # AAPCS64: k (adlandırılmış genel amaçlı parametre)
    yigin_adli: int | None = None    # Apple: c / 8 (yığındaki adlandırılmış yuva)
    aday: bool = False               # AAPCS64: yalnız L1 (L2 yok)
    kanit: tuple[str, ...] = ()
    izlenemedi: bool = False         # sp / x29 izlenemedi (ölçüt o noktadan sonra sustu)
    # Ek kanıt (karara girmez; sayılır):
    ust_bitisik: bool = False        # AAPCS64: saklama alanı giriş sp'sinde bitiyor (GCC düzeni)
    vr_offs: int | None = None       # AAPCS64: görülen __vr_offs adayı (−16·(8−m))
    cfa_kacti: bool = False          # giriş sp'si + c adresi kaçtı (iki ABI'de de va_start izi)
    komut: int = 0                   # okunan komut sayısı


@dataclass(frozen=True)
class CagriYeri:
    """Apple: bir çağrıdan önce giden argüman alanına yazılanlar (seçenek c)."""

    adres: int
    hedef: int | None      # doğrudan çağrının hedefi (dolaylıysa None)
    yuva_n: int            # [sp + 0] 'dan başlayarak bitişik yazılan giden yuva sayısı
    kesin: bool            # yazmalar aynı düz akışta (önceki çağrı / girişten beri dal yok)
    kuyruk: bool = False   # kuyruk çağrısı (``b`` ile işlev dışına)


def _coz(kod: bytes, adres: int):
    """Capstone komutları (ayrıntılı). Capstone yoksa anlaşılır hata."""
    try:
        import capstone
    except ImportError as exc:  # pragma: no cover - kurulum hatası
        raise RuntimeError("degisken_arguman: capstone gerekli (pip extra: ghidra / binary)") from exc
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    komutlar = []
    for i in md.disasm(kod, adres):
        komutlar.append(i)
        if len(komutlar) >= EN_FAZLA_KOMUT:
            break
    return komutlar


def _yazmac_no(ad: str) -> tuple[int | None, int]:
    """Yazmaç adı → (genel amaçlı numara ya da None, bayt boyu). ``sp`` 31."""
    if not ad:
        return None, 0
    if ad in ("sp", "wsp"):
        return _SP, 8
    if ad in ("fp", "x29"):
        return _FP, 8
    if ad in ("lr", "x30"):
        return 30, 8
    if len(ad) >= 2 and ad[0] in "xw" and ad[1:].isdigit():
        return int(ad[1:]), 8 if ad[0] == "x" else 4
    if len(ad) >= 2 and ad[0] in "qdshb" and ad[1:].isdigit():
        return None, {"q": 16, "d": 8, "s": 4, "h": 2, "b": 1}[ad[0]]
    return None, 0


class _Durum:
    """Doğrusal okuma durumu: sp / x29'un giriş sp'sine göre kayması ve yazmaç değerleri."""

    def __init__(self) -> None:
        self.sp: int | None = 0
        self.fp: int | None = None
        self.en_dusuk_sp: int | None = 0
        self.kurulan_fp: int | None = None
        self.izlenemedi = False

    def sp_yaz(self, deger: int | None) -> None:
        self.sp = deger
        if deger is None:
            self.izlenemedi = True
        elif self.en_dusuk_sp is None or deger < self.en_dusuk_sp:
            self.en_dusuk_sp = deger

    def fp_yaz(self, deger: int | None) -> None:
        self.fp = deger
        if deger is not None and self.kurulan_fp is None:
            self.kurulan_fp = deger

    def taban(self, no: int | None) -> int | None:
        if no == _SP:
            return self.sp
        if no == _FP:
            return self.fp
        return None

    def sonlandirici(self) -> None:
        """``ret`` / ``b`` / ``br`` sonrası: çerçeve kurulu hâline döner (çok çıkışlı işlev)."""
        if self.en_dusuk_sp is not None:
            self.sp = self.en_dusuk_sp
        self.fp = self.kurulan_fp


def _islenenler(i) -> list:
    return list(i.operands)


def _bellek(i, d: _Durum):
    """Komutun bellek işleneni: (taban no, etkin kayma giriş sp'sine göre ya da None, sp'ye göre
    kayma ya da None, yazma-geri artışı). Bellek işleneni yoksa None."""
    import capstone.arm64 as A

    ops = _islenenler(i)
    for sira, op in enumerate(ops):
        if op.type != A.ARM64_OP_MEM:
            continue
        taban_no, _ = _yazmac_no(i.reg_name(op.mem.base)) if op.mem.base else (None, 0)
        if op.mem.index:
            return taban_no, None, None, 0
        kayma = int(op.mem.disp)
        sonraki = ops[sira + 1] if sira + 1 < len(ops) else None
        son_artim = sonraki is not None and sonraki.type == A.ARM64_OP_IMM and i.writeback
        t = d.taban(taban_no)
        if son_artim:                       # [taban], #n : adres taban, sonra taban += n
            etkin = t
            artis = int(sonraki.imm)
        elif i.writeback:                   # [taban, #n]! : adres taban + n, taban += n
            etkin = None if t is None else t + kayma
            artis = kayma
        else:
            etkin = None if t is None else t + kayma
            artis = 0
        sp_gore = None if (etkin is None or d.sp is None) else etkin - d.sp
        return taban_no, etkin, sp_gore, artis
    return None


def _yazilan_yazmaclar(i) -> set[int]:
    try:
        _, yazilan = i.regs_access()
    except Exception:  # noqa: BLE001 — erişim listesi yoksa ilk işlenen hedef sayılır
        import capstone.arm64 as A

        ops = _islenenler(i)
        if ops and ops[0].type == A.ARM64_OP_REG:
            no, _ = _yazmac_no(i.reg_name(ops[0].reg))
            return {no} if no is not None else set()
        return set()
    sonuc = set()
    for r in yazilan:
        no, _ = _yazmac_no(i.reg_name(r))
        if no is not None:
            sonuc.add(no)
    return sonuc


_SAKLA = ("str", "stur", "stp")
_YUKLE = ("ldr", "ldur", "ldp", "ldrb", "ldrh", "ldrsw", "ldrsb", "ldrsh", "ldurb", "ldurh",
          "ldursw", "ldpsw")


def _cagri_mi(i) -> bool:
    return i.mnemonic.startswith("bl")


def _sonlandirici_mi(i) -> bool:
    m = i.mnemonic
    return m == "b" or m.startswith("ret") or m == "br" or m.startswith("bra")


def _dal_hedefi(i) -> int | None:
    import capstone.arm64 as A

    ops = _islenenler(i)
    if ops and ops[-1].type == A.ARM64_OP_IMM:
        return int(ops[-1].imm)
    return None


def _adim(i, d: _Durum) -> None:
    """sp / x29 kaymasını bir komut ilerletir (saklama / yükleme yazma-gerisi dahil)."""
    import capstone.arm64 as A

    m = i.mnemonic
    ops = _islenenler(i)
    if m in ("add", "sub") and len(ops) == 3 and ops[0].type == A.ARM64_OP_REG \
            and ops[1].type == A.ARM64_OP_REG:
        hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
        kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
        if hedef in (_SP, _FP):
            deger = None
            if ops[2].type == A.ARM64_OP_IMM:
                n = int(ops[2].imm) << (int(ops[2].shift.value) if ops[2].shift.type else 0)
                t = d.taban(kaynak)
                if t is not None:
                    deger = t + n if m == "add" else t - n
            (d.sp_yaz if hedef == _SP else d.fp_yaz)(deger)
            if hedef == _FP and deger is None:
                d.fp = None
        return
    if m == "mov" and len(ops) == 2 and ops[0].type == A.ARM64_OP_REG \
            and ops[1].type == A.ARM64_OP_REG:
        hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
        kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
        if hedef == _SP:
            d.sp_yaz(d.taban(kaynak))
        elif hedef == _FP:
            d.fp_yaz(d.taban(kaynak))
        return
    b = _bellek(i, d)
    if b is not None:
        taban_no, _, _, artis = b
        if artis and taban_no == _SP and d.sp is not None:
            d.sp_yaz(d.sp + artis)
        elif artis and taban_no == _FP and d.fp is not None:
            d.fp = d.fp + artis
    yazilan = _yazilan_yazmaclar(i)
    if m in _YUKLE or m not in _SAKLA:
        if _FP in yazilan and not (b is not None and b[0] == _FP):
            d.fp = None
        if _SP in yazilan and b is None:
            d.sp_yaz(None)


def tani(kod: bytes, adres: int, abi: str) -> Tani:
    """İşlevin makine kodundan değişken argümanlı olup olmadığı (ölçüt L ya da A1)."""
    import capstone.arm64 as A

    if abi not in ABILER:
        raise ValueError(f"bilinmeyen ABI: {abi!r} (geçerli: {ABILER})")
    komutlar = _coz(kod, adres)
    son = adres + len(kod)
    d = _Durum()
    giris = set(range(ARG_YAZMAC_N))       # hâlâ giriş değerini taşıyan x0 … x7
    cfa: dict[int, int] = {}               # yazmaç → c (giriş sp'si + c adresini taşıyor)
    gp_yuva: dict[int, int] = {}           # x_i → saklandığı yuva (giriş sp'sine göre)
    sabitler: set[int] = set()
    kacis: list[tuple[int, int, str]] = []
    cagri_goruldu = False
    for i in komutlar:
        m = i.mnemonic
        ops = _islenenler(i)
        yeni_cfa: dict[int, int] = {}
        if m in _SAKLA:
            b = _bellek(i, d)
            if b is not None:
                _, etkin, _, _ = b
                konum = etkin
                for op in ops:
                    if op.type != A.ARM64_OP_REG:
                        break
                    no, boy = _yazmac_no(i.reg_name(op.reg))
                    if no is not None and no in cfa:
                        kacis.append((int(i.address), cfa[no], "bellek"))
                    if (no is not None and no < ARG_YAZMAC_N and boy == YUVA and no in giris
                            and not cagri_goruldu and konum is not None):
                        gp_yuva.setdefault(no, konum)
                    if konum is not None:
                        konum += boy
        elif m in ("add", "sub") and len(ops) == 3 and ops[0].type == A.ARM64_OP_REG \
                and ops[1].type == A.ARM64_OP_REG and ops[2].type == A.ARM64_OP_IMM:
            hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
            kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
            t = d.taban(kaynak)
            if hedef is not None and hedef not in (_SP, _FP) and t is not None:
                n = int(ops[2].imm) << (int(ops[2].shift.value) if ops[2].shift.type else 0)
                deger = t + n if m == "add" else t - n
                if deger >= 0 and deger % YUVA == 0:
                    yeni_cfa[hedef] = deger
        elif m == "mov" and len(ops) == 2 and ops[0].type == A.ARM64_OP_REG:
            hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
            if ops[1].type == A.ARM64_OP_REG:
                kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
                if hedef is not None and hedef not in (_SP, _FP):
                    if kaynak in cfa:
                        yeni_cfa[hedef] = cfa[kaynak]
                    else:
                        t = d.taban(kaynak)
                        if t is not None and t >= 0 and t % YUVA == 0:
                            yeni_cfa[hedef] = t
            elif ops[1].type == A.ARM64_OP_IMM:
                sabitler.add(int(ops[1].imm) & _MASKE32)
        elif m in ("movn", "movz") and len(ops) >= 2 and ops[1].type == A.ARM64_OP_IMM:
            deger = int(ops[1].imm)
            sabitler.add((~deger if m == "movn" else deger) & _MASKE32)
        kuyruk = m == "b" and (_dal_hedefi(i) is not None
                               and not adres <= _dal_hedefi(i) < son)
        if _cagri_mi(i) or kuyruk:
            for no in range(ARG_YAZMAC_N):
                if no in cfa:
                    kacis.append((int(i.address), cfa[no], "cagri"))
            cagri_goruldu = True
            giris.clear()
            for no in _CAGRIDA_EZILEN:
                cfa.pop(no, None)
        else:
            for no in _yazilan_yazmaclar(i):
                giris.discard(no)
                cfa.pop(no, None)
        cfa.update(yeni_cfa)
        _adim(i, d)
        if _sonlandirici_mi(i):
            d.sonlandirici()
            cfa.clear()
    ortak = {"abi": abi, "izlenemedi": d.izlenemedi, "cfa_kacti": bool(kacis),
             "komut": len(komutlar)}
    if abi == ABI_APPLE:
        if not kacis:
            return Tani(degisken=False, **ortak)
        c = min(k[1] for k in kacis)
        kanit = tuple(sorted({"A1:%s:c=%d" % (k[2], k[1]) for k in kacis}))
        return Tani(degisken=True, yigin_adli=c // YUVA, kanit=kanit, **ortak)
    # AAPCS64: L1 (yazmaç saklama alanı) ve L2 (__gr_offs sabiti).
    vr = sorted(m for m in range(ARG_YAZMAC_N) if (-16 * (ARG_YAZMAC_N - m)) & _MASKE32 in sabitler)
    vr_offs = -16 * (ARG_YAZMAC_N - vr[0]) if vr else None
    if (ARG_YAZMAC_N - 1) not in gp_yuva:
        return Tani(degisken=False, vr_offs=vr_offs, **ortak)
    k = ARG_YAZMAC_N - 1
    while k > 0 and (k - 1) in gp_yuva and gp_yuva[k - 1] == gp_yuva[k] - YUVA:
        k -= 1
    if k == 0:   # x0 … x7'nin hepsi bitişik saklanmış: ön kayıtta 1 ≤ k ≤ 7 (sayılır, karar yok)
        return Tani(degisken=False, kanit=("L1:k=0",), vr_offs=vr_offs, **ortak)
    l2 = gr_offs(k) & _MASKE32 in sabitler
    ust = gp_yuva[ARG_YAZMAC_N - 1] + YUVA == 0
    kanit = ("L1:k=%d" % k,) + (("L2:gr_offs=%d" % gr_offs(k),) if l2 else ())
    return Tani(degisken=l2, aday=not l2, adli_gp=k, kanit=kanit, ust_bitisik=ust,
                vr_offs=vr_offs, **ortak)


def cagri_yerleri(kod: bytes, adres: int) -> list[CagriYeri]:
    """Apple arm64: her çağrıdan önce giden argüman alanına bitişik yazılan yuva sayısı."""
    import capstone.arm64 as A

    komutlar = _coz(kod, adres)
    son = adres + len(kod)
    # Ön geçiş: işlevin okuduğu / adresini aldığı sp'ye göre kaymalar ve dal hedefleri.
    d = _Durum()
    okunan: set[int] = set()
    adres_alt: int | None = None     # adresi alınan en küçük sp kayması (o ve üstü yerel)
    hedefler: set[int] = set()
    for i in komutlar:
        m = i.mnemonic
        ops = _islenenler(i)
        if m in _YUKLE:
            b = _bellek(i, d)
            if b is not None and b[2] is not None:
                konum = b[2]
                for op in ops:
                    if op.type != A.ARM64_OP_REG:
                        break
                    _, boy = _yazmac_no(i.reg_name(op.reg))
                    okunan.add(konum - konum % YUVA)
                    konum += boy or YUVA
        elif m in ("add", "sub") and len(ops) == 3 and ops[1].type == A.ARM64_OP_REG \
                and ops[2].type == A.ARM64_OP_IMM and ops[0].type == A.ARM64_OP_REG:
            hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
            kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
            t = d.taban(kaynak)
            if hedef not in (_SP, _FP) and t is not None and d.sp is not None:
                n = int(ops[2].imm) << (int(ops[2].shift.value) if ops[2].shift.type else 0)
                gore = (t + n if m == "add" else t - n) - d.sp
                if gore >= 0 and (adres_alt is None or gore < adres_alt):
                    adres_alt = gore
        elif m == "mov" and len(ops) == 2 and ops[1].type == A.ARM64_OP_REG \
                and ops[0].type == A.ARM64_OP_REG:
            hedef, _ = _yazmac_no(i.reg_name(ops[0].reg))
            kaynak, _ = _yazmac_no(i.reg_name(ops[1].reg))
            if kaynak == _SP and hedef not in (_SP, _FP):
                adres_alt = 0
        if not _cagri_mi(i) and (m.startswith("b") or m.startswith("cb") or m.startswith("tb")):
            h = _dal_hedefi(i)
            if h is not None and adres <= h < son:
                hedefler.add(h)
        _adim(i, d)
        if _sonlandirici_mi(i):
            d.sonlandirici()

    def giden_mi(kayma: int) -> bool:
        return kayma not in okunan and (adres_alt is None or kayma < adres_alt)

    d = _Durum()
    yazilan: set[int] = set()        # çağrının kendi öbeğinde yazılan sp kaymaları
    onceki_yazma = False             # önceki çağrıdan beri, öbek sınırından ÖNCE giden yuva yazıldı

    def sinir() -> None:
        nonlocal yazilan, onceki_yazma
        if any(giden_mi(k) for k in yazilan):
            onceki_yazma = True
        yazilan = set()

    sonuc: list[CagriYeri] = []
    for i in komutlar:
        m = i.mnemonic
        ops = _islenenler(i)
        if int(i.address) in hedefler:
            sinir()
        if m in _SAKLA:
            b = _bellek(i, d)
            if b is not None and b[2] is not None:
                konum = b[2]
                for op in ops:
                    if op.type != A.ARM64_OP_REG:
                        break
                    _, boy = _yazmac_no(i.reg_name(op.reg))
                    if konum % YUVA == 0:
                        yazilan.add(konum)
                        if boy > YUVA:
                            yazilan.add(konum + YUVA)
                    konum += boy or YUVA
        kuyruk = m == "b" and (_dal_hedefi(i) is not None
                               and not adres <= _dal_hedefi(i) < son)
        if _cagri_mi(i) or kuyruk:
            n = 0
            while n * YUVA in yazilan and giden_mi(n * YUVA):
                n += 1
            hedef = _dal_hedefi(i) if (m == "bl" or kuyruk) else None
            sonuc.append(CagriYeri(adres=int(i.address), hedef=hedef, yuva_n=n,
                                   kesin=not onceki_yazma, kuyruk=kuyruk))
            yazilan = set()
            onceki_yazma = False
        elif m.startswith("b") or m.startswith("cb") or m.startswith("tb") or m.startswith("ret"):
            sinir()
        _adim(i, d)
        if _sonlandirici_mi(i):
            d.sonlandirici()
    return sonuc
