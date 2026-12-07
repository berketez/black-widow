"""GK-E5b (d) b-2 — çağrılan girişinde yazmaç canlılığı (ön kayıt §3 eki).

``goruntu.canlilik_tara`` saftır: komut sözcükleri ve her sözcüğün okuduğu / yazdığı yazmaçlar elle verilir
(ürün yolunda bu bilgi P-code'dan gelir; ``oykun``). Kural kabul yönlüdür: "okumaz" yalnız kanıtla çıkar; her
belirsizlik "okur"dur. Hiçbir şey çalıştırılmaz.
"""
from __future__ import annotations

import pytest

from karadul.reconstruction.gerikurma import goruntu as G

RET, NOP, BRK, SVC, BR_X16, BLR_X8, RETAA = 0xD65F03C0, 0xD503201F, 0xD4200020, 0xD4000001, 0xD61F0200, 0xD63F0100, 0xD65F0BFF
MOV_X0_X1, MOVZ_X1, MOVZ_X2, STR_X2, COZULEMEZ = 0xAA0103E0, 0xD2800001, 0xD2800002, 0xF90003E2, 0x4E083C20
_B = frozenset()
CANLILIK_KULLANIM_TABLOSU = {MOV_X0_X1: (frozenset({"x1"}), frozenset({"x0"})), MOVZ_X1: (_B, frozenset({"x1"})),
         MOVZ_X2: (_B, frozenset({"x2"})), STR_X2: (frozenset({"x2"}), _B)}
T = 0x1000
S_FREE, S_PRINTF, S_BELGESIZ, S_ABORT = 0x9000, 0x9010, 0x9020, 0x9030
CANLILIK_SAPLAMALARI = {S_FREE: "free", S_PRINTF: "printf", S_BELGESIZ: "belgesiz_islev", S_ABORT: "abort"}
CANLILIK_ICE_ARGUMANLARI = {"free": ("x0",), "abort": ()}                # printf (değişken argümanlı) ve belgesiz: None


def _kullanim(w: int):
    if w == COZULEMEZ:
        return None
    if w in CANLILIK_KULLANIM_TABLOSU:
        return CANLILIK_KULLANIM_TABLOSU[w]
    if (w & 0x7E000000) == 0x34000000:              # cbz / cbnz: sınanan yazmacı okur
        return frozenset({f"x{w & 31}"}), _B
    return _B, _B


def _bl(pc: int, hedef: int) -> int:
    return 0x94000000 | (((hedef - pc) >> 2) & 0x03FFFFFF)


def _b(pc: int, hedef: int) -> int:
    return 0x14000000 | (((hedef - pc) >> 2) & 0x03FFFFFF)


def _cbz3(pc: int, hedef: int) -> int:
    return 0xB4000000 | ((((hedef - pc) >> 2) & 0x7FFFF) << 5) | 3


def _kod(*parcalar) -> dict[int, int]:
    kod: dict[int, int] = {}
    for taban, sozcukler in parcalar:
        for i, s in enumerate(sozcukler):
            pc = taban + 4 * i
            kod[pc] = s[0](pc, s[1]) if isinstance(s, tuple) else s
    return kod


def _canli(kod: dict[int, int], yazmac: str, adres: int = T, kalici: dict | None = None) -> tuple[bool, bool]:
    return G.canlilik_tara(kod.get, CANLILIK_SAPLAMALARI.get, _kullanim, CANLILIK_ICE_ARGUMANLARI.get, adres, yazmac, {} if kalici is None else kalici)


# ---------------------------------------------------------------- okumaz (kanıtlı)
def test_okumaz_yazmadan_once_okunmayan_ve_hic_dokunulmayan():
    kod = _kod((T, [MOVZ_X1, MOV_X0_X1, RET]))
    assert _canli(kod, "x1") == (False, True)       # okunmadan önce tümüyle yazıldı
    assert _canli(kod, "x5") == (False, True)       # hiç dokunulmadı; ret: çağrılan döndü
    assert _canli(kod, "x0") == (False, True)       # yazıldı
    assert _canli(_kod((T, [NOP, BRK])), "x1") == (False, True)                 # tuzak: yol biter


def test_okumaz_belgeli_ice_aktarilan_ve_kuyruk():
    assert _canli(_kod((T, [(_bl, S_FREE), RET])), "x1") == (False, True)       # free(void *): x1 argüman değil
    assert _canli(_kod((T, [(_b, S_FREE)])), "x3") == (False, True)             # kuyruk dalı
    assert _canli(_kod((T, [(_bl, S_ABORT)])), "x0") == (False, True)           # abort(void)
    # ABI varsayımı (belgeli): dış çağrıdan SONRAKİ okuma giriş değerini okumak sayılmaz
    assert _canli(_kod((T, [(_bl, S_FREE), MOV_X0_X1, RET])), "x1") == (False, True)


def test_okumaz_kalici_bellege_yazilir():
    kalici: dict = {}
    kod = _kod((T, [(_bl, T + 0x40), RET]), (T + 0x40, [MOVZ_X1, RET]))
    assert _canli(kod, "x1", T, kalici) == (False, True)
    assert kalici == {(T, "x1"): False, (T + 0x40, "x1"): False}


# ---------------------------------------------------------------- okur (kural ateşlememeli)
@pytest.mark.parametrize("ad, yazmac, parcalar", [
    ("doğrudan okuma", "x1", [(T, [MOV_X0_X1, RET])]),
    ("belleğe saklama", "x2", [(T, [STR_X2, RET])]),
    ("koşullu dalın sınadığı yazmaç", "x3", [(T, [(_cbz3, T + 8), NOP, RET])]),
    ("koşullu dalın alınan yolunda okuma", "x1", [(T, [(_cbz3, T + 8), MOVZ_X1, MOV_X0_X1, RET])]),
    ("koşullu dalın düşen yolunda okuma", "x1", [(T, [(_cbz3, T + 12), MOV_X0_X1, RET, MOVZ_X1, RET])]),
    ("belgeli içe aktarılanın argümanı", "x0", [(T, [(_bl, S_FREE), RET])]),
    ("değişken argümanlı içe aktarılan", "x5", [(T, [(_bl, S_PRINTF), RET])]),
    ("belgesiz içe aktarılan", "x5", [(T, [(_bl, S_BELGESIZ), RET])]),
    ("değişken argümanlıya kuyruk dalı", "x5", [(T, [(_b, S_PRINTF)])]),
    ("yerel çağrılan okuyor", "x2", [(T, [(_bl, T + 0x40), RET]), (T + 0x40, [STR_X2, RET])]),
    ("yerel çağrılana kuyruk dalı, o okuyor", "x1", [(T, [(_b, T + 0x40)]), (T + 0x40, [MOV_X0_X1, RET])]),
    ("yerel çağrıdan SONRA okuma (çağrı öldürmez)", "x1", [(T, [(_bl, T + 0x40), MOV_X0_X1, RET]), (T + 0x40, [NOP, RET])]),
    ("yerel çağrılan yazsa da sonrası okur sayılır", "x1", [(T, [(_bl, T + 0x40), MOV_X0_X1, RET]), (T + 0x40, [MOVZ_X1, RET])]),
    ("blr", "x4", [(T, [BLR_X8, RET])]),
    ("br", "x4", [(T, [BR_X16])]),
    ("svc", "x4", [(T, [SVC, RET])]),
    ("retaa (tanınmayan dönüş)", "x4", [(T, [RETAA])]),
    ("çözülemeyen komut", "x4", [(T, [COZULEMEZ, RET])]),
    ("kod dışına taşma", "x4", [(T, [NOP, NOP])]),
])
def test_okur(ad, yazmac, parcalar):
    assert _canli(_kod(*parcalar), yazmac)[0] is True, ad


def test_okur_hizasiz_giris_ve_komut_siniri(monkeypatch):
    kod = _kod((T, [NOP] * 30 + [RET]))
    assert _canli(kod, "x1", T + 2)[0] is True
    assert _canli(kod, "x1")[0] is False
    monkeypatch.setattr(G, "CANLILIK_KOMUT_SINIRI", 20)
    assert _canli(kod, "x1")[0] is True


def test_ozyineleme_ve_derinlik_okur_varsayilir_ve_bellege_yazilmaz():
    kalici: dict = {}
    assert _canli(_kod((T, [(_bl, T), RET])), "x1", T, kalici) == (True, False) and kalici == {}
    n = G.CANLILIK_DERINLIK + 3
    parcalar = [(T + 0x40 * i, [(_bl, T + 0x40 * (i + 1)), RET]) for i in range(n)] + [(T + 0x40 * n, [NOP, RET])]
    kalici = {}
    assert _canli(_kod(*parcalar), "x1", T, kalici) == (True, False)
    assert (T, "x1") not in kalici and not any(kalici.values())      # kalıcı bellekte yalnız kanıtlı "okumaz"


def test_yazmaclar_bagimsiz():
    kod = _kod((T, [MOVZ_X2, MOV_X0_X1, STR_X2, RET]))
    assert [_canli(kod, r)[0] for r in ("x0", "x1", "x2", "x3")] == [False, True, False, False]


def test_goruntu_yerel_canli_saplama_ve_kod_disi_okur():
    class _Gor(G.Goruntu):
        def __init__(self, kod):                    # yalnız yerel_canli'nin okuduğu alanlar
            self.saplama, self._kod = dict(CANLILIK_SAPLAMALARI), kod

        def sinif(self, adres):
            return G.KOD if adres in self._kod or adres in self.saplama else None

        def kod_sozcugu(self, adres):
            return self._kod.get(adres)

    g = _Gor(_kod((T, [MOVZ_X1, MOV_X0_X1, RET])))
    sor = lambda adres, r: g.yerel_canli(adres, r, _kullanim, CANLILIK_ICE_ARGUMANLARI.get)  # noqa: E731
    assert sor(T, "x1") is False and sor(T, "x5") is False and g._canlilik[(T, "x1")] is False   # bellekli
    assert sor(S_FREE, "x5") is True                # saplama: içe aktarılan (b-1'in sahası), yerel kanıt yok
    assert sor(0x7000, "x5") is True                # kod değil (dolaylı çağrının rastgele değeri)
