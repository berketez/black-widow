# NANABS — F hattı: P-code başlığında kayan nokta işleçleri (`NAN`, `ABS` …) (geri kurma; Opus; küçük)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-23_dalga1/gonderim/GKG1.md`, `docs/arge/2026-11-19_mythos/gerikurma/GK-G1.md` (tamamı; özellikle işleç tablosu, G2 ve "`NAN` / `ABS` yazılmadı"), `karadul/reconstruction/gerikurma/pcode_baslik.py`, Ghidra 12.1.2 kaynağı (kurulu: `typeop.cc`, `opbehavior.cc`, `printc.cc`, `pcodedescription.html`; GK-G1'in künyeleri).

## Neden

GK-G1 P-code işleçlerini (CONCAT, SUB, ZEXT …) başlıkla tanımladı; ilk hatası işleç olan dosya K4 94 → 2, K5 122 → 3. Kalanların hepsi kayan nokta ailesi: 13 dosyanın 12'si `NAN`, 1'i `ABS`. `NAN` ayrıca NaN sabiti olarak da basılır (`printc.cc` 1464; htop'ta çağrısız 8 dosya).

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, `ANA/s8_taban_e5205d18`, `onsoz` / `donusum` kolu): kayan nokta işleçlerinin S8'deki geçişleri (işleç, argüman tipi, sabit / çağrı biçimi) ve ilk hatası bu olan dosyalar.
2. **Anlam kaynaktan:** her işlecin anlamını Ghidra kaynağından satır künyesiyle yaz (GK-G1'in yaptığı gibi): `NAN` (işlev: NaN sınaması; sabit: NaN değeri), `ABS`, gerekirse `SQRT`, `CEIL`, `FLOOR`, `ROUND`, `TRUNC`, `INT2FLOAT`, `FLOAT2FLOAT`. Varsayımla yazma.
3. **Başlık:** `pcode_baslik.py`'ye yalnız S8'de geçen ya da anlamı kesin olan işleçler eklenir. `_Generic` süzgeci GK-G1'deki gibi; argüman tipi yanlışsa derleme hatası. Var olan makroların çıktısı değişmez.
4. **Anlam sınaması:** bağımsız Python başvuru gerçeklemesiyle beklenen değerler (NaN, ±0, ±∞, alt normaller dahil). Başlık kendi C programımızda UBSan ile derlenip çalıştırılır (hedef ikili değil).
5. **Ölçüm:**
   - S8 ölçüm kolu K4P / K5P önce → sonra, ilk hatası işleç olan dosya → 0 beklenir;
   - ürünün kendi çıktısı (`geri_kurma = onsoz` / `donusum`);
   - K2: değişen işlevlerden örneklem, yeni `fark_var` 0;
   - bayrak kapalıyken çıktı bayt eşit (başlık yalnız `geri_kurma` açıkken yazılır: denetle).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/NANABS_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- ilk hatası işleç olan dosya → 0;
- K4P / K5P kazancı;
- düşen 0;
- anlam sınaması geçer;
- K2 yeni `fark_var` 0;
- mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `karadul/reconstruction/gerikurma/pcode_baslik.py`;
- `tests/test_gk_g1_pcode_baslik.py` (yalnız bayatlayan sınamalar) ve yeni `tests/test_nanabs_*.py`;
- `scripts/measurement/mutation_specs_gk_g1.json` (yalnız bayatlayan `find`) ve yeni `mutation_specs_nanabs.json`;
- yeni `scripts/arge/gerikurma/nanabs_olc.py` (gerekirse);
- yeni `docs/arge/2026-11-19_mythos/gerikurma/NANABS.md` ve `NANABS_on_kayit.md`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/NANABS/`. İlerleme dosyan `NANABS.md`.

## Dokunma

- `karadul/config.py`.
- `gerikurma/{kismi_erisim,donusum,bildirim,birim}.py` ve `pipeline/steps/geri_kurma.py` (KE3 çalışıyor).
- `c_project_builder.py`, `saplama.py`, `imza_tablosu.py` (EOE1), `c_namer.py`, `semantic_namer.py`.
- `karadul/ghidra/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Hüküm 2 ve ön kayıt (commit).
4. Başlık ve sınamalar (commit).
5. Anlam sınaması.
6. S8 ölçümü (önce yeniden oynatma).
7. K2.
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8 K4P / K5P önce → sonra ve ilk hatası işleç olan dosya; ölçüm kolu. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
