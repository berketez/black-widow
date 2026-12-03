# GK-V1 — veri birimi üreticisi (saf modül; ürüne bağlanmaz) — ilerleme

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKV1.md`; tasarım `GK-V0_VERI_TASARIM.md` (V-A); ön kayıt `GK-V1_on_kayit.md` (`1b625e9c`). Taban main `bcd54d8d` (worktree `716ae688`'den `--ff-only` ile geldi). Dal `worktree-agent-a2b34444ca388c3ee`. Girdi `ANA/s8_taban_716ae688` (salt okunur). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKV1/` (yalnız `ozet/` kaldı).

**Ürünün kendi çıktısı: değişmedi** (modül ürüne bağlı değil; bağlama GK-V2'de). **Ölçüm kolu (S8):** bayt 724 879 / 724 879, işaretçi 13 481 / 13 481, koddaki adların takma adı 2 473 / 2 473, dökümdeki adlı kayıtların takma adı 120 / 120: dördünde de pay %100.

## Commit'ler

| Commit | İş |
|---|---|
| `1b625e9c` | ön kayıt (ölçümden önce) |
| `f269e3ce` | `karadul/reconstruction/gerikurma/veri_birimi.py` + `tests/test_gk_v1_veri_birimi.py` (27 sınama) |
| `cc9bb931` | `scripts/arge/gerikurma/veri_birimi_olc.py` (ölçüm) |
| `d41171de` | `scripts/measurement/mutation_specs_gk_v1.json` (29 mutant) |
| (bu dosya) | ilerleme ve kapanış |

## 1. Sıra 1: okuma ve yoklama `cat`'te

Main'in yoklama betiği `cat`'te baştan koşuldu (`--yuva basvurulan`): bayt 3 871 / 3 871, yuva 37 / 37, takma ad 65 / 65, bölüm nesnesi 4. GK-V0'ın sayısıyla aynı.

## 2. Arayüz (modül saf: süreç başlatmaz, dosya yazmaz, Ghidra istemez, `lief` yok)

- `ikili_oku(veri, yol) -> Ikili`: `karsilastir_komut.Nesne` + `goruntu.Goruntu` (`duzeltmeler`). `Nesne.Bolum` hizayı, ELF bölüm türünü / bayraklarını ve Mach-O bölüm türünü taşımıyor; bu üç alan modülün içinde aynı baytlardan, bölüm başlığından okunuyor. Zayıflık da öyle: ELF `.dynsym` bağlama türü, Mach-O zincirli düzeltme içe aktarma kaydının `weak_import` biti. `goruntu.py` / `karsilastir_komut.py` değişmedi, yama gerekmedi.
- `kod_adlari(metinler)`, `islev_adlari(function_index)`: girdi yardımcıları (yoklamadaki kurallar).
- `plan_kur(ikili_yolu, adlar, islevler, dokum=None, secenekler=None) -> Plan` (= `ikili_oku` + `plan_kur_ikili`); `Secenekler(yuva_kipi="basvurulan", dokum_takma_ad="adli")`.
- `kaynak(plan) -> str` (`veri.c`), `harita(plan) -> dict` (`veri_haritasi.json`, şema `karadul-veri-haritasi/1`), `oz_denetim(plan) -> dict` (`temiz`, hata sınıfları, bölüm / bayt / yuva / takma ad sayısı).
- Bölüm sınıflaması tek tabloda: `SINIF_TABLOSU` (ELF ve Mach-O). Kuralların sırası `elf_bolum_sinifi` / `macho_bolum_sinifi`'de. C adı ↔ simge adı tek yerde: `_SIMGE_ONEKI`, `c_adi_simge` / `simge_c_adi`.
- Hedef sırası (hüküm 5): içe aktarılan simge (`__asm__` etiketi; zayıfsa `weak`), işlev başı, taşınan bölüm içi ya da tam sonu, taşınmayan (bayt kalır, sayaç artar, haritada `yuva_<adres>` / `hedef_tasinmayan`).
- Takma ad kümesi (hüküm 4; ön kayıt §2): koddaki adlar ∪ dökümde koddan başvurulan, taşınan bölümdeki kayıtların adı. Öntanım `adli`: dökümden yalnız adı adresli OLMAYAN kayıtlar. Dökümden gelen ad şu durumlarda takma ad almaz ve haritada nedeniyle listelenir: C belirteci değil; kodda aynı ad başka adreste; işlev adıyla aynı; içe aktarılan bir simgenin C adıyla aynı. Döküm adları GOT'un taşınma kararına girmez.

## 3. Ön kaydın hükmü (S8; ikililer sırayla; yük altında)

Önce küçük sınama (`cat`), sonra S8. Bağımsız okuyucu `lief` 0.17.6 (yalnız ölçüm betiğinde). Derleme `clang -c --target=<üçlü> -O0`.

| | Ölçüt | Beklenti | `cat` | S8 | Hüküm |
|---|---|---|---|---|---|
| V1 | derlenir | `cat` evet; 8 / 8 | evet | 8 / 8 | **tuttu** |
| V2 | yuva dışı bayt (nesne ↔ özgün) | 3 871; 724 879 | 3 871 / 3 871 | 724 879 / 724 879 | **tuttu** |
| V3 | işaretçi sözcüğü; taşınmayan hedef 0 | 37; 13 481 | 37 / 37 | 13 481 / 13 481; taşınmayan 0 | **tuttu** |
| V4 | koddaki adresli adların takma adı | 65; 2 473 (dışarıda 3) | 65 / 65 | 2 473 / 2 473; dışarıda 3 (2 kod bölümünde, 1 bölüm dışı) | **tuttu** |
| V5 | dökümdeki adlı kayıtların takma adı | 5; 120 / 120; çakışma TAHMİN 0; toplam 2 593 | 5 / 5 | 120 / 120; çakışma 0; toplam 2 593 | **tuttu** |
| V6 | modül ↔ yoklama | fark 0; kaynak metni 8 / 8 | fark 0 | bölüm 35 / 35, yuva hedefi 13 481 / 13 481, kod adı ofseti 2 473 / 2 473; kaynak metni (döküm adları kapalı kipte, ilk yorum satırı hariç) 8 / 8 bayt eşit; öntanım kipinde fark yalnız döküm takma ad satırları (8 / 8) | **tuttu** |
| V7 | iki okuyucu (`Goruntu` ↔ `lief`) | 14 771 / 14 771 | 118 / 118 | 14 771 / 14 771 yuva ve hedefi; bölüm çizelgesi 8 / 8 eşit; zayıf içe aktarım 28 / 28 eşit | **tuttu** |
| V8 | öz denetim temiz; bozuk planı yakalar | 8 / 8 | temiz | 8 / 8 temiz; bozuk plan sınamaları 3 sınamada 11 bozulma, hepsi yakalandı | **tuttu** |
| V9 | iki üretim: kaynak ve harita sha256 | 8 / 8 | eşit | 8 / 8 | **tuttu** |
| V10 | mutant ≥ 15, hepsi ölür | — | — | 29 / 29 öldü, 0 kaldı, 0 hata | **tuttu** |

Çürütme ölçütü (V2, V3, V4 %100) tetiklenmedi.

İkili başına V5 (döküm takma adı): cat 5, sort 8, tree 1, sqlite3 5, htop 64, tmux 14, zstd 10, mac/tmux 13. 53'ü `switch…` tablo adı.

**`ld -r` (yalnız mac/tmux, bir kez; yalnız veri nesnesi, birimler bağlanmadı; çıktı çalıştırılmadı):** çıkış 0; `ld -r` sonrası bayt 248 723 / 248 723, yuva 6 225 / 6 225, koddaki ad 709 / 709, döküm adı 13 / 13. `lief` çıktıyı okurken "LC_DATA_IN_CODE" uyarısı verdi; sayılar etkilenmedi.

**Takma ad kümesinin sözcüğü sözcüğüne okunuşu (`dokum_takma_ad="hepsi"`; yalnız sayım):** S8'de 12 996 takma ad (öntanımın 5 katı); 8 / 8 derlendi; `nm` ile 12 996 / 12 996 ofset eşit. Kaynak 6,6 MB (öntanım 5,3 MB). Eklenen 10 403 adresli ad kodun metninde geçmiyor, hiçbir birim kullanmıyor. Öntanım `adli` kaldı; karar ana oturumun.

## 4. Taşınmayan sınıfların sayımı (S8; hüküm 8; hepsi yalnız sayıldı)

| Sınıf | S8 |
|---|---|
| iş parçacığı yerel verisi (bölüm / bayt) | 0 / 0 |
| kurucu / yıkıcı dizileri (bölüm / bayt) | 14 / 112 |
| dil üst verisi bölümleri | 0 |
| kod bölümüne düşen koddaki ad | 2 |
| hiçbir bölüme düşmeyen koddaki ad | 1 |
| kayıtsız (yeniden yerleştirme kaydı olmayan) ikili | 0 |
| bitişik taşınan bölüm çifti (yerleşim grubu adayı) | 6 (GK-V0'ın 11'i taşınmayan GOT'u da sayıyordu; yuva kipi `hepsi` ile 11, `ozet/bitisik_sayim.txt`) |
| dizgi iki kopya riski (koddan başvurulan dizgi ∩ yuva hedefi) | 668 (GK-V0 ile aynı) |
| çözülemeyen yeniden yerleştirme (taşınan bölümde) | 0 |
| taşınmayan hedefli yuva | 0 |
| döküm: koddan başvurulan ama taşınan bölüm dışında | 1 359 |
| döküm: çakışma nedeniyle reddedilen ad | 0 |

## 5. Testler ve mutasyon

- `tests/test_gk_v1_veri_birimi.py`: 27 sınama. Kapsamı: sınıflama tabloları, zayıflık okuyucuları (yapay bayt), parçalama sınırı, hedef sırası, yuva kipi, ELF / Mach-O kaynağı, döküm süzgeci ve çakışmalar, harita ve belirlenimcilik, kapsam dışı sayımlar, öz denetimin bozuk planı yakalaması, durağan saflık sınaması, `clang -c` + yoklamanın bağımsız doğrulayıcısı (ELF ve Mach-O), gerçek `cat` ve mac/tmux'ta okuyucu ve kaynak ↔ yoklama.
- Koşulan küme (tam takım koşulmadı; gönderimin izni ve 10:1x yük kısıtı): `test_gk_v1_veri_birimi.py` + `test_gk_v0_veri_yokla.py` + `test_gk_e2_urun_yolu.py` + `test_gk_d_k1.py` → **246 geçti / 7 atlandı / 0 kaldı**. Atlanan 7'nin hepsi `test_gk_e2_urun_yolu.py`'nin öykünücülü sınamaları (`KARADUL_OYKUN_TESTI=1` yok).
- Mutasyon: `scripts/mutation_probe.py --spec scripts/measurement/mutation_specs_gk_v1.json` → **29 öldü / 0 kaldı / 0 hata** (sınıflama 4, hiza 2, parçalama 2, hedef sırası ve bir-sonrası 2, takma ad ofseti, Mach-O öneki, `.alt_entry`, sıfır bölüm ilk değeri, yuva kipi 2, `const`, öz denetim 4, döküm süzgeci 4, zayıflık 3, harita). Gerçek ikili isteyen 2 mutant ölçüm kökü ya da `lief` yoksa yaşar.

## 6. Yük, süre, disk

- `uptime`: başta 10:24 yük 41,1 / 36,1 / 28,4; sonda 10:25 yük 38,3 / 36,2 / 28,9 (14 çekirdek; yük altında). S8 ölçümü (8 ikili sırayla, iki kipte derleme) toplam 51,7 sn.
- Eşzamanlı derleme işi en çok 1 (sıralı).
- Disk: ara ürün silindi: `kucuk/`, `s8/`, `yokla_cat/` toplam 15 588 KB (≈ 15,2 MB; `veri.c` / `veri.o` / `veri_hepsi.*` / `veri_r.o`, haritalar). Kalan `ozet/` 116 KB: `s8/kos_ozet.json`, `s8/ikili/*.json`, `s8/mactmux_ldr.json`, `kucuk/` (modül ve yoklama), `s8_kos.log`, `mutasyon.log`, `ek_sayim.{py,txt}`, `bitisik_sayim.{py,txt}`, `cat_uptime.txt`, `kunye_sha256.txt`, `kos.sh` (yeniden üretme).

## 7. GK-V2 için notlar (yön gösterici; ölçülmedi)

1. `oz_denetim` taşınmayan hedefli yuvayı `hedefi_cozulmeyen_yuva` hatası sayıyor (`temiz = False`). S8'de 0. Ürün adımı bunu "kısmi" diye raporlamalı, birimi yazmayı durdurmamalı; karar GK-V2'nin.
2. Dökümden gelen adlı 120 kaydın en az 1'inin adı bağlayıcının kendi tanımladığı bölüm sınırı simgesine benziyor (htop, sıfır bölümde). Böyle bir adı veri biriminde `.globl` tanımlamak son bağlamada bağlayıcının tanımıyla çakışabilir ya da onun yerine geçebilir: **ölçülmedi** (ELF bağlayıcısı yok). `ld -r` bunu göstermez. GK-V2'nin ön kaydına girmeli.
3. Ürünün `veri_haritasi.json` yazımı belirlenimci olsun diye `json.dumps(…, sort_keys=True)`; ölçüm betiği böyle yazıyor (`_harita_metni`).
4. `function_index.json`'da GK-MÖ1'in `c_adi` alanı var. Modül yoklamanın kuralını izliyor (`ad`, yoksa `birim`); işlev başı hedefinin adı S8'de yoklamayla 13 481 / 13 481 aynı çıktı. Mach-O'da içe aktarılan işlevler yuva hedefi olarak `ithal` sınıfına düşüyor; `c_adi` farkı bu yüzden etkilemiyor.

## Kalan

Yok.

## PAKET BİTTİ
