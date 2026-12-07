# GK-E5b — K2: üç yanlış ret sınıfı ((c-i) yerel dönmez, (d) arayüz kanalı, (c-ii) tek taraf tuzak) (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5b.md`; ön kayıt `GK-E5b_on_kayit.md` (bölüm bölüm; commit'leri aşağıda). Bağlayıcı kararlar A-46, A-47, A-48, A-49.

## Künye

- Dal `worktree-agent-aaffb4b7e9738d5cb`; taban main `4ed34de3` (`git merge --ff-only main`: hızlı ileri sarma). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5b/`. Başlangıç 09:26; sert son 12:15. Ana depoya yazılmadı; model CLI'ı ve alt ajan yok; hiçbir hedef ikili çalıştırılmadı; yeni tanık üretilmedi.
- Yük (14 çekirdek): 09:26'da 14,1; 09:37'de 11,2. Bütün süreler "yük altında".

## Sıra 1 — okuma, keşif, N1 düzeneği (09:26 – 09:46)

- Keşif sayımları ön kayıt §0'da (`GKE5b/ozet/say_donmez.py`, `say_arayuz.py`; öykünme yok).
- N1 düzeneği ön kayıt §1'de. Üretilen girdiler (hepsi taban `ANA/s8_taban_9f346e41`, bugünkü kodun önsözü; Ghidra yok, yalnız derleme):
  - **GK-G1 örneklemi (44):** `GKE5b/ozet/uret_g1.sh` (K4, K4P, K5, K5P + `pcode_isleci_olc.py aday --n 44`; 09:28 – 09:41). **44 / 44 kimlik GK-G1'in kaydıyla aynı**, 44 / 44 birim derlendi (`ozet/g1_aday.json`, `g1_kiyas.py`).
  - **GK-DÖ1'in 31 `fark_var` kimliği** (dönüşümlü 13 = N1-b; taban 18): `ozet/do31_aday.py` → 31 / 31 derlendi (13'ü K5 gölgesinden).
  - **GK-VT3 örneklemi, V-İ `kanit` (131):** `isaret_olc.py k2hazirla` → 130 / 131 derlendi; bayrak kapalı önsöz 131 / 131 birimde GK-E5'in saklı önsözüyle eşit; önsözü değişen 107 (V-İ'nin kaydıyla aynı sayılar).
  - GK-VT3 V-İ kapalı (131) ve Ölçüm 1 / 2 (200 + 200): GK-E5'in / GK-D'nin saklı nesneleri.
- Ölçümler dondurulmuş kod kopyasından koşuyor (`GKE5b/gecici/kod_*`; `git archive`), Ghidra kuyruğunda, küme başına ayrı çağrı (`ozet/surucu.sh`). Kuyruk dolu (ANA, S-2, T-2, PK-4c): küme başına 3–6 dakika bekleme.

## Sıra 2 — kural (c-i): yerel dönmez (ön kayıt `83127c8f`; kod `3421804d`)

- `goruntu.donmez_tara` (saf, durağan) + `Goruntu.yerel_donmez`; `oykun.calistir`: anahtar açıkken yerel dönmez X'e çağrı / kuyruk dalı iki tarafta `çağrı X` + `dönmez`, iz biter. Anahtar `oykun.YEREL_DONMEZ_KURALI` (öntanım KAPALI); ölçümde `c1`.
- Ölçüm aracı `scripts/arge/gerikurma/k2_e5b_olc.py` (`0e4aa0fc`): kol başına hüküm (kapalı = `a,b`; açık = `a,b` + anahtarlar; anahtar başına tek kol), kural ateşlemeyen çiftte kapalı kol yapım gereği aynı.
- **İlk sonuç — GK-G1 kümesi (44; 09:47 – 09:49, 110 sn, yük 9,8 → 8,5):** kapalı `fark_var` 7 / arayüz 15 / `fark_yok` 1 / `hükümsüz` 21 → açık **2 / 20 / 1 / 21**; kural 5 çiftte ateşledi; **`fark_var` → `fark_var_arayuz` 5** (dört `xalloc_die` çifti + zstd `FUN_0018afe0`); `fark_var` → `fark_yok` **0**. Kalan iki `fark_var`: **`screen_resize_cursor` (N1-a: `fark_var` KALDI)** ve zstd `FUN_001a2c60` (tek taraf tuzak).
  - Beş çift `fark_yok`'a değil arayüze geçti: kalan kayıtlar yerel dönmez çağrının kendisindeki artık yazmaç (`değer:0x107780:x1`) ve `realloc:x5,x6` (belgeli içe aktarılan, argüman dışı). (d)'nin konusu.
- **GK-DÖ1'in 31 kimliği (c1 tek başına; 09:58, kuyruk):** kapalı `fark_var` 17 / arayüz 4 / `fark_yok` 6 (+ 2 iki taraf tuzak) / `hükümsüz` 2 → açık AYNI (imza eşit); kural 5 çiftte ateşledi, hüküm değiştirmedi (o çiftler bugünkü motorda D-son'la zaten `fark_yok` / `hükümsüz`). N1-b (dönüşümlü 13): bugünkü motorda kapalı kolda 11 `fark_var`, 2'si `fark_var` değil — mac/tmux `FUN_1000a1d94` (`fark_yok`: kuyruk ↔ çağrı, D-son) ve **mac/tmux `window_pane_add_ref` (`fark_yok:iki_taraf_tuzak`: GK-E3'ün bellek tuzağı kuralı; GK-DÖ1'in elle incelemesinde "eksik değişken argüman" = gerçek fark)**. İkincisi bu paketin kurallarından bağımsız (anahtarlar kapalıyken): K2'nin kalan kör noktası olarak yazılacak.
- Kuyruk tıkandığı için (küme başına 5–9 dakika bekleme) kalan (c-i) geçişi iptal edildi (10:00); bütün kümeler ÜÇ anahtarla (`c1,d,d2`) tek geçişte ölçülüyor, kural başına katkı anahtar başına `tek` kolundan okunuyor (kural ateşleyen her çift dört kolda yeniden koşulur).

## Sıra 3 — kural (d): arayüz kanalı (ön kayıt `dbeb6719` + ek `6da65f4e`; kod `b907cafb`, `dc601825`, `c4a986d1`)

- **b-1** (belgeli içe aktarılanın argüman dışı yazmaçları): `oykun.belgeli_arguman_yazmaclari` + `_farklar`; anahtar `oykun.ARAYUZ_B_KURALI` (öntanım KAPALI); ölçümde `d`.
- **b-2** (yerel çağrılanın okumadığı yazmaç): `goruntu.canlilik_tara` (saf, durağan) + `Oykunucu.kullanim` (komutun kullanım / tanım kümesi P-code'dan; ayrı yorumlayıcıda yalnız ÇÖZME, yürütme yok) + `oykun.canlilik_bagla`; anahtar `oykun.ARAYUZ_YEREL_KURALI` (öntanım KAPALI); ölçümde `d2`. P-code yoklaması (09:59, kuyruk; `ozet/gunluk/probe_pcode.log`): elle yazılmış 15 komutun 15'inde girdi / çıktı değişkenleri beklenen yazmaçlar (`mov w1,#5` 64 bit yazıyor; `csel` komut içi dallı).
- **kanal d** (dönüş yazmacı): kural YOK; çağıran kanıtı kurulmadı, hüküm `fark_var_arayuz` kalır (ön kayıt §3).

## Sıra 4 — (c-ii): ön kayıt `c776cea8` (alt sınıf sayımı + kural ölçütü); keşif koşusu kuyrukta

## Sıra 5 — mutasyon ve testler (ara durum, 10:04)

- Mutasyon (`scripts/measurement/mutation_specs_gk_e5b.json`): **34 / 34 öldü** ((c-i) 9, (d) b-1 8, (d) b-2 17; saf testlerle; `ozet/gunluk/mutasyon_e5b_2.log`).
- K2 saf takımı + yeni testler: 257 geçti / 46 atlandı (atlananlar öykünücülü). Yeni test dosyaları: `test_gk_e5b_donmez.py` (27), `test_gk_e5b_arayuz.py` (26), `test_gk_e5b_canlilik.py` (26), `test_gk_e5b_olcum.py` (6).
- Tam takım 10:04'te başladı (kod `1e62882d`; arka planda; tahmini bitiş 10:20).

## Bekleyen (10:07)

Ghidra kuyruğunda bekleyen paketlerim (hepsi `c1,d,d2`): B1 (öykünücülü testler + GK-G1 + GK-DÖ1 kimlikleri; 10:01'den beri), B2 (GK-VT3 V-İ `kanit` + V-İ kapalı, `--tam-kapali`), B3 (Ölçüm 2), B4 (zstd tanıkları N1-d + tek taraf tuzak keşfi), C1 (belirlenimcilik tekrarı + Ölçüm 1), N1-e (tree mutantları). Kuyruk dolu (S-2, ANA, T-2, PK-4c); tahmini ilk sonuç 10:15, son paket 11:15.

## Commit'ler

`83127c8f` ön kayıt §0–§2 · `3421804d` kural (c-i) + testleri · `0e4aa0fc` ölçüm aracı · `dbeb6719` ön kayıt §3 (d) · `b907cafb` kural (d) b-1 + testleri · `c776cea8` ön kayıt §4 (c-ii) + `tuzak` keşif komutu · `dc601825` (d) b-2 çekirdeği · `2f2dcc87` mutasyon tanımları · `6da65f4e` ön kayıt §3.1 (b-2) · `c4a986d1` (d) b-2 bağlaması · `c7bd8d30` ölçüm betiği testleri · `1e62882d` b-2 mutantları
