# PK-4d — ön kayıt (ölçümden ÖNCE; 2026-12-09 08:5x)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK4d.md`. İlerleme: `kimlik/PK-4d.md`. Koşu kökü
`~/karadul_olcum/runs/dalga1-2026-11-23/PK4d/`. Bu dosyadaki beklentiler TAHMİN'dir ve aralıklıdır; tutmayan beklenti
silinmez, eşik sonradan değişmez.

## 0. Ön kayıttan önce yapılanlar (keşif ve ölçülmüş olan; etiketli)

- **Hüküm 1 ölçüldü (ön kayıttan önce, `d5ba2059`)**: PK-3 çifti (`kimlik_olc urun-yolu sinama_tmux`) iki tohumda özet
  sha `27e4e01f4bbc2862` = `27e4e01f4bbc2862` (önce `bb6a9282…` ↔ `926861f7…`). Bu ön kaydın konusu değil; aşağıdaki
  T1 ürün düzeyindeki ek sınamadır.
- **"Önce" kolu `B`** (`urun-b1a76c34`, main'in ürün kodu; başvurulu, çapalı kanal bayrağı kapalı) sort, htop, Debian
  tmux koşuldu (08:37–08:44) ve `onek_olc.py olc` ile sayıldı (keşif; `ozet/olcum/onek_B.json`). Eski `BinaryDiffer`
  yolunun koddaki adı (`birlestirici:bindiff_*`): Debian tmux 94 / 100, htop 14 / 14, sort 5 / 5 (PK-4c'nin "sonra"
  sayılarıyla aynı). Ürünün sayaçları (`pipeline_result.json`): yöntem kapısından geçen `string_refs` adı tmux 176, htop
  22, sort 5; htop'ta 8'i PK-4c'nin no-op sınıfı (`hedef_adi`: C adı hedefin Ghidra adıyla aynı).
- **Hüküm 4 keşif sayımı**: bugünkü main'de Ghidra'nın adlı bulduğu işlevde koddaki adın bu yoldan değişmesi
  (`onek_olc` `bilinen_ad_degisti`) htop 0, sort 0, Debian tmux 0. Yani PK-4c'nin htop'taki 8'i kod düzeyinde zaten 0
  (`5a726bcd`); karar düzeyinde 8 no-op öneri duruyor (anahtarı jenerik olmayan Ghidra adı). Mac tmux kolu koşuyor.

## 1. Değişiklik (hüküm 3 ve 4; bayrak yok)

- Hüküm 4: `_config_source`'ta yöntem kapısından sonra anahtarı jenerik olmayan (`olgu.jenerik_ad`) eşleşme düşer
  (sayaç `bindiff_known_target`).
- Hüküm 3: C adına indikten sonra yön kapısı: ölçülmüş yön (`YON_OLCUMU`: ELF ← Mach-O 113 / 119, 3 program; Mach-O ←
  Mach-O 281 / 285, 1 program) A-14'ü sağlamıyorsa ad koda yazılmaz, köken kaydının `reference_evidence` bölümüne
  kanıt satırı olur (neden `yon_kapisi`; özgün ad, C adı, yön, ölçüm). İki yön de bugün kapıda. Ölçülmemiş yön (ELF ←
  ELF, Mach-O ← ELF) bugünkü gibi ad yazar.
- Başvuru verilmeyen koşuda ikisi de çalışmaz.

## 2. Beklentiler

| | Beklenti (TAHMİN) | Ölçüm |
|---|---|---|
| T1 | Tohum: ürünün `_config_source`'u gerçek girdide (dört çiftin hedef `static/` + başvurusu) alt süreçte `PYTHONHASHSEED` 0 ve 1 ile: ad haritası + kanıt satırları **fark 0** (dört çiftte) | `pk4d_olc.py tohum` |
| T2 | Kapının etkisi, ELF hedef ← Mach-O başvuru (Debian tmux, htop, sort; ürünün kendi çıktısı, `urun_olc --harita son` tanımı): eski yolun koda yazdığı ad **119 → 0** (tmux 100 → 0, htop 14 → 0, sort 5 → 0). Kalan yoksa Wilson hesaplanmaz; "koda yazılan ad 0" ölçütü | `onek_olc` `yol.ad` |
| T3 | Toplam (ürünün bütün kanalları): doğru ad tmux 240 → 140–152, htop 16 → 1–4, sort 14 → 8–11; ad verilen tmux 264 → 160–178, htop 17 → 2–6, sort 15 → 9–12 | `onek_olc` `toplam` |
| T4 | Kanıt satırı (`reference_evidence`, `yon_kapisi`): tmux 176, htop 14, sort 5 (yöntem kapısından geçen, hüküm 4'ten sonra kalan ad sayısı; ±0) | köken kaydı |
| T5 | Başka kanalın adı: kod düzeyinde değişen işlev adı yalnız bu yolun adreslerinde ya da o adreslere bağlı ikinci yineleme adında; başka kanalın doğru → yanlış geçişi **0** | `onek_olc fark` |
| T6 | Mach-O ← Mach-O (S8 mac/tmux ← Mac tmux 3.8): eski yolun koda yazdığı ad 281 / 285 → **0**; toplam doğru 486 → 195–215 (PK-4c'nin önek onarımı öncesi 205) | `onek_olc` |
| T7 | Hüküm 4, htop: kod düzeyinde Ghidra adlı işlevin bu yoldan değişen adı **0 → 0** (keşif: zaten 0); karar düzeyinde 8 no-op öneri → `bindiff_known_target.bilinen_sorgu` 8 (`ayni_ad` 8). Öbür çiftlerde 0 → 0 | sayaç + `onek_olc` |
| T8 | Başvurusuz S8: ad haritası (`reconstructed/src/naming_map.json`) koşulan ikililerde **bayt eşit** (`ANA/s8_taban_b1a76c34` ya da `s8_taban_6e0d919d` ile; zaman kalırsa sekiz, kalmazsa en az cat ve htop); kod gereği yol çalışmıyor (birim sınaması) | `s8_esitlik.py` |
| T9 | Hüküm 5 (zaman kalırsa): Mach-O ← Mach-O iki program daha (diskte Mac derlemesi olan); A-14 tutarsa yön kapıdan çıkabilir (öneri; kendim çıkarmam) | `onek_olc` |
| T10 | Mutasyon ≥ 8 mutant, hepsi ölür | `mutation_specs_pk4d.json` |

## 3. Mutant listesi (plan; ≥ 8)

1. `bindiff._remaining` sırasız (küme sırası) → tohum sınaması.
2. `_strategy_call_pattern` hedef sırası sırasız.
3. `_strategy_call_pattern` başvuru sırası sırasız.
4. `reference_differ._remaining` sırasız.
5. `_addr_key` sayıya çevirmeden dizgi sırası.
6. `drop_known_targets` süzmüyor.
7. `drop_known_targets` adresi vermiyor (kendi adresini taşıyan yapısal ad bilinen sayılır).
8. Yön kararı program şartını atlıyor.
9. Yön kararı eşiği yanlış (0,85).
10. Hedef biçimi bilinmiyorken satır aranmıyor (kapı açılıyor).
11. `direction_gate` her zaman geçiriyor.
12. Kanıt satırının `ozgun_ad`'ı C adı.
13. Evrensel Mach-O hedef Mach-O sayılmıyor.
14. Yön kapısının kanıt satırları kayboluyor.
15. `olc()` öntanımı yeniden `ilk`.

## 4. Yöntem

- "Önce" `B` = `urun-b1a76c34`; "sonra" `S` = dalın ürünü (`git archive` → `~/karadul_olcum/urun-<kısa>` + altı veri
  bağı). Komut PK-4c'nin `kol_kos.sh`'ı. Ölçüm `scripts/arge/kimlik/onek_olc.py` (`olc`, `fark`) ve yeni
  `scripts/arge/kimlik/pk4d_olc.py` (kanıt satırı, sayaçlar, tohum). Sıra: önce en küçük çift (sort), sonra htop,
  Debian tmux, Mac tmux.
