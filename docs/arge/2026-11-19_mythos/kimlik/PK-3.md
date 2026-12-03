# PK-3 — ortak ölçüm aracı `kimlik_olc` (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK3.md`. Plan: `kimlik/PLAN.md` §3 "PK-3". Ajan: Opus 5.5.
Başlangıç 2026-12-03 09:26 (taban main `d44078ce`, `git merge --ff-only` ile). Sert son 11:15; bitiş ~09:55.

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK3/` (özetler `ozet/`; yalnız sayı, ad listesi yok).
Ortak girdi kökü (kalıcı, PK-4 ve sonrası): `~/karadul_olcum/kimlik_girdi_v2/` (`KUNYE.json`).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 girdi envanteri (alt komut başına) | bitti | `3067e77a` (ön kayıtta) |
| 2 ön kayıt (Y1–Y6) | bitti, ölçümden önce | `3067e77a` |
| 3 ortak girdi `kimlik_girdi_v2` | bitti; GT ve sha256 PK-2 künyesiyle aynı; 698 MB | depo dışı (`KUNYE.json`) |
| 4 `kimlik_veri.py`, `kimlik_ciftler.py` ekleri | bitti | `db851def` |
| 5 `kimlik_olc.py` on alt komut + yeniden üretim | bitti (aşağıdaki tablo) | `d48d30a8`, `5c1fd0e3` |
| 6 birim testleri (36) | bitti | `bad1f1bd` |
| 7 hüküm 6 tablosu | bitti (aşağıda) | bu dosya |
| 8 mutasyon (13) | 13 öldü / 0 kaldı / 0 hata | `d4cca0b2` |
| 9 testler | 301 geçti / 0 kaldı | — |

## Ortak girdi (`~/karadul_olcum/kimlik_girdi_v2/`)

- PK-2'nin silinmiş girdisi PK-2'nin betikleriyle yeniden üretildi (kopyaları `uretim/`: `derle.sh`, `hazirla.py`,
  `hazirla_cu.py`, `kos.sh`, `kos_cu.sh`, `uret.sh`, künye üreticisi `kunye.py`, günlük `uretim.log`). Hiçbir şey
  indirilmedi; derleme diskteki kaynaktan (Homebrew GCC 16), hiçbir hedef ikili çalıştırılmadı.
- Sekiz `--stage static` koşusu sabit ağaç `urun-4432fcae` (`4432fcae0ac6…`) ile, `ghidra_kuyruk.sh PK3` üstünden:
  `gcc/kosu/{htop,tmux,tmuxO3,tmuxO0}`, `ek/macsym/tmux`, `onarim18/P-S3/A/macgnu/gcat`,
  `onarim18/P-S3b/A/macgnu/{gsort,gmktemp}`. Hepsi çıkış 0.
- **Y5 tuttu:** yedi ikilinin hepsinde özgün sha256, soyulmuş (analiz edilen) sha256 ve GT sayıları PK-2 künyesiyle
  eşit (`KUNYE.json` `pk2_*_esit` alanları; tmux 2 422, htop 597, `-O0` 3 265, `-O3` 2 335, gcat 137 / 139 / 125,
  gsort 357 / 358 / 304, gmktemp 142 / 142 / 128).
- **Ağaç eşdeğerliği (Y5'in ikinci yarısı) tuttu:** `macgcc/htop` `urun-716ae688` ile ayrıca koşuldu
  (`ozet/agac_kiyas.json`): 864 dosyanın 855'i bayt bayt aynı, 4'ü (`decompiled.json`, `pcode.json` ve kopyaları)
  zaman / yol alanları dışında aynı; kalan 5 dosyadaki (BSim çıktıları, `ghidra_status.json`, `ghidra_log.txt`)
  bütün farklar süre (`ingest_s`, `adim_sureleri`, `parca_sn`), zaman damgası ya da proje yolu.
- Ghidra önbellekleri (`gcc/cache`, `ek/cache`, `onarim18/cache`; 6,8 MB; BSim depoları) silindi: ölçüm aracı
  okumuyor, BSim sonuçları `static/ghidra_bsim.json`'da duruyor. Kalan boyut 698 MB (≤ 1 GB).
- `KOKLER` tek yerde (`kimlik_veri.varsayilan_kokler`); ortam (`KARADUL_KIMLIK_<AD>`) ya da `kimlik_olc --kok AD=YOL`
  ile ezilir; `girdi` ezilince `onarim18` onu izler.

## Ön kayıt hükümleri

| | Ölçüt | Sonuç |
|---|---|---|
| Y1 | girdisi yerinde olan her tabloda fark 0 | **kısmen tuttu**: 21 tablonun 17'si fark 0; 3'ünde satır farkı (2 girdi: BSim deposu; 1 ürün kodunun hash tohumu bağımlılığı, taşıma değil); 1 girdi yok. Ayrıntı aşağıda |
| Y2 | A-42: önce `kesif_htop` `yayilim`; 515 / 16, 583 / 19 | tuttu (ilk koşu) |
| Y3 | eşleyici kopyası yok; `scripts/arge` içe aktarılmıyor | tuttu (birim sınaması `test_olcum_betiklerinde_eslesici_kopyasi_yok`; tek `E.esle` çağrısı `eslestir`) |
| Y4 | P-Ö1 main'de, "tam + biçim" satırı `ad_bicimi.harf_tam` ile | tuttu; bütün gruplarda tam + biçim = tam (biçim farkından ibaret yanlış 0) |
| Y5 | GT ve ağaç eşdeğerliği | tuttu (yukarıda) |
| Y6 | `PYTHONHASHSEED` 0 / 1 → `yayilim kesif_htop sinama_tmux` özet sha aynı | tuttu (`255e1e5fa236cda7` iki tohumda) |

## Yeniden üretim tablosu (yeni araç ↔ `BULGULAR.md`)

Çıktılar `ozet/olc/<ad>.{txt,json}`; koşu betiği `ozet/olc_kos.sh` (işler A–F), `PYTHONHASHSEED=0`.

| # | BULGULAR | Alt komut | Anahtar sayılar (yeni araç) | Fark |
|---|---|---|---|---|
| 1 | §1 envanter (6 birim) | `envanter` | htop 609 / 222 / 180, 597 / 597 / 515; tmux 1 920 / 1 851 / 1 712, 2 588 / 2 545 / 1 754; coreutils içi 2 816 / 2 112; sürüm 994 / 923; derleme 549 / 181 | 0 |
| 2 | §1 envanter GCC / düzey | `envanter` | GCC → clang 2 534 / 2 335 / 2 314, ortak 2 383; `-O3` 2 470 / 2 247 / 2 239; `-O0` 3 265 / 3 265 / 2 407 | 0 |
| 3 | §2.1 çıplak | `ciplak` | tmux tekil dizgi 737 / 54, CFG 20 / 27, CFG + komut 0, BSim 303 / 127, tek 276 / 60; htop 104 / 2, BSim 129 / 46; coreutils içi 248 / 0, 680 / 5, 1 020 / 2, BSim 198 / 19, 193 / 10; sürüm 108 / 0, 188 / 22, 0 | **coreutils ↔ Homebrew BSim sütunu (20 / 15; 13 / 0) yok: girdi** (aşağıda); geri kalanı 0 |
| 4 | §2.2 ürün yolu | `urun-yolu` | `string_refs` 326 / 16, `string_fingerprint` 304 / 12, `cfg_fingerprint` 0 / 42; coreutils içi 62 / 4, 148 / 4, 356 / 21; `sinama_cu_mac` `BinaryDiffer` 18 / 157, `string_refs` 10 / 0 | **boyut / CFG benzerliği / çağrı yöntemleri ve toplamlar farklı: ürün kodu hash tohumuna bağlı** (aşağıda); dizgi yöntemleri 0 |
| 5 | §2.3 temiz BSim | `bsim` | — | girdi yok (`K/bsim/` silindi; depo yeniden kurulmadı) |
| 6 | §3 ayar (750 nokta) | `ayar` | 750 nokta, alt ≥ 0,95 olan 475; seçilen T 0,3 marj 0,1 kütle 0,5 → 515 / 16 | 0 |
| 7 | §3.1 dondurulmuş sayım (+ aşama, yön) | `yayilim` | tmux kural 2 276 / 158, tutucu 2 040 / 130; htop 515 / 16, 467 / 9; cu_mac 316 / 47; cu_ic 1 026 / 13; sürüm 481 / 26; LTO 119 / 23; tmux dizgi 737 / 54; Debian → Mac 1 118 / 76, Mac → Debian 1 158 / 82 | 0 |
| 8 | §3.2 eğri | `yayilim --egri` | tmux 0,7 / 3,0 → 802 / 54; cu_mac 0,7 / 3,0 → 62 / 6; cu_ic 0,7 / 3,0 → 420 / 2 (24 hücrenin hepsi) | 0 |
| 9 | §3.3 hata sınıfları | `hata` | tmux 99 / 25 / 17 / 10 / 7, tavan içi 2 276 / 2 310, tek taraflı 52 tekil / 47 karşılıklı; cu_mac 30 / 7 / 10 / 0 / 0; cu_ic 11 / 0 / 0 / 2 / 0; sürüm 24 / 1 / 1 / 0 / 0; LTO 2 / 14 / 7 / 0 / 0; htop 3 / 6 / 3 / 1 / 3 | 0 |
| 10 | §3.5 v2 | `yayilim` | htop 583 / 19; tmux 2 566 / 172; cu_mac 310 / 51; cu_ic 1 022 / 13 | 0 |
| 11 | §3.6 `derleyici` tablosu | `yayilim` | kural 3 908 / 38, tutucu 3 709 / 28, kural_v2 4 281 / 36, tutucu_v2 4 170 / 26; `derleyici_htop` 972 / 16, 1 070 / 17; `surum_gcc` 2 369 / 150, 2 707 / 164 | 0 |
| 12 | §3.6 hata sınıfları | `hata` | `derleyici` 4 / 13 / 16 / 3 / 2 (tavan içi 3 908 / 3 929); `surum_gcc` 105 / 20 / 9 / 7 / 9; `derleyici_htop` 0 / 6 / 6 / 1 / 3 | 0 |
| 13 | §3.6 çıplak, eğri, G7 | `ciplak`, `yayilim` | tekil dizgi 1 085 / 0, CFG 48 / 24, CFG + komut 54 / 2; eğri 3 527 / 21, 3 102 / 12; aile 271 / 288, etiketli 266 / 272 | 0 |
| 14 | §3.7 sembollü başvuru | `yayilim` | Debian → macsym 1 121 / 76, 1 003 / 63, 1 267 / 83; GCC → macsym 1 919 / 18, 2 055 / 11 (soyulmuş: 1 118 / 76, 1 001 / 63, 1 263 / 83, 1 919 / 17, 2 050 / 11) | 0 |
| 15 | §3.8 düzey (yayılım + hata) | `yayilim`, `hata` | `-O3` 3 575 / 68 (10 / 19 / 31 / 6 / 2), v2 3 980 / 67 (10 / 17 / 31 / 7 / 2); `-O0` 3 547 / 110 (0 / 48 / 45 / 16 / 1), v2 3 943 / 98 (0 / 42 / 37 / 18 / 1) | 0 |
| 16 | §3.8 çıplak düzey | `ciplak` | `-O3` CFG + komut 1 216 / 2, tekil dizgi 1 003 / 14; `-O0` CFG + komut 0, tekil dizgi 976 / 34 | **BSim satırları farklı: girdi** (`-O3` 1 326 / 354 ↔ 1 328 / 365, tek 1 219 / 43 ↔ 1 219 / 37; `-O0` 291 / 191 ↔ 293 / 202); geri kalanı 0 |
| 17 | §3.9 tanık | `tanik` | `-O3` düşen 197 / 36, kalan 3 378 / 32, satır içi 31 / 50; `-O0` 243 / 53, 3 304 / 57, 48 / 93; `derleyici` 139 / 21, 3 769 / 17, 19 / 29; `sinama_tmux` 148 / 21, 2 128 / 137, 16 / 42 | 0 |
| 18 | §4 aile | `yayilim` | tmux 212 / 259, tavan içi 212 / 233, etiketli 199 / 215, tek üyeli 8 / 28; cu_mac 110 / 116; cu_ic 592 / 598, 221 / 221; sürüm 224 / 237; htop 49 / 51, 33 / 33 | 0 |
| 19 | §4 CFG ikizleri | `ayni-derleyici` | 508; yayılım 66 / 69 (yanlış 3); aile 385 / 394; sessiz 45 | 0 |
| 20 | §5 aynı derleyici | `ayni-derleyici` | tek başvuru 964 / 14; CFG + komut 930 / 0; birleşim 1 217 / 11 (çelişen 3); çok başvuru toplam 686 / 11 (= 697) | 0; **sınıf satırları (gnulib 660 / 9, program 23 / 2) girdi yok** (OLGU tablosu silindi) |
| 21 | §8.3 denge | `denge` | htop ≥ 0,6: 34 doğru / 6 yanlış düşer (satır içi 2); tmux ≥ 0,5: 83 / 20 (5); LTO ≥ 0,6: 20 / 13 (11) | 0 |

Kapsam dışı (alt komutu yok; ön kayıtta yazılı): §3.4 (`olgu_capraz.py`; OLGU da yok), §6, §7 (`a1_pay.py`).

### Satır farkları: nedenleri

1. **`urun-yolu` (§2.2) — ürün kodu hash tohumuna bağlı, taşıma değil.** Araştırma betiği
   `scripts/arge/kimlik/urun_bindiff.py` (değiştirilmeden) aynı girdide `PYTHONHASHSEED=0` ile yeni aracın sayılarını
   verir (tmux `BinaryDiffer` 328 / 175, `call_pattern` 87 / 51, `ReferenceDiffer` 359 / 770, `cfg_similarity`
   53 / 728), `PYTHONHASHSEED=1` ile başka sayılar (328 / 174, 89 / 50, 366 / 763, 60 / 721). Yeni araç tohum 1 ile
   betiğin tohum 1 sayılarını birebir verir (`ozet/olc/urun_yolu_tmux_tohum1.txt`). BULGULAR'ın sayıları tohumu
   kaydedilmemiş bir koşudan; hiçbir tohumla birebir aranmadı. Tohumdan bağımsız olanlar: `string_refs`,
   `string_fingerprint`, `cfg_fingerprint` (iki tohumda aynı; BULGULAR'la aynı). Yani **ad veren iki yöntemin
   (PK-1 kapısı) sayıları ve "kapı açık" sütunu kararlı**; boyut / CFG benzerliği / çağrı yöntemleri ve toplamlar
   `karadul/analyzers/bindiff.py` ile `karadul/reconstruction/reference_differ.py`'de küme / sözlük sırasına bağlı
   (yeri aranmadı; ürün kusuru, yama yazılmadı). Ön kayıttaki `sinama_cu_mac` beklentisinden `string_refs` 10 / 0 ve
   `BinaryDiffer` 18 / 157 tuttu; `ReferenceDiffer` 67 / 164 (beklenen 69 / 162) aynı nedenle oynuyor.
2. **BSim sütunları (§2.1 coreutils ↔ Homebrew, §3.8 çıplak düzey) — girdi.** BSim sonucu sorgu anında depoda hangi
   ikililerin olduğuna bağlı. Yeniden üretilen `macgnu/*` koşuları kendi boş önbelleğiyle koşuldu (gcat
   `total_matches` 0), özgün P-S3 koşusu kalabalık depoya sorgulamıştı. GCC koşularında depo sırası bu pakette htop
   (1 ikili) → tmux (2) → `-O3` (3) → `-O0` (4); özgün sıra kayıtlı değil. Depo yeniden kurulmadı (hüküm 1).

## "Girdi yok" kalanlar

- §2.3 temiz BSim (`bsim` alt komutu `girdi_yok` yazar; `<girdi>/bsim` yok).
- §5 kaynak sınıfı satırları (gnulib 660 / 9, program 23 / 2): OLGU tablosu silindi; toplam satır (686 / 11)
  yeniden üretildi.
- §2.1 coreutils ↔ Homebrew BSim sütunu ve §3.8 BSim satırları: girdi var ama BSim deposunun özgün içeriği yok
  (yukarıda).

## P-Ö1 durumu

main'de (`scripts/measurement/ad_bicimi.py`, `harf_tam`). `kimlik_olc` her `yayilim` havuz satırına "tam + biçim"
yazar. Bütün gruplarda tam + biçim = tam (ör. tmux kural 2 276 / 158, `derleyici` 3 908 / 38, `pk4_on_s8` kural
3 799 / 251): yalnız büyük / küçük harf ya da `_` farkından oluşan yanlış eşleme yok.

## Hüküm 6 — PK-4 ön işi (S8 soyulmuş Debian ikilisi → sembollü / başka derleyici başvurusu)

Sorgu `ANA/s8_taban_716ae688/debian/*`, kimlik öneki `s8/`; grup `pk4_on_s8` (tek yönlü). Nüfus: tmux 1 851, htop 222,
cat 95, sort 226 (havuz 6 318). Hücre: doğru / yanlış [Wilson %95 alt]; kapsam = doğru / nüfus.
Çıktı `ozet/olc/pk4_on_s8.txt` (tavana göre kapsam da orada).

| Sorgu (S8) → başvuru | kural | kural_v2 | tutucu_v2 | PK-2 grubunda var mı |
|---|---|---|---|---|
| tmux → Mac tmux, sembollü (`macsym`) | 1 121 / 76 = 0,937 [0,921]; kapsam %60,6 | 1 267 / 83 [0,924]; %68,4 | 1 192 / 74 [0,927]; %64,4 | `sembollu` (Debian → macsym yönü) |
| tmux → Mac tmux (soyulmuş başvuru) | 1 118 / 76 [0,921]; %60,4 | 1 263 / 83 [0,924]; %68,2 | 1 190 / 74 [0,927]; %64,3 | `sinama_tmux` (Debian → Mac yönü) |
| tmux → GCC 16 tmux 3.8 (`macgcc`) | 1 183 / 74 [0,927]; %63,9 | 1 352 / 81 [0,930]; %73,0 | 1 267 / 68 [0,936]; %68,4 | `surum_gcc` (Debian → GCC yönü) |
| htop → Mac htop | 124 / 4 [0,922]; %55,9 | 153 / 4 [0,936]; %68,9 | 149 / 2 [0,953]; %67,1 | `kesif_htop` (Debian → Mac yönü; ayar çifti) |
| htop → GCC 16 htop 3.5.3 (`macgcc`) | 123 / 2 [0,944]; %55,4 | 145 / 2 [0,952]; %65,3 | 141 / 2 [0,950]; %63,5 | **yok (yeni çift)** |
| cat → Homebrew gcat | 25 / 5 [0,664]; %26,3 | 24 / 5 [0,654]; %25,3 | 21 / 3 [0,690]; %22,1 | `sinama_cu_mac` |
| sort → Homebrew gsort | 105 / 14 [0,812]; %46,5 | 105 / 14 [0,812]; %46,5 | 88 / 11 [0,812]; %38,9 | `sinama_cu_mac` |
| **havuz** | **3 799 / 251 = 0,938 [0,930]; %60,1** | **4 309 / 272 = 0,941 [0,933]; %68,2** | **4 048 / 234 = 0,945 [0,938]; %64,1** | |
| tree, sqlite3, zstd | başvuru yok | | | — |

- Hata sınıfları (`pk4_on_s8_hata*.txt`): kural 160 / 8 / 44 / 17 / 22 (tek taraflı / satır içi / komşu / aile /
  diğer), tavan içi 3 799 / 3 882 = 0,979 [0,974]; tutucu_v2 138 / 8 / 39 / 45 / 4, tavan içi 4 048 / 4 136 =
  0,979 [0,974]. Yanlışların çoğu tek taraflı (sürüm farkı: Debian 3.5a / 3.4.1 / 9.7 ↔ başvuru 3.8 / 3.5.3 / 9.12).
- **S8 sorgusu, eşleyici için a62f15e taban koşusuyla aynı:** PK-2 gruplarında karşılığı olan altı yönün altısında
  kural noktasının doğru / yanlış / adsız sayıları bire bir aynı (ör. tmux → Mac 1 118 / 76 / 8, tmux → GCC
  1 183 / 74 / 12, sort 105 / 14 / 1; kural_v2'de tmux → Mac 1 263 / 83 de aynı). Tek yeni çift Debian htop → GCC htop.

## Testler ve mutasyon

- Kendi dosyam + PK-2 + PK-1 + `kimlik_ciftler` (gönderim: "yalnız yeni dosya yazdığın için kendi test dosyan +
  `tests/test_pk2_kimlik_esleyici.py` yeter"; `kimlik_ciftler.py`'ye ek yapıldığı için onun sınaması da koşuldu):
  `tests/test_pk3_kimlik_olc.py` 36, `tests/test_pk2_kimlik_esleyici.py` 227, `tests/test_pk1_basvuru_yontem_kapisi.py`
  24, `tests/test_kimlik_ciftler.py` 14 → **301 geçti / 0 kaldı**. Tam takım koşulmadı.
- Mutasyon `scripts/measurement/mutation_specs_pk3.json`: m1 (klon tabanı), m1b (Mach-O `_`), m2 (nüfus süzgeci),
  m3 (ayar koruması), m4 (tek taraflı ↔ satır içi) + sekiz ek (komşu sınıfı, tavan, P-Ö1 satırı, tanık seyrekliği,
  CFG tekilliği, CFG alt sınırı, `onarim18` kökü, `s8` öneki) → **13 öldü / 0 kaldı / 0 hata**; `git diff` temiz.

## Sapmalar

- `kimlik_ciftler.py` yeni değil (Dalga 0'dan; `scripts/arge/kimlik/d0_olc.py` ve `tests/test_kimlik_ciftler.py`
  kullanıyor). İlk yazımda üzerine yazıldı, `git checkout --` ile geri alındı; yalnız ek yapıldı (`TAZE_BASLANGIC`,
  `taze_cu_ic`, `CIFT_PK4_ON_S8`, `S8_BASVURUSUZ`, `pk4_on_s8` grubu, `s8` öneki); eski 14 sınama geçiyor.
- `kimlik_olc.py` alt komutları tek commit'te (`d48d30a8`) girdi, alt komut başına ayrı commit yapılmadı; yeniden
  üretim alt komut başına yukarıdaki tabloda.
- `hata` alt komutunda ölçümden sonra bir çıktı düzeltmesi (`5c1fd0e3`): tek yönlü grupta "tek taraflı tekil çift"
  0 yazılıyordu; artık yön başına sayılır, karşılıklılık "—". İki yönlü grupların sayıları değişmedi (tmux 52 / 47
  yeniden koşuyla denetlendi); BULGULAR'ın hiçbir sayısına dokunmaz.

## PK-4 için notlar

1. Eşleyici sayıları `PYTHONHASHSEED`'den bağımsız (Y6); ürünün eski başvuru yolları (`BinaryDiffer`,
   `ReferenceDiffer`) değil. PK-4 ölçümünde ürün kanalının sayısı `urun_olc` ile karşılaştırılırken eski yollar kapalı
   olmalı ya da tohum sabitlenmeli.
2. S8 Debian koşuları, eşleyici girdisi olarak a62f15e taban koşularıyla aynı: PK-4'ün ön kayıt beklentisi PK-2
   gruplarının Debian → başvuru yönlerinden doğrudan alınabilir (tablo yukarıda); tek yeni çift htop → GCC.
3. Sürüm farklı başvuruda havuz kesinliği 0,938–0,945 (Wilson alt 0,930–0,938): A-2 eşiğini (0,909) geçer,
   0,95'i geçmez. Tavan içi 0,979. coreutils çiftleri (Debian 9.7 ↔ Homebrew 9.12) 0,83–0,89 ile eşiğin altında.
4. Ortak girdi kökü `~/karadul_olcum/kimlik_girdi_v2/` kalıcı; `kimlik_olc --kok girdi=…` ya da
   `KARADUL_KIMLIK_GIRDI` ile başka köke çevrilir. BSim depoları silindi; BSim'e dayanan satırlar yeniden koşulursa
   depo sırası `KUNYE.json`'da yazılı değildir (bu dosyada yukarıda).

## Disk

- Koşu kökünde `ozet/` dışındaki her şey silindi (`agac_kiyas/`, 40 MB: `urun-716ae688` ile `macgcc/htop` koşusu).
  Kalan `ozet/` 2,7 MB.
- Ortak girdi kökü silinmedi: 698 MB (Ghidra önbellekleri silindikten sonra).

## PAKET BİTTİ
