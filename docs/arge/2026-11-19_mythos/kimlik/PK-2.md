# PK-2 — çapalı eşleyiciyi ürün modülü yap (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK2.md`. Plan: `kimlik/PLAN.md` §3 "PK-2". Ajan: Opus 5.5.
Başlangıç 2026-12-03 08:51 (taban main `95966047`, `git merge --ff-only` ile). Sert son 10:30.

Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK2/` (özetler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 girdi envanteri + yeniden üretim | bitti: 5 grup yerinde, 7 grup yeniden üretildi, "girdi yok" 0 | ön kayıtta |
| 2 ön kayıt (E1–E8) | bitti (ölçümden önce) | `029f0c70` |
| 3 `olgu.py` | bitti | `dbef2d92`, `965980ff` |
| 4 `esleyici.py` | bitti | `9e6db36d` |
| 5 `ad_ailesi.py` | bitti | `48e80164` |
| 6 `esdegerlik.py` + eşdeğerlik ölçümü | bitti: **12 / 12 grup × 4 nokta, fark 0** | `9e4d0e33` |
| 7 birim testleri, belirlenimcilik | bitti: 227 sınama; tohum 0 / 1 aynı | `597af22d` |
| 8 mutasyon | bitti: **13 / 13 öldü** | `d8f7c56b` |
| 9 tam takım | bitti: **13 212 geçti / 69 atlandı / 0 kaldı** (taban 12 985 + 227) | — |

## 1. Girdi envanteri (gönderim hüküm 1–2)

| Grup | Girdi | Durum | Yeniden üretim |
|---|---|---|---|
| `kesif_htop` | `urun-onarim-a62f15e` Debian / Mac htop | yerinde | — |
| `sinama_tmux` | `urun-onarim-a62f15e` Debian / Mac tmux | yerinde | — |
| `sinama_cu_ic` | `urun-onarim-a62f15e` coreutils (11 çift, 22 ikili) | yerinde | — |
| `surum` | coreutils + `aday-f893d72` korpus 9.4 | yerinde | — |
| `derleme` | `aday-f893d72` korpus Debian ↔ Ubuntu 9.4 | yerinde | — |
| `sinama_cu_mac` | `macgnu/{gcat,gsort,gmktemp}` (`onarim-2026-11-18`, silindi) | **yeniden üretildi** | Homebrew coreutils 9.12_1 kopyası + `/usr/bin/strip` + GT özgün `nm`'den (`ozet/hazirla_cu.py`); 3 Ghidra koşusu 16–20 sn |
| `derleyici` | `macgcc/tmux` + `mac/tmux` | **yeniden üretildi** | `derle_gcc.sh` kopyası (`ozet/derle.sh`); Ghidra 88 sn |
| `derleyici_htop` | `macgcc/htop` + `mac/htop` | **yeniden üretildi** | aynı; Ghidra 27 sn |
| `surum_gcc` | `debian/tmux` + `macgcc/tmux` | **yeniden üretildi** | (`macgcc/tmux` ortak) |
| `iyilestirme_o3` | `macgcc/tmuxO3` + `macgcc/tmux` | **yeniden üretildi** | `derle_gcc_duzey.sh` kopyası; Ghidra 96 sn |
| `iyilestirme_o0` | `macgcc/tmuxO0` + `macgcc/tmux` | **yeniden üretildi** | aynı; Ghidra 89 sn |
| `sembollu` | `macsym/tmux` + `debian/tmux` + `macgcc/tmux` | **yeniden üretildi** | özgün sembollü ikili ana deponun `workspaces/olcum_mac/corpus/tmux/orig/tmux`'ında; Ghidra 70 sn |

- Bedel: derleme 1 dk 3 sn (dört ikili, GCC 16.2.0, `-j4`); Ghidra kuyruğu 8 koşu, toplam 424 sn (yük 6–10, iki yuvadan
  biri); koşu kökü 758 MB. Sınırın (≤ 3 GB, ≤ 40 dk) altında.
- Koşu biçimi: `kos_kuyruk.sh`'in kopyası (`ozet/kos.sh`, `ozet/kos_cu.sh`): `--stage static`, sabit ürün ağacı
  `~/karadul_olcum/urun-716ae688` (`a62f15e` ağacı yok), her ikili ayrı `ghidra_kuyruk.sh` çağrısı, 1 800 sn sınır.
  `urun_kos.py` kullanılmadı: yalnız S8 / 119 anahtarlarını koşuyor, keyfi ikili almıyor. `--stage static`'te `c_namer`
  işçileri açılmaz (ORTAK_D1 §11 14:0x uyarısının konusu değil).
- GT sayıları özgün turla aynı: tmux 2 422, htop 597, `-O0` 3 265, `-O3` 2 335, gcat 137 / 125 program.
  Derleme yolu farklı olduğu için GCC ikilileri bayt düzeyinde özgünle aynı değil; Homebrew kopyalarının özgünle
  aynılığı doğrulanamadı (özgün sha256 kayıtlı değildi).
- Kökler araştırma betiğine dokunmadan yönlendirildi: `esdegerlik.py --kok PK2/K` → `veri.CIKTI`, `veri.ONARIM18`;
  `--mac-veri` → ana deponun `workspaces/olcum_mac`'ı (salt okunur; worktree'ye bağ gerekmedi).

## 2. Eşdeğerlik (asıl kabul, E1) — TUTTU

Komut: `ozet/esdeger_kos.sh 0 esdeger` (dört süreç; `scripts/arge/kimlik/esdegerlik.py <gruplar> --kok … --mac-veri …
--json …`), ürün kodu `9e4d0e33` (worktree; künyede `karadul.__file__` worktree). Çıktı `ozet/esdeger/k{1..4}.{json,txt}`.

- **12 / 12 grup × 4 nokta × iki yön (264 yön-nokta): eşleme kümesi (q → r, aşama, tur) farkı 0.** Ayrıca tam satır
  (puan, ikinci, kütle, wq, wr; kayan nokta birebir), tur sayısı, kapıda kalan aday listesi, ad ailesi (üyeler,
  adlar, önek, sonek) 264 / 264 aynı; `Param` değerleri dört noktada aynı.
- Olgu: 65 ikili-yüklemede ürünün `calisma_alanindan`'ı ile araştırmanın `yukle`'si aynı fonksiyon kümesi ve aynı
  alanlar (fark 0); biçim tanıma 65 / 65 doğru (ELF / Mach-O); tablo yuvası komşuları 65 / 65 aynı, okuma durumu hepsinde
  `tamam` (ÖK-4a okuyucusu gerçek veride).
- Süre (yük altında, toplam 264 yön-nokta): araştırma 49 sn, ürün 49 sn.

### Türetilen sayılar (E2, E3; iki yön havuzu, nüfus içi tam eşitlik, araştırmanın `olc`'u)

| Grup | kural | tutucu | kural_v2 | tutucu_v2 | BULGULAR ile |
|---|---|---|---|---|---|
| `kesif_htop` | 515 / 16 | 467 / 9 | 583 / 19 | 549 / 12 | aynı (§3.1, §3.5) |
| `sinama_tmux` | **2 276 / 158** | 2 040 / 130 | **2 566 / 172** | 2 420 / 152 | aynı |
| `sinama_cu_mac` | 316 / 47 | 270 / 33 | 310 / 51 | 266 / 37 | aynı (§3.1, §3.5; girdi yeniden üretildi) |
| `sinama_cu_ic` | **1 026 / 13** | 942 / 5 | 1 022 / 13 | 942 / 5 | aynı |
| `surum` | 481 / 26 | 447 / 26 | 481 / 26 | 447 / 26 | aynı (kural) |
| `derleme` | 119 / 23 | 116 / 23 | 117 / 23 | 116 / 23 | aynı (kural) |
| `derleyici` | **3 908 / 38** | 3 709 / 28 | 4 281 / 36 | **4 170 / 26** | aynı (§3.6; girdi yeniden üretildi) |
| `derleyici_htop` | 972 / 16 | 934 / 12 | 1 070 / 17 | 1 038 / 10 | aynı (kural, kural_v2) |
| `surum_gcc` | 2 369 / 150 | 2 171 / 116 | 2 707 / 164 | 2 537 / 138 | aynı (kural, kural_v2) |
| `iyilestirme_o3` | 3 575 / 68 | 3 346 / 65 | 3 980 / 67 | 3 852 / 68 | aynı (§3.8) |
| `iyilestirme_o0` | **3 547 / 110** | 3 221 / 98 | 3 943 / 98 | 3 762 / 86 | aynı |
| `sembollu` | 3 040 / 94 | 2 823 / 75 | 3 373 / 100 | 3 247 / 85 | yön başına aynı (§3.7: Debian → sembollü 1 121 / 76, kural_v2 1 267 / 83; GCC → sembollü 1 919 / 18, tutucu_v2 2 055 / 11; ters yönde nüfus 0) |

- BULGULAR'da yazılı olan her hücre birebir aynı; yazılı olmayan hücreler (ör. `surum` tutucu) bu ölçümün kaydıdır.
- **Yeniden üretilen yedi grupta da sayılar aynı çıktı:** bugünkü ağaç (`716ae688`, `--stage static`) ve yeniden
  derlenen ikililer eşleyicinin okuduğu olguyu değiştirmedi. E3'ün "fark girdiden mi taşımadan mı" sorusu doğmadı.
- Ön kaydın anahtar sayıları (E2, E3) hepsi tuttu.

## 3. "Bilinen ad" ölçütü (E4) — iki tanım aynı kümeyi VERMİYOR

`ozet/bilinen_denetim.py` (ölçümden önce; dört çalışma alanı, thunk olmayan fonksiyonlar):

| Çalışma alanı | Fonksiyon | Bilinen (ölçüm: `function_f1.is_generic_name`) | Bilinen (ürün: `_is_unnamed`) | Fark (yalnız ürün tanımında bilinen) |
|---|---|---|---|---|
| Debian htop | 609 | 367 | 370 | 3 (`_`-önekli: `_INIT_` / `_FINI_` / `_DT_*` biçimi) |
| Mac htop | 597 | 0 | 0 | 0 |
| Debian tmux | 1 920 | 0 | 4 | 4 (3 `_`-önekli, 1 `entry`) |
| Mac tmux | 2 588 | 0 | 1 | 1 (`entry`) |

Plan gereği ölçümdeki tanım esas alındı: `olgu.jenerik_ad` (`AccuracyCalculator._is_unnamed` desenleri + ek desenler +
kendi adresini taşıyan ad). Ürün kodu ölçüm betiğini içe aktaramadığı için tanım `olgu.py`'de yazılı; sınama 30 ad × 6
adreste `function_f1.is_generic_name` ile aynılığı denetler (m7 mutantı bunu öldürüyor). Ürünün `_is_unnamed`'ine
dokunulmadı (bu paketin dosyası değil); iki tanımın birleştirilmesi PK-4'ün kararı (aşağıda not).

## 4. ÖK-4a denetimi (E5)

- `grep -rn "R_AARCH64_RELATIVE\|chained" karadul` → `karadul/reconstruction/tarif/veri_sozcukleri.py` YOK; main'deki yuva
  okuyucusu `karadul/reconstruction/gerikurma/goruntu.py` (GK-E2, `Goruntu.duzeltmeler`).
- Yuva listesi oradan alındı (konumlamalar: `Duzeltme.ad` boş; Ghidra adres uzayı `Nesne.adres_farki`); ikinci okuyucu
  yazılmadı. Ölçümden önce yedi ikilide lief okuyucusuyla (araştırma) aynı küme: Debian htop 1 512, Mac htop 1 250,
  Debian tmux 4 267, Mac tmux 5 993, Debian cat 45, korpus cat 45, GCC htop 1 248; fark 0 (`ozet/yuva_denetim.py`).
  Eşdeğerlikte 65 / 65 yüklemede yuva komşuları aynı.
- Bilinen fark (gerçek veride görülmedi): `Goruntu` ELF'te tanımlı simgeye giden `GLOB_DAT` / `JUMP_SLOT` / `ABS64`
  yuvalarını da `deger` olarak verir; araştırma okuyucusu yalnız `R_AARCH64_RELATIVE` alıyordu. Ölçülen ikililerde
  bu tür yuva yok. ÖK-4a'nın `veri_sozcukleri.py`'si main'e girerse yuva listesi oradan alınıp iki modülün kümesi
  yeniden sayılmalı.
- Okunamayan biçimde (bağlı değil, kesik, ELF REL / RELR) liste boş ve `yuva_durumu` nedeni taşır (`ikili_yok`,
  `desteklenmiyor: …`); uydurma yok.

## 5. Belirlenimcilik (E6) — TUTTU

- Eşdeğerlik ölçümü `PYTHONHASHSEED=1` ile `kesif_htop` ve `sinama_tmux`'ta yeniden koşuldu (`ozet/tohum1/`): 16 / 16
  yön-noktada ürünün ve araştırmanın özet sha256'sı tohum 0'dakiyle aynı.
- Birim sınaması: sentetik 40 + 40 fonksiyonluk çizge, dört nokta, `PYTHONHASHSEED` 0 / 1 / 12345 ile alt süreçte aynı
  çıktı (eşleme, puanların `repr`'i, adaylar, aileler).

## 6. Sınamalar ve mutasyon (E7)

- `tests/test_pk2_kimlik_esleyici.py`: 227 sınama (180'i `jenerik_ad` parametreli). Plan (a)–(h); ad çapası (tekillik,
  Mach-O `_`); `jenerik_ad` / `ad_normal` ölçüm tanımlarıyla aynı; sentetik çalışma alanında olgu çıkarımı (thunk
  zinciri, iki dizgi kaynağı, LOAD / STORE uzay girdisi, CFG, platform tanıma, `pcode` kapalı); yuva okuyucusu
  durumları; komşuluk penceresi ve kesik tablo; belirlenimcilik; dondurulmuş noktalar; ürüne giriş yok.
- `scripts/measurement/mutation_specs_pk2.json`: **13 / 13 öldü** (plan m1–m6 + 7 ek). Her mutantı hedeflenen sınama
  öldürdü (`ozet/mutasyon_ayrinti.txt`). İlk tanımda m8'in `replace`'i `find` ile aynı uzunluktaydı (`==` → `>=`);
  kural gereği `> 0` yapıldı, yeniden koşuldu. Koşum sonrası ağaç temiz.

## 7. Ürüne giriş yok (E8) — TUTTU

- `karadul/reconstruction/kimlik/__init__.py`'ye yalnız `__all__` satırı eklendi (alt modüller içe aktarılmaz).
- Hiçbir ürün dosyası yeni modülleri içe aktarmıyor (sınama `test_urune_giris_yok` bütün `karadul/*.py`'yi tarar).
- `olgu.py` içe aktarır: `gerikurma.imza_tablosu` (yalnız `BICIM_ELF` / `BICIM_MACHO` sabitleri), `gerikurma.goruntu` ve
  `karsilastir_komut` (yalnız `isaretci_yuvalari` çağrılınca).

## 8. Son kodla yeniden ölçüm

Eşdeğerlik son kod commit'inde (`d8f7c56b`; `9e4d0e33`'ten sonra ürün kodunda yalnız `isaretci_yuvalari`'nın yakaladığı
hata türüne `struct.error` eklendi ve `__init__.py`'ye `__all__` satırı) baştan koşuldu: `ozet/esdeger_tam_d8f7c56b/`,
48 / 48 grup-nokta "fark 0, hepsi aynı"; 264 / 264 yön-noktada özet sha256'sı ve türetilen sayılar ilk koşuyla aynı.

## 9. PK-3 / PK-4 için notlar

1. **Girdiler:** 12 grubun hepsi ölçülebilir. Yeniden üretilen yedi grubun girdisi (`PK2/K/`) paket sonunda silindi
   (disk kuralı); yeniden üretim betikleri ve künye `PK2/ozet/`'te: `derle.sh` (1 dk), `hazirla.py` + `hazirla_cu.py`
   (GT), `kos.sh` + `kos_cu.sh` (8 Ghidra koşusu, toplam ≈ 7 dk), `kunye/kunye.json` (ikili ve analiz edilen dosya
   sha256'ları, GT sayıları). Aynı sayıları verdiği gösterildi; PK-3 bu betiklerle kendi köküne üretir.
2. **Kökler kod içinde sabit:** `veri.py`'de `CIKTI`, `ONARIM18`, `MAC_VERI` (`REPO/workspaces/olcum_mac`) sabit;
   bu paket onları çalışma anında yönlendirdi (`esdegerlik.py --kok`, `--mac-veri`). PK-3'ün `kimlik_veri.py`'sinde
   `KOKLER` argüman / ortam değişkeniyle verilmeli; `macgcc`, `macsym`, `macgnu` kökleri silinen dizinlere bakıyor.
3. **GT bağlama:** ürün olgusu GT taşımaz; ölçüm başvuru adlarını `Fonksiyon.adlar`'a GT'den yazar
   (`esdegerlik.urun_olgusu`), nüfus ve hüküm araştırmanın `olc` / `hukum`'unda kalır. PK-3 `hukum`'u ve olgu
   bağlamayı `kimlik_veri.py`'ye taşırken bu düzeni kullanabilir (olgu çıkarımı `olgu.calisma_alanindan`).
4. **Ölçüm betiklerinin taşınması:** `esle.hukum`, `esle.olc`, `esle.kisa`, `ikiz.olc` ürün modülüne alınmadı
   (GT'li; plan gereği PK-3). `yayilim_olc.py`, `hata_dok.py`, `ciplak.py`, `tanik.py` hâlâ araştırma `esle` / `ikiz`'ini
   çağırıyor; PK-3 bunları ürün modülüne çevirdiğinde sayıların aynı kalacağı bu paketin eşdeğerliğiyle gösterildi.
5. **Bilinen ad (PK-4 kararı):** ürün kanalı bağlanırken sorgunun "bilinen" kümesi `olgu.jenerik_ad` (ölçüm tanımı)
   ile; ürünün `_is_unnamed`'i `entry`, `_INIT_*`, `_FINI_*`, `_DT_*` adlarını bilinen sayıyor (dört alanda 8
   fonksiyon). PK-4 iki tanımı birleştirmeli ya da farkı yazmalı.
6. **Başvuru adları üründe:** öntanımda `Fonksiyon.adlar` = bilinen Ghidra adının `ad_normal`'i (Mach-O `_`, klon eki,
   `OUTLINED_FUNCTION` → yok). Araştırma başvuru adını GT'den aldı (sembollü başvuruda bile); PK-4 sembollü başvurunun
   Ghidra adlarının GT ile aynı kümeyi verdiğini ölçmeli (BULGULAR §3.7: `macsym/tmux` 2 579 fonksiyonun 2 562'si adlı).
7. **ÖK-4a:** yuva okuyucusu `gerikurma.goruntu`; `tarif/veri_sozcukleri.py` gelirse birleştirilecek (§4).

## 10. Tam takım

`PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider`, worktree `d8f7c56b` (+ bu dosya),
ana depoya geçici bağlar (`vendor`, `sigs`, `signatures.lmdb`, `signatures_homebrew*.json`, `sigs_macos_system.json`,
`scripts/node_modules`; koşudan sonra kaldırıldı, commit'lenmedi). Künye: 09:11:51 başladı, yük 11,20 / 8,31 / 7,53
(başka paketlerin koşuları sürüyordu); 690,99 sn.

- **13 212 geçti / 69 atlandı / 0 kaldı** (152 seçim dışı, `pyproject` öntanımı). Taban 12 985 / 69 / 0; fark +227 =
  `tests/test_pk2_kimlik_esleyici.py`. Ağ isteyen `test_source_matcher_core.py` bu koşuda geçti.
- Günlük: `ozet/tam_takim.log`.

## 11. Disk

Koşu kökünde `ozet/` dışı silindi: `K/` 758 MB (yeniden derlenen GCC kaynak / ikilileri, Homebrew kopyaları, sembollü
kopya, 8 Ghidra çalışma alanı ve önbelleği). Silmeden önce künye `ozet/kunye/` altına alındı (manifestler, GT sayıları,
ikili ve analiz edilen dosya sha256'ları, koşu günlükleri, derleme günlükleri). Kalan `ozet/` 2,4 MB.

## PAKET BİTTİ
