# GK-E5 — K2: belirlenimci bütçe (a) ve ELF içe aktarılan veri adı eşlemesi (b) (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE5.md`; ön kayıt `GK-E5_on_kayit.md` (commit `b38a701a`, 10:17). Bağlayıcı kararlar A-46, A-47, A-48, A-49.

## Künye

- Dal `worktree-agent-ab8babae9d622fe96`; taban `716ae688`'den `git merge --ff-only bcd54d8d` (hızlı ileri sarma). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/`. Başlangıç 10:08. Ana depoya yazılmadı; model CLI'ı ve alt ajan yok.
- **Kapsam daraltması (ana oturumun 10:1x iletisi; Berke'nin yük kısıtı):** kural kodu yalnız (a) ve (b); (c-i), (c-ii), (d) için yalnız "önce say" ve ön kayıt taslağı (ön kayıt §0.3, §3–§5; kod GK-E5b'de). Eşzamanlı ağır iş en çok 2, Ghidra kuyruğunda tek koşu; yük kolu 2 meşgul çekirdek; tanık yalnız zstd; tam takım koşulmadı; sert son 12:30 → 11:45.
- Yük: 10:08'de 2,3; 10:13'te 62,6 (başka proje + bu paketin iki arka plan işi); 10:22'de 30,6. Bütün süreler "yük altında".

## Sıra 1 — okuma, önce say, arka plan üretimleri (10:08 – 10:17)

- Motor GK-E4a'nın dondurduğu motorla aynı (`oykun.py` sha256 `a3282ff7ac5577e8…`): "önce" sayıları için GK-E4a'nın kayıtları (`GKE4A/ozet/olc1_kapi.json`, `olc2_kapi{,_2}.json`, `n1_e4a_dondurulmus.json`) aynı motorun çıktısıdır.
- **Önce say:** ön kayıt §0 (üç tablo; betikler `GKE5/ozet/say_adim.py`, `say_veri_adi.py`, `say_siniflar.py`, `butce_sec.py`).
- **Tanık yeniden üretimi (A-49; 10:09'da başladı):** `GKE5/ozet/uret_tanik.sh` = GK-E4a'nın `uret_gelistirme.sh`'ı (`zemin_olc.py` olduğu gibi; `KARADUL_ZEMIN_KOKU=GKE5`; korumalı kabuk). Kısıt iletisi geldiğinde (10:13) zstd tanık adımı koşuyordu: yarıda kesilmedi, sarmalayıcı durduruldu (sqlite3 adımları BAŞLAMADI). Seçilen alt küme: **zstd geliştirme kümesi (320 işlev → GK-E4a'da 80 tanık)**; neden: en ucuz program (≈ 14 dk), künyede sha256'ları var, GK-E4a'nın "önce" K2 imzası kayıtlı. sqlite3 ve redis üretilmedi ("kalan").
- **GK-VT3 örneklemi:** aday nesneleri silinmişti. `urun_onsoz_olc.py olc --kol K4` (taban `ANA/s8_taban_9f346e41`, bugünkü main'in kodu) → `GKE5/vt3_olcum`; kimlikler `GKVT3/ozet/aday_150.json`'dan (`GKE5/ozet/vt3_aday.py`). GK-G1 örnekleminin yeniden üretimi kısıt iletisiyle başlamadan durduruldu ((c) / (d) kapsam dışı; sayım GK-G1'in kaydından).
