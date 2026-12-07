# R1-K — `a14`'te R1 yayılımının kaynağı (çağıranın öneri adı) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/R1K.md`. **Taban:** main `5cb98f17` (worktree'de `--ff-only`; ürün kodu `6e0d919d` ile aynı + T-2). **Ön kayıt:** `R1-K_on_kayit.md` (`2e8a9f91`, ölçümden önce). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/R1K/`. **Sert son:** 16:00. Başlangıç 12:54; `uptime` 12:54 yük 7,83 / 7,24 / 6,73. Disk 12:55: 691,0 GB dolu.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Hüküm 1: kaybolan 50 yayılım adının sayımı (kod değişmeden) | A kolu (`a14`, `urun-6e0d919d`) kuyrukta / koşuyor (12:57'de girdi); keşif betiği hazır (`r1k_olc.py kesif`; `cat`'te sınandı) |
| 3 | Ön kayıt | bitti, `2e8a9f91` (hüküm 1'den önce yazıldı: §0) |
| 4 | Kural + testler | bitti: kod `c62b52af`, sınamalar `ee42b02f` + `060b359e` (27) |
| 5 | Küçük sınama (`cat`, `tree`, htop) | B kolunun ilk üç ikilisi (kuyrukta) |
| 6 | S8 kollar | A (`a14`, `urun-6e0d919d`), B (`a14` + R1-K), C (kapalı + R1-K) kuyrukta; B / C ürün ağacı `~/karadul_olcum/urun-ee42b02f` (bu dalın `ee42b02f`'si; ürün kodu dalın ucuyla aynı) |
| 7 | Y4, yayılım, isabet, ad hattı kapısı, bayt eşitliği | bekliyor (betik `scripts/arge/gerikurma/r1k_olc.py`) |
| 8 | Mutasyon | yeni 15 / 15 öldü (`16d7610e`); `p05c_k3` tanımı düzeltildi ve öldü (`c959b665`); GK-AD4 ve eski `semantic_namer` takımları bekliyor |
| 9 | Tam takım | bekliyor |
| 10 | Kapanış ve temizlik | bekliyor |

## 0. Sıra notu

Gönderimdeki sıra "hüküm 1 → ön kayıt". GK-AD4'ün `a14` ağaçları diskte yok (`GKAD4/` altında yalnız `ozet/`); hüküm 1 ancak A kolu koşunca sayılabiliyor, kuyruk kalabalık (12:57'de beş paket + ana oturum). Ön kayıt bu yüzden hüküm 1'den önce yazıldı ve commit'lendi; hüküm 1 ön kayıttan sonra yapılan keşif olarak etiketlenir. Kurala dair tasarım soruları ön kayıtta cevaplandı (kod okumasıyla); keşif kuralı değiştirirse bu dosyada ayrıca yazılır.

B / C kolları mutasyon takımından önce kuyruğa girdi (ORTAK §6 "kuyruğa kod, test ve mutasyon bittikten sonra gir"): B / C ayrı bir ürün ağacından (`urun-ee42b02f`) koşar, mutasyon worktree'de; yeni 15 mutant kuyruğa girmeden hemen sonra 15 / 15 öldü, kod değişmedi.

## 1. Kural (kod)

- `karadul/core/yerel_ad_olcumu.py`: yeni `r2_oneri_haritasi(reconstructed_dir)` — c_namer'ın öneri kayıtları, dosya adı → Ghidra adı → kayıt; `onerileri_topla`'nın yineleme kuralı; R1 dosyası okunmaz; yalnız okur. Var olan işlevler değişmedi.
- `karadul/reconstruction/engineering/semantic_namer.py`:
  - `rename`: `a14`'te haritayı ve işlev → dosya adı eşlemesini (`func_stem`) kurar; öbür kipte boş; her koşuda köken sıfırlanır.
  - `_propagate_from_callers`, katman 3: koddaki ad koşulu aynen; yoksa (`elif`) argüman bildirilmiş ve Ghidra / jenerik adlıysa `_kaynak_onerisi` (dosya adı + Ghidra adı; kaydın adı koddaki adın süzgecinden geçer). Güven 0,675, ilk görülen. Gerekçe eki ` (R2 suggestion '<ad>', channel <kanal>)`. Kazanan bu seçenekse köken `_r1k_koken`'e.
  - `_yerel_ad_kapisi`: R1 öneri kaydına `kaynak_oneri` alanı (gerekçe eşleşirse).
- Kapalı kipte harita boş: `elif` hiç ateşlemez, gerekçe eki boş; davranış ve çıktı aynı (sınama: `test_rename_kapali_oneri_dosyasi_okunmaz_cikti_ayni`, alan yokken `test_rename_alan_yokken_yedek_ontanim_kapali`).
- Bayatlayan eski sınama: yok (GK-AD4, P05, P05b, P05c, `semantic_naming` adımı: 151 / 151 değişmeden yeşil). GK-AD4 mutant tanımlarında bayatlayan `find` yok (`find`'ler dosyada aynen; takım yeniden koşulacak).
