# K-E — Ghidra'nın kısmi erişim yazımının (`x._O_S_`) geçerli C'ye çevrilmesi

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE.md`. Ajan: Opus. Başlangıç: 2026-12-07 14:06. Sert son: 17:15.
Taban: main `fbfd197d` (ürün kodu `6e0d919d`). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE/` (özet `ozet/`).
Ön kayıt: `K-E_on_kayit.md` → `0c2a2fc1` (14:21; bayrak açık kol ölçülmeden önce).

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 14:12 |
| 2 | Hüküm 1 (keşif sayımı) + hüküm 2 (anlam, Ghidra kaynağı) | bitti 14:20 (ön kayıt §1, §2) |
| 3 | Tasarım + ön kayıt | `0c2a2fc1` |
| 4 | Kural + testler | `a10b4233` (`kismi_erisim.py`, `donusum.py` çağrı yeri ve bayrak okuması, 19 sınama) |
| 4b | Yamalar | `5c95afbb` (`KE__config.py.patch`, `KE__birim.py.patch`, `KE__geri_kurma.py.patch`) |
| 5 | Yeniden oynatma + küçük sınama (`cat`) | kapalı kol 14:15–14:17 (S8), açık kol `cat` 14:23 tuttu (4 / 4 geçiş çevrildi, `src` eşit) |
| 6 | S8 iki kol | açık kol koşuyor (14:23–) |
| 7 | K2 örneklemi + N1 | bekliyor |
| 8 | Ad hattı, bayt eşitliği | bekliyor |
| 9 | Mutasyon | bekliyor |
| 10 | Tam takım | bekliyor |
| 11 | Kapanış ve temizlik | bekliyor |

## Bağlama: neden yama, ölçüm nasıl

Gönderim "çağrı yeri ve bayrak okuması `donusum.py`'de" diyor; bunlar orada (`turlu_donustur(…, kismi=)`, `kismi_bayragi`). Ama ürün yolunda `turlu_donustur`'u yalnız `birim.birim_donustur` çağırıyor ve yalnız birimin kendi satırında `-Wint-conversion` varsa; `DonusumAyari` da `birim.py`'de; bayrağı adım (`pipeline/steps/geri_kurma.py`) okuyor. Üç dosya da "Dokunma" listesinde → ORTAK §3 gereği yama (`KE__birim.py.patch`, `KE__geri_kurma.py.patch`; config için `KE__config.py.patch`). Kendi ağacıma uygulanmadı (`git apply --check` geçiyor).

Bayrak açık "ürünün kendi çıktısı" bu yüzden **yamalı kodla** ölçülüyor: koşu kökünde benim dalımın `karadul/`'unun APFS klonu (`KE/kod_yamali/`) + üç yama; ürün adımının çağırdığı `birim.yaz` Ghidra'sız yeniden oynatmayla (GK-M2'nin `yeniden_m2.py` düzeni; GK-M2 M10: yeniden oynatma = gerçek koşu, bayt eşit). Bayrak kapalı kol benim worktree'mden (yamasız).

## N1 mutant listesi (K2'den ÖNCE yazıldı, 14:40; `KE/ozet/n1_liste.json`, tohum `ke-n1-20261207`)

Bayrak açıkken yeni derlenen işlev yalnız 4 (hepsi mac/tmux; aşağıda). N1: bu 4 işlevin çevrilmiş geçişlerinden tohumlu seçilen birinin ofseti değişik, başka hiçbir şey değişmez (O' = O + S sığmazsa O − S; `_Static_assert` geçti, 8 / 8 derlendi):

| İşlev | geçiş (sıra) | O → O' | S | taban |
|---|---|---|---|---|
| FUN_10006ad8c | 5 | 4 → 0 | 4 | uStack_78 |
| FUN_10002a218 | 0 | 4 → 0 | 4 | param_9 |
| FUN_10005fce4 | 0 | 4 → 0 | 4 | CONCAT44_ret |
| FUN_1000a6368 | 3 | 40 → 32 | 8 | local_80 |
| FUN_10006ad8c | 1 | 4 → 0 | 4 | uStack_78 |
| FUN_10005fce4 | 2 | 4 → 0 | 4 | CONCAT44_ret |
| FUN_1000a6368 | 2 | 40 → 32 | 8 | local_80 |
| FUN_10006ad8c | 3 | 4 → 0 | 4 | uStack_78 |

K2 bekleniyor (Ghidra kuyruğu `KE k2:mac/tmux`; 12 çift; tahmini 2–5 dk + kuyruk bekleyişi).
