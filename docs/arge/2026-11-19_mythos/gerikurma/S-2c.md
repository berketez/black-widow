# S-2c — dönüş daraltmasında P2'nin kabulü ve kalan `[16]` sınıfları — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2c.md`. **Kurallar:** `ORTAK.md` (2026-12-07). **Taban:** main `b7a95977` (`--ff-only`), üstüne S-2b'nin 28 commit'i (`5e2d5583..worktree-agent-aba7240979972e3c8`, çakışmasız cherry-pick; bu dalda `6ded45e0`'a kadar). **Dal:** `worktree-agent-ae20565cdf5e92ff5`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2c/`. **Sert son:** 15:45 (7 Aralık). Başlangıç 12:30; `uptime` 12:30 yük 5,46 / 4,53 / 3,39; dolu 690,4 GB.

Not: S-2b'nin ilerleme dosyasındaki commit hash'leri S-2b'nin dalınındır; bu dalda cherry-pick'le yeni hash aldılar.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 12:30–12:33 |
| 2 | Başlangıç: ff + cherry-pick (28, çakışmasız) | bitti 12:31 |
| 2b | S-2b kodunun incelenmesi + ilgili testler / mutasyon | bitti 12:32–12:37: ilgili 7 dosya 264 geçti; mutasyon s2b 26 / 26, s2 20 / 20, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26 öldü (`ozet/mutasyon_bas_*.log`); inceleme aşağıda |
| 3 | Hüküm 1 (keşif) | bitti 12:33–12:40 (Ghidra'sız; ön kayıt §0) |
| 4 | Ön kayıt | bitti, `51f3edd2` (12:42) |
| 5 | Kurallar + testler | bitti, `bd96febe` (12:49; tek commit, kural başına değil: aynı karar döngüsünü değiştiriyorlar) |
| 6 | Küçük sınamalar → karar tablosu → A5 | küçük dört ikili (cat, sort, Debian tmux, zstd) A5 zincirinin ilk dördü; 12:50'de kuyrukta. Ürün ağacı `~/karadul_olcum/urun-bd96febe` (bu dalın `bd96febe`'si) |
| 7 | S8 A5 | kuyrukta (aynı zincir; kalan dört ikili küçük sınamaların ardından) |
| 8 | Bayt eşitliği | `kapali` S8 zinciri 12:40'ta başladı (ürün ağacı `urun-934c71f0` = S-2b'nin kodu; `kapali` yolu bu paketin kodunda aynı: daraltma geçişine girmez, bayrak çözümü `kapali` için değişmedi); `acik` bekliyor |
| 9 | Mutasyon | bekliyor |
| 10 | Tam takım | bekliyor |
| 11 | Kapanış ve temizlik | bekliyor |

**Bekleyen (12:50):** A5 zinciri (sekiz ikili, tek zincir, kuyruk kalabalık: tahmini bitiş 13:40–14:10) ve `kapali` zinciri (tahmini bitiş 13:30).

## S-2b kodunun incelemesi (hüküm "Başlangıç 3")

- İlgili testler ve beş mutasyon takımı bu dalda yeşil (yukarıda). `headless.py` bloğu, P-b2'nin `cagiran_buyumez`'i, bayrak çözümü, bilinmeyen değer hatası, rapor alanları: kusur bulunmadı.
- **Kusur (ana oturumun incelemesiyle aynı, 12:3x'te ileti olarak geldi; bu dalda onarıldı, `bd96febe`):** `x1_son_yazanlar` üç durumda dönüş yolunu sessizce düşürüyordu, ikisi kanıtı yanlışlıkla tutturabilecek yönde: (1) giriş olmayan bloğa gövde dışından (ya da çağrıyla) gelen akış `continue` ile atlanıyordu; (2) `br xN` gibi hesaplanan atlama çıkış yolu taramasına hiç girmiyordu (`isJump() and not isComputed()`); (3) gövde içinde kaynağı olmayan giriş dışı blok (çözülmemiş switch hedefi) yolu kapatıyordu. Onarım: yürüyüş `son_yazanlar`'a genelleşti; `tutucu=True` (öntanım) (1) ve (3)'ü yeni `dis_akis` sınıfıyla, (2)'yi hedefsiz ya da gövde dışı hedefli hesaplanan atlamada `kuyruk` ile kanıtı bozan yol sayar. Eski yürüyüş yalnız `g_s2b` belirtecinde (A3 / A4'ün yeniden üretimi). Sınamalar: `test_g_tutucu_*` (üç durum, eski yürüyüşle karşılaştırmalı); S-2b'nin `test_x1_dongu_ve_dis_kaynak` sınaması iki yürüyüşü ayrı denetleyecek biçimde güncellendi.
- Gözlem (kusur değil): `_isaretci_tamsayi_kayit` `isinstance(dt, Pointer)` ile JPype arayüz denetimi yapıyor; A4'te tip sınıfı 0'a indiğine göre çalışıyor.
