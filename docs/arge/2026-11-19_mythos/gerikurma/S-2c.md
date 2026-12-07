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
| 9 | Mutasyon | bitti 12:51–12:58: **129 / 129 öldü** — yeni `mutation_specs_s2c.json` 25 / 25; yeniden: s2b 26 / 26, s2 20 / 20, s1 12 / 12, gk_as1 20 / 20, gk_as2 26 / 26; sonra `git status` temiz (`ozet/mutasyon_*.log`) |
| 10 | Tam takım | 12:58'de başladı (arka planda; `ozet/tam_takim.log`) |
| 11 | Kapanış ve temizlik | bekliyor |

**Bekleyen (12:50):** A5 zinciri (sekiz ikili, tek zincir, kuyruk kalabalık: tahmini bitiş 13:40–14:10) ve `kapali` zinciri (tahmini bitiş 13:30).

## S-2b kodunun incelemesi (hüküm "Başlangıç 3")

- İlgili testler ve beş mutasyon takımı bu dalda yeşil (yukarıda). `headless.py` bloğu, P-b2'nin `cagiran_buyumez`'i, bayrak çözümü, bilinmeyen değer hatası, rapor alanları: kusur bulunmadı.
- **Kusur (ana oturumun incelemesiyle aynı, 12:3x'te ileti olarak geldi; bu dalda onarıldı, `bd96febe`):** `x1_son_yazanlar` üç durumda dönüş yolunu sessizce düşürüyordu, ikisi kanıtı yanlışlıkla tutturabilecek yönde: (1) giriş olmayan bloğa gövde dışından (ya da çağrıyla) gelen akış `continue` ile atlanıyordu; (2) `br xN` gibi hesaplanan atlama çıkış yolu taramasına hiç girmiyordu (`isJump() and not isComputed()`); (3) gövde içinde kaynağı olmayan giriş dışı blok (çözülmemiş switch hedefi) yolu kapatıyordu. Onarım: yürüyüş `son_yazanlar`'a genelleşti; `tutucu=True` (öntanım) (1) ve (3)'ü yeni `dis_akis` sınıfıyla, (2)'yi hedefsiz ya da gövde dışı hedefli hesaplanan atlamada `kuyruk` ile kanıtı bozan yol sayar. Eski yürüyüş yalnız `g_s2b` belirtecinde (A3 / A4'ün yeniden üretimi). Sınamalar: `test_g_tutucu_*` (üç durum, eski yürüyüşle karşılaştırmalı); S-2b'nin `test_x1_dongu_ve_dis_kaynak` sınaması iki yürüyüşü ayrı denetleyecek biçimde güncellendi.
- Gözlem (kusur değil): `_isaretci_tamsayi_kayit` `isinstance(dt, Pointer)` ile JPype arayüz denetimi yapıyor; A4'te tip sınıfı 0'a indiğine göre çalışıyor.

## Hüküm 1 — keşif (özet; ayrıntı ön kayıt §0, `51f3edd2`)

- (a) zstd'nin 5 `[16]` dosyası üç işleve bağlı: `001243e4` (P-b2'nin bıraktığı; 2 dosya), `001aa960` (üst yarı okunuyor; 1), `001f2160` (parametre tutarsız; 2). Üçünde de x1 kanıtı tutuyor.
- (b) okuyan yok 9: kanıt 8'inde; DWARF 7'si 4 bayt, 1'i 24 bayt (zstd `001aaf90`). x8 girdisi 220 x0:x1 adayından yalnız o 24 baytlıkta var.
- (c) "daraltıldı ama boy yanlış": 39 / 39 (8 ↔ 4) ve 3 / 3 (8 ↔ 1) dönüş yollarında hep `w0` yazımı; doğru 8 baytlık 130'un hiçbiri hep `w0` değil. W kuralı sayıyla destekleniyor (gönderimin okunan ≤ 4 koşuluyla yalnız G / G+'nın 36'sı).
- (d) ad hattı: gevşek doğru → yanlışın 12'si daraltılan işlevin kendi parametresinde (`type_based` 7, `dataflow` 5); neden c_namer'ın GK-AD1 kapısının daraltma geçişinde açılmaması (tasarım aşağıda).
- (e) A5'te ölçülecek.

## (AD) Ad hattı onarımının tasarımı (kod bu paketin değil: `karadul/reconstruction/c_namer.py`)

**Düzenek:** daraltma geçişi daraltılan işlevin parametre tiplerini veritabanına işliyor (Ghidra'da dönüş tek başına kilitlenemiyor: `voidinputlock`). c_namer `type_based` ve `dataflow` parametre dallarında işlenmiş tipten ad üretiyor (`value_3`, `raw_value_3`, `base_ptr`); bu adlar otomatik ad olmadığından R1 `call_graph_propagation` (K'da doğru adı veren kanal) o parametreyi atlıyor. GK-AD1'in kapısı (bu iki dalda ad yerine kanıt satırı) yalnız `static/ghidra_imza_isleme.json` varken ve bütün işlevlere açılıyor; daraltma geçişinin raporu bilerek `ghidra_output/stack_chk_donus.json`'a yazılıyor.

**İmza işlemede onarılamaz:** yansız `undefined<n>` de `type_based` adı alıyor (`raw_value`; K'da `uint64_t` = `undefined8` olan parametre A4'te `raw_value_2` oldu), tipi hiç işlememek dönüşü daraltmayı engelliyor.

**Önerilen onarım (c_namer, `analyze` içinde GK-AD1 kapısının hemen ardından):**

```python
# S-2c AD: dönüş daraltma geçişinin işlediği işlevlerin parametre üst verisi de imza işlemesinden gelir.
dar = _static_yolu(functions_json, "ghidra_output", "stack_chk_donus.json")
if dar is not None and not self._imza_isleme_acik:
    adresler = {x["adres"] for x in json.loads(dar.read_text(encoding="utf-8")).get("islevler", [])
                if str(x.get("neden") or "").startswith("daralt")}
    for info in self._functions.values():
        if info.address in adresler:
            info.imza_isleme = True          # yalnız bu işlevlerde kanıt satırı (işçi kapısı)
    self._imza_isleme_acik = bool(adresler)  # ana süreç kapısı (``_imza_param_kanit_ana_surec`` işlev başına bakar)
```

Beklenen etki (TAHMİN): daraltılan parametrelerdeki 12 gevşek doğru → yanlış kalkar (R1 yayılımı K'daki adı geri verir; GK-AD1'de aynı düzenek 173 → 783 bağ geri getirdi); kalan 3 + 2 (P-b2'nin bıraktığı `001243e4`'ün `body_param`'ı, iki aday olmayan işlev, yerel `local_var`) ayrı incelenir. Sınama: işlev başına kapı (daraltılan işlevde kanıt satırı, öbüründe ad), rapor yokken / `imza_isleme` açıkken davranış aynı. Ölçüm: S8'de K ↔ A5 + bu yama `ad_bagi_olc dogruluk`.

## Hüküm 8 — `stack_chk_olc.py` çıktı denetimi

- Bildirilen "ileti + çıkış 0" bu dalda **yeniden üretilemedi**: `kiyas` ve `donmez` alt komutlarında çıktı girdinin içindeyken çıkış **1** (`CiktiHatasi(SystemExit)`'in ileti argümanı Python'da 1 verir). Yine de kod açıkça 2'ye sabitlendi, ileti stderr'e (`8780f60b`; `main()` ile çağıran ya da `SystemExit`'i yakalayan sarmalayıcı da sayı görür). Sınama `tests/test_s2c_cikti_denetimi.py` (3).
- **Öbür ölçüm betiklerinde aynı kalıp (yalnız sayım, düzeltme yok):** çıktı / girdi denetimi olan 8 betik var; hepsi sıfır dışı çıkıyor: `SystemExit(<ileti>)` (çıkış 1) — `isaret_olc.py`, `onsoz_olc.py`, `urun_onsoz_olc.py`, `veri_baglama_olc.py`, `donus_genisligi_olc.py` (stack_chk_olc'unkini çağırıyor: artık 2); `return 2` — `derlenebilirlik.py`, `scripts/measurement/gk_derlenebilirlik.py`. Çıkış 0 veren kalıp bulunmadı.
