# R1K — R1-K: `a14`'te R1 yayılımının kaynağı (çağıranın öneri adı) — `yerel_ad_esigi = a14`'ün kalan teknik önkoşulu (ad / analiz doğruluğu; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-17, A-42, A-50), **`docs/arge/2026-11-19_mythos/gerikurma/GK-AD4.md` (tamamı; §1 "adın koda girdiği yollar", §3 "neden 50 yayılım adı kayboldu", Y4 / Y5) ve `GK-AD4_on_kayit.md`**, `gerikurma/T-2.md` (§10: `a14`'ün kalan önkoşulları; `a14` + `tutarli` birlikte açılır), `gerikurma/GK-AD2.md` (yerel ad ölçümü, `ad_bagi_olc.py`'nin DWARF yargısı), `karadul/reconstruction/engineering/semantic_namer.py` (`rename`'in `yerel_a14` yolu, `_propagate_from_callers`, `_is_auto_or_generic_name`; dosya 4 200 satır: simgeleri `grep` ile bul), `karadul/core/yerel_ad_olcumu.py` (`yazim_karari`, `oneri_kaydi`, `oneri_dosyasi_yaz`, `onerileri_topla`, `ONERI_DOSYASI`, `ONERI_DOSYASI_R1`), `scripts/arge/gerikurma/{yerel_ad_esigi_olc,ad_bagi_olc,urun_onsoz_olc}.py`.

## Neden

`analysis.yerel_ad_esigi = a14` (GK-AD4; öntanım kapalı) eşiği geçmeyen yerel / parametre adını koda değil öneri kaydına yazar. A-14'e göre doğru davranış bu (bugün hiçbir satır eşiği geçmiyor; yerel ad isabeti %7). Bayrağın iki teknik önkoşulu vardı: (1) derlenebilirlik: `a14` tek başına K4P 1 945 → 1 603; T-2'nin `tip_kapisi = tutarli`'sıyla 1 962, düşen 0 (T-2 bugün kapanıyor); (2) **R1 yayılımının kaynağı (bu paket):** R1'in `call_graph_propagation`'ı kaynağı koddan okuyor: çağıranın argümanı c_namer'ın (R2) koda yazdığı ad. `a14`'te R2 adı koda yazmadığı için argüman Ghidra adında kalıyor (`param_1`, `uVar3`), yayılımın kaynağı yok: Debian 7'de yayılım bağı 798 → 283; K'daki 596 doğru adın 50'si bu yüzden önerilerde hiç yok (Y4: 538 / 596, beklenti 596). R2'nin önerisi ise duruyor (`src/yerel_ad_onerileri.json`): yayılım onu okuyabilir.

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden):** GK-AD4'ün kaybolan 50 yayılım adının her biri için çağıranın argümanı `a14`'te ne (Ghidra adı mı), o argümana R2'nin öneri kaydında öneri var mı, kaç tane (çelişkili mi), DWARF'a göre doğru olan hangisi. GK-AD4'ün ağaçları silinmiş olabilir: gerekiyorsa önce küçük `a14` ürün koşusu (`cat`, `tree`, sonra Debian tmux; ürün ağacı `urun-6e0d919d`). Ayrıca yayılımın öbür kolu (iki adımlı, `known_names`) `a14`'te neyi okuyor: R1'in kendi önerisi mi.
2. **Kural (öneri: `a14`'te kaynak öneriden):** `a14` açıkken yayılımın "çağıranın değişkeni" kolu, argüman Ghidra / jenerik adlıysa çağıranın R2 önerisini kaynak alır; ortaya çıkan ad koda değil öneri kaydına gider (R1'in `a14` kapısı zaten öyle; eşik geçen satır yok). Tasarım soruları ön kayıtta cevaplanır: çelişkili öneride hangisi (ilk sıradaki mi, hiçbiri mi), önerinin kanalı / kararı yayılan önerinin kaydına nasıl geçer (köken: "kaynak öneri"), dizgideki çağrı metni ve iki adımlı kollar etkileniyor mu, öneri dosyası R1 koşarken hangi yinelemeninki. Bayrak kapalıyken davranış ve çıktı DEĞİŞMEZ (bayt eşit); `a14`'te KOD metni değişmez (yalnız öneri kayıtları).
3. **Ölçüm (gerçek ürün koşusu; A-17):** S8, iki kol: `a14` (main'in ürün ağacı `urun-6e0d919d`) ↔ `a14` + bu paket (kendi worktree'n ya da kendi ürün ağacın). Debian 7'de: Y4 yeniden (K'daki 596 doğru adın öneride / blokta kalan payı; K = `ANA/s8_taban_6e0d919d`), yayılım bağı (283 → ?), yeni yayılım önerilerinin DWARF isabeti (gevşek / tam; doğru → yanlış ve yanlış → doğru geçişleri), çelişkili öneri sayısı; S8'de `a14` kolunun KOD metni iki kolda bayt eşit (öneri kayıtları ve belge bloğu dışında), K4P / K5P değişmez (kod aynı olduğu için; ölç, varsayma).
4. **Bayt eşitliği:** bayrak kapalıyken S8'in sekiz ikilisi `ANA/s8_taban_6e0d919d` ile (bilinen gürültüyü ayır: BSim sırası, `sure_sn`, zstd'de `@algorithm` açıklaması ve geçici değişken numarası).
5. **Ad hattı kapısı:** `ad_bagi_olc.py` (değişen işlev adı, yeni kanal ateşlemesi, doğru → yanlış) K ↔ `a14` + paket ve `a14` ↔ `a14` + paket.
6. `a14`'ün öntanımı bu paketin kararı DEĞİL (A-50 madde 3: hedef seti ölçümü ve Berke). Dönüşte "`a14` + `tutarli` + R1-K ile açılmaya hazır mı, kalan ne" önerisi ver.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/R1-K_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler (TAHMİN, aralıklı): Y4 öneride ≥ 585 / 596 (GK-AD4'ün beklentisi 596); yayılım bağı (283 → aralık); yeni yayılım önerilerinin kesinliği (K'daki yayılımın kesinliğine göre); kod metni farkı 0; bayrak kapalı bayt eşit 8 / 8; değişen işlev adı 0; mutant listesi (≥ 8).

## Yazabileceğin dosyalar

`karadul/reconstruction/engineering/semantic_namer.py` (yalnız `a14` yolu ve `_propagate_from_callers`; öbür stratejilerin davranışına dokunma), `karadul/core/yerel_ad_olcumu.py` (yalnız öneri kaydını OKUYAN yeni yardımcı; var olan işlevlerin davranışı değişmez), yeni `tests/test_r1k_yayilim_onerisi.py`, GK-AD4'ün test dosyaları (yalnız bayatlayan sınamalar; adlarını listele), yeni `scripts/arge/gerikurma/r1k_olc.py` (gerekirse; `yerel_ad_esigi_olc.py` ve `ad_bagi_olc.py`'yi içe aktarır), yeni `scripts/measurement/mutation_specs_r1k.json`, `scripts/measurement/mutation_specs_gk_ad4.json` (yalnız bayatlayan `find`), yeni `docs/arge/2026-11-19_mythos/gerikurma/R1-K.md`, `R1-K_on_kayit.md`. Yeni ayar alanı gerekirse yama `docs/arge/2026-11-23_dalga1/yamalar/R1K__config.py.patch` (beklenmiyor: davranış `a14` kipinin içinde). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/R1K/`.

## Dokunma

`karadul/config.py`, `c_namer.py` ve R2 kanalları, `karadul/pipeline/steps/` (hepsi), `xtride_typer.py`, `c_type_recoverer.py` (T-3 çalışıyor), `karadul/ghidra/` (S-2c çalışıyor), `karadul/reconstruction/gerikurma/` (GK-E5b çalışıyor), `karadul/reconstruction/kimlik/`, var olan ölçüm betikleri (içe aktar), `ANA/`, `GKAD4/`, `T2/`.

## Sıra

1. Okuma. 2. Hüküm 1 (gerekirse küçük `a14` koşusu). 3. Ön kayıt → commit. 4. Kural + testler → commit. 5. Küçük sınama (`cat`, `tree`, htop ürün koşusu: `a14` ↔ `a14` + paket). 6. S8 iki kol (Ghidra kuyruğu kalabalık; ikili başına ayrı çağrı). 7. Y4, yayılım, isabet, ad hattı kapısı, bayt eşitliği. 8. Mutasyon (≥ 8 yeni; GK-AD4 takımı yeniden). 9. Tam takım. 10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: **ürünün kendi çıktısıyla** Debian 7'de Y4 (K'daki 596 doğru adın öneride kalan payı) `a14` → `a14` + R1-K ve yayılım bağı; hemen ardından kod metni farkı ve K4P / K5P (değişmemeli). Sonra ORTAK §8'deki kalemler + yeni yayılım önerilerinin isabeti, çelişkili öneri kararı, ad hattı kapısı, bayt eşitliği, `a14`'ün açılması için kalanlar.
