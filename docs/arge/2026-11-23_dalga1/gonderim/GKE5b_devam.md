# GKE5b_devam — GK-E5b'nin sürdürülmesi: ölçümler, N1, elle okuma, kapanış (devam paketi; geri kurma; Opus)

Bu metin `gonderim/GKE5b.md`'nin üstüne gelir: dokuz hüküm, ön kayıt kuralı (A-48: kural başına ayrı ön kayıt + N1), dosya sahipliği ve "Dokunma" listesi aynen geçerli. Tek değişiklik: `scripts/measurement/urun_olc.py` artık başka bir paketin değil, ama bu paket de ona dokunmaz (içe aktar). Önce oku: `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; §2 "Devam paketi"), `gonderim/GKE5b.md` ve onun okuma listesi, sonra önceki ajanın `docs/arge/2026-11-19_mythos/gerikurma/GK-E5b.md` (ilerleme) ve `GK-E5b_on_kayit.md` (§0–§4 ve ekleri).

## Neden devam

Önceki ajan (Mythos) 7 Aralık 10:2x'te sunucu tarafı aşırı yükle (529) düştü; durduruldu. Dalında 16 commit: keşif + N1 düzeneği + ön kayıtlar (§0–§2 `83127c8f`, §3 `dbeb6719`, §3.1 `6da65f4e`, §4 `c776cea8`), üç kural anahtar arkasında öntanımda KAPALI ((c-i) yerel dönmez `3421804d`; (d) b-1 belgeli içe aktarılanın argüman dışı yazmaçları `b907cafb`; (d) b-2 yerel çağrılanın okumadığı yazmaç `dc601825` + `c4a986d1`), ölçüm aracı `k2_e5b_olc.py` (`0e4aa0fc`, son `aff305ca`), mutasyon 34 / 34, yeni testler 85. Ölçümün bir kısmı bitti, bir kısmı kuyrukta kaldı:

- Kayıtlar `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5b/ozet/olcum/`: `A_g1`, `A_do31` ((c-i) tek başına), `B_g1`, `B_n1e`, `C_g1`, `C_do31`, `tuzak_{g1,do31,olc2,vt3}` ((c-ii) keşfi). Günlükler `ozet/gunluk/` (`paket_B1…D1.log`, `B_zstd.log`, `B_oyk.log`, `C_vi.log`). Kuyruk kaydı `~/karadul_olcum/ghidra_kuyruk.log` (`grep GKE5b`): B4 ve `n1e:B` bitti; B1, C1 başladı; B2, B3, C3, D1 başlamamış görünüyor. Hangisinin TAM bittiğini dosyalardan ve günlüklerden kendin çıkar; yarım olanı yeniden koş.
- İlk sonuç (önceki ajanın; GK-G1 kümesi 44): (c-i) açıkken `fark_var` 7 → 2, beşi `fark_var_arayuz`'a geçti, `fark_yok`'a geçen 0; `screen_resize_cursor` (N1-a) `fark_var` kaldı. GK-DÖ1'in 31 kimliğinde (c-i) hüküm değiştirmedi; N1-b'de `window_pane_add_ref` anahtarlar kapalıyken `fark_yok:iki_taraf_tuzak` (GK-E3'ün kuralı; gerçek fark): K2'nin kalan kör noktası olarak yazılacak.

## Başlangıç

1. `git merge --ff-only main`; doğrula.
2. `git cherry-pick 4ed34de3..worktree-agent-aaffb4b7e9738d5cb` (16 commit). Çakışma → `--abort`, DUR, bildir.
3. Eski worktree `/Users/apple/Black_Widow/.claude/worktrees/agent-aaffb4b7e9738d5cb` salt okunur. Koşu kökü aynı: `GKE5b/` (önceki ajanın kayıtlarını SİLME; yeni kayıtları yeni adla yaz).

## Kalan kalemler (sıralı)

1. **Doğrulama:** üç kuralın kodunu oku (`oykun.py`, `goruntu.py`, `yerlestir.py` farkı); K2 saf takımı + `test_gk_e5b_*` + bayatlayabilecek `test_gk_e{1_oykun,5_butce,5_veri_adi}.py`; mutasyon `mutation_specs_gk_e5b.json` ve dokunulan dosyaların eski tanımları (`gk_e1` … `gk_e5`). Önceki ajanın ölçümleri dondurulmuş kod kopyasından koştu (`GKE5b/gecici/kod_*`): o kopyanın K2 dosyaları ile senin dalın arasında fark var mı, yaz. Fark yoksa biten kayıtlar geçerli; varsa hangisinin yeniden koşulacağını gerekçesiyle seç.
2. **Eksik ölçümleri tamamla** (anahtarlar `c1,d,d2` tek geçişte; kural başına katkı `tek` kollarından): GK-VT3 örneklemi V-İ `kanit` (130 / 131 derlenmişti) ve V-İ kapalı (131; `--tam-kapali`), Ölçüm 1 ve 2 (200 + 200; GK-E5 / GK-D'nin saklı nesneleri), zstd tanıkları (N1-d) ve GK-Z1 / GK-Z2 mutant tanıkları (öldürülen mutant sayısı düşmemeli), tree mutantları (N1-e). V-İ artık main'de: `kanit` kolu bugünkü main'in kodundan üretilebilir.
3. **N1 hükmü kural başına:** bilinen gerçek farklardan (N1-a `screen_resize_cursor`, N1-b GK-DÖ1'in 13 farkı, N1-c V-İ kapalıyken 23 işaret izli çift, N1-d / N1-e mutant tanıkları) kural açıkken `fark_yok`'a geçen **0** olmalı; 1 bile geçerse kural reddedilir (kodu main'e önerilmez, bulgusu yazılır).
4. **Hüküm geçiş tabloları ve elle okuma** (her kural için `fark_var` / `fark_var_arayuz` / `hükümsüz` / `fark_yok` önce → sonra; geçen her çiftin sınıfı). `fark_yok`'a geçen çiftlerden tohumlu en az 10'u (ya da hepsi) ELLE: özgün komutlar ↔ aday kaynak, gerçekten eşdeğer mi.
5. **(c-ii):** keşif kayıtları (`tuzak_*.json`) ve ön kayıt §4'ün ölçütüyle: mekanik ayırıcı kanıt varsa kural (ayrı ön kayıt eki → kod → ölçüm → N1), yoksa alt sınıf sayımı + "kural yok". İkincisi geçerli bir sonuçtur.
6. **Belirlenimcilik:** her ölçüm iki kez, hüküm imzaları eşit; anahtarlar kapalıyken hükümler GK-E5'in kayıtlarıyla bayt eşit.
7. **Kapanış:** `GK-E5b.md` son hâli (kural başına: kanıt koşulu, geçiş tablosu, N1, elle okunanlar, reddedilen / yazılmayan kural ve nedeni, anahtar öntanımı önerin, K2'nin kalan kör noktaları: `window_pane_add_ref` dahil); tam takım; `GKE5b/` altında `ozet/` dışının silinmesi (önceki ajanın `gecici/`, `*_aday/`, `tanik/` ara ürünleri de; bir kez dene).

Ghidra kuyruğu bugün kalabalık (beş paket + ana oturum): küme başına ayrı çağrı, küçükten büyüğe; bekleme sürelerini ilerleme dosyasına yaz. Hiçbir hedef ikili çalıştırılmaz; yeni tanık üretilmez.

## Sert son

**15:45.** O saatte dur, bitmeyeni "kalan" diye yaz, commit'le, dön. Bitirdiysen son satır `## PAKET BİTTİ`.

## Dönüş mesajı

İlk satır: kural başına ölçüm kümesinde hüküm geçişi (`fark_var` / arayüz → `fark_yok` ve → arayüz) ve **N1 geçişi (0 olmalı)**; ürün sayısı yok (K2 ölçüm betiğinden koşuyor). Sonra ORTAK §8'deki kalemler + `GKE5b.md`'nin dönüş mesajı kalemleri; hangi kaydın önceki ajandan, hangisinin senden olduğu ayrı.
