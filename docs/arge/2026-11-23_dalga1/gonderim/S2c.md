# S2c — S-2c: dönüş daraltmasında P2'nin kabulü ve kalan `[16]` sınıfları — `stack_chk_imzasi` bayrağının açılma önkoşulu (geri kurma; Opus; S-2b'nin dalından sürer)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; §2 "Devam paketi"), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-19, A-42, A-48, A-50), **`docs/arge/2026-11-19_mythos/gerikurma/S-2b.md` (tamamı; S-2b'nin dalında) ve `S-2b_on_kayit.md` (§0–§4)**, `gerikurma/S-2.md`, `gerikurma/GK-AS2.md` (V1 düzeneği), `gerikurma/GK-C3.md` (önsözün `undefined8` ↔ işaretçi çelişki kuralı), `gerikurma/GK-AD1.md` (imza işlemenin ad kanallarına etkisi), `gonderim/S2b.md` (S-2b'nin hükümleri; kabul tablosu buradan devralınır), `karadul/ghidra/imza_isleme.py` (S-2 / S-2b bölümü: `daraltma_karari`, `cagri_okumalari`, `donus_daraltma_gecisi`, S-2b'nin P-a / P-b / P-a2 / P-b2 / G yardımcıları, `stack_chk_bayragi`), `karadul/ghidra/headless.py` (yalnız imza bayraklarının bloğu), `scripts/arge/gerikurma/{donus_genisligi_olc,stack_chk_olc,urun_onsoz_olc,ad_bagi_olc}.py`. S-2b'nin özetleri ve betikleri: `~/karadul_olcum/runs/dalga1-2026-11-23/S2b/ozet/` (`analiz.sh`, `analiz_A4.sh`, `rapor_A{3,4}.json`, `gkanit_A3.json`, `q0_dwarf_A3.json`, `mesru16_A3_A4.json`, `k2_*`; salt okunur).

## Neden

S-2 (`acik_donus`, main'de) `donusum`'u 2 869 → 3 092'ye çıkarıyor ama taban → kol 27 dosya düşürüyor; bayrak açılamıyor. S-2b üç kural denedi; kabul kolu A3 (P-b + G) tutmadı. Ek kol **A4 = P2 (`acik_donus_p2` = P-a2 + P-b2 + G)** en iyi sonucu verdi ama kabul kolu değildi (tasarımı P-a'nın sonucunu gördükten sonra yapıldı): `onsoz` 2 028, `donusum` 3 090; taban → A4 düşen tip 0, argüman 0, eksik bildirim 0, **`[16]` 8** (sort'un `q0` dosyası iki kipte; zstd `FUN_001f24d0.c` iki kipte, `FUN_00126ba0.c`, `FUN_00126c50.c`, `FUN_001ab22c.c`, `FUN_001dd9e4.c`); DWARF'a göre doğru boya inen 102 / 149; `void` → değer 321 / 321; **ad hattı doğru → yanlış gevşek 17 (`type_based` 7, `dataflow` 5), tam 3**. A4'te `[16]` bildirimi kalan 52 işlev: P-b2'nin bıraktığı 17, okuyan yok 9, üst yarı okunuyor 9 (meşru adayı), parametre kanıtı tutarsız 6, çağıransız kanıtsız 6, `q0` 5 (DWARF'a göre beşi de `double`).

Bu paket P2'yi kabul koluna taşır, kalan sınıfları kapatır ve ad hattı gerilemesinin nedenini ayırır. A4'ün sayıları bu paket için **keşiftir**, kabul hükmü değil.

## Başlangıç

1. `git merge --ff-only main`; doğrula.
2. `git cherry-pick 5e2d5583..worktree-agent-aba7240979972e3c8` (S-2b'nin 28 commit'i; incelenmedi, main'de değil). Çakışma → `--abort`, DUR, bildir. Eski worktree salt okunur.
3. S-2b'nin kodunu satır satır oku (`git diff 5e2d5583 HEAD -- karadul/`); ilgili beş test dosyası ve mutasyon takımları (`s2b`, `s2`, `s1`, `gk_as1`, `gk_as2`) senin dalında yeşil olmalı. Bulduğun kusuru ilerleme dosyasına yaz ve onar (ayrı commit). Ana oturum aynı kodu paralel inceliyor; bulgusu olursa sana ileti gelir.

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden; S-2b'nin A4 kaydından ve gerekiyorsa küçük ürün koşusundan):** (a) zstd'nin A4'te kalan 5 `[16]` dosyasının her birinde hatayı üreten işlev ve sınıfı (P-b2'nin bıraktığı mı, okuyan yok mu, tutarsız mı, `q0` mu); (b) okuyan yok 9 işlevde G'nin gövde kanıtı ve DWARF boyu (S-2b: 8'inde kanıt tutuyor; DWARF 7'si 4 bayt, **1'i 24 bayt: `x8` üzerinden yapı dönüşü**); (c) "daraltıldı ama boy yanlış" 28 işlevin (8 ↔ kaynak 4: 24) dönüş yollarında `x0` / `w0`'a son yazan komutun genişliği; (d) ad hattının 17 + 3 doğru → yanlış adı: kanal, değişkenin daraltılan işlevin parametresi mi, parametre tipi K → A4 nasıl değişti (P-a2'nin işaretçi → `ulonglong`'u mu); (e) P-a2'nin işlediği parametrelerde tip isabeti, K ↔ A4 (DWARF, Debian 7; sınıf ve genişlik): S-2b ölçmedi.
2. **Kural adayları (her biri AYRI ölçülür; ön kayıtta karar tablosu):**
   - (P2) S-2b'nin P-a2 + P-b2 + G'si: kabul kolunun temeli.
   - (Q) **`q0` → `double`:** depo `q0:16` ve bütün çağıranlar yalnız alt 8 baytı (`d0`) okuyorsa dönüş `double` olarak işlenir. Kanıt P-code / komut düzeyinde nereden okunuyor: yaz. DWARF denetimi: 5 / 5 `double` olmalı; meşru 16 baytlık dönüşler (zstd'nin 4'ü, K'nın 10'u) korunur.
   - (G+) **G'nin "okuyan yok" sınıfına genişlemesi:** çağıran var ama hiçbiri dönüşü okumuyor ve gövde kanıtı tutuyorsa 8 bayta iner. **`x8` dolaylı yapı dönüşü kesin dışlanır** (24 baytlık örnek); dışlamanın kanıtı ölçülür (DWARF'ta kanıtlı ve kaynakta 16+ bayt ya da `x8` dönüşlü: 0).
   - (W) **boy:** daraltılan işlevin bütün dönüş yollarında `x0`'a son yazan komut 32 bitlik (`w0`) yazımsa ve çağıranların okuduğu boy 4'ü aşmıyorsa dönüş 4 bayt. Hüküm 1 (c)'nin sayısı bunu desteklemiyorsa kural yazılmaz, bulgu yazılır.
   - (Z) zstd'nin kalan `[16]`'ı: hüküm 1 (a) mekanik bir sınıf gösterirse kural; göstermezse "kural yok" + sınıf sayımı.
   - (AD) **ad hattı:** hüküm 1 (d)'nin nedeni imza işlemenin içinde onarılabiliyorsa (ör. hangi parametre tiplerinin kilitlendiği) kural; onarım ad kanallarında gerekiyorsa (`c_namer.py`, `type_based` / `dataflow`) yalnız tasarımı yaz, kodu YAZMA (o dosyalar bu paketin değil).
3. **Kabul (ön kayıtta; kol A5 = karar tablosunun seçtiği yeni `acik_donus`):** taban → A5 düşen dosya `[16]`, tip uyuşmazlığı, argüman sayısı ve eksik bildirim sınıflarında **0** (her düşen incelenir); `donusum` ≥ 3 092 ve `onsoz` ≥ 2 011 (S-2'nin altına inmez; A4'ün 3 090 / 2 028'inin altındaysa nedeni yazılır); DWARF: doğru boya inen ≥ 89 (A4: 102), **321 korunur**, meşru 16 baytlık dönüşler korunur (zstd 4 / 4, K'nın 10'u 10 / 10), kanıtlı daraltma ↔ kaynakta 16+ bayt **0**, yeni yanlış sınıf yok; ad hattı doğru → yanlış gevşek ≤ 5, tam 0; değişen işlev adı 0.
4. **Bayrak:** `kapali` ve `acik` bayt eşit kalır. `acik_donus` artık P2 tabanlı kabul koludur; S-2'nin (`acik_donus_s2`) ve S-2b'nin A3'ünün (P-b + G) davranışı birer anahtarla yeniden üretilebilir kalsın. S-2b'nin öbür ölçüm değerlerini (`_pa`, `_pb`, `_g`, `_hepsi`, `_p2`) gerekmiyorsa kaldır ya da tek bir ölçüm değeri altında topla: önerin ön kayıtta; bilinmeyen değerde açık hata kalır. `config.py`'ye DOKUNMA: açıklama yaması `yamalar/S2c__config.py.patch`.
5. **Ölçüm (S8; Ghidra kuyruğu; kendi worktree'nden ürün koşusu):** hüküm 3'ün bütün satırları; ürünün kendi çıktısı = ölçüm kolu (`--hedef urun`); A4 ↔ A5 decompile metni farkı (işlev sayısı ve sınıfı); kalan `[16]` işlevlerin dağılımı; parametre tipi isabeti (hüküm 1 (e)) A5'te. S-2b'nin `analiz.sh`'si kullanılabilir (kopyala, içe aktar; değiştirdiysen kendi `ozet/`'ine).
6. **Bayt eşitliği:** `kapali` S8'in sekiz ikilisinde (bugünkü taban `ANA/s8_taban_6e0d919d` hazırsa ona, değilse `s8_taban_21583a47`'ye karşı; bilinen gürültüyü ayır: BSim sırası, `sure_sn`, zstd'de koşudan koşuya `@algorithm` açıklaması ve büyük işlevde geçici değişken numarası); `acik` en az üç ikilide ana oturumun A koluna (`ANA/dogrulama/s1_s8/s8_A`) karşı.
7. **K2 koşma** (ana oturumun işi); A5'in K2 listelerini S-2b'nin adlarıyla `ozet/`'e bırak.
8. **Küçük altyapı (bu paketin dosyası):** `stack_chk_olc.py` çıktı kökü girdi kökünün içindeyken ileti basıp çıkış 0 veriyor: sıfır dışı versin (sınamasıyla). Öbür ölçüm betiklerinde aynı kalıp var mı: yalnız say ve listele, düzeltme.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/S-2c_on_kayit.md`)

Hüküm 1 keşiftir (A4 kayıtları da). Kural başına karar tablosu (küçük sınama ikilileri: `cat`, sort (`q0`), Debian tmux, zstd); hüküm 3'ün satırları için beklenti (TAHMİN, aralıklı); mutant listesi. Kabul kolu A5'in hangi kurallardan oluşacağı karar tablosuyla belirlenir; tablo küçük sınamalardan ÖNCE commit'lenir.

## Yazabileceğin dosyalar

`karadul/ghidra/imza_isleme.py` (yalnız S-2 / S-2b bölümü ve yeni yardımcılar; GK-AS geçişlerinin davranışına dokunma), `karadul/ghidra/headless.py` (YALNIZ imza bayraklarının bloğu), `tests/test_s2_donus_daraltma.py`, `tests/test_s2b_donus_yan_etki.py`, `tests/test_s1_stack_chk_imzasi.py` (yalnız bayrak değeriyle ilgili), yeni `tests/test_s2c_*.py`, `scripts/arge/gerikurma/donus_genisligi_olc.py`, `scripts/arge/gerikurma/stack_chk_olc.py`, `scripts/measurement/mutation_specs_{s2,s2b,s1,gk_as1,gk_as2}.json` (yalnız bayatlayan `find`), yeni `mutation_specs_s2c.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/S-2c.md` ve `S-2c_on_kayit.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/S2c__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/S2c/`.

## Dokunma

`karadul/config.py` (yama), `karadul/reconstruction/gerikurma/` (hepsi; GK-E5b çalışıyor), `karadul/pipeline/steps/` (T-2), `xtride_typer.py`, `c_type_recoverer.py` (T-3), `c_namer.py` ve ad kanalları, `karadul/reconstruction/kimlik/`, `ANA/`, `S1/`, `S2/`, `S2b/` (salt okunur).

## Disk

S8 kolu ≈ 1,3 GB (S-2b'nin `s8_A3`'ü). A5 + `kapali` S8 + `acik` üç ikili + küçük sınamalar 5 GB'a yaklaşır: her kolu ölçüp özetledikten hemen sonra ara ürününü sil (ORTAK §7); 5 GB'ı aşacaksan önce dur ve bildir.

## Sıra

1. Okuma. 2. Başlangıç (cherry-pick + S-2b'nin kodunun incelenmesi + doğrulama). 3. Hüküm 1. 4. Ön kayıt → commit. 5. Kurallar + testler → commit (kural başına). 6. Küçük sınamalar → karar tablosu → A5'in bileşimi → commit. 7. S8 A5. 8. Bayt eşitliği. 9. Mutasyon (yeni ≥ 10; eski takımlar yeniden). 10. Tam takım. 11. Kapanış ve temizlik.

## Sert son

**15:45.** O saatte dur, bitmeyeni "kalan" diye yaz, commit'le, dön. Bitirdiysen son satır `## PAKET BİTTİ`.

## Dönüş mesajı

İlk satır: **ürünün kendi çıktısıyla** S8'de derlenen dosya K → A2 → A4 → A5 (`onsoz`, `donusum`) ve ölçüm kolu; hemen ardından taban → A5 düşen dosya (sınıf sınıf). Sonra ORTAK §8'deki kalemler + hüküm 3'ün her satırı (tuttu / tutmadı), kural başına etki, kalan `[16]` işlevlerin dağılımı, ad hattı gerilemesinin nedeni ve önerilen onarımın yeri, parametre tipi isabeti, S-2b kodunun incelemesinde bulduğun kusurlar, K2 listeleri, bayrağın açılması için kalanlar.
