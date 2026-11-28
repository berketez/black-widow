# ÇA-A — çıktı ağacının saf çekirdeği (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAA.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.1; bugünün koşulları `ORTAK_D1.md` §9. Sert son 2026-11-28 21:30.

## Ortam

- Dal `worktree-agent-a813ddc14d7a0070f`; başlangıçta `git merge --ff-only main` → `e1f8d2c4` (09acb413'ten ileri sarıldı).
- `/opt/anaconda3/bin/python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si (ana ağaç değil). Betikler yine de worktree kökünden `PYTHONPATH=.` ile koşulur.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAA/` (oluşturuldu). Ghidra yok, ikili çalıştırılmaz.
- Girdi kökleri 18:5x'te yerinde (yedisi de: `out/naming_map.json` + `out/src/src/`).

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 1 | Ön kayıt (`on_kayit_CA_A.md`) | yazıldı | `385c8e98` |
| 2 | Çekirdek `karadul/reconstruction/cikti_agaci.py` + testler + mutasyon | bitti | `d06e4248` |
| 3 | `scripts/measurement/agac_olc.py` + küçük sınama + Ollama + kalanlar | bitti | betik `26300cd2`; sonuçlar (bu commit) |
| 4 | Tam takım | koşuyor (19:21'de başladı; TAHMİN 12–15 dk, yük altında) | |

## Kalem 2 — çekirdek (19:05)

**Arayüz** (hepsi saf; dosya G/Ç, saat, `hash()` yok; karma yalnız sha1; sıralama açık anahtarla):

- `AdKaydi(ad, etiket, guven, kaynak, kanal, ozgun_ad)`: girdi kaydı. `ad_haritasi_kayitlari(mappings)` ad haritasının `mappings` bölümünü adrese göre buna çevirir (adres alanı ya da `FUN_<adres>` anahtarı; anahtar sırasıyla, girdi sırasından bağımsız).
- `uygun(kayit)` (§4), `yol_turet(adres, kume_yolu, kayit, ana_modul, birlesik=, go_sinif_dizini=)` (§3), `cakisma_coz(kararlar)` (§5.2–§5.3), `yol_plani(kume_yollari, kayitlar, ana_modul, go_sinif_dizini=)` (üçü birlikte), `agac_sayimi(yollar)`, `dizin_kur(…, program=, duzen=, go_sinif_dizini=, birimler=, go_ek=)` (§6 şeması), `dizin_metni(dizin)` (bayt kararlı JSON metni).
- **K-2 tek parametreyle kapanır:** `go_sinif_dizini=False` belgenin "sınıf dizinsiz" koludur.

**Tek tanım (CLAUDE.md §11):** `paket_adi`, `paket_sinifi`, `SINIF_DERLEYICI` (`go_pclntab`), `c_identifier`, `AD_ESIGI`, `EXACT_NAME_PATTERN`, üç etiket ve üç kaynak sabiti (`naming_labels`), `GO_SINIF_ESLEME` + `SECIM_BILINMIYOR` (`tembel_secim`) içe aktarılıyor. Sınıf dizini adları `GO_SINIF_ESLEME`'den türetiliyor (`kendi` / `bagimlilik` / `standart`; `bilinmiyor` = `SECIM_BILINMIYOR.lower()`). §5'in sabitleri modülde tek yerde: `GOVDE_SINIRI` 120, `YOL_SINIRI` 200, `OZET_BOYU` 8, `DIZIN_OZET_BOYU` 4, `KATEGORI_ONEKI` `cat-`.

**Kurucunun adları (bilinçli kopya, testle kilitli):** `main`, `thunks_and_stubs[_partN]`, `import_thunks` ve taşınabilir karakter kümesi `c_project_builder.py`'nin özel sabitleri (`_ENTRY_FILE_STEM`, `_MERGED_FILE_STEM`, `_RESERVED_FILE_STEM_RE`, `_THUNK_DIR`, `_UNSAFE_FILENAME_RE`). Çekirdek kurucuyu içe aktarmıyor: ÇA-C'de kurucu bu modülü içe aktaracak, ters yönde içe aktarma döngü kurar (kurucu modül yüklenirken sabitler henüz tanımlı olmaz). `TestSaflik::test_kurucu_sabitleriyle_esit` eşitliği kilitliyor; tek tanıma indirmek (kurucu sabitleri çekirdekten alır) ÇA-C'nin kalemi. Denetlendi: çekirdeğin içe aktardığı zincir kurucuyu yüklemiyor (`karadul.reconstruction.c_project_builder` `sys.modules`'ta yok).

**Belgenin belirsiz noktalarında uygulanan okuma** (hepsi gerçek çıktılarda 0 örnekli dallar; ön kayıt §4):

1. Kurucunun adı (`main`, `thunks_and_stubs[_partN]`; harf duyarsız) her dizinde yasak; ek `_<adres>`, dönüşüm adı `kurucu_adi`; çakışma grup / üye sayısına girmez.
2. Dizin harf çakışması: aynı üst dizindeki harfle çakışan kardeşlerden bugünkü ağaçta da olan (yerinde kalan dosyanın dizini ya da öneki) eksiz kalır, öbürleri ek alır; yoksa yazımca ilk gelen eksiz. Ek: `-` + dizinin `src/`'den yolunun (özgün yazımla) sha1'inin ilk 4 hanesi. Böylece adsız fonksiyonun yolu iki düzende aynı kalır (§3.0).
3. Yol sınırı: çakışma ekinden SONRA ölçülür; aşarsa gövde ekten önce kesilir (baş + `-` + koddaki adın sha1'inin ilk 8 hanesi; §5.3'ün "aynı yöntemi"), ek korunur, tekillik bozulmaz. Dizin yolu tek başına sınırı aşıyorsa kısaltılmaz, `yol_siniri_asilan` sayılır.
4. ObjC kategori gövdesi §3.2'deki gibi "kod adı eksi `<Sınıf>_`" (kategori adı gövdede kalır: `cat-K/K_secici.c`).
5. Dizin dosyasında `kume` alanı kümenin dizinidir (`subsystem_concurrency`; §6 örneğindeki çıplak `concurrency` değil): çekirdeğin girdisi yalnız yol. `grup` `src/` köküne göre; kök `.`. `birim` verilmezse `null` (uydurulmaz). Ek alan `guven` (kuralın girdisi; §6 örneğinde yok).

**Testler:** `tests/test_ca_a_yol.py`, 59 test (§4 uygunluk 7; §3.0 genel 3; §3.1 Go 11; §3.2–§3.5 diller 7; §5 dosya sistemi 8; §5.2 çakışma 7; özellikler 7 — girdi sırası karıştırılınca bayt eşit ×3, aynı yola inmeme / taşınabilir küme / sınırlar / adsızın yolu sabit ×3, iki karma tohumu (0, 12345) alt süreçte bayt eşit; §6 şema 5; uyarlayıcı 2; saflık 3). 1,8 sn.

**Gerçek ikilide ölçülmeyen, yalnız yapay girdiyle sınanan dallar** (gönderim hükmü 7): ObjC kategorisi (`cat-`), dizin adı harf çakışması (ve bugünkü dizinin önceliği), 200 karakterlik yol sınırı (ve dizinin tek başına aştığı durum), Windows'un ayrılmış adları (dizin parçası ve gövde), kurucunun kendi adları (Go `main.main` gerçek girdide tetiklenebilir: kalem 3'te ölçülecek).

**Mutasyon:** `scripts/measurement/mutation_specs_ca_a.json`, 18 mutant, **18 / 18 öldü** (19:03; eşik sınırı, etiket kümesi, tanımlayıcı koşulu, gövde sınırı, derleyici ad alanı, sınıf dizinsiz kol, K-8, yerinde kalan dosyayla çakışma, harf duyarsızlık, kurucu adı, yol sınırı, dizin harf eki, bugünkü dizin önceliği, adres sırası, önek düşürme, Windows adı, nokta kırpma, kategori öneki). Mutasyondan sonra `git diff` temiz (çekirdek henüz izlenmediği için araç baytları bellekten geri yazdı; her mutantın `find` metni dosyada tam bir kez yeniden bulundu, testler 59 / 59).

## Kalem 3 — ölçüm

### Küçük sınama (A-42; 19:06, 3 sn)

`kuru_agac.py` (değişmeden, bugünkü kodla) ve `agac_olc.py` aynı iki girdide; çıktılar `CAA/kucuk/`. Ön kaydın küçük sınama beklentisi **tuttu**:

| Koşu | Beklenen | `agac_olc.py` |
|---|---|---|
| zstd (`ANA/s8_taban_534e252b`) | yolu değişen 0; dizin 19 → 19; dosya 1 089 | 0; 19 → 19; 1 089 |
| terminal-notifier (`PUV6b`) | yolu değişen 32; çakışma 0; dizin 10 → 12 | 32; 0 / 0; 10 → 12 |

İki betiğin ortak 80 alanından 78'i eşit; kalan 2 "fark" sayı değil sıra: terminal-notifier'ın en kalabalık 10 dizin listesinde 1 dosyalı dizinlerin ad sırası. `kuru_agac.py` eşitleri `Counter.most_common` ile dosya okuma sırasında bırakıyor; çekirdek (gönderim hükmü 2: "sıralama her yerde açık anahtarla") eşitleri dizin adıyla sıralıyor. Sayı dizileri aynı; yeni listeye 10. sırada başka bir 1 dosyalı dizin giriyor. Fark betikte (kuralda değil). Kıyas aracı bundan sonra listelerin sayı dizisini kıyaslıyor, ad sırası farkını ayrıca sayıyor.

### Tam ölçüm (19:17–19:20; ölçülen kod `26300cd2`; yük altında: `uptime` başta 5,27 / 5,07 / 4,80, sonda 9,96 / 6,71 / 5,48)

Komutlar `CAA/kos.sh` (kayıtlı); çıktılar `CAA/ozet/`: `agac_olc[_sinifsiz].{json,md}`, `kiyas[_sinifsiz].json`, `kuru/kuru_agac[_sinifsiz].{json,md}` (`kuru_agac.py`'nin bugünkü kodla yeniden koşusu), `ca0_kiyas/` (24 Kasım'daki eski çıktıyla kıyas), `indeks*/` (yedi dizin dosyası, dört kol), `hek1.json`, `koken/`. Her `agac_olc.py` koşusu yedi girdide ≈ 20 sn. Ad listesi depoya girmedi; dizin dosyaları (ad taşır) yalnız koşu kökünde.

**Ön kaydın §1 sayıları (tasarım §9.1): hepsi tuttu.**

| Girdi | Sayı | Ön kayıt | Ölçülen |
|---|---|---|---|
| Ollama kabul | fonksiyon | 13 688 | 13 688 |
| | dizin (bugün → yeni) | 290 | 86 → 290 |
| | en kalabalık dizin | 1 485 | 9 448 → 1 485 (`go/standart/runtime`) |
| | adı addan gelen dosya | 11 469 / 13 157 | 1 015 → 11 469 / 13 157 |
| | çakışma grup / üye | 115 / 232 | 115 / 232 (115'i yalnız harf farkı; yerinde kalanla 0) |
| | çözümden sonra çakışan yol | 0 | 0 |
| | kısaltma | 68 | 68 |
| | en uzun yol | 180 | 126 → 180 |
| terminal-notifier (`PUV6b`) | yolu değişen; çakışma | 32; 0 | 32; 0 / 0 |
| tmux (`PUV5`) | yolu değişen | 148 | 148 |
| zstd (`ANA/s8_taban_534e252b`) | yolu değişen | 0 | 0 |

**Ön kaydın §3 ek beklentileri: hepsi tuttu.** Ek A'nın öbür beş satırı (`ollama_ba_kapali` 13 554 / 13 159 / 97 → 305 / 9 448 → 1 485 / 670 → 11 124 / 10 602 / 115 / 232 / 102 → 180 / 68; terminal-notifier `PUV5` 0 değişen; Rectangle 306 değişen, 35 → 39 dizin, 613 → 793 adlı; tmux 32 → 32, 1 → 149; zstd 19 → 19, 10 → 10) hücre hücre aynı. Sınıf dizinsiz kol (`--go-sinif-dizini hayir`): Ollama kabul dizin 290, en kalabalık 1 485, en uzun yol 174; `ollama_ba_kapali` en uzun yol 174; öbür sayılar sınıflı kolla aynı.

**İki betik aynı sayıyı veriyor (gönderim hükmü 8):** `kuru_agac.py` (değiştirilmedi) bugünkü kodla aynı yedi girdide yeniden koşuldu; ortak **280 sayı alanının 280'i eşit, fark 0** (sınıflı kol ve sınıf dizinsiz kol ayrı ayrı). 24 Kasım'daki eski çıktıyla (`CA0/ozet/kuru_agac.json`) de 280 / 280: o günden beri ad etiketini ya da `paket_adi`'yı bu girdilerde değiştiren ürün kodu yok. Sayı olmayan tek fark: dört "en kalabalık 10 dizin" listesinde eşit sayılı dizinlerin ad sırası (betik farkı; küçük sınamada açıklandı).

**Ön kaydın §4'ü (kuru sayımın uygulamadığı dallar):**

| Dal | Ön kayıt | Ölçülen | Hüküm |
|---|---|---|---|
| Kurucunun kendi adı (`kurucu_adi`) | TAHMİN: Ollama'da 1 (`main.main`), öbürlerinde 0; §1'in sayıları değişmez | Ollama kabul 2, `ollama_ba_kapali` 2, öbür beşinde 0; §1'in sayılarının hiçbiri değişmedi | **sayı TUTMADI (1 beklendi, 2 çıktı)**; "sayılar değişmez" kısmı tuttu. İkincisi Go çalışma zamanının `runtime` paketindeki `main` işlevi: önek düşünce HER paketin `main` işlevinin gövdesi `main` olur; ön kayıt yalnız `main` paketini düşünmüştü. Fark kuralda (kuru sayım bu dalı uygulamıyor), betikte değil. İki dosya `main_<adres>.c` adını alıyor |
| Dizin adı harf çakışması | 0 | 0 (yedi çıktıda) | tuttu |
| Yol sınırı 200 | 0 | 0 (en uzun 180) | tuttu |
| Tanımlayıcı olmadığı için düşen ad | TAHMİN 0 | 0 (yedi çıktıda) | tuttu |

**Köken kaydı kıyası (ÇA-B'nin girdi sözleşmesi; ön kayıt §3, TAHMİN "yedide aynı"): tuttu.** Girdi `naming_map.json` yerine çalışma alanındaki köken kaydından (`reconstructed/src[_iterN]/naming_map.json` + `naming_provenance.json` `global`, `name_merger.decisions`, `name_merger_provenance*.json`) `c_namer_kaydi` / `karar_kaydi` ile kuruldu: yedi girdinin yedisinde uygun kümesi aynı (Ollama kabul 10 626 = 10 626; Rectangle 307; tmux 148; terminal-notifier 32), yalnız bir tarafta uygun 0, aynı adreste farklı ad / kanal / özgün ad 0, **yolu farklı fonksiyon 0**.

**H-ek-1: tuttu.** Yedi dizin dosyası × dört kol (`PYTHONHASHSEED` 0 / 12345 × girdi sırası özgün / `--karistir 7`): 7 / 7 bayt eşit (`cmp` ve sha256; `ozet/hek1.json`). Ollama kabul dizin dosyası 8 329 338 bayt, sha256 `daa687d5b7f65095…` (betiğe köken uyarlayıcıları eklenmeden önceki koşuyla da aynı).

**H-ek-2: tuttu.** 22 mutant (çekirdek 20, ölçüm betiği 2), **22 / 22 öldü** (19:16). Mutasyondan sonra `git diff` yalnız amaçlanan değişiklikler; her `find` metni dosyada tam bir kez.

**Bilgi satırları (hüküm yok):**

- Uygun ama ağaçta adresi olmayan kayıt: Ollama kabul 5, `ollama_ba_kapali` 5, öbürleri 0 (dizin dosyasında `dosya: null`, `neden: agacta_adres_basligi_yok`; nedeni incelenmedi, tasarımla aynı).
- Aynı adrese iki kayıt, iki dosyada geçen adres, adres başlıksız dosya: yedi çıktıda 0.
- Go `paket_adi` (tasarımın ve yolun kuralı) ↔ `fonksiyon_paketi` (P-ÜV6c'nin ürün `paket` alanı): Ollama'da 8 fonksiyonda farklı; sekizi de derleyicinin adsız tip sarmalayıcısı (`go:` önekli), iki kuralda da sınıf `derleyici`. Çekirdek derleyici adlarını tek ad alanına (`go_`) topladığı için **yola etkisi 0**; yalnız dizin dosyasının `paket` alanı `paket_adi`'nın çıktısını taşıyor (yolun gerekçesi).
- Go kaynak dosyası / satırı dizin dosyasına yazıldı: Ollama'da Go ağacına taşınan 10 452 fonksiyonun 10 452'sinin adresi `go_functions.json`'da (`giris`) eşleşti.
- Yol kaynağı (Ollama kabul): `go_paket` 10 452, `objc_sinif` 150, `kume` 2 550, `taslak` 535, `giris` 1. Sınıf: kendi 1 256, bağımlılık 594, standart 8 536, bilinmiyor 66. Dönüşüm: dizin karakteri 447, çakışma eki 232, kısaltma 68, kurucu adı 2.

**Gerçek ikilide ölçülmeyen dallar** (yalnız birim testiyle; gönderim hükmü 7): ObjC kategorisi (`cat-`; üç ObjC çıktısında kategorili kayıt 0), dizin adı harf çakışması, 200 karakterlik yol sınırı, Windows'un ayrılmış adları. Kurucunun kendi adı dalı artık gerçek girdide ölçüldü (Ollama 2).
