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
| 2 | Çekirdek `karadul/reconstruction/cikti_agaci.py` + testler + mutasyon | bitti | (bu commit) |
| 3 | `scripts/measurement/agac_olc.py` + küçük sınama + Ollama + kalanlar | başlamadı | |
| 4 | Tam takım | başlamadı | |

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
