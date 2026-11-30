# CAC — ÇA-C: `ad` düzeni bayrak arkasında (dosya adı addan, dizin paketten / sınıftan; A-39, A-44; Opus; `c_project_builder.py` zinciri)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§10 dahil; son ek bugünün koşullarıdır), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-17, A-19, A-34, A-35, A-39, A-42, **A-44**), `docs/arge/2026-11-19_mythos/cikti/CIKTI_AGACI_TASARIM.md` (tamamı; paketinin tanımı §9.3; kural §3–§5; dizin §6; kararlılık §7; bayrak §8; ortak noktalar §11), `cikti/CA-A.md` (çekirdek; "ÇA-B için notlar" madde 6 ve 7), **`cikti/CA-B.md` (tamamı; "ÇA-C için notlar" bu paketi bağlar)**, `karadul/reconstruction/cikti_agaci.py`, `karadul/reconstruction/c_project_builder.py` (`build`, `_BuildLedger`, `_check_placement`, `_build_function_index`, `_build_subsystem_header`, harita ve README üreticileri), `scripts/measurement/{agac_olc,dizin_olc}.py`.

## Neden

Bugün çıktıdaki dosyalar `subsystem_<küme>/FUN_<adres>.c` diye duruyor; işlevin kurtarılmış adı ve paketi dosya yolunda görünmüyor. Çekirdek (ÇA-A) yeni yolu hesaplıyor, dizin dosyası (ÇA-B) her işlevi dosyasına bağlıyor. Bu paket yeni düzeni **bayrak arkasında** gerçekten yazar: Go işlevi paketinin dizinine, ObjC yöntemi sınıfının dizinine, adı güvenilir C işlevi kendi adını taşıyan dosyaya gider. Öntanım değişmez (`kume`); açma kararı ÇA-H'nin ölçümünden sonra.

## Ana oturumun hükümleri (tasarım belgesinin ve notların önüne geçer)

1. **Paketin tanımı tasarım §9.3'tür** (altı kalem, kabul / ön kayıt). Yol kuralı çekirdektedir; kurucu kural yazmaz, çekirdeği çağırır.
2. **Bayrak kapalıyken (öntanım `kume`) ağaç ÇA-B'ninkiyle bayt eşit** (`function_index.json` dahil). Bu satır tutmuyorsa DUR.
3. **`ad` düzeninde içerik değişmez, yalnız yol değişir:** her işlevin dosya içeriği iki düzende aynıdır (adrese göre içerik özeti; tasarım §7). Tek istisna, dosyanın kendi yolunu ya da komşu başlığı anan satırlardır; varsa tek tek listelenir.
4. **Bayrak:** `cikti_agaci_duzeni` = `"kume"` | `"ad"`. `karadul/config.py`'ye YAZMAZSIN: alanı ekleyen yamayı `docs/arge/2026-11-23_dalga1/yamalar/CAC__config.py.patch` olarak bırak (`git apply --check` geçsin); kurucu alanı `getattr(…, "cikti_agaci_duzeni", "kume")` ile okur. Bilinmeyen değer → `kume` + hata listesine kayıt.
5. **`kume_yolu` ayrı tutulur** (ÇA-B notu 1): kümeleme önce bütün işlevlerde hesaplanır, `kume` yolu kaydedilir, sonra uygun adlılar çekilir; dizin dosyasında iki düzende de `kume_yolu` doğrudur.
6. **Çakışma eki (ÇA-B notu 2):** ek, çekirdekteki gibi sayısal adresin baş sıfırsız onaltılık yazımıdır (`_<adres:x>`); dizin dosyasındaki `adres` alanı başlık yazımıdır. İkisi metin olarak eşit olmak zorunda değildir; eşleme sayısal değerledir. Çekirdeğin kuralı ve ÇA-A'nın ölçülmüş sayıları DEĞİŞMEZ; bu cümle ilerleme dosyana ve dizin şemasının notuna yazılır.
7. **Yol planı kurulamazsa (ÇA-B notu 5):** `ad` düzeninde yol planı ya da dizin kurulurken hata çıkarsa kurulum sessizce yarım ağaç bırakmaz: `kume` düzenine düşer, nedeni hata listesine yazılır, dizin dosyasında `duzen: "kume"` ve `dusus_nedeni` alanı yer alır. Test: çekirdeği hata verdiren yapay girdi.
8. **Tek tanım (ÇA-A notu 6):** kurucudaki `_ENTRY_FILE_STEM`, `_MERGED_FILE_STEM`, `_THUNK_DIR`, `_RESERVED_FILE_STEM_RE`, `_UNSAFE_FILENAME_RE` çekirdekten alınır (çekirdek kurucuyu içe aktarmaz; döngü yok). `test_kurucu_sabitleriyle_esit` buna göre güncellenir.
9. **Dizin başına bildirim başlığı (kalem 4; K-10 b'nin kararı):** `kume` düzeninde bugünkü ad ve yer aynen (`include/subsystem_<küme>.h`). `ad` düzeninde başlık `include/` altında tek düzeyde, grubun yolundaki `/` yerine `__` yazılarak adlandırılır (`include/go__standart__net__http.h`); içerik kuralı (P18: bildirim tanımdan kopyalanır) değişmez. Hiçbir kaynak bu başlıkları içermez (bugünkü gibi).
10. **Harita ve README (kalem 5):** `analysis/subsystem_map.md` ve proje README'si `ad` düzeninde dizin dosyasından üretilir; `kume` düzeninde bayt eşit kalır.
11. **Uygun adlı işlev birleşik dosyaya girmez** (tasarım §3.0); bunun küçük işlev birleştirmesini değiştirdiği durum sayılır (kaç işlev birleşik dosyadan çıktı).
12. **Derleme dosyaları** (`Makefile`, `CMakeLists.txt`, `compile_commands.json`; GK-B'nin üreticileri): içeriklerine dokunma; `ad` düzeninde kaynak listesi yeni yolları göstermeli. Üreticiler yol listesini dışarıdan alıyorsa yalnız listeyi değiştir; üreticinin kendisini değiştirmen gerekiyorsa DUR ve yaz (GK-B'nin bölgesi).
13. **Hiçbir şey çalıştırılmaz; Ghidra koşusu yok;** ölçüm `dizin_olc.py`'nin yeniden oynatmasıyla.

## Ölçüm

- Girdiler (salt okunur): ÇA-A'nın yedi girdisi (`CA-A.md` "Ortam" ve tam ölçüm tablosu: Ollama kabul, `ollama_ba_kapali`, terminal-notifier, Rectangle, mac/tmux, zstd …) + S8'in kalanı. Yerleri `dizin_olc.py`'de ve `CA-B.md`'de yazılı.
- A-42: önce `debian/coreutils/cat` (`kume` bayt eşit mi; `ad` kolu kuruluyor mu), sonra terminal-notifier, sonra hepsi.
- Çapraz denetim: `ad` kolunun dizin dosyası `agac_olc.py`'nin öngördüğü yollarla adres adres aynı (Ollama kabul: dizin 290, en kalabalık dizin 1 485, adı addan gelen dosya 11 469 / 13 157, çakışma 115 grup / 232 üye, kısaltma 68, en uzun yol 180; `CA-A.md`).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `cikti/on_kayit_CA_C.md`)

Tasarım §9.3'ün kabul cümlesi + : H1 bayrak kapalıyken dokuz girdide ağaç ÇA-B koluyla bayt eşit; H2 `ad` kolunda `_check_placement` ihlali 0 ve dizin dosyası çekirdeğin öngördüğü yollarla birebir; H3 `kume` ↔ `ad` adrese göre içerik özeti eşit (istisna listesi boş ya da tek tek yazılı); H4 iki ardışık `ad` koşusunda ağaç ve dizin bayt eşit; H5 birleşik dosyadan çıkan işlev sayısı (beklentini yaz); H6 düşüş (hüküm 7) testle gösterilir; H7 mutant ≥ 8, hepsi ölür; `test_p18_cikti_agaci.py`, `test_c_project_builder_saglamlik.py`, `test_ca_b_dizin.py` geçer (değişen testi yaz).

## Yazabileceğin dosyalar

`karadul/reconstruction/c_project_builder.py` (yerleşim, dosya adlandırma, başlık adı, harita, README, dizin; hüküm 12'nin sınırıyla), `karadul/reconstruction/cikti_agaci.py` (yalnız hüküm 8'in gerektirdiği; yol kuralı değişmez), `tests/test_ca_a_yol.py` (yalnız hüküm 8'in testi), yeni `tests/test_ca_c_ad_duzeni.py`, `scripts/measurement/dizin_olc.py` (yalnız `ad` kolu için gereken seçenek), yeni `scripts/measurement/mutation_specs_ca_c.json`, yeni `docs/arge/2026-11-19_mythos/cikti/{CA-C,on_kayit_CA_C}.md`, yeni `docs/arge/2026-11-23_dalga1/yamalar/CAC__config.py.patch`. Kurucuya bakan eski mutasyon tanımlarını yeniden koş; bayatlayanı düzelt ve yaz (`pb_baslik_dugum_sirasi` GK-B'den beri bayat: onu da düzelt). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/CAC/`.

## Dokunma

`karadul/config.py` (yama bırak), `c_project_builder.py`'nin `GHIDRA_TYPEDEF_LINES` ve `_build_types_h`'si (GK-B), `c_type_recoverer.py`, `output_formatter.py`, `report_generator.py` (ÇA-D), `karadul/reconstruction/gerikurma/`, `karadul/ghidra/`, `ui/`, `karadul/lm/`, `scripts/measurement/agac_olc.py` (ÇA-A'nın ölçüm aracı; okunur).

## Sıra

1. Ön kayıt → commit. 2. Hüküm 8 (tek tanım) → commit. 3. `kume_yolu`'nun ayrı tutulması + bayrak okuma (bayrak kapalı: bayt eşit) → commit. 4. `ad` yerleşimi + başlık + harita / README + düşüş (kalem başına commit). 5. Küçük sınama (cat, terminal-notifier). 6. Bütün girdiler (H1–H5). 7. Mutasyon. 8. Tam takım (bir kez, sonda).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: bayrak kapalıyken değişen dosya (0 beklenir) ve `ad` kolunda Ollama kabulün dizin / en kalabalık dizin / adı addan gelen dosya sayıları (çekirdeğin öngörüsüyle yan yana). Sonra H1–H7, girdi başına yolu değişen işlev, birleşik dosyadan çıkan işlev, içerik özeti istisnaları, düşüş testi, derleme dosyalarının durumu (hüküm 12), test / mutant sayıları, eski tanımların durumu, commit listesi, ÇA-D / ÇA-E / ÇA-F / GK için notlar, koşu kökünün yolu ve boyutu.
