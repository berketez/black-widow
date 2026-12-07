# Uygulama oturumu 2 — ortak brif (2026-11-23)

Bağlayıcılık sırası (çelişkide üstteki geçerli): `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-1 … A-31) → bu brif → `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` → `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md` → hat planı (`docs/arge/2026-11-19_mythos/<hat>/PLAN.md`) → ajan tanımın.

**ORTAK_D0 aynen geçerlidir** (ortam, Ghidra kuyruğu, commit / ön kayıt / mutasyon / tam takım, veri, ilerleme dosyası, dönüş). Bu belge yalnız farkları yazar. İkisini de baştan sona oku.

## 1. Bu oturum

- Berke (2026-11-23 08:0x): planlama Mythos'ta (ana oturum), kodu yazanların hepsi Opus; aynı anda en çok **4** ajan, en çok 1'i Mythos (yalnız tasarım belgesi yazar).
- Taban: main `9c9b2d4` (= origin/main). Tam takım `afeaf62`'de 10 756 geçti / 13 atlandı / 0 kaldı (554 sn, boş makine); o commit'ten beri main'e yalnız belge girdi.
- **Kabul ölçütü gerçek uygulamadadır** (A-17, A-27): her ad paketinin raporunun ilk satırı hedef setindeki sayıdır (terminal-notifier, Ollama dilimi, docker-cli …); geliştirme setinin 119 ikilisi yalnız "geriye gitme yok" denetimidir.

## 2. ORTAK_D0'dan farklar

| Konu | Bu oturumda |
|---|---|
| Koşu çıktıların | `~/karadul_olcum/runs/dalga1-2026-11-23/<PAKET>/` (oluştur). Geçici dosyalar da burada; ortak scratchpad'e yazma |
| Yamalar (listende olmayan dosya) | `docs/arge/2026-11-23_dalga1/yamalar/<PAKET>__<dosya_adı>.patch` (kendi dalında commit'li); gerekçesi ilerleme dosyanda |
| İlerleme dosyası | gönderim metninde yazılı; son satır tam olarak `## PAKET BİTTİ` |
| Ghidra kuyruğu | **iki yuva** (A-31): `~/karadul_olcum/ghidra_kuyruk.sh <PAKET> <etiket> <komut> …`; süre ölçen koşu `--tek` ile. Gündüz süre ölçümü yapılmaz |
| Sabit ürün ağacı (bugünkü ürün) | `~/karadul_olcum/urun-be9550e` (Dalga 0'ın ürün kodu; `be9550e`'den sonra main'e giren ürün kodu yalnız `karadul/analyzers/ustveri/` + iki üretici adım, hepsi bayrak arkasında ve Faz 1'e bağlı değil). Kendi dalının ürününü koşacaksan ORTAK_D0 §3'teki gibi `~/karadul_olcum/urun-<kısa-hash>` ağacı aç; silme |
| S8 tabanı | `~/karadul_olcum/runs/dalga0-2026-11-20/s8_taban_b6aceb9/` ve A/A tekrarı `…/s8_taban_b6aceb9_AA/`. Karşılaştırma aracı `scripts/arge/hiz/s8_esitlik.py`. P16e main'e girene kadar çağıran listeleri sıra-normal karşılaştırılır, ham fark ayrıca yazılır |
| `config.py` | Kimse yazmaz (A-19). Bağlayan paket INERT satırını silen ve alan satırındaki `# ETKİSİZ` yorumunu düzelten yamayı bırakır; **yamayı kendi ağacına UYGULAMAZ** (2026-11-23 08:45: `git apply` izin sınıflayıcısınca reddedildi; `config.py`'yi Edit ile de değiştirme). Yama commit'li kalır; uygulanabilirliği `git apply --check <yama>` ile gösterilir (dosya değişmez). Tam takım yamasız koşulur: o durumda yalnız `tests/test_p15a_etkisiz.py`'nin bağladığın alanlarla ilgili başarısızlığı beklenir (adını ve iletisini ilerleme dosyana yaz); başka kırmızı varsa ayır. Yamayı ana oturum main'e alırken uygular ve tam takımı kendisi koşar |
| Sert son | gönderim metninde saatle yazılı. O saatte dur: bitmeyeni ilerleme dosyasına "kalan" diye yaz, commit'le, dön. `## PAKET BİTTİ` yalnız her şey bittiyse |
| Disk | boş alan 08:05'te 191,8 GB. 10 GB'ı aşacak veri üretmeden önce dur ve bildir |
| Koşu çıktısının ömrü (08:40'tan sonra gönderilen paketler) | Ürün koşusunun çalışma alanları (`ws/`, `out/`, `cache/`) kanıt değil ara üründür. Paket bitince dönüş mesajına koşu kökünün yolunu ve boyutunu (`du -sh`) yaz; ölçüm özetini (sayım JSON'u, ad haritaları, fark tabloları) kökün içinde `ozet/` altına topla. Çalışma alanlarını sen silme: ana oturum bağımsız doğrulamadan sonra `ozet/` dışını siler. 13 Ekim – 23 Kasım arasında bu kökler 103 GB birikmişti |

## 3. Değişmeyenler (hatırlatma; ayrıntı ORTAK_D0)

- Kendi worktree'n; ilk iş `git merge --ff-only main`; `python -c "import karadul; print(karadul.__file__)"` worktree'yi göstermeli; ana ağaca yazma; komutlar worktree kökünden `python -m …`; `PYTHONDONTWRITEBYTECODE=1`; Python `/opt/anaconda3/bin/python`.
- Paket kurma, ağa çıkma, `codex` / `gemini` / başka model CLI'ı, alt ajan açma YASAK.
- Commit kendi dalında, iş kalemi başına bir tane; dosyalar adıyla stage; Türkçe `Kategori: başlık`; `Co-Authored-By` satırı YOK; push / merge / rebase YOK.
- Ön kayıt ölçümden önce ayrı commit. Tutmayan beklenti silinmez, eşik sonradan değişmez.
- Mutasyon: `find` tekil, `replace` farklı uzunlukta, aynı worktree'de eşzamanlı koşu yok, bitince `git diff` temiz.
- Tam takım sonda bir kez: `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`.
- Kilitli setler ve ÖK-V'nin kör tarafı açılmaz. **Sınama ikilileri** (docker-compose, iTerm2, llama-server) kural yazarken açılmaz; okuyucu / kural dondurulduktan sonra (dondurma commit'i yazılı) bir kez ölçülür.
- Depo herkese açık: üçüncü taraf ikili, çıkarılmış ad listesi, GT adı commit'lenmez (yalnız sayı ve sha256).
- Sahte veri yok: veri yoksa "veri yok / ölçülmedi" yazılır; tahmin "TAHMİN" etiketli ve aralıklı.
- Hiçbir hedef ikili çalıştırılmaz; PATH'te conda araçları önde, her yerde `/usr/bin/{otool,nm,lipo,strip,strings}` tam yolu.
- Türkçe yaz, Türkçe karakterleri doğru kullan; kod simgeleri İngilizce ya da var olan biçemde.

## 4. Dosya sahipliği (bu oturumun ilk dört paketi; kümeler ayrık)

| Paket | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| PUV6a | `karadul/stages.py` (yalnız Faz 1 adım listesi), `karadul/pipeline/steps/{__init__,_feedback_naming_candidates,_feedback_naming_merger}.py`, `karadul/core/naming_labels.py`, etiketi okuyan dosyalar, kendi testleri / betikleri / belgeleri |
| P16e | `karadul/ghidra/headless.py`, kendi testleri / betikleri / belgeleri |
| PUV3 | yalnız yeni dosyalar (`karadul/analyzers/ustveri/swift.py`, `karadul/pipeline/steps/swift_metadata_recovery.py`, …) |
| OL10 | yalnız `docs/arge/2026-11-19_mythos/olcek/OL10_TASARIM.md` |

Sonraki paketlerin sırası ve sahipliği `docs/arge/2026-11-23_dalga1/DURUM.md`'de.

## 5. Akşam eki (2026-11-23 19:30'dan sonra gönderilen paketler)

- **Taban:** main `152176b` (= origin/main). Tam takım `95d4e3c`'de 10 968 geçti / 18 atlandı / 0 kaldı (670 sn, yük altında); o commit'ten beri main'e yalnız belge girdi. Sabahın yedi paketi (PUV6a, PUV3, PUV4, PUV7, P16e, OL1, OL10 tasarımı) main'de: gönderim metinlerindeki "PUV6a main'e girince" koşulu sağlandı.
- **Bu dilim 6 paket, aynı anda en çok 4:** BA1, PUV5, PK1, OL2 (ilk dört); yer açıldıkça OK1, OL10A. Hepsi Opus.
- **Sabit ürün ağacı (bugünkü ürün):** `~/karadul_olcum/urun-152176b` (main `152176b`; altı bağ kurulu). §2'deki `urun-be9550e` satırı sabah içindir.
- **Ghidra kuyruğu dolu olacak:** ana oturumun Ollama koşusu (`ANA ollama:ba_kapali`) bir yuvayı TAHMİN 1,5–2 saat tutar; PUV5 ve OL2 öbür yuvayı paylaşır. Ghidra'sız yeniden oynatmayla verilebilen her hüküm önce onunla verilir; kuyruğa kod, test ve mutasyon bittikten sonra girilir.
- **ÖL-1'in bekçisi öntanımda açık** (`analysis.cozumleyici_takilma_sn` 600): ürün koşularında çözümleyici 600 sn tepede kalırsa kapatılır ve koşu `kismi` olur; koşunun `ghidra_status.json`'ında görünür. Bunu kendi değişikliğine bağlama.
- **Disk:** boş alan 19:28'de 259,5 GB (kullanılan 706,7 GB).

| Paket | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| BA1 | `karadul/reconstruction/engineering/block_annotator.py`, kendi testleri / betikleri / belgeleri |
| PUV5 | `karadul/stages.py` (yalnız `_recover_main_from_entry` ve yardımcıları), kendi testleri / belgeleri |
| PK1 | `karadul/pipeline/steps/_feedback_naming_{bindiff,refdiff}.py`, `_feedback_naming_candidates.py` (yalnız `_add_bindiff`, `_add_refdiff`), yeni `karadul/reconstruction/kimlik/` |
| OL2 | `karadul/ghidra/headless.py` (döküm işlevleri + BSim bloğu), `karadul/ghidra/bsim.py` |
| OK1 | `karadul/reconstruction/c_namer.py` (yalnız `_strategy_string_context`), iki `alt_kanal.py` (yalnız `_is_own_name`) |
| OL10A | yalnız yeni dosyalar (`karadul/core/tembel_*.py`, …) |

## 6. 24 Kasım eki (2026-11-24'te gönderilen paketler)

Dalga 1 aynı klasörde sürüyor: koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/<PAKET>/`, yamalar `docs/arge/2026-11-23_dalga1/yamalar/`. §5'teki "taban", "bu dilim", "sabit ürün ağacı" ve "Ghidra kuyruğu" satırlarının yerine bunlar geçerlidir:

- **Taban:** main `534e252b`. Tam takım `b536414d`'de 11 168 geçti / 23 atlandı / 0 kaldı (577 sn); o commit'ten beri main'e yalnız belge girdi. Dün akşam main'e girenler: PK1, BA1, OK1 (P12d etkin; `oz_ad_verbatim` kapalı), OL10A, PUV5 (bayrak kapalı), OL2.
- **Öntanımlar dün değişti (OL2):** `timeouts.ghidra_adim` 3 600 sn, `bsim.bos_depoda_sorgu_atla` açık, `bsim.ingest_butcesi_sn` 900. Taze `KARADUL_CACHE_DIR` ile koşulan ilk ikilide BSim sorgusu atlanır (`bsim_status: atlandi`): kendi değişikliğine bağlama.
- **S8 tabanı YENİ:** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` (son main'in ürünü; kökte `BITTI` dosyası olunca tamamdır; 2026-11-24 13:10'da başladı). Eski tabanlar (`P16e/s8_sonra_3`, `s8_taban_b6aceb9`) artık geçerli değil: P12d `oz_ad` adlarını, OL2 BSim durum alanlarını değiştirdi.
- **Sabit ürün ağacı (bugünkü ürün):** `~/karadul_olcum/urun-534e252b`.
- **Bu dilim 7 paket, aynı anda en çok 4:** OL4, PUV6b, BA2, HZ2 (ilk dört); yer açıldıkça GS1 (OL4'ten sonra), PUV6c (PUV6b'den sonra), HZ7a (BA2'den sonra). Hepsi Opus.
- **Ghidra kuyruğu:** ana oturumun Ollama kabul koşusu (`ANA ollama:kabul`) bir yuvayı TAHMİN 1,5–2,5 saat tutar; S8 tabanı öbür yuvada ≈ 13:40'a kadar. Kuyruğa kod, test ve mutasyon bittikten sonra gir.
- **Worktree'de eksik çalışma verisi:** tam takımda `vendor`, `scripts/node_modules`, `sigs`, `signatures*.json`, `sigs_macos_system.json`, `signatures.lmdb` bağları yoksa 4–7 test ortam yüzünden kalır (dün dört ajanda görüldü). Tam takımdan ÖNCE geçici symlink kur (ana ağaçtaki aynı adlara), commit'leme, bitince kaldır.
- **Mutasyon tanımları:** dokunduğun dosyaya bakan ESKİ tanımları da yeniden koş (`grep -l '"<dosya yolu>"' scripts/measurement/mutation_specs_*.json`); dün iki paket bunu atladı ve üç tanım bayatladı. Bayatlayan `find` metnini kendi paketinde düzelt (yalnız `find` / `replace` metni) ve yaz.
- **Disk:** boş alan 13:09'da 244,6 GB (kullanılan 721,6 GB).

| Paket | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| OL4 | `karadul/cli.py` (yalnız `analyze`), `karadul/cli_common.py`, `ui/server.py` (yalnız `_job_progress` ve yardımcıları), yeni `karadul/core/ilerleme.py` |
| PUV6b | `karadul/stages.py` (yalnız Faz 1 adım listesi), `karadul/pipeline/steps/{__init__,_feedback_naming_candidates,_feedback_naming_merger}.py`, `karadul/core/naming_labels.py`, `karadul/core/output_formatter.py`, `karadul/analyzers/ustveri/` (yalnız durum sabitleri) |
| BA2 | `karadul/reconstruction/c_namer.py` (yalnız kalıp satırları), `recovery_layers/constraint_solver.py`, taramada bulunan ve başka paketin listesinde olmayan dosyalarda yalnız kalıp satırları, yeni `scripts/measurement/kalip_denetimi.py` |
| HZ2 | `karadul/ghidra/bsim.py` |


## 7. 27 Kasım eki (2026-11-27'de gönderilen paketler)

§6'daki "taban", "S8 tabanı", "sabit ürün ağacı", "bu dilim" ve "Ghidra kuyruğu" satırlarının yerine bunlar geçerlidir; §6'nın kalanı (eksik çalışma verisi bağları, eski mutasyon tanımları) aynen.

- **Taban:** main `9062436e` (ürün kodu commit'i `ed28e36b`; ondan sonra main'e yalnız belge girdi). Tam takım `ed28e36b`'de 11 321 geçti / 26 atlandı / 0 kaldı (585 sn). 24 Kasım'da main'e girenler: BA2, OL4, PUV6b, HZ2, HZ4a (kod) + GK-0, ÇA-0 (tasarım belgesi). Gönderim metinlerindeki "… çalışıyor / çalışıyor olabilir" notları bayat: o paketlerin hepsi bitti ve main'de. Dosya listeleri ve "Dokunma" satırları aynen geçerli.
- **Öntanımlar 24 Kasım'da değişti:** `bsim.paralel_tarama` açık (her koşuda `bsim_detail.scan_mode` alanı), `analysis.dokum_tek_gecis` açık, `analyze` ilerleme olaylarını `--verbose` olmadan da basıyor. Bunları kendi değişikliğine bağlama.
- **S8 tabanı YENİ:** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_ed28e36b/` (2026-11-27 22:2x'te başladı; kökte `BITTI` dosyası olunca tamamdır, TAHMİN 22:55). **Gönderim metninde `s8_taban_534e252b` yazan her yerde bunu kullan:** eskisi `scan_mode` alanı yüzünden bayat. `BITTI` yokken tabanla kıyas yapma; bekle.
- **Sabit ürün ağacı (bugünkü ürün):** `~/karadul_olcum/urun-ed28e36b`.
- **Bu dilim 3 paket, aynı anda en çok 3** (Berke, 27 Kasım 22:1x): GS1, HZ7a, PUV6c. Üçü de Opus. Dosya kümeleri ayrık (aşağıdaki tablo).
- **Ghidra kuyruğu:** ana oturumun S8 tabanı bir yuvayı ≈ 22:55'e kadar tutar. Sarmalayıcı sıra tutmuyor (24 Kasım'da iki kez açlık oldu): uzun tek koşun 10 dakikadan fazla başlayamazsa ilerleme dosyana yaz ve bekle; bekletme dosyasını sen koyma.
- **Süre ölçümü:** saat geç ama üç ajan birlikte çalışıyor: her süre hükmü "yük altında" etiketli ve `uptime` künyeli; kesin oran HZ-9'da.
- **Disk:** boş alan 22:18'de 194,6 GB (kullanılan 772,7 GB).
- **Önce küçük sınama (A-42; Berke, 27 Kasım 22:4x):** 15 dakikadan uzun sürecek her ölçümden önce aynı ölçümü en küçük gerçek girdide koş (cat, tree, tek ikili ya da 100 işlevlik tohumlu örneklem). Küçük sınama beklentiyi tutmuyorsa büyüğünü KOŞMA: bulguyu ilerleme dosyana yaz, nedenini ayır, gerekiyorsa dön. Küçük sınama büyük ölçümün yerine geçmez; kabul hükmü tam ölçümle verilir.

| Paket | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| GS1 | `karadul/pipeline/runner.py`, `karadul/core/pipeline.py`, `karadul/core/ilerleme.py`, `ui/server.py` (yalnız iptal + `_job_progress`'in yeni alanı), `ui/index.html` |
| HZ7a | `karadul/reconstruction/c_namer.py` (yalnız `_strategy_dataflow`, `_strategy_local_var_naming` ve yardımcıları), `karadul/reconstruction/api_param_db.py` |
| PUV6c | `karadul/pipeline/steps/{_feedback_naming_candidates,_feedback_naming_merger,go_metadata_recovery}.py`, `karadul/analyzers/ustveri/{go_pclntab,tutarlilik}.py`, `karadul/core/naming_labels.py`, `karadul/stages.py` (yalnız hüküm 5), rapora uyarıyı taşıyan tek dosya |

Eski mutasyon tanım dosyalarında (`scripts/measurement/mutation_specs_*.json`) yalnız kendi dokunduğun ürün dosyasına bakan mutantın `find` / `replace` metnini düzelt; başka paketin dosyasına bakan mutanta dokunma, yalnız bildir.


## 8. 28 Kasım eki (2026-11-28'de gönderilen paketler)

§7'deki "taban", "sabit ürün ağacı", "bu dilim", "Ghidra kuyruğu", "süre ölçümü" ve "disk" satırlarının yerine bunlar geçerlidir; §7'nin kalanı (A-42 küçük sınama, eski mutasyon tanımları kuralı) ve §6'nın kalanı (eksik çalışma verisi bağları) aynen.

- **Taban:** main `09acb413` (= origin/main; ürün kodu commit'i `e33c0a02`, ondan sonra main'e yalnız belge girdi). Tam takım `e33c0a02`'de 11 502 geçti / 28 atlandı / 0 kaldı (614 sn). 27 Kasım'da main'e girenler: GS1, HZ7a, PUV6c. Gönderim metinlerindeki "… aynı anda çalışıyor olabilir" notlarından geçerli olanlar bu bölümdeki tablodadır.
- **Öntanımlar 27 Kasım'da değişti:** `analyze` Ghidra sonrası her adım ve aşama için `ILERLEME` satırı basıyor (GS1); `c_naming` deseni önbellekten (HZ7a; çıktı aynı). Bunları kendi değişikliğine bağlama.
- **Bu dilim 3 paket, aynı anda en çok 3** (Berke, 28 Kasım 12:3x): GK-B, GK-A, GK-C. Üçü de Opus. Dosya kümeleri ayrık (aşağıdaki tablo). Üçü de Ghidra'sız.
- **GK paketlerinin S8 ve Ollama girdisi (§7'deki "`s8_taban_534e252b` yazan her yerde yenisini kullan" kuralının İSTİSNASI):** tasarım belgesi §1.2 / §1.3 tablolarına karşı verilen her hüküm, o sayıların ölçüldüğü köklerle verilir: `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` (8 çıktı) ve `…/ANA/ollama_ba_kapali/out`. Yeni S8 tabanı (`ANA/s8_taban_ed28e36b`) yalnız GK-A'nın yan yana sayımı içindir. Bu kökler salt okunur: yeniden oynatma çıktısı kendi koşu köküne yazılır, girdi kökünün içine değil.
- **Sabit ürün ağacı (bugünkü ürün):** `~/karadul_olcum/urun-ed28e36b` duruyor ama `e33c0a02` değil; bu dilimin üç paketi ürün koşusu yapmaz (yeniden oynatma ve ölçüm kendi worktree'nin koduyla, `python -m …`).
- **Ghidra kuyruğu:** bu dilimde ajanlar kuyruğa girmez. Ana oturum S8 tabanını yenileyebilir (iki yuva, ≈ 17 dk); clang ölçümlerinle aynı çekirdekleri paylaşır.
- **Süre ölçümü:** bu dilimde süre hükmü yok. Yine de her uzun ölçümün süresini ve `uptime` künyesini yaz ("yük altında").
- **Eşzamanlı iş sayısı:** üç ajan birlikte clang koşuyor; ölçüm betiklerinde eşzamanlı iş sayısı en çok 4 (tasarım belgesi §1.1'deki değer).
- **Disk:** boş alan 12:32'de 187,3 GB (kullanılan 780,0 GB). 10 GB'ı aşacak veri üretmeden önce dur ve bildir. GK-B'nin 119 ikili yeniden oynatması: önce bir ikilide çıktının boyutunu ölç, 119 ile çarp, ilerleme dosyana yaz; 10 GB'ı geçecekse yalnız `include/types.h` ve derleme dosyalarını sakla, `src/` kopyalarını her ikiliden sonra sil.
- **İlerleme dosyaları:** `docs/arge/2026-11-19_mythos/gerikurma/GK-A.md`, `GK-B.md`, `GK-C.md` (kendi dalında; son satır tam olarak `## PAKET BİTTİ`). Ön kayıtlar aynı dizinde `GK-A_on_kayit.md`, `GK-B_on_kayit.md`, `GK-C_on_kayit.md`.

| Paket | Yazabileceği dosyalar (tam liste tasarım belgesi §8.1–§8.3 "Dosyalar" satırında) |
|---|---|
| GK-B | `karadul/reconstruction/c_project_builder.py` (yalnız `GHIDRA_TYPEDEF_LINES`, `_build_types_h`, üç derleme dosyası üreticisi), `karadul/reconstruction/c_type_recoverer.py` (yalnız enum sabit adı ve `types.h` metnini üreten işlevler), yeni `tests/test_gk_b_types_h.py`, `scripts/measurement/mutation_specs_gk_b.json` |
| GK-A | yalnız yeni dosyalar: `scripts/measurement/gk_derlenebilirlik.py`, `tests/test_gk_derlenebilirlik.py`, `scripts/measurement/mutation_specs_gk_a.json` |
| GK-C | yalnız yeni dosyalar: `karadul/reconstruction/gerikurma/{__init__,bildirim}.py`, `tests/test_gk_c_bildirim.py`, `scripts/arge/gerikurma/onsoz_olc.py`, `scripts/measurement/mutation_specs_gk_c.json` |

`scripts/arge/gerikurma/derlenebilirlik.py` üç paketin de okuduğu ortak araçtır: kimse değiştirmez.


## 9. 28 Kasım akşam eki (2026-11-28 18:40'tan sonra gönderilen paketler)

§8'deki "taban", "bu dilim", "GK paketlerinin girdisi", "sabit ürün ağacı", "Ghidra kuyruğu", "disk" ve "ilerleme dosyaları" satırlarının yerine bunlar geçerlidir; §8'in kalanı, §7'nin A-42 kuralı ve eski mutasyon tanımları kuralı, §6'nın eksik çalışma verisi bağları aynen.

- **Taban:** main, kısa hash'i gönderim iletisinde. Öğleden sonra main'e girenler: **GK-B** (`types.h` onarımı; ürün çıktısında tek başına derlenen dosya S8 0 → 877 / 7 127, Ollama 0 → 887 / 13 159), **GK-C** (birim önsözü: `karadul/reconstruction/gerikurma/{__init__,bildirim}.py`, `scripts/arge/gerikurma/onsoz_olc.py`; ürüne bağlı değil), **GK-A** (ölçüm aracı `scripts/measurement/gk_derlenebilirlik.py`; taban `~/karadul_olcum/runs/dalga1-2026-11-23/GKA/ozet/gk_taban.json`). Ajanların ayrı ayrı tam takımları: GK-B 11 535, GK-C 11 538, GK-A 11 545 geçti / 28 atlandı / 0 kaldı. **Birleşik main'in tam takımını ana oturum bu dilim sürerken koşuyor;** beklenen 11 614 geçti / 28 atlandı / 0 kaldı (11 502 + 33 + 36 + 43). Sonucu `DURUM.md`'ye yazılır: tam takımını koşmadan önce oradan oku ve kendi sayını ona göre ver.
- **Öntanımda değişen ürün davranışı (GK-B):** `include/types.h` artık hiçbir sistem başlığı içermiyor (bağımsız önsöz), Ghidra temel tip adlarını ve dökümdeki typedef'leri tanımlıyor, enum sabit adları enum adıyla önekli; Makefile / CMake / `compile_commands.json` hedef üçlüsü + `-ffreestanding` yazıyor. Bunları kendi değişikliğine bağlama.
- **Bu dilim 3 paket, aynı anda en çok 3:** ÇA-A (Opus), GK-D (Mythos), GK-C2 (Opus). Dosya kümeleri ayrık (aşağıdaki tablo). Üçü de Ghidra'sız.
- **Girdiler (salt okunur):** S8 `ANA/s8_taban_534e252b` (tasarım tablolarının ölçüldüğü kök) ve Ollama `ANA/ollama_ba_kapali`; GK-B'nin onarımlı yeniden oynatması (main'in koduyla, ana oturum üretti): `ANA/dogrulama/gkb/s8/<anahtar>/out/src` (8 çıktı) ve `ANA/dogrulama/gkb/sonra/mac/Ollama/out/src`. `ANA/dogrulama/gkb/sonra/` altındaki **öbür** dizinleri KULLANMA (119'un yeniden oynatması aynı köke yazıldı; tmux, zstd, cat anahtarları oradaki S8 çıktılarının üstüne bindi). ÇA-A'nın girdileri gönderim metninde. Yeni S8 tabanı `ANA/s8_taban_e33c0a02` (GK-B'den ÖNCEKİ ürün): proje ağacını kıyaslamayan S8 satırları için geçerli.
- **Ghidra kuyruğu:** bu dilimde ajanlar kuyruğa girmez.
- **Yük:** üç ajan birlikte derliyor; her uzun ölçümün süresini ve `uptime` künyesini yaz ("yük altında"). Eşzamanlı clang / derleme işi ajan başına en çok 4.
- **Disk:** boş alan 18:42'de 179,6 GB (kullanılan 787,7 GB). 10 GB'ı aşacak veri üretmeden önce dur ve bildir.
- **Dönmeden önce:** ilerleme dosyasının son satırı `## PAKET BİTTİ`; arka planda bıraktığın her süreç kapalı.

| Paket | Yazabileceği dosyalar (hepsi YENİ; tam liste gönderim metninde) |
|---|---|
| ÇA-A | `karadul/reconstruction/cikti_agaci.py`, `tests/test_ca_a_yol.py`, `scripts/measurement/agac_olc.py`, `scripts/measurement/mutation_specs_ca_a.json`, `docs/arge/2026-11-19_mythos/cikti/{CA-A,on_kayit_CA_A}.md` |
| GK-D | `karadul/reconstruction/gerikurma/karsilastir_komut.py`, `scripts/arge/gerikurma/{cift_kumesi,mutasyon_c,k1_olc}.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-D*.md` |
| GK-C2 | `karadul/reconstruction/gerikurma/tip_kumesi.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py`, `tests/test_gk_c2_tip_kumesi.py`, `scripts/measurement/mutation_specs_gk_c2.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-C2*.md` |

Kimsenin değiştirmediği ortak dosyalar: `karadul/reconstruction/gerikurma/{__init__,bildirim}.py`, `scripts/arge/gerikurma/{derlenebilirlik,onsoz_olc}.py`, `scripts/measurement/gk_derlenebilirlik.py`, `karadul/reconstruction/{c_project_builder,c_type_recoverer}.py`, `karadul/config.py`.


## 10. 30 Kasım eki (2026-11-30'da gönderilen paketler)

§9'daki "taban", "bu dilim", "Ghidra kuyruğu", "yük" ve "disk" satırlarının yerine bunlar geçerlidir; §9'un "girdiler" satırı, §7'nin A-42 kuralı ve eski mutasyon tanımları kuralı, §6'nın eksik çalışma verisi bağları aynen.

- **Taban:** main, kısa hash'i gönderim iletisinde (origin/main `98462fd7` + bugünün belge commit'leri). Ürün kodu ve testler `00e5eb5e`'deki gibi: tam takım 11 788 geçti / 28 atlandı / 0 kaldı (672 sn, yük altında). 28 Kasım'da main'e girenler: GK-B, GK-C, GK-A, ÇA-A, GK-C2, GK-D. Worktree'n başka bir commit'ten açıldıysa işe başlamadan `git merge --ff-only <hash>` ile tabana gel; olmuyorsa DUR ve bildir.
- **Yeni kararlar:** A-45 (K1'in tek kanıtı `bayt_eş`; `komut_eş` kapalı), **A-46 (Berke, 30 Kasım: P-code öykünmesi "hedef ikili çalıştırılmaz" kuralının dışında, beş koşulla)**. K1'in bağımsız incelemesi: `docs/arge/2026-11-19_mythos/gerikurma/K1_INCELEME.md` (üç yanlış kabul yolu gösterildi; K1 etiket yazmıyor).
- **Bu dilim, aynı anda en çok 4 ajan** (Berke, 30 Kasım). Paketler ve dosya kümeleri aşağıdaki tabloda; tabloya gün içinde satır eklenir (kendi satırın gönderim iletisinde de yazılıdır). Kümeler ayrıktır.
- **Ghidra kuyruğu:** yalnız gönderim metni açıkça söylüyorsa girilir. Sarmalayıcı sıra tutmuyor: uzun tek koşun 10 dakikadan fazla başlayamazsa ilerleme dosyana yaz ve bekle.
- **Yük:** ajanlar birlikte derliyor; her uzun ölçümün süresini ve `uptime` künyesini yaz ("yük altında"). Eşzamanlı clang / derleme işi ajan başına en çok 4.
- **Disk:** boş alan 10:05'te 173,7 GB (kullanılan 793,7 GB). 10 GB'ı aşacak veri üretmeden önce dur ve bildir.
- **Dönmeden önce:** ilerleme dosyasının son satırı `## PAKET BİTTİ`; arka planda bıraktığın her süreç kapalı (kendi kabuğunun alt süreçlerini `pgrep -P` ile denetle).

| Paket | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| GK-D3 | `karadul/reconstruction/gerikurma/karsilastir_komut.py`, `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, `scripts/arge/gerikurma/k1_olc.py`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-D3*.md` |
| ÇA-B | `karadul/reconstruction/c_project_builder.py` (yalnız `build`, `_BuildLedger`, `_check_placement`, dizin yazımı), `karadul/pipeline/steps/project_build.py` (iki sayaç), `karadul/reconstruction/cikti_agaci.py` (yalnız köken okuyucusu eklenecekse), yeni `tests/test_ca_b_dizin.py`, `scripts/measurement/{dizin_olc.py,mutation_specs_ca_b.json}`, yeni `docs/arge/2026-11-19_mythos/cikti/{CA-B,on_kayit_CA_B}.md` |
| GK-KT | yeni `karadul/reconstruction/gerikurma/imza_tablosu.py`, `karadul/reconstruction/gerikurma/bildirim.py` (yalnız `imza_bilinmiyor` bağlanma noktası), `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K3 kolu), yeni `tests/test_gk_kt_imza_tablosu.py`, `scripts/measurement/mutation_specs_gk_kt.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-KT*.md` |
| GK-E1 | yalnız yeni dosyalar: `karadul/reconstruction/gerikurma/{yerlestir,oykun}.py`, `scripts/arge/gerikurma/k2_kucuk_olc.py`, `tests/test_gk_e1_{yerlestir,oykun}.py`, `scripts/measurement/mutation_specs_gk_e1.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-E1*.md`. Ghidra kuyruğuna girer (öykünme koşuları; JVM) |
| GK-AS0 | yalnız yeni dosyalar: `scripts/arge/gerikurma/imza_isle_yokla.py` (+ `imza_isle_ghidra.py`), `docs/arge/2026-11-19_mythos/gerikurma/GK-AS0*.md`. Ghidra kuyruğuna girer (yalnız `cat` ve `tree`) |
| ÇA-C | `karadul/reconstruction/c_project_builder.py` (yerleşim, dosya adlandırma, başlık adı, harita, README, dizin), `karadul/reconstruction/cikti_agaci.py` (yalnız tek tanım), `tests/test_ca_a_yol.py` (tek tanım testi), `scripts/measurement/dizin_olc.py` (`ad` kolu), yeni `tests/test_ca_c_ad_duzeni.py`, `scripts/measurement/mutation_specs_ca_c.json`, `docs/arge/2026-11-19_mythos/cikti/{CA-C,on_kayit_CA_C}.md`, yama `yamalar/CAC__config.py.patch` |

**11:2x güncellemesi (§10 "taban" satırına ek):** ÇA-B, GK-D3 ve GK-KT bugün main'e girdi (ÇA-B ana oturumca doğrulandı; GK-D3 ve GK-KT'nin doğrulaması sürüyor). ÇA-B'nin öntanımda değişen ürün davranışı: proje kökünde yeni `function_index.json`, `project_files` sayacı 1 artar, iki yeni sayaç. Birleşik main'in tam takımı henüz koşulmadı; ajanların ayrı ayrı tam takımları: ÇA-B 11 812 + yamalı 1, GK-D3 11 854, GK-KT 11 814 (hepsi 28 atlandı / 0 kaldı). Beklenen birleşik sayı 11 788 + 25 + 66 + 26 = 11 905 geçti / 28 atlandı / 0 kaldı; sonucu `DURUM.md`'ye yazılır.

| Paket (11:3x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-VT1 | `karadul/ghidra/headless.py` (yalnız yeni veri dökümü adımı ve bağlandığı yer), yeni `tests/test_gk_vt1_veri_dokumu.py`, `scripts/measurement/mutation_specs_gk_vt1.json`, `scripts/arge/gerikurma/veri_dokumu_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-VT1*.md`. Ghidra kuyruğuna girer (S8 ürün koşuları) |
| GK-D4 | `karadul/reconstruction/gerikurma/karsilastir_komut.py` (yalnız sonlandırıcı kuralı ve saplama taraması), `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-D4*.md` |
| GK-AS1 (GK-VT1 main'e girdikten SONRA) | `karadul/ghidra/headless.py` (yalnız geçişin çağrıldığı yer ve bayrak okuma), yeni `karadul/ghidra/{imza_isleme,imza_karari}.py`, yeni `tests/test_gk_as1_*.py`, `scripts/measurement/mutation_specs_gk_as1.json`, `scripts/arge/gerikurma/imza_isleme_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AS1*.md`, yama `yamalar/GKAS1__config.py.patch`. Ghidra kuyruğuna girer |
| GK-E2 | `karadul/reconstruction/gerikurma/{oykun,yerlestir}.py`, yeni `karadul/reconstruction/gerikurma/goruntu.py`, yeni `scripts/arge/gerikurma/k2_aday_olc.py`, `tests/test_gk_e1_{oykun,yerlestir}.py`, yeni `tests/test_gk_e2_urun_yolu.py`, `scripts/measurement/mutation_specs_gk_e{1,2}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-E2*.md`. Ghidra kuyruğuna girer (öykünme koşuları) |

**11:4x güncellemesi:** GK-E1 ve GK-AS0 da main'e girdi (GK-E1'in doğrulaması sürüyor). Yeni kararlar: A-47 (K2 damga yazmaz), A-48 (K1'in inceleme kapısı geçildi). Öykünücülü testler `KARADUL_OYKUN_TESTI=1` yokken atlanır: tam takımda atlanan sayısı 28 → 41.

**12:3x güncellemesi (Berke: "hafıza çok dolmuş … haberin olsun"; §10'un "disk" satırının yerine):**

- **Disk:** boş alan 12:15'te 242,1 GB (Berke'nin onayıyla 76,9 GB eski koşu çıktısı silindi). **Yeni kural: paket biterken kendi koşu kökünde `ozet/` dışındaki ara ürünleri SİL** (yeniden oynatma ağaçları, Ghidra projeleri, nesne dosyaları, kopyalanmış girdiler). `ozet/` altında kalacaklar: özet JSON / MD'ler, günlükler, yeniden üretme betikleri, künyeler (sha256, commit). Yalnız KENDİ kökünü sil; başka kökü, `ANA/`'yı, `GKD/`'yi asla. Sildiğinin boyutunu ve kalan `ozet/` boyutunu dönüş mesajına yaz. Ölçüm sürerken de 5 GB'ı aşacak veri üretmeden önce dur ve bildir (eski sınır 10 GB'dı).
- Bugün main'e girenler (hepsi ana oturumca doğrulandı ya da doğrulanıyor): ÇA-B, GK-D3, GK-KT, GK-AS0, GK-E1, ÇA-C (+ `config.py` alanı `cikti_agaci_duzeni`), GK-D4, GK-VT1 (yeni döküm adımı `ghidra.data` → `static/ghidra_data.json`; öntanımda açık). Köprünün adım listesini sabitleyen üç test dosyası güncellendi.
- Silinen eski koşu kökleri (artık YOK; gönderim metinlerinde adı geçerse kullanma, bildir): `dalga1-2026-11-23/{HZ7a,OK1,HZ4a,P16e,HZ2,BA2,PUV6a,OL1,PUV6c,GK0,BA1}` (yalnız `ozet/` ve kökteki küçük dosyalar duruyor), `runs/{onarim-2026-11-19,onarim-2026-11-18,urun-yeni2-f30ac9a,urun-yeni-93a2956,arge-2026-11-19,gosteri-2026-11-19}`.

| Paket (12:3x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-AS1 | (yukarıdaki satır; 12:29'da gönderildi) |
| ÇA-D | `karadul/reconstruction/output_formatter.py` (README, ağaç dökümü, kopyalama sonrası yol düzeltmesi), `karadul/reconstruction/report_generator.py` + rapor şablonları (yeni bölüm), yeni `tests/test_ca_d_rapor.py`, `scripts/measurement/{mutation_specs_ca_d.json,rapor_agac_olc.py}`, `docs/arge/2026-11-19_mythos/cikti/{CA-D,on_kayit_CA_D}.md` |


## 11. 2 Aralık eki (2026-12-02'de gönderilen paketler)

§10'un "taban", "bu dilim" ve "disk" satırlarının yerine bunlar geçerlidir; §10'un "Ghidra kuyruğu", "yük", "dönmeden önce" satırları, 12:3x disk kuralı (paket bitişte kendi kökünde `ozet/` dışını siler; 5 GB sınırı), §9'un "girdiler" satırı, §7'nin A-42 kuralı ve eski mutasyon tanımları kuralı, §6'nın eksik çalışma verisi bağları aynen.

- **Taban:** main, kısa hash'i gönderim iletisinde (origin/main `82595172` + bugünün belge commit'leri). Ürün kodu ve testler `30af2fac`'taki gibi: **tam takım 12 126 geçti / 55 atlandı / 0 kaldı** (912 sn, yük altında). 30 Kasım'da main'e girenler: GK-D3, GK-KT, GK-AS0, GK-E1, ÇA-B, ÇA-C, GK-VT1, GK-D4, GK-E2, ÇA-D, GK-AS1 (+ `config.py`'de üç imza işleme alanı, öntanım kapalı). Atlanan 55'in 7'si silinen dış örnek köklerinden (senin işin değil; ayrı paket). Worktree'n başka bir commit'ten açıldıysa işe başlamadan `git merge --ff-only <hash>` ile tabana gel; olmuyorsa DUR ve bildir.
- **Kararlar:** A-46 (P-code öykünmesi beş koşulla serbest), A-47 (K2 damga yazmaz), A-48 (K1 `bayt_eş` etiket yazabilir; yeni kabul kuralı ayrı ön kayıt + N1 ister). **A-49 (Berke, 2 Aralık 08:2x): kaynağından kendi derlediğimiz açık kaynak programların (tree, zstd, sqlite3) test takımları korumalı kabukta çalıştırılabilir; yalnız ölçüm, altı koşul; yalnız GK-Z1 bu istisnayı kullanır.** Öbür paketler için "hiçbir hedef ikili çalıştırılmaz" aynen.
- **Bu dilim, aynı anda en çok 4 ajan** (Berke, 2 Aralık). Kümeler ayrıktır (aşağıdaki tablo). **08:2x güncellemesi (Berke: "5 ajana çıkabilirsin … tahmin ettiğim kadar yük altına girmedi bilgisayar"): aynı anda en çok 5.** Ghidra kuyruğu yine iki yuva; eşzamanlı derleme işi ajan başına en çok 4. **08:5x güncellemesi (Berke: "biraz hızlı gidebiliriz … 7 ajana çıkabilirsin istersen bilgisayar kaldırabilirse"; "en zor işleri mythosa ver"): aynı anda en çok 7; en zor paketler Mythos ajanına, öbürleri Opus'a.** 08:50'de yük 21 (14 çekirdek), bellek boş payı %64: uzun ölçümlerde `uptime` künyesi zorunlu, eşzamanlı derleme / test işi ajan başına en çok 2.
- **Bugünkü S8 ürün tabanı (salt okunur girdi):** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/` (main `82595172`; sabit ürün ağacı `~/karadul_olcum/urun-82595172`; `static/ghidra_data.json` dahil). Koşu 08:02'de başladı; kökte `BITTI` dosyası varsa tamamdır, yoksa `ilerleme.txt`'ye bak ve bekle (≈ 15 dk). Eski taban `ANA/s8_taban_ed28e36b` yalnız eski kıyaslar için.
- **Silinmiş kökler (30 Kasım; artık YOK):** `GKVT1/s8_*`, `CAC/`, `CAB/` ara ürünleri, `GKKT/yeniden`, `dogrulama/{cac,gkkt,gkvt1}`, `dogrulama/gkas1/{K,E}`; ayrıca §10'daki liste. Her paketin `ozet/` dizini duruyor.
- **Disk:** boş alan 08:00'de 295 GB. 5 GB'ı aşacak veri üretmeden önce dur ve bildir. Kopya gerekiyorsa APFS klonu (`cp -c`).
- **Ayak izi:** dönüş mesajının sonunda `## Ayak izi` başlığıyla oluşturduğun dizinleri ve yaklaşık boyutlarını listele (koşu kökü, `GKD/` altına yazdıkların, worktree'deki geçici bağlar).
- **Artık süreç:** `until grep … sleep` biçiminde bekleme döngüsü bırakma; beklediğin satırın gerçekten yazıldığını bil, her döngüye süre sınırı koy; dönmeden önce `pgrep -P` ile denetle.

| Paket (2 Aralık) | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| GK-AS2 | `scripts/arge/gerikurma/imza_isleme_olc.py`, `karadul/ghidra/{imza_karari,imza_isleme}.py`, `tests/test_gk_as1_imza_{karari,isleme}.py`, yeni `tests/test_gk_as2_*.py`, `scripts/measurement/mutation_specs_gk_as{1,2}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AS2*.md`. Ghidra kuyruğuna girer |
| GK-TK | `karadul/reconstruction/c_project_builder.py` (yalnız `GHIDRA_TYPEDEF_LINES`'taki `code` satırı), `scripts/arge/gerikurma/derlenebilirlik.py` ve `scripts/measurement/gk_derlenebilirlik.py` (yalnız GK-0 önsözündeki `code` satırı), `tests/test_gk_b_types_h.py`, `scripts/measurement/mutation_specs_gk_b.json`, yeni `scripts/arge/gerikurma/code_tipi_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-TK*.md`. Ghidra kuyruğuna girer |
| GK-VT2 | `karadul/reconstruction/gerikurma/bildirim.py` (veri bildirimi), `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K4 kolu), `tests/test_gk_c_bildirim.py`, yeni `tests/test_gk_vt2_veri_bildirimi.py`, `scripts/measurement/mutation_specs_gk_{c,kt,vt2}.json`, yeni `scripts/arge/gerikurma/veri_bildirimi_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-VT2*.md`. Ghidra kuyruğuna girer (yalnız K2 denetimi) |
| GK-E3 | `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu}.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc}.py`, `tests/test_gk_e1_oykun.py`, `tests/test_gk_e2_urun_yolu.py`, yeni `tests/test_gk_e3_kurallar.py`, `scripts/measurement/mutation_specs_gk_e{1,2,3}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-E3*.md`. Ghidra kuyruğuna girer |
| GK-Z1 (08:2x'te gönderildi; beşinci ajan) | yalnız yeni dosyalar: `scripts/arge/gerikurma/{zemin_korumali,zemin_olc}.py`, `tests/test_gk_z1_zemin.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-Z1*.md`. Ghidra kuyruğuna girer (öykünme) |
| TS-1 (08:5x'te gönderildi) | dış köke bakan altı test dosyası (yalnız örnek yolu ve atlama iletisi), yeni `tests/_dis_ornek.py`, `scripts/measurement/p02_pozitif/uret.sh` (çıktı yolu), yeni `scripts/measurement/test_ornekleri_kur.sh`, `docs/arge/2026-11-23_dalga1/TS-1.md` |
| OP-1 (08:5x'te gönderildi) | `karadul/deobfuscators/opaque_predicate.py`, yeni `tests/test_op1_opak_yuklem.py`, yeni `scripts/measurement/{opak_yorum_say.py,mutation_specs_op1.json}`, `docs/arge/2026-11-23_dalga1/OP-1*.md`. Ghidra kuyruğuna girer (S8 yeniden koşusu gerekirse) |

**08:5x güncellemesi (§11 "taban" satırına ek):** GK-VT2 main'e girdi (`5c1aa978`; önsözde veri bildirimi veri dökümünden; `urun_onsoz_olc.py`'de yeni kol K4 ve `--s8-taban`; ajanın sayısı S8 K3 1 785 → K4 1 807, dizi bildirilip değer kullanılan ad geçişi 5 302 → 0; ajanın tam takımı 12 161 geçti / 55 atlandı / 0 kaldı; ana oturumun doğrulaması sürüyor).

| Paket (08:5x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-DÖ1 (**Mythos**) | yeni `karadul/reconstruction/gerikurma/donusum.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız K5 kolu), yeni `scripts/arge/gerikurma/donusum_olc.py`, yeni `tests/test_gk_do1_donusum.py`, `scripts/measurement/mutation_specs_gk_{do1,c2,vt2}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-DO1*.md`. Ghidra kuyruğuna girer (öykünme) |
| GK-TK2 (09:0x; GK-TK main'e girdikten sonra) | `karadul/reconstruction/c_project_builder.py` (yalnız `code` satırı), `scripts/arge/gerikurma/{derlenebilirlik,onsoz_olc,code_tipi_olc}.py`, `scripts/measurement/gk_derlenebilirlik.py` (yalnız `code` satırı), yeni `karadul/reconstruction/gerikurma/islev_adresi.py`, `tests/test_gk_b_types_h.py`, yeni `tests/test_gk_tk2_islev_adresi.py`, `scripts/measurement/mutation_specs_gk_{b,tk2}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-TK2*.md`. Ghidra kuyruğuna girer |

**09:0x güncellemesi (taban):** GK-TK main'e girdi (`code` artık işlev tipi: `typedef void code(void);`, ürün `types.h` ve GK-0 önsözü; yama `GKTK__onsoz_olc.py.patch` uygulandı: main `24382d82`). GK-VT2 ana oturumca doğrulandı (S8 K3 1 785 → K4 1 807 birebir; mutasyon 19 / 19). Birleşik main'in tam takımı henüz koşulmadı; ajanların ayrı ayrı sayıları: GK-VT2 12 161 / 55 / 0, GK-TK 12 129 / 55 / 1 (kalan tek test yamayla geçiyor). Beklenen birleşik: 12 126 + 35 + 4 = 12 165 geçti / 55 atlandı / 0 kaldı.

| Paket (09:1x'ten sonra; yuva boşalınca) | Yazabileceği dosyalar |
|---|---|
| GK-H0 | yalnız yeni dosyalar: `scripts/arge/gerikurma/baglama_yokla.py`, `tests/test_gk_h0_baglama_yokla.py`, `scripts/measurement/mutation_specs_gk_h0.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-H0*.md` |
| KR-1 | yalnız yeni dosyalar: `scripts/measurement/{kripto_tanima_olc.py,kripto_aile_esleme.json}`, `tests/test_kr1_kripto_olcum.py`, `docs/arge/2026-11-23_dalga1/KR-1*.md`. Ghidra kuyruğuna girer (ürün koşuları; sabit ürün ağacı `urun-82595172`) |

**09:2x güncellemesi (taban):** GK-E3 main'e girdi (`51685be6`; K2'de dönmez çağrı kuralları D-tablo / D-son ve bellek tuzağı kuralı; yeni kanıt satırı `fark_yok:iki_taraf_tuzak`; `k2_aday_olc.py`'de `--kurallar acik|kapali`; ajanın tam takımı 12 140 / 66 / 0; ana oturumun doğrulaması sürüyor). Öykünücülü testler `KARADUL_OYKUN_TESTI=1` yokken atlanır: tam takımda atlanan sayısı 55 → 66. Beklenen birleşik (GK-VT2 + GK-TK + GK-E3): 12 126 + 35 + 4 + 14 = 12 179 geçti / 66 atlandı / 0 kaldı (henüz koşulmadı).

**09:3x güncellemesi (taban):** TS-1 main'e girdi (`fbde6faa`; dış örnekler `~/karadul_olcum/test_ornekleri/`'nde, yol `tests/_dis_ornek.py`'de; tam takımda atlanan 6 azalır). Beklenen birleşik (GK-VT2 + GK-TK + GK-E3 + TS-1): 12 126 + 35 + 4 + 14 + 6 = 12 185 geçti / 60 atlandı / 0 kaldı (henüz koşulmadı).

**09:5x güncellemesi (taban):** OP-1 (`opaque_predicate.py`; öntanımda çıktıdan 1 219 yanlış yorum kalkar) ve GK-Z1 (yalnız yeni dosyalar: `zemin_korumali.py`, `zemin_olc.py`) main'e girdi; ikisi de ana oturumca doğrulandı. Beklenen birleşik tam takım (GK-VT2 + GK-TK + GK-E3 + TS-1 + OP-1 + GK-Z1): 12 126 + 35 + 4 + 14 + 6 + 124 + 16 = 12 325 geçti / 60 atlandı / 0 kaldı (henüz koşulmadı).

| Paket (09:5x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-E4a (**Mythos**) | `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu}.py`, `scripts/arge/gerikurma/{k2_aday_olc,k2_kucuk_olc,zemin_olc,zemin_korumali}.py`, `tests/test_gk_e{1_oykun,2_urun_yolu,3_kurallar}.py`, `tests/test_gk_z1_zemin.py`, yeni `tests/test_gk_e4a_uretec.py`, `scripts/measurement/mutation_specs_gk_e{1,2,3,4a}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-E4a*.md`. Ghidra kuyruğuna girer; A-49 istisnasını kullanır (yalnız zstd ve sqlite3 test takımları, korumalı kabukta) |

**10:0x güncellemesi (taban):** GK-AS2 main'e girdi (`68a8de17`; `imza_isleme_olc.py` başlatıcısı onarıldı ve `--cikti` zorunlu; yeni politika `kanit_v1`, bayrak arkasında). İmza işleme açık S8 ürün çıktıları salt okunur girdi olarak duruyor: `GKAS2/s8_E` (politika `kanit`), `GKAS2/s8_EV2` (politika `kanit_v1`, son biçim). Beklenen birleşik tam takım: 12 325 + 72 = 12 397 geçti / 60 atlandı / 0 kaldı (henüz koşulmadı). **Dikkat:** `tests/test_source_matcher_core.py::TestIntegration::test_resolve_and_fingerprint_highlight_js` ağa çıkıyor (unpkg.com); zaman aşımıyla kırmızıya dönebilir: bu testin kırmızısı senin paketinle ilgili değildir, adını ve iletisini yaz.

| Paket (10:0x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-C3 (10:3x'te gönderildi) | `karadul/reconstruction/gerikurma/bildirim.py` (yalnız işlev bildiriminin çelişki kuralı), `tests/test_gk_c_bildirim.py`, yeni `tests/test_gk_c3_celiski.py`, `scripts/measurement/mutation_specs_gk_{c,kt,vt2,c3}.json`, yeni `scripts/arge/gerikurma/celiski_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-C3*.md`. Ghidra kuyruğuna girer (öykünme) |

**10:1x güncellemesi (taban):** GK-TK2 main'e girdi (`ac0a6ef8`; `typedef void code();`, yeni `gerikurma/islev_adresi.py`; doğrulanıyor). GK-AS2 ana oturumca doğrulandı. Birleşik ölçüm (ana oturum): `GKAS2/s8_EV2` üstünde K4 **2 180 / 7 127**. Beklenen birleşik tam takım: 12 397 + 30 = 12 427 geçti / 60 atlandı / 0 kaldı (henüz koşulmadı).
| GK-MÖ1 (10:3x'te gönderildi) | içe aktarım adlarının yazıldığı ürün dosyası (ajan sıra 1'de belirler; `karadul/reconstruction/c_project_builder.py` ise yalnız o yer), yeni `tests/test_gk_mo1_macho_onek.py`, yeni `scripts/measurement/mutation_specs_gk_mo1.json`, yeni `scripts/arge/gerikurma/macho_onek_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-MO1*.md`. Ghidra kuyruğuna girer |

**10:3x güncellemesi (taban):** GK-H0 ve KR-1 main'e girdi (yalnız yeni dosyalar). Bugün main'e giren on paketin onu da ana oturumca doğrulandı (KR-1 kısmen). A-49'a ek: test takımının yorumlayıcısı (Tcl) araçtır. Birleşik tam takım `dfce9f57`'de koşuyor.

**10:4x güncellemesi (taban):** GK-DÖ1 main'e girdi (`2c68edf6`; yeni `gerikurma/donusum.py`, `urun_onsoz_olc.py`'de K5 kolu; ajanın sayısı S8 K4 1 807 → K5 2 765; doğrulama sırada).

| Paket (10:4x'ten sonra) | Yazabileceği dosyalar |
|---|---|
| GK-AS3 | yalnız yeni dosyalar: `scripts/arge/gerikurma/ad_bagi_olc.py`, `tests/test_gk_as3_ad_bagi.py`, `scripts/measurement/mutation_specs_gk_as3.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-AS3*.md` |
| KR-2 | `karadul/reconstruction/c_algorithm_id.py`, `karadul/reconstruction/c_comment_generator.py` (yalnız işlev başlığı deseni ve algoritma yorumunun işleve bağlandığı yer), `karadul/pipeline/steps/algorithm_id.py`, `tests/test_c_algorithm_id_sabit.py`, `tests/test_step_algorithm_id.py`, yeni `tests/test_kr2_kripto_onarim.py`, `scripts/measurement/{kripto_tanima_olc.py,kripto_aile_esleme.json,mutation_specs_kr2.json}`, `docs/arge/2026-11-23_dalga1/KR-2*.md`. Ghidra kuyruğuna girer (ürün koşuları) |

**12:0x güncellemesi (taban):** main'e girenler: GK-C3 (`bildirim.py` çelişki kuralı), GK-AS3 (yalnız yeni dosyalar), GK-MÖ1 (`c_project_builder.py`: Mach-O'da içe aktarılan ad C adıyla; `imza_tablosu.Arayici(bicim, c_adlari)`; `function_index.json`'da `c_adi`), GK-E4a (`oykun.py`: girdi üreteci + kapsam kapısı; `zemin_*.py`: kota; `k2_aday_olc.py --uretec`). Birleşik tam takım (`955062a7`; GK-MÖ1 ve GK-E4a hariç) 12 691 / 60 / 0. **Bilinen kusur (K2 kullanan her paket için):** motorun ek girdileri çift başına 30 sn duvar saatinde kesiliyor; yük altında girdi sayısı (dolayısıyla hüküm imzası) koşudan koşuya değişebilir, hüküm sınıfı değişmiyor: iki koşuyu hüküm imzasıyla değil çift çift hükümle karşılaştır ve yükü yaz. **Merdiven (S8, 7 127 dosya; ana oturumun ölçümü):** ürünün kendi çıktısı (K0) 877 → K4 1 807 → K5 2 765 → imza işleme EV2 + K5 3 795; 877'nin üstü yalnız ölçüm kolunda.

| Paket (12:0x'ten sonra; gönderim Berke'nin ajan üst sınırı kararını bekliyor) | Yazabileceği dosyalar |
|---|---|
| GK-M1 | yeni `karadul/reconstruction/gerikurma/birim.py`, yeni `karadul/pipeline/steps/geri_kurma.py`, yeni test / mutasyon tanımı / `scripts/arge/gerikurma/baglama_olc.py`, `yamalar/GKM1__*.patch` (`config.py` ve adım kaydı yamayla). Ghidra kuyruğuna girer (S8 ürün koşusu) |
| GK-VT3 | `karadul/reconstruction/gerikurma/imza_tablosu.py` (yalnız veri kayıtları ve arayüzü), `bildirim.py` (yalnız veri bildiriminin tablo dalı), ilgili testler, yeni `scripts/arge/gerikurma/veri_tablosu_olc.py` |
| GK-AD1 | `karadul/reconstruction/c_namer.py` (yalnız yerel / parametre kanalları ve çakışma eki), `engineering/semantic_namer.py` (yalnız dar düzeltme çıkarsa), `tests/test_c_namer_*.py`, yeni `scripts/arge/gerikurma/ad_kanal_olc.py`. Ghidra kuyruğuna girebilir |

Üç paketin dosya kümeleri kesişmiyor. GK-M1 `bildirim.py` ve `imza_tablosu.py`'yi yalnız içe aktarır; GK-VT3 tablo aramasını `Arayici` üstünden genişlettiği için GK-M1'in adımı değişiklik istemeden yeni davranışı görür (main'e alınırken ana oturum birlikte ölçer).

**12:2x güncellemesi:** Berke ilan edilen toplam ajan üst sınırını 20'ye çıkardı; GK-M1, GK-VT3, GK-AD1 ve GK-VA1 gönderildi (bugünün son paketleri; sert son 14:00). KR-2 main'de (`c_algorithm_id.py`, `c_comment_generator.py`'nin işlev başlığı deseni: S8'de +2 200 belge bloğu, kod aynı). Bugünkü main'in ürünüyle yeni S8 tabanı üretiliyor: `ANA/s8_taban_9f346e41` (kökte `BITTI` dosyası varsa hazırdır; içinde veri dökümü var; Ollama yok). Eski taban `ANA/s8_taban_82595172` duruyor (GK-TK / OP-1 / GK-MÖ1 / KR-2 öncesi ürün).

**14:0x UYARISI (ölçüm bütünlüğü; bütün paketleri bağlar):** sabit ürün ağacı / worktree ürün koşusunda `c_namer`'ın işçi süreçleri ana deponun kodunu çalıştırıyor (ayrıntı `DURUM.md` 2 Aralık, `PLAN_KOTU_HABERLER.md` P0). Onarılana kadar: işçi süreçlerde koşan kodu (ad stratejileri ve süreç havuzu kullanan öbür adımlar) değiştiren paket, ürün koşusu sayısını "ön sayı" diye yazar ve köken kaydında işçinin gerçekten yeni kodu çalıştırdığını gösteren bir sayaçla kanıtlar; kanıtlayamıyorsa yazar. Kesin sayı ana oturumun main'e aldıktan sonraki koşusudur.


## 12. 3 Aralık eki (2026-12-03'te gönderilen paketler)

§11'in "taban", "bu dilim", "bugünkü S8 ürün tabanı" ve "disk" satırlarının yerine bunlar geçerlidir; §11'in "ayak izi" ve "artık süreç" satırları, 14:0x ölçüm bütünlüğü uyarısı (P0 main'e girene kadar), §10'un "Ghidra kuyruğu", "yük", "dönmeden önce" satırları ve 12:3x disk kuralı (paket bitişte kendi kökünde `ozet/` dışını siler; 5 GB sınırı), §9'un "girdiler" satırı, §7'nin A-42 kuralı ve eski mutasyon tanımları kuralı, §6'nın eksik çalışma verisi bağları aynen.

- **Taban:** main `716ae688` (= origin/main). Ürün kodu ve testler `ef7f5816`'daki gibi: **tam takım 12 966 geçti / 69 atlandı / 0 kaldı** (649 sn). 2 Aralık'ta main'e giren yirmi paket: GK-VT2, GK-TK, GK-TK2, GK-E3, TS-1, OP-1, GK-Z1, GK-AS2, GK-H0, KR-1, GK-DÖ1, GK-C3, GK-AS3, GK-MÖ1, GK-E4a, KR-2, GK-M1, GK-VT3, GK-VA1, GK-AD1. Worktree'n başka bir commit'ten açıldıysa işe başlamadan `git merge --ff-only 716ae688` ile tabana gel; olmuyorsa DUR ve bildir.
- **İş listesi:** `PLAN_KOTU_HABERLER.md` (2 Aralık'ta ölçülen kötü haberler; paket adları oradaki harflerle). Kararlar A-49 (K2'nin bağımsız zemini), A-50 (K-5: ürün `clang -fsyntax-only` çağırabilir; üçüncü program redis'in süreç içi birim testleri; eşik altı yerel ad koda değil öneri satırına).
- **Bu dilim, aynı anda en çok 4 ajan** (Berke, 3 Aralık 07:59). Ghidra kuyruğu iki yuva; eşzamanlı derleme / test işi ajan başına en çok 4; uzun ölçümde `uptime` künyesi.
- **Süreç dersi (PLAN §0; geri kurma paketlerini bağlar):** dönüş mesajının ilk satırı İKİ sayı taşır: **ürünün kendi çıktısıyla** (bayrak kapalı ve paketin bayrağı açık) ve ölçüm koluyla. Bir kural "main'de" sayılmak için saf modül + ürüne bağlanması (ya da bağlamanın hangi pakette yapılacağı yazılı) ister.
- **Ad hattı kapısı (PLAN I-2):** decompile metnini ya da ad kanallarının girdisini değiştiren paket, taban ↔ kol `scripts/arge/gerikurma/ad_bagi_olc.py` sayımını (değişen işlev adı, yeni kanal ateşlemesi, doğru → yanlış) dönüş mesajında verir.
- **Bugünkü S8 ürün tabanı (salt okunur girdi):** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_716ae688/` (main `716ae688`; sabit ürün ağacı `~/karadul_olcum/urun-716ae688`; bayrak kapalı; 08:04'te başladı, kökte `BITTI` varsa hazırdır, yoksa `ilerleme.txt`'ye bak ve bekle, ≈ 15 dk). Dünkü taban `ANA/s8_taban_9f346e41` GK-M1 / GK-VT3 / GK-VA1 / GK-AD1 ÖNCESİ üründür (GK-AD1 çakışma eklerini bayrak kapalı kolda da değiştirdi): yalnız eski kıyas için.
- **Ana depoya dokunan koşu yasağı (P0 main'e girene kadar):** P0'dan önce açılmış bir ağaçtan yapılan ürün koşusunda Ghidra'dan sonra açılan işçiler `karadul`'u ana depodan yükler. Ana oturum, uçuşta ürün koşusu varken main'e işçide koşan kod almaz; sen de kendi worktree'nden ürün koşusu yapıyorsan sayıyı "ön sayı" diye yaz.
- **Disk:** boş alan 08:00'de 290 GB (dolu 676 GB). 5 GB'ı aşacak veri üretmeden önce dur ve bildir. Kopya gerekiyorsa APFS klonu (`cp -c`).

| Paket (3 Aralık, ilk dalga) | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| P0 | `scripts/measurement/urun_kos.py`, `karadul/ghidra/headless.py` (yalnız `_ensure_pyghidra_started`), yeni `karadul/core/paket_koku.py`, süreç havuzu açan modüllerde YALNIZ havuzun açıldığı satır ve işçi başlatıcısı (`c_namer.py`, `engineering/semantic_namer.py`, `c_comment_generator.py`, `c_type_recoverer.py`, `engineering/analyzer.py`, `computation/struct_recovery/solver.py`, `analyzers/binary_intelligence.py`, `batch.py`), yeni `tests/test_p0_paket_koku.py`, `scripts/measurement/mutation_specs_p0.json`, `docs/arge/2026-11-23_dalga1/P0*.md`. Ghidra kuyruğuna girer (`cat`, `sort`) |
| GK-G1 | yeni `karadul/reconstruction/gerikurma/pcode_baslik.py`, `karadul/reconstruction/gerikurma/birim.py` (yalnız başlığın önsöze eklendiği yer), `scripts/arge/gerikurma/urun_onsoz_olc.py` (yalnız yeni kol), yeni `scripts/arge/gerikurma/pcode_isleci_olc.py`, yeni `tests/test_gk_g1_pcode_baslik.py`, `scripts/measurement/mutation_specs_gk_{g1,m1}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-G1*.md`. Ghidra kuyruğuna girer (yalnız K2 örneklemi) |
| GK-KT2 | `karadul/reconstruction/gerikurma/imza_tablosu.py` (+ varsa tablo veri dosyası), `tests/test_gk_kt_imza_tablosu.py`, yeni `tests/test_gk_kt2_temel_kitaplik.py`, `scripts/measurement/mutation_specs_gk_{kt,kt2}.json`, yeni `scripts/arge/gerikurma/temel_kitaplik_olc.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-KT2*.md` |
| GK-Z2 | `scripts/arge/gerikurma/{zemin_olc,zemin_korumali}.py`, yeni `scripts/arge/gerikurma/zemin_redis.py`, `tests/test_gk_z1_zemin.py`, yeni `tests/test_gk_z2_redis.py`, `docs/arge/2026-11-19_mythos/gerikurma/GK-Z2*.md`. Ghidra kuyruğuna girer (öykünme); A-49 istisnasını kullanır (yalnız redis'in süreç içi birim testleri, korumalı kabukta) |

Dört paketin dosya kümeleri kesişmiyor. GK-G1 ve GK-KT2 `urun_onsoz_olc.py` üstünden aynı ölçüm kollarını KULLANIR ama yalnız GK-G1 dosyaya yazar (yeni kol); GK-KT2 kol eklemez, önce → sonra kıyasını kod sürümüyle yapar (taban worktree'si ↔ kendi dalı).

**09:1x güncellemesi (§12 "taban" ve "ana depoya dokunan koşu yasağı" satırlarının yerine):**

- **Bugün main'e girenler:** GK-G1 (P-code işleç başlığı; önsözde, bayrak `onsoz`; ölçüm kolları K4P / K5P; ana oturumca doğrulandı: K4 1 914 → K4P 1 946, K5 2 826 → K5P 2 870), GK-Z2 (redis zemini: `zemin_redis.py`, kabuğun denetim kipi), **P0** (aşağıda), GK-KT2 (imza tablosuna 191 temel kitaplık kaydı; S8'de önsöz değişmiyor, Ollama'da +9 dosya). Ajanların ayrı ayrı tam takımları: GK-G1 12 985 / 69 / 0, GK-Z2 12 979 / 69 / 0, P0 12 996 / 69 / 0; beklenen birleşik (main'de bir P0 testi kendini atlar): 12 966 + 19 + 13 + 29 + 19 = 13 046 geçti / 70 atlandı / 0 kaldı (henüz koşulmadı).
- **P0 main'de: ölçüm bütünlüğü deliği onarıldı.** Düzenek daraldı: delik yalnız ürünü BETİK yoluyla başlatan koşuda açılıyordu (`imza_isleme_olc.py kos`; `python -m karadul` ile başlatan `urun_kos.py` etkilenmiyordu). Üç onarım: `_ensure_pyghidra_started` paket kökünü `sys.path`'e geri koyar; dokuz süreç havuzunun işçisi kökünü ana süreçle karşılaştırır (`karadul/core/paket_koku.py`; uyuşmazlık açık hata); `urun_kos.py` ve `imza_isleme_olc.py` ürünü `cwd = koşu dizini` ile başlatır, `urun_kos` künyesi `isci_koku` taşır ve uyuşmazlıkta koşuyu başlatmaz. **Artık kendi worktree'nden ürün koşusu yapabilirsin** (künyedeki `isci_koku`'nun worktree'ni gösterdiğini dönüş mesajında yaz); "ön sayı" etiketi kalktı. Süreç havuzu açan yeni kod `**havuz_baslatici(...)` kullanır.
- **Sabit ürün ağacı (P0 dahil):** `~/karadul_olcum/urun-4432fcae`. Bayrak kapalı ürün çıktısı `716ae688` ile aynı (P0: rapor dışı her dosya bayt eşit; GK-G1 / GK-KT2 yalnız `geri_kurma` adımını etkiler), yani S8 tabanı `ANA/s8_taban_716ae688` geçerli.
- **Bilinen ölçüm farkı:** ölçüm kolları (`urun_onsoz_olc.py`) ELF birimlerini konak hedefiyle derliyor, ürünün komutları `--target=<üçlü>` ile: S8'de 1 dosya (zstd, `qsort`). GK-M2 `--hedef urun` seçeneğini ekliyor.

| Paket (3 Aralık, 08:5x'ten sonra) | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| PK-2 | yeni `karadul/reconstruction/kimlik/{olgu,esleyici,ad_ailesi}.py`, `kimlik/__init__.py` (yalnız dışa aktarım), yeni `tests/test_pk2_kimlik_esleyici.py`, `scripts/measurement/mutation_specs_pk2.json`, `scripts/arge/kimlik/esdegerlik.py`, `docs/arge/2026-11-19_mythos/kimlik/PK-2*.md` |
| GK-V0 (**Mythos**; tasarım) | yalnız yeni dosyalar: `gerikurma/GK-V0*.md`, `scripts/arge/gerikurma/veri_tasima_yokla.py`, `tests/test_gk_v0_veri_yokla.py`, `gonderim/taslak_GKV{1,2}.md` |
| GK-AD2 (ölçüm) | yalnız yeni dosyalar: `scripts/arge/gerikurma/{ad_uzlasma_olc,ad_aday_dok}.py`, `tests/test_gk_ad2_uzlasma.py`, `scripts/measurement/mutation_specs_gk_ad2.json`, `gerikurma/GK-AD2*.md`. Ghidra kuyruğuna girer (hedef / ek programların ürün koşusu) |
| GK-M2 | `karadul/pipeline/steps/geri_kurma.py`, `karadul/reconstruction/gerikurma/{birim,donusum}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,baglama_olc}.py` (yalnız `--hedef` / dönüşümlü birim yolu), `tests/test_gk_m1_*.py`, yeni `tests/test_gk_m2_donusum_adimi.py`, `scripts/measurement/mutation_specs_gk_{m1,g1,do1,m2}.json`, `gerikurma/GK-M2*.md`, yama `yamalar/GKM2__*.patch`. Ghidra kuyruğuna girer (`cat`, `sort` ürün koşusu) |

Dört paketin dosya kümeleri kesişmiyor.

## 13. 5 Aralık eki (2026-12-05'te gönderilen paketler)

§12'nin "taban", "bu dilim", "bugünkü S8 ürün tabanı", "sabit ürün ağacı" ve "disk" satırlarının yerine bunlar geçerlidir; §12'nin "süreç dersi", "ad hattı kapısı" satırları ve "09:1x güncellemesi"nin P0 bölümü (kendi worktree'nden ürün koşusu yapabilirsin; künyede `isci_koku`; süreç havuzu açan yeni kod `**havuz_baslatici(...)` kullanır), §11'in "ayak izi" ve "artık süreç" satırları, §10'un "Ghidra kuyruğu", "yük", "dönmeden önce" satırları ve 12:3x disk kuralı (paket bitişte kendi kökünde `ozet/` dışını siler; 5 GB sınırı), §9'un "girdiler" satırı, §7'nin A-42 kuralı ve eski mutasyon tanımları kuralı, §6'nın eksik çalışma verisi bağları aynen.

- **Taban:** main'in bu ekin commit'lendiği andaki ucu (ürün kodu ve testler `46847c4f`'deki gibi; sonrası yalnız belge). **Tam takım: 13 466 geçti / 73 atlandı / 0 kaldı (`46847c4f`; 679 sn; 5 Aralık 12:46, yanında S8 taban koşusu varken).** 3 Aralık'ta main'e giren on iki paket: P0, GK-G1, GK-KT2, GK-Z2, PK-2, GK-V0, GK-AD2, GK-M2, PK-3, GK-AD4, GK-V1, GK-E5. Worktree'n başka bir commit'ten açıldıysa işe başlamadan `git merge --ff-only main` ile tabana gel; olmuyorsa DUR ve bildir.
- **İş listesi:** `PLAN_KOTU_HABERLER.md`'nin başındaki "3 Aralık güncellemesi" (çelişkide o blok geçerli). Karar A-51 (zemin önce: ad / analiz doğruluğu, kimlik hattı ve geri kurma yuvaları paylaşır).
- **Bu dilim, aynı anda en çok 3 ajan** (Berke, 5 Aralık 12:44). Ghidra kuyruğu iki yuva; ana oturumun doğrulama koşuları da aynı kuyruktadır (paket adı `ANA`), sıranı bekle. Eşzamanlı derleme / test işi ajan başına en çok 4; uzun ölçümde `uptime` künyesi.
- **Bugünkü S8 ürün tabanı (salt okunur girdi):** `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_46847c4f/` (main `46847c4f`; bayrak kapalı; 12:48'de başladı, kökte `BITTI` varsa hazırdır, yoksa `ilerleme.txt`'ye bak ve bekle). 3 Aralık'ın tabanı `ANA/s8_taban_716ae688` de duruyor; beklenen: ikisi gürültü maskesi dışında bayt eşit (GK-AD4'ün bayrak kapalı eşitliği; ana oturum bugün doğruluyor, sonucu DURUM'a yazılır). Fark görürsen bildir.
- **Sabit ürün ağacı (bugünkü main):** `~/karadul_olcum/urun-46847c4f`. Kendi dalının ürününü koşacaksan ORTAK_D0 §3'teki gibi `~/karadul_olcum/urun-<kısa-hash>` ağacı aç (imza verisi bağlarını `urun-46847c4f`'deki gibi kur); silme.
- **Ölçüm kolu hedefi:** `urun_onsoz_olc.py` kollarını `--hedef urun` ile koş (kol ↔ ürün farkı 0; öntanımın `urun` yapılması ayrı küçük iş, henüz kodda değil).
- **Disk:** boş alan 12:45'te 285 GB (dolu 681 GB). 5 GB'ı aşacak veri üretmeden önce dur ve bildir. Kopya gerekiyorsa APFS klonu (`cp -c`).

| Paket (5 Aralık, ilk dalga) | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| PK-4 (kimlik) | `karadul/pipeline/steps/_feedback_naming_bindiff.py`, `karadul/core/naming_labels.py` (yalnız ölçülmüş satırlar), yeni `karadul/reconstruction/kimlik/kanal.py`, `kimlik/__init__.py` (yalnız dışa aktarım), `tests/test_p12a_on_ad_guveni.py`, `tests/test_pk1_basvuru_yontem_kapisi.py`, yeni `tests/test_pk4_basvuru_kanali.py`, `scripts/measurement/mutation_specs_pk4.json`, `docs/arge/2026-11-19_mythos/kimlik/PK-4*.md`, yama `yamalar/PK4__config.py.patch`. Ghidra kuyruğuna girer (başvurulu ürün koşuları) |
| T-1 (ad / analiz doğruluğu) | `karadul/pipeline/steps/_feedback_typing_extras.py` (yalnız `xtride_replacement_ok`, `run_xtride_typing`), `karadul/reconstruction/xtride_typer.py`, `karadul/reconstruction/c_type_recoverer.py` (yalnız koşullu; gönderim metni hüküm 1), `tests/test_xtride_typer.py`, yeni `tests/test_t1_tip_kapisi.py`, yeni `scripts/arge/gerikurma/tip_adimi_olc.py`, `scripts/measurement/mutation_specs_t1.json`, `gerikurma/T-1*.md`, yama `yamalar/T1__config.py.patch`. Ghidra kuyruğuna girer (S8 ürün koşuları) |
| GK-V2 (geri kurma) | `karadul/pipeline/steps/geri_kurma.py`, `karadul/reconstruction/gerikurma/birim.py` (yalnız derleme kaydı ve kayıt alanları), yeni `gerikurma/saplama.py`, yeni `tests/test_gk_v2_urun.py`, `tests/test_gk_m1_birim.py`, yeni `scripts/arge/gerikurma/veri_baglama_olc.py`, `scripts/measurement/mutation_specs_gk_{v2,m1}.json`, `gerikurma/GK-V2*.md`, yama `yamalar/GKV2__config.py.patch`. Ghidra kuyruğuna girer (`cat`, `tree`, S8) |

Üç paketin dosya kümeleri kesişmiyor. Üçü de `config.py` için yama bırakır (ayrı alanlar; ana oturum sırayla uygular). PK-4 ve T-1 ikisi de ad hattının girdisini değiştirebilir (işlev adı / tip): ikisi de `ad_bagi_olc.py` sayımını kendi tabanına göre verir; birleşik etkiyi ana oturum main'de ölçer.

## 14. 5 Aralık akşam eki (2026-12-05 22:00'den sonra gönderilen / sürdürülen paketler)

§13'ün "taban" ve "bugünkü S8 ürün tabanı" satırlarının yerine bunlar geçerlidir; §13'ün öbür satırları ve onun aynen koruduğu eski satırlar geçerli.

- **Taban:** main `91f62f49` (= origin/main; 22:1x'te push edildi) ya da sonrası. Öğleden sonra main'e girenler: **PK-4** (çapalı başvuru kanalı; `binary_reconstruction.enable_anchored_reference_matching`, öntanım kapalı) ve **T-1** (tip adımının ölçümü; `binary_reconstruction.tip_kapisi`, öntanım `eski`). İkisi de öntanımda ürün çıktısını değiştirmez. **Tam takım: 13 528 geçti / 74 atlandı / 0 kaldı** (`d2b19ec8` + belge). Worktree'n eski bir commit'teyse `git merge --ff-only main`; olmuyorsa (kendi commit'lerin varsa) DUR ve bildir, rebase / merge yapma.
- **S8 ürün tabanları (salt okunur):** bayrak kapalı `ANA/s8_taban_46847c4f/` (hazır; PK-4 ve T-1 bayrak kapalı çıktıyı değiştirmediği için bugünkü main için de geçerli), imza işleme açık (kol EV) `ANA/s8_EV_46847c4f/`. **3 Aralık'ın tabanı `ANA/s8_taban_716ae688` SİLİNDİ** (bugünküyle bayt eşit ölçüldü): eski metinlerde geçen o yol yerine `s8_taban_46847c4f` kullanılır. Sabit ürün ağaçları `~/karadul_olcum/urun-46847c4f` (PK-4 / T-1 öncesi) ve `urun-4bea186d` (PK-4 dahil, T-1 hariç).
- **Bu dilim, aynı anda en çok 3 ajan.** Ghidra kuyruğu iki yuva; ana oturumun doğrulama koşuları da kuyrukta (`ANA`).
- **Worktree veri bağları SİLİNMEZ (yeni kural; öğleden sonra iki ajan bu silmede izin onayına takılıp 10 – 43 dk bekledi):** testler için worktree'ne açtığın sembolik bağları (`vendor`, `sigs`, `signatures*`, `sigs_macos_system.json`, `scripts/node_modules`) iş bitince `rm` / `unlink` / `git clean` ile TOPLAMA; izlenmeyen dosya olarak bırak, `## Ayak izi`'ne tek satır yaz. Dosyaları adıyla stage et (`git add -A` / `git add .` yok). Koşu kökündeki ara ürün temizliği bir kez denenir; komut 2 dakika içinde sonuç vermezse ya da reddedilirse yeniden deneme, başka yoldan silme: kalan yolları ve boyutu dönüş mesajına yaz ve dön.
- **Ölçüm betiği yazan paket:** çıktı kökünü silen / üstüne yazan her betik, çıktı kökünün girdi kökünden (S8 tabanı, `ANA/`) farklı ve onun dışında olduğunu denetler (`urun_onsoz_olc.py`'deki "çıktı dizini girdi kökünün içinde olamaz" denetimi gibi).
- **Disk:** boş alan 22:15'te 284 GB (dolu 682 GB). 5 GB sınırı aynen.

| Paket (5 Aralık akşam) | Yazabileceği dosyalar (tam liste gönderim metninde) |
|---|---|
| GK-V2 (sürdürülüyor; kendi dalında) | `karadul/pipeline/steps/geri_kurma.py`, `karadul/reconstruction/gerikurma/{birim,saplama}.py`, `tests/test_gk_v2_urun.py`, `tests/test_gk_m1_birim.py`, `scripts/arge/gerikurma/veri_baglama_olc.py`, `scripts/measurement/mutation_specs_gk_{v2,m1}.json`, `gerikurma/GK-V2*.md`, yama `GKV2__config.py.patch` |
| S-1 | `karadul/ghidra/imza_isleme.py` (yalnız yeni dar işlev), `karadul/ghidra/headless.py` (yalnız imza bayraklarının okunduğu blok), yeni `tests/test_s1_stack_chk_imzasi.py`, yeni `scripts/arge/gerikurma/stack_chk_olc.py`, `scripts/measurement/mutation_specs_s1.json`, `gerikurma/S-1*.md`, yama `S1__config.py.patch` |
| PK-4b | `scripts/measurement/urun_olc.py`, yeni `scripts/measurement/kod_adi.py`, `karadul/core/output_formatter.py` (yalnız temiz ad haritası ve dizinin `ad` alanı), yeni `tests/test_pk4b_son_ad.py`, `scripts/measurement/mutation_specs_pk4b.json`, `kimlik/PK-4b*.md`, yamalar `PK4b__*.patch` |

Üç paketin dosya kümeleri kesişmiyor. PK-4b `function_index.json`'ın `ad` alanının DEĞERİNİ değiştirebilir (yalnız birleştiricinin ad uyguladığı koşularda); şema ve `birim` / `dosya` alanları değişmez, GK-V2'nin okuduğu alanlar yerinde kalır.
