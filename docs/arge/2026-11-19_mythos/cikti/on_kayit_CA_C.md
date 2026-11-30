# ÇA-C — ön kayıt (ölçümden ve ürün kodundan önce)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/CAC.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.3; bağlayan notlar `cikti/CA-B.md` "ÇA-C için notlar", `cikti/CA-A.md` notları 6 ve 7. Taban main `9f8b49c6` (ÇA-B main'de). Yazıldığı an: 2026-11-30 11:3x; bu commit'e kadar ürün kodu değişmedi.

Kod yazılmadan önce koşulan iki şey (ürün kodu tabanınki; sonuçları bu belgede beklenti olarak kullanılır, hüküm değildir):

1. **Taban kolu** (`dizin_olc.py oynat --kol taban`, taban `9f8b49c6`'nın koduyla; `CAC/taban/`): 14 girdinin 14'ünde kurulum başarılı, `functions_total` = `index_functions` (cat 296 … Ollama kabul 13 688; ÇA-A'nın öbür beş girdisi 13 554, 394, 394, 3 091, 2 821). Bu kol "bayrak kapalı = ÇA-B" ağacıdır (H1'in tabanı).
2. **Çekirdeğin öngörüsü** (`agac_olc.py --dizin-yaz`, ANA çıktı ağacı `out/src/src` + `out/naming_map.json`, salt okur; `CAC/ozet/agac/`): `ad` düzeninde her girdinin dizin dosyası. H2'nin kıyas tarafı. Öngörülen sayılar aşağıdaki tabloda.

## Yöntem (ölçümden önce sabit)

- **Yeniden oynatma** (ÇA-B'nin yöntemi, Ghidra'sız): `dizin_olc.py oynat` bütün kolları AYNI çalışma yoluna kurup kendi dizinine taşır; mutlak yollu dosyalar kollar arasında aynı kalır. `ad` kolu için tek ek: `oynat --duzen ad` (kurucunun yapılandırmasında `binary_reconstruction.cikti_agaci_duzeni = "ad"`; `config.py`'ye yazılmaz, yama ayrı).
- **Girdiler (salt okunur):** S8'in 8 çıktısı `ANA/s8_taban_534e252b/<anahtar>`, Ollama kabul `ANA/ollama_kabul`; ÇA-A'nın öbür beş girdisi (`ANA/ollama_ba_kapali`, `PUV6b/acik/hedef/{terminal-notifier,Rectangle}`, `PUV5/urun/acik/mac/{terminal-notifier,tmux}`). Toplam 14.
- **Kollar:** `taban` (kod değişmeden önce), `kume` (bu paketin kodu, bayrak kapalı), `ad` (`PYTHONHASHSEED=0`), `ad2` (`PYTHONHASHSEED=12345`).
- **İçerik özeti (tasarım §7):** her kolda dizin dosyasındaki her `dosya`'nın sha256'sı adrese eşlenir; `kume` ↔ `ad` adres adres karşılaştırılır. Birleşik dosyalar dosya düzeyinde (aynı adresin dosyası iki kolda aynı içerikte mi).

## Kabul cümlesi (tasarım §9.3, aynen)

"Yeniden oynatmada (Ollama kabul, terminal-notifier, Rectangle, tmux, zstd) `ad` düzeninin dizin dosyası `agac_olc.py`'nin öngördüğü yollarla birebir aynı; `_check_placement` ihlali 0; `kume` ↔ `ad` adrese göre içerik özeti eşit; bayrak kapalıyken ağaç ÇA-B'ninkiyle bayt eşit. Sınıf dizini doğruluğu docker-compose'un sembollü kopyasında ölçülür (yalnız rapor; hüküm ÇA-H'de)."

(Son cümle bu pakette **ölçülmez**: gönderim metni ölçümü yeniden oynatmayla sınırlıyor, docker-compose sınama ikilisi ve kayıtlı çalışma alanı yok. Ölçülmedi diye yazılacak.)

## Hipotezler

| No | Beklenti | Eşik |
|---|---|---|
| H1 | Bayrak kapalıyken (öntanım `kume`) 14 girdide ağaç taban (ÇA-B) koluyla bayt eşit; `function_index.json` dahil | değişen 0, yalnız bir kolda dosya 0; 14 / 14 (gönderimin "dokuz"u + ÇA-A'nın beşi) |
| H2 | `ad` kolunda kurulum başarılı, `_check_placement` ihlali 0 (eksik, çift, başıboş dosya, dizin denetimi); dizin dosyasının adres → `dosya` eşlemesi çekirdeğin öngörüsüyle (`CAC/ozet/agac/indeks/`) adres adres aynı | yolu farklı adres 0 / 14. Ollama kabul: dizin 290, en kalabalık dizin `go/standart/runtime` 1 485, adı addan gelen dosya 11 469 / 13 157, çakışma 115 grup / 232 üye, kısaltma 68, en uzun yol 180 |
| H2-b | Yolu değişen işlev (çekirdeğin `yolu_degisen`) | cat 0, sort 0, tree 0, sqlite3 0, htop 0, debian/tmux 96, zstd 0, mac/tmux 148, Ollama kabul 10 602; `ollama_ba_kapali` 10 602, terminal-notifier (üst veri açık) 32, terminal-notifier (PUV5) 0, Rectangle 306, tmux (PUV5) 148 |
| H3 | `kume` ↔ `ad` adrese göre içerik özeti eşit | istisna listesi boş (14 / 14). Tek bilinen istisna olasılığı: içinden işlev çekilen birleşik dosya (H5 0 ise yok). Dosyanın kendi yolunu ya da komşu başlığı anan satır kaynaklarda yok (kaynaklar yalnız `types.h` içeriyor; tasarım §11) |
| H4 | İki ardışık `ad` koşusu (tohum 0 ve 12345) ağaç ve dizin bayt eşit | 14 / 14 |
| H5 | Birleşik dosyadan çıkan işlev (uygun adlı küçük işlev kendi dosyasını alır, tasarım §3.0) | 14 girdinin 14'ünde 0 (çekirdeğin öngörüsü: öngörülen dizinde `birlesik` ve yolu değişen kayıt 0; tasarım §7 "yedi çıktıda 0"). Sıfır çıkmazsa sayı ve adresler yazılır |
| H6 | Düşüş (gönderim hükmü 7): `ad` düzeninde yol planı ya da dizin kurulamazsa ağaç `kume` düzeninde kurulur, neden hata listesinde, dizin `duzen: "kume"` + `dusus_nedeni` taşır | birim testiyle gösterilir: (a) çekirdeği hata verdiren yapay girdi, (b) çekirdeğin göremediği gerçek çakışma (adressiz birimin dosyası ile addan türemiş yol); ikisinde de ihlal 0, ağaç `kume` koluyla aynı |
| H7 | Mutant ≥ 8, hepsi ölür; `test_p18_cikti_agaci.py`, `test_c_project_builder_saglamlik.py`, `test_ca_b_dizin.py` değişmeden geçer; `test_ca_a_yol.py`'de yalnız tek tanım testi değişir | ≥ 8 / hepsi öldü; üç dosya değişmeden |
| H-ek-1 | `ad` kolunda `yolu_degisen = 0` olan girdilerde (cat, sort, tree, sqlite3, htop, zstd, terminal-notifier PUV5) ağaç `kume` koluyla `function_index.json` dışında bayt eşit (başlık adı, harita ve README dizinden üretilse de, hiçbir işlev taşınmadığında metin aynı) | 7 / 7; tutmazsa fark dosya dosya yazılır |
| H-ek-2 | Derleme dosyaları (`Makefile`, `CMakeLists.txt`, `compile_commands.json`; hüküm 12): `ad` kolunda üreticiler değişmeden yeni yolları listeler (`compile_commands.json`'daki kaynak listesi = diskteki `src/**/*.c`; `Makefile` ve `CMakeLists.txt` kaynakları özyinelemeli bulduğu için iki kolda bayt eşit) | 14 / 14 |

## A-42 küçük sınama

Önce `debian/coreutils/cat`: `kume` kolu taban ile bayt eşit (dizin dahil); `ad` kolu kuruluyor, ihlal 0, yolu değişen 0 (öngörü), ağaç `kume` koluyla dizin dışında bayt eşit. Sonra terminal-notifier (üst veri açık): yolu değişen 32, dizin 10 → 12, ihlal 0, çekirdeğin öngörüsüyle yolu farklı 0. Tutmazsa geri kalanı koşulmaz, neden ayrılır.

## Ölçümden önce bilinen davranış (bilgi)

- `ad` düzeninde dizin başına bildirim başlığı: `kume` dizinleri bugünkü adını korur (`include/subsystem_<küme>.h`), dil dizinleri `include/<grup, / yerine __>.h` (hüküm 9). Bu yüzden `ad` kolunda başlık sayısı değişir; içerik kuralı (P18) aynı.
- `ad` düzeninde `analysis/subsystem_map.md` ve `README.md` dizinden üretilir: yolu değişen işlev olan girdide iki dosya `kume`'dan farklıdır (beklenen). H-ek-1 yalnız yolu değişen 0 olan girdiler için bayt eşitlik bekler.
