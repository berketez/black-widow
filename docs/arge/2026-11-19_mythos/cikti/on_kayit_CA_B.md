# ÇA-B — ön kayıt (ölçümden ve ürün kodundan önce)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/CAB.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.2; girdi sözleşmesi `cikti/CA-A.md` "ÇA-B için notlar". Taban main `1d90a683`. Yazıldığı an: 2026-11-30 10:4x; bu commit'e kadar ürün kodu değişmedi, hiçbir ölçüm koşulmadı.

## Yöntem (ölçümden önce sabit)

- **Yeniden oynatma** (P18 / GK-B yöntemi, Ghidra'sız): `CProjectBuilder(Config()).build(<ws>/reconstructed/annotated, <çıktı>, workspace=<salt okur vekil>)`. Girdiler salt okunur: S8'in 8 çıktısı `ANA/s8_taban_534e252b/<anahtar>` ve Ollama kabul `ANA/ollama_kabul` (girdi dizini `annotated`; ikisinde de var).
- **Taban ↔ sonra:** aynı betik önce taban commit'inin (`1d90a683`) koduyla, sonra bu paketin koduyla koşulur. Mutlak yol farkı (`compile_commands.json`, `.vscode/c_cpp_properties.json`) karşılaştırmayı kirletmesin diye iki kol da AYNI çalışma yoluna kurulur ve kurulumdan sonra kendi dizinine taşınır (`CAB/oynat/<anahtar>` → `CAB/taban/<anahtar>` / `CAB/sonra/<anahtar>`). Bu yüzden "bilinen fark" listesi yok: beklenen tek fark `function_index.json`'ın varlığıdır.
- **Okuyucu kıyası:** ürünün köken kaydı okuyucusu ile `scripts/measurement/agac_olc.py` `koken_kayitlari`, ÇA-A'nın yedi girdisinde (Ollama kabul, Ollama blok açıklaması kapalı, terminal-notifier ×2, Rectangle, tmux Mach-O, zstd) ve bu paketin dokuz girdisinde adres adres karşılaştırılır.
- **Çapraz denetim:** `agac_olc.agac_oku` (sonra kolunun `src/` ağacından adres başlıklarıyla) + çekirdeğin `agac_sayimi` ↔ dizin dosyasının `dosya` alanı ve `sayim`'ı.

## Kabul cümlesi (tasarım §9.2, aynen)

"S8'in 8 ikilisi + Ollama kabul çalışma alanında `CProjectBuilder`'ı kayıtlı `reconstructed/annotated` girdisiyle yeniden oynat (P18'in yöntemi): `function_index.json` dışındaki bütün kaynak ve başlık dosyaları tabanla bayt eşit (bilinen iki fark hariç: mutlak yollu `compile_commands.json`, algoritma sonucu verilmediği için `algorithms.md`). Dizindeki fonksiyon sayısı = `project_functions_total`; `dosya` alanı boş olmayan her kaydın dosyası diskte var ve o adres başlığını taşıyor."

(Bu pakette taban da yeniden oynatmadır; iki kol da aynı yolda kurulduğu ve ikisine de algoritma sonucu verilmediği için iki "bilinen fark" kıyasa girmez.)

## Hipotezler

| No | Beklenti | Eşik |
|---|---|---|
| H1 | Dokuz girdide `function_index.json` dışındaki dosyalar tabanla bayt eşit (bütün proje ağacı: `src/`, `include/`, `analysis/`, derleme dosyaları, `.vscode`, `.clangd`, `README.md`) | değişen dosya 0 / 9 girdide; yalnız-sonra dosyası tam olarak `function_index.json` |
| H2 | Dizindeki işlev sayısı (`sayim.fonksiyon`, `dosya` dolu kayıtlar) = kurulumun `functions_total` (`project_functions_total`); her `dosya` dolu kaydın dosyası diskte var ve o adresin `// Address:` başlığını taşıyor | 9 / 9 girdide eşit; diskte olmayan / başlığı tutmayan kayıt 0 |
| H3 | İki ardışık koşuda (`PYTHONHASHSEED` 0 ve 12345) dizin dosyası bayt eşit | 9 / 9 |
| H4 | Çekirdekle çapraz denetim: `agac_olc.agac_oku` adres → yol eşlemesi ile dizinin adres → `dosya` eşlemesi adres adres aynı; `sayim` (fonksiyon, dosya, dizin, adı addan gelen, birleşik, en uzun yol) `agac_sayimi` ile aynı | fark 0 / 9; Ollama kabulde işlev 13 688, dosya 13 157 (ÇA-A tam ölçüm tablosu) |
| H5 | `ad_kodda_yok` (dizine yazılacak ad o birimin kodundaki işlev tanımının adı değil) | TAHMİN 0 (ÇA-A'nın yedi girdisinde ve bu paketin dokuz girdisinde). Sıfır çıkmazsa sayı ve örnek adresler yazılır; beklenti silinmez |
| H6 | Mutant ≥ 6, hepsi ölür; `tests/test_p18_cikti_agaci.py` ve `tests/test_c_project_builder_saglamlik.py` değişmeden geçer | ≥ 6 / hepsi öldü |
| H-ek-1 | Ürün okuyucusu ↔ `koken_kayitlari`: adres başına aynı `AdKaydi` (ad, etiket, güven, kaynak, kanal, özgün ad) | ÇA-A'nın yedi girdisi + bu paketin dokuz girdisi: fark 0 |
| H-ek-2 | `dosya: null` kayıt (ad uygun, ağaçta adres başlığı yok): Ollama kabul 5 (ÇA-A'nın sayısı), S8'in 8 çıktısı 0. Tembel kip kaydı: 0 (girdilerin hiçbirinde `static/tembel_durum.json` yok) | aynen |
| H-ek-3 | Dizin dosyasının boyutu: Ollama kabul TAHMİN 6–10 MB (ÇA-A'nın `ad` düzeni dizini 8,3 MB); S8 çıktıları < 2 MB | bilgi; hüküm yok |

## A-42 küçük sınama (önce yalnız `debian/coreutils/cat`)

Beklenti: taban ↔ sonra yalnız `function_index.json` farkı; dizinde işlev 296 (= ANA raporundaki `project_functions_total`), `dosya` dolu her kaydın dosyası diskte ve başlığı tutuyor; `ad_kodda_yok` 0. Tutmazsa sekiz + Ollama koşulmaz, neden ayrılır.

## Bilinen ürün davranışı değişikliği (ölçümden önce yazıldı)

`function_index.json` kurulum defterinden (`_BuildLedger`) yazılır; dolayısıyla kurulumun `files_written`'ı ve ondan beslenen rapor alanı `project_files` 1 artar. Gerekçe: `tests/test_c_project_builder_saglamlik.py` (`files_written == diskteki dosya sayısı`) ve `scripts/measurement/saglamlik_denetle.py` (`proje_dosya`: rapor = disk) bu eşitliği bekliyor; sayacı dışarıda bırakmak rapor ile diski ayırırdı (yalan sayaç). Gönderim hükmü 9 ("var olan hiçbir rapor alanı değişmez") ile çelişki ana oturuma yazılır.
