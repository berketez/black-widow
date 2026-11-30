# GK-D4 — K1'de belgeli dönmez hedef kabulü ve arm64e saplama çözücüsü (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD4.md`. Taban main `2f06699b` (dal `worktree-agent-a39dfa0851d6c1898`). Ön kayıt: `GK-D4_on_kayit.md` (`369b90b4`). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD4/` (+ A kümesi çıktısı `GKD/gkd4_aday/`). Sert son 13:20.

## Durum

| Adım | Durum |
|---|---|
| 1. Ön kayıt | bitti (`369b90b4`, 11:42) |
| 2. Kalem 4 (saplama) | bitti (`a108a9b7`, 11:44) |
| 3. Kalem 1 (dönmez hedef) | bitti (`1d4a7920`, 11:49) |
| 4. Küçük sınama | bitti (11:51 – 11:52) |
| 5. Dondurulmuş kümeler | bitti (11:58 – 12:05; aşağıda "Ölçüm yolu"ndaki sapma) |
| 6. A kümesi | bitti (12:05 – 12:09) |
| 7. Mutasyon | bitti (82 / 82 öldü, 12:13; ilk koşuda 81 / 82, düzeltme `3158f9fc`) |
| 8. Tam takım | bitti (11 935 / 28 / 0; 12:13 – 12:24) |

## Kalemler

- **Kalem 4 — arm64e saplaması (`a108a9b7`).** `BagliCozucu.yuva_adi`'nin saplama taraması, `adrp`'den sonra ve `ldr`'den önce Rd [4:0] ya da Rn [9:5] alanı sayfa yazmacı olan bir komut görürse `None` döner (yazan komut: `add`, `sub`, `mov`, yazmaca yükleme; geri yazmalı adresleme Rn'den). Bilerek geniş tutuldu: yalnız güvenli yöne gider (`None` → hedef eşlenemedi → `hükümsüz`). Düz saplama (`adrp`; `ldr`; `br`) ve araya başka yazmaca dokunan komut girmiş saplama eskisi gibi çözülür. Test +6 (`TestGKD4Saplama`), mutant +2.
- **Kalem 1 — belgeli dönmez hedef (`1d4a7920`).** `sonlandiriciyla_biter(g)`: son sözcük sonlandırıcıysa ya da `donmez_cagriyla_biter(g)` bir başvuru döndürüyorsa `True`. `donmez_cagriyla_biter`: son sözcük `bl`; son sözcüğe dokunan tek başvuru, türü `dal26`, uzunluğu 4; hedef `adlı_genel`, ek 0, `Hedef.donmez_ice_aktarim`. Bu işaret okuyucuda konur: simge **tanımsızsa** (`Simge.tanimsiz`: Mach-O `N_UNDF` ve değer 0 — değerli `N_UNDF` ortak simgedir; ELF `SHN_UNDEF`) ve `belgeli_donmez_ad(ham ad, Nesne.bicim)` doğruysa; bu işlev `imza_tablosu.c_adi`'yi nesnenin biçimiyle çağırır, sonucu `imza_tablosu.DONMEYEN_ADLAR`'da arar (küme içe aktarıldı, kopyalanmadı; 12 ad). Bağlı kipte `_bagli_sonlandiriciyla_biter`: ya iki tarafın son sözcüğü sonlandırıcıdır ya da aday yukarıdaki koşulla biter VE özgündeki aynı son `bl`'nin hedef adresi `yuva_adi` ile çözüldüğünde adayın ham simge adını verir (`_yuva_es`). Ad haritası bu denetimde kullanılmaz; hedef eşlemesi (`esle`) ayrıca ve değişmeden geçerli. `komut_eş`, maskeler, hedef eşleme, parça karşılaştırması değişmedi.
  - **Dosyanın izin verilen bölgesinin dışına taşan iki ek (zorunlu veri):** kural "hedef simgesi tanımsız olmalı" diyor ama `Hedef` ve `Simge` bunu taşımıyordu; `Simge.tanimsiz` (iki okuyucuda birer satır) ve `Hedef.donmez_ice_aktarim` (`_hedef_kur`'un `adlı_genel` satırı) eklendi. İkisi de öntanımlı `False`; hedef eşlemesi (`hedef_karsilastir`, `esle`) bu alanlara bakmaz (ölçüm: kalem 1'de sonlandırıcı dışındaki hiçbir hücre değişmedi).
  - Test +24 (`TestGKD4DonmezHedef` 10, `TestGKD4Bagli` 7, `TestGKD4Derleyiciyle` 7; parametreliler ayrı sayılır). Kabul edilen her durum: sentetik; derlenmiş Mach-O `_abort`, `_exit`, `___stack_chk_fail` (`-fstack-protector-all`), soğuk parça `_abort` ile; ELF `abort`, `exit`; bağlı dylib saplamasıyla `_abort`. Edilmeyen her durum ayrı testte: `blr`; başvurusuz `bl`; tür `dal26` değil; iki başvuru; `bl` son sözcük değil; ekli hedef; yerel (`static`) hedef; işaretsiz (tabloda olmayan) içe aktarım; derlenmiş `_hata` ve `_FUN_100001234`; aynı birimde tanımlı `abort` (Mach-O ve ELF); Mach-O'da öneksiz `abort` simgesi (`__asm__` etiketi); ELF'te `_abort`; ortak simge tanımsız sayılmaz; bağlı kipte çıktının ad haritası program içi işleve `abort` demiş (hedef eşlemesi eş, kural reddeder — sentetik ve derlenmiş dylib); ad haritası saplamayı gösterse de yuvanın adı denetlenir; yuva başka ada bağlı (`geçmedi`); `__exit` ↔ `_exit` (ikisi de dönmez ama ayrı işlev: `geçmedi`); arm64e saplamasında `hükümsüz` (kalem 4 ile birlikte). Mutant +15. Eski `gkd3_i5_bagli` mutantının `find` metni bayatladı (çağrı satırı değişti), düzeltildi.
- **Test düzeltmesi (`3158f9fc`).** İlk tam mutasyon koşusunda (12:09 – 12:11) `gkd3_i8_br` ("saplama taraması br'den sonra da sürer") **hayatta kaldı** (81 / 82): testteki `adrp x16; br x16; ldr x16, [x16, #8]` durumunu artık kalem 4'ün ara komut denetimi de yakalıyor (`br x16`'nın Rn'i sayfa yazmacı). Ürün davranışı doğru (iki denetim de `None` veriyor); testin ayırt etme gücü düştü. `TestGKD3Yuva::test_saplama_taramasi`'na sayfa yazmacına dokunmayan `br x17` satırı eklendi; ikinci koşu 82 / 82.

## Küçük sınama (A-42; 11:51 – 11:52, `uptime` yük 4,89 / 5,71 / 6,25 → 6,36; yük altında)

- `kume_kucuk_tree`, üç sürüm hücre hücre (`GKD4/gecis_kucuk.json`, 41,3 sn): taban sürüm GK-D3'ün sayılarını birebir verdi (P(c) 414 / 500, 86 `hükümsüz`; P(a) 262; N1 0 / 90; N2 0 / 57). Kalem 4: hiçbir hücre değişmedi. Kalem 1: P(c) 51 ve P(a) 31 hücre `hükümsüz (işlev sonlandırıcıyla bitmiyor)` → `geçti`; başka geçiş yok. **N1 0 / 90, N2 0 / 57.**
- Resmî sayı (`k1_olc.py cift`, `GKD4/kucuk_son.json`): P(c) 465 / 500 `geçti`, 0 `geçmedi`, 35 `hükümsüz`.
- A kümesinden `debian/cat` (`GKD/gkd4_aday/debian__cat`, 2,4 sn): `geçti` 1 / 34 derlenebilen (GK-D3 ile aynı). Beklentiyle uyumlu: büyük ölçüme geçildi.

## Ölçüm yolu

- Resmî sayılar `k1_olc.py cift` ile (değişmedi); hücre hücre geçiş `GKD4/gecis_olc.py` ile (GK-D3'ün betiğinin kopyası; sürümler `2f06699b` taban, `a108a9b7` kalem 4, `1d4a7920` kalem 1, `git show` ile `GKD4/surumler/`'e çıkarıldı; yalnız `bayt_eş`). Geçiş betiği ayrıca "neden" değişimini de sayar (`hükümsüz (parça …)` → `hükümsüz (işlev …)` gibi), `geçmedi` → `geçti` ve ön kaydın hücre kuralına aykırı geçişi (`izinsiz_hucre`) ayrı listeler, H5 sayımlarını yapar.
- Karşılaştırıcı sha256 (ölçülen kod): `451a94bdf3b5ab5772ea11742ba5375ab93ae541fbb0662ad648451eca39e2a5` (HEAD `1d4a7920` / belge commit'i `256f732e`; `3158f9fc` yalnız testi değiştirdi).
- **Sapma (ölçüm düzeni):** 11:52'de arka planda başlatılan ilk koşu (`kos_son.sh`) sınama kümesinde `k1_olc.py` nesne dosyası açarken (`open`, `/usr/bin/sample` ile görüldü) 5 dakikada bitmedi; 11:57'de durduruldu. İkinci denemede geliştirme kümesi yine yavaşladı (12:02'de durduruldu); `GKD4/izle.py` (20 sn'de bir yığın dökümü) ile yeniden koşuldu ve 119 sn'de bitti: takılma değil, yük altında yavaş dosya açma (yük 7–9; o sırada başka ajanlar derliyordu). Resmî sayılar ön planda 11:58 – 12:05 arası alındı: sınama 33,9 sn, geliştirme 119,1 sn, ek 20,3 sn (`uptime` 11:58 yük 9,01 / 7,04 / 6,65; 12:04 yük 8,93 / 8,64 / 7,61; yük altında). `GKD4/tani.json` yalnız sqlite3'le yapılmış tanı koşusudur (resmî değil).
- Önceki sürümün kayıtlarıyla denetim: taban sürümün geçiş ölçümü ana oturumun GK-D3 doğrulamasıyla (`ANA/dogrulama/gkd3/{sinama,gelistirme,ek}.json`) her kümede P(c), P(a), N1, N2 sayılarında birebir aynı; A kümesinde `GKD/ana_dogrulama_gkd3` ile aynı (mac 253, Debian 184 / 1 `hükümsüz`).

## H1 — N1 / N2 kabulü (asıl hüküm)

| Küme | N1 kabul | N2 kabul |
|---|---|---|
| küçük (tree) | **0 / 90** | **0 / 57** |
| sınama (sqlite3 + redis) | **0 / 740** | **0 / 218** |
| geliştirme (tree + libzstd) | **0 / 707** | **0 / 142** |
| ek (tree + sqlite3 + redis) | **0 / 1 098** | **0 / 283** |

Üç sürümün hepsinde, dört kümede kabul 0. `komut_eş` bileşimleri de aynı (resmî çıktı). **H1 tuttu; kural geri alınmadı.**

## H2, H3 — P(c) (aynı derlemenin çiftleri)

| Küme | `geçti` GK-D3 → GK-D4 | geri kazanılan (`hükümsüz` → `geçti`) | ön kayıt aralığı | `geçmedi` | `hükümsüz` kalan |
|---|---|---|---|---|---|
| küçük | 414 → **465** / 500 | **51** (işlevin sonu 51) | 20–86 | 0 | 35 |
| sınama | 1 895 → **2 031** / 2 200 | **136** (işlevin sonu 113, parçanın sonu 23) | 60–240 | **0** | 169 |
| geliştirme | 1 510 → **1 608** / 1 655 | **98** (90, 8) | 40–140 | **0** | 47 |
| ek | 2 364 → **2 551** / 2 755 | **187** (164, 23) | 80–320 | **0** | 204 |

- Program başına P(c) `geçti` (GK-D3 → GK-D4): sqlite3 1 018 → 1 068 / 1 100, redis 877 → 963, tree 469 → 520 / 555, libzstd 1 041 → 1 088.
- GK-D3'te İ-5'in bedeli olan hücrelerin geri kazanılan payı: küçük 51 / 86, sınama 136 / 297, geliştirme 98 / 145, ek 187 / 383.
- P(a)'da geri kazanılan: küçük 31, sınama 36, geliştirme 34, ek 67. P(b) değişmedi.
- **Hâlâ `hükümsüz` kalanların dökümü (P(c)):** sonlandırıcı nedeniyle küçük 35, sınama 161, geliştirme 43, ek 196; geri kalanı İ-9'un "hedef eşlenemedi"si (sınama 8, geliştirme 4, ek 8; değişmedi). Sonlandırıcı nedeniyle kalanların hepsi program içi hedefe `bl`:
  - **işlevin kendi sonu, kendi soğuk parçasına `bl`** (`_dictRehash.cold.1` türü; parça artık dönmez çağrıyla bittiği için `geçti`, ama işlevin kendisi parçaya `bl` ile bitiyor): sınama 152, geliştirme 8, ek 152, küçük 0. Bu hücreler GK-D3'te `hükümsüz (ayrılmış parça hükümsüz: …)` idi; nedeni `hükümsüz (işlev sonlandırıcıyla bitmiyor)`'a döndü (hüküm aynı).
  - **parçanın sonu, program içi `_OUTLINED_FUNCTION_N`'e `bl`**: küçük 35, sınama 9, geliştirme 35, ek 44.
  - Tabloda olmayan içe aktarım, `blr`, `nop`, koşullu dal: **0**. Ön kaydın saydığı "redis `_serverPanic` türü program içi dönmez çağrı" kalan hücrelerde görülmedi.
- **H2 tuttu** (dört küme aralıkta). Kalanların nedeni ön kayıtta "program içi dönmez çağrı, soğuk parçanın program içi hedefe `bl`'si, tabloda olmayan içe aktarım" diye yazılmıştı: program içi hedef **tuttu**; "tabloda olmayan içe aktarım" **tutmadı** (0); baskın neden ön kayıtta açıkça adı geçmeyen "işlevin kendi soğuk parçasına `bl`"si.
- **H3 tuttu:** P(c) `geçmedi` dört kümede, üç sürümde 0.

## Yön kuralı (hücre hücre; önceki sürüm ↔ bu sürüm)

| Geçiş | küçük P(c) / P(a) | sınama P(c) / P(a) | geliştirme P(c) / P(a) | ek P(c) / P(a) |
|---|---|---|---|---|
| Kalem 4: herhangi bir değişim | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Kalem 1: `hükümsüz (işlev sonlandırıcıyla bitmiyor)` → `geçti` | 51 / 31 | 113 / 35 | 90 / 34 | 164 / 66 |
| Kalem 1: `hükümsüz (ayrılmış parça hükümsüz: işlev sonlandırıcıyla bitmiyor)` → `geçti` | 0 / 0 | 23 / 1 | 8 / 0 | 23 / 1 |
| Kalem 1: `hükümsüz (ayrılmış parça …)` → `hükümsüz (işlev sonlandırıcıyla bitmiyor)` | 0 / 0 | 152 / 36 | 8 / 0 | 152 / 36 |
| Başka herhangi bir hücre (P(b), N1, N2 dahil; başka neden) | 0 | 0 | 0 | 0 |
| `geçmedi` → `geçti` | 0 | 0 | 0 | 0 |

A kümesi (derlenebilen 1 631 işlev; işlev hükmü ve profil başına hüküm): kalem 4'te 0, kalem 1'de 0 değişim. **Y tuttu.**

## H4 — A kümesi (girdi `ANA/s8_taban_534e252b`, 8 çıktı; `bayt_eş`)

Koşu `GKD4/kos_aday.sh` (`k1_olc.py aday` → `GKD/gkd4_aday/`, 62 MB; 12:05:48 – 12:07:44; geçiş ölçümü 12:07 – 12:09, 93,8 sn; `uptime` 12:09 yük 6,50 / 7,40 / 7,31; yük altında). Özgün ikililer çalıştırılmadı. Derlenebilen işlev sayıları GK-D3 ile aynı (mac/tmux 546, Debian 1 085).

| | GK-D3 (`GKD/gkd3_aday`, ana doğrulama `GKD/ana_dogrulama_gkd3`) | GK-D4 (`GKD/gkd4_aday`) |
|---|---|---|
| mac/tmux `geçti` / `geçmedi` / `hükümsüz` | 253 / 293 / 0 | **253** / 293 / 0 |
| Debian (7 ikili) `geçti` / `geçmedi` / `hükümsüz` | 184 / 900 / 1 | **184** / 900 / 1 |

- Debian ikili başına `geçti`: cat 1, sort 11, tree 4, htop 16, sqlite3 6, zstd 90, tmux 56.
- `hükümsüz` → `geçti` olan işlev: **0** (profil düzeyinde de 0 değişim). A kümesinde sonlandırıcı nedeniyle `hükümsüz` olan aday hiçbir düzeyde yok; adayı belgeli dönmez içe aktarıma `bl` ile biten işlev 1 (mac/tmux; hükmü `geçmedi`, kuraldan önce veriliyor).
- **H4 tuttu.**

## Saplama düzeltmesinin etkisi (S)

Dondurulmuş kümelerde 0 hücre (nesne ↔ nesne kipi saplama çözmüyor); A kümesinde profil düzeyinde 0 değişim (mac/tmux'ta `__auth_stubs` yok — GK-D3 okudu; Debian PLT girdilerinin dizilişi bu pakette ayrıca okunmadı, yalnız etkisi ölçüldü). **S tuttu.** Yapay saplamayla test: GK-D3'ün taraması `adrp x17; add x17, x17, #8; ldr x16, [x17]; braa` saplamasında sayfanın ilk yuvasının adını (`_exit`) veriyordu; şimdi `None`.

## H5 — kuralın N1'de sınanması

| Küme | N1 mutantı | kural devrede (A tarafı ya da parçası belgeli dönmez çağrıyla bitiyor): mutant / hücre | bu hücrelerden taban sürümde `hükümsüz (sonlandırıcı)` olan (kuralın hükmü belirlediği) | hedefli mutant (çağrıdan önceki kod bozuk) | hedefli kabul |
|---|---|---|---|---|---|
| küçük | 90 | 14 / 255 | **0** | 14 | **0** |
| sınama | 740 | **151 / 2 700** | **0** | **68** | **0** |
| geliştirme | 707 | **81 / 1 530** | **0** | **77** | **0** |
| ek | 1 098 | 203 / 3 700 | **0** | 119 | **0** |

- "Kural devrede" hücrelerinin son hükmü: hepsi `geçmedi` (sınama: boyut farklı 2 358, bayt farklı 261, başvuru yerleşimi farklı 77, hedef farklı 4).
- "Hedefli": aynı profilde A ve mutant nesnesinin ikisi de belgeli dönmez çağrıyla bitiyor ve son sözcükten önceki maskeli baytlar farklı (çağrıdan önceki kod bozuk). Sınama + geliştirme (ayrık programlar) 145 ayrı mutant ≥ 30; hepsi 25 hücrede `geçmedi` (boyut / bayt / başvuru yerleşimi farklı); kabul 0.
- **Dürüst okuma:** kuralın devrede olduğu N1 hücresi çok (sınama 2 700) ama **kuralın hükmü belirlediği N1 hücresi 0**: her mutant, baytları ya da boyutu sonlandırıcı denetiminden önce farklı çıktığı için `geçmedi` aldı. Yani "N1'de 0" bu kuralın yanlış kabul üretmediğini mutantlarla **sınamıyor**; yalnız kuralın var olan farkları örtmediğini gösteriyor. Kuralın doğruluğu iki şeye dayanır: (1) baytlar ve çağrı hedefi aynıysa farklı olabilecek tek şey dönmez çağrıdan sonraki koddur ve belgeli dönmez işlev dönmediği için o kod ulaşılmazdır (`DONMEYEN_ADLAR` GK-KT'nin belgeli kümesi); (2) hedefin gerçekten o içe aktarım olduğu (nesne kipinde tanımsız simge + ad; bağlı kipte özgünün yuvası). (2)'nin yanlış kabul yolları testlerde gösterildi ve mutantlarla korunuyor; (1) bir varsayımdır ve etikete yazılacak "çağrılanın davranışı" varsayımının (K1_INCELEME varsayım 2) parçasıdır.
- Ön kayıt: H5a TAHMİN'i "N1 mutantlarının %3–15'i (sınama 20–110, geliştirme 20–100, ek 30–160)" — sınama 151 (%20) ve ek 203 (%18) **tutmadı** (beklenenden çok), geliştirme 81 tuttu; "kuralın belirlediği hücre 0–30" **tuttu** (0). H5b (≥ 30 hedefli, kabul 0) **tuttu**.

## H6 — mutasyon

`scripts/measurement/mutation_specs_gk_d.json`: **82 mutant (65 eski + 2 kalem 4 + 15 kalem 1), 82 / 82 öldü** (`GKD4/mutasyon.log`, 12:11:35 – 12:13:15). İlk koşu (12:09 – 12:11) 81 / 82: `gkd3_i8_br` hayatta kaldı (yukarıda "Test düzeltmesi"); test düzeltildi, ikinci koşu temiz; `git diff` temiz. Bayatlayan eski `find`: `gkd3_i5_bagli` (düzeltildi). `karsilastir_komut.py`'ye bakan başka tanım dosyası yok (`grep -l`).

## H7 — test

- `tests/test_gk_d_k1.py`: **149 → 179 test** (+30: kalem 4 için 6, kalem 1 için 24; `test_saplama_taramasi`'na bir satır eklendi), hepsi yeşil. Derleyicili testler yalnız `clang -c` ve `-dynamiclib` bağlama yapar; hiçbir çıktı çalıştırılmaz.
- **Tam takım (bir kez, sonda; 12:13:38 – 12:24:39): 11 935 geçti / 28 atlandı / 0 kaldı** (152 seçim dışı; 658,9 sn; `uptime` 12:13 yük 12,13 / 8,40 / 7,62, 12:24 yük 5,33 / 7,71 / 7,91; yük altında) = 11 905 + 30. Beklenen sayıyla aynı: `DURUM.md`'nin son ara kaydı birleşik main `42a6124a` için 11 905 / 28 / 0 veriyor; tabanım `2f06699b` ile `42a6124a` arasında kod / test farkı yok, GK-E1 tabanımda değil. Komut: `PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python -m pytest -q -p no:cacheprovider` (HEAD `3158f9fc`, karşılaştırıcı `451a94bd…`). Çıktı `GKD4/tam_takim.log`. Geçici bağlar (`vendor`, `scripts/node_modules`, `sigs`, `sigs_macos_system.json`, `signatures.lmdb`, üç `signatures_homebrew*.json`) koşudan önce ana ağaca sembolik bağ olarak kuruldu, commit'lenmedi, koşudan sonra kaldırıldı; `git status` temiz.

## Beklentiyle karşılaştırma (`GK-D4_on_kayit.md`)

| Beklenti | Ölçülen | Tuttu mu |
|---|---|---|
| H1: N1 / N2 kabul 0 (üç küme + küçük) | 0 / 740, 0 / 218; 0 / 707, 0 / 142; 0 / 1 098, 0 / 283; 0 / 90, 0 / 57 | tuttu |
| H2: P(c) geri kazanım sınama 60–240, geliştirme 40–140, ek 80–320, küçük 20–86 | 136, 98, 187, 51 | tuttu |
| H2: kalanların nedeni | program içi hedef: tuttu; tabloda olmayan içe aktarım 0 (tutmadı); baskın neden "kendi soğuk parçasına `bl`" | kısmen |
| H3: P(c) `geçmedi` 0 | 0 | tuttu |
| H4: mac 253, Debian 184, `hükümsüz` → `geçti` 0 | aynı | tuttu |
| H5a: devrede mutant sınama 20–110, geliştirme 20–100, ek 30–160 | 151, 81, 203 | **tutmadı** (sınama, ek: beklenenden çok) |
| H5a: kuralın belirlediği hücre 0–30 | 0 | tuttu |
| H5b: ≥ 30 hedefli, kabul 0 | 68 / 77 / 119, kabul 0 | tuttu |
| H6: kalem 1 ≥ 6, kalem 4 ≥ 1 mutant; hepsi ölür; eski 65 ölür | 15 + 2; 82 / 82 (ilk koşuda eski `gkd3_i8_br` hayatta kaldı, test düzeltildi) | tuttu (ilk koşuda tutmadı) |
| H7: K1 testleri yeşil; tam takım 11 905 + yeni / 28 / 0 | 179 yeşil; 11 935 / 28 / 0 | tuttu |
| Y: kalem 4 değişim 0; kalem 1 yalnız sonlandırıcı hücreleri; `geçmedi` → `geçti` 0 | aynı | tuttu |
| S: saplama düzeltmesinin A kümesinde etkisi 0 | 0 | tuttu |

## Öneriler (yapılmadı; karar ana oturumun)

1. **Kalan bedelin çoğu "işlevin kendi soğuk parçasına `bl`"si** (sınama 152, ek 152 hücre). Parça zaten karşılaştırılıyor ve (bu paketten sonra) belgeli dönmez çağrıyla bitiyor; "son sözcük, karşılaştırılmış ve sonlandırıcıyla biten kendi parçasına `bl`" kabulü bunları geri kazanır. Yeni bir kabul kuralıdır: ayrı ön kayıt ve N1 ölçümü ister (H5'teki güç sorunu orada da geçerli).
2. `_OUTLINED_FUNCTION_N`'e `bl` ile biten parçalar (küçük 35, ek 44): makine kodu dışarı çıkarıcının "çağrı" biçimi; dışarı çıkarılan işlevin kendisi karşılaştırılmadan kabul edilemez.
3. H5'in gücü: kuralın hükmü belirlediği N1 hücresi 0. Mutantlar bu kuralın kabul yolunu sınamıyor; bu kural için gerçek sınama, baytı aynı kalıp yalnız dönmez çağrıdan SONRA farklılaşan çiftlerdir (derleyici böyle kod üretmez; ancak el yapımı nesneyle kurulabilir). Etiket şemasında (GK-I) "belgeli dönmez varsayımı" ayrı bir koşul olarak yazılmalı.

## Dosyalar, sha256, koşu kökleri

- Değişen depo dosyaları (hepsi izin listesinde): `karadul/reconstruction/gerikurma/karsilastir_komut.py` (sonlandırıcı kuralı çevresi, `yuva_adi` saplama taraması; zorunlu veri için iki alan ve iki okuyucu satırı — yukarıda), `tests/test_gk_d_k1.py`, `scripts/measurement/mutation_specs_gk_d.json`; yeni `GK-D4.md`, `GK-D4_on_kayit.md`. `imza_tablosu.py` yalnız içe aktarıldı; `k1_olc.py` değişmedi.
- `karsilastir_komut.py` sha256: önce `8b7c656d0cd9cf84af8877b10c36bffde05fef3101abb997a4879d49e7603ccc`, **sonra `451a94bdf3b5ab5772ea11742ba5375ab93ae541fbb0662ad648451eca39e2a5`**.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKD4/` (betikler `kos_kucuk.sh`, `kos_son.sh`, `kos_aday.sh`, `gecis_olc.py`, `ozet.py`, `kalan.py`, `izle.py`, `mutant_ekle.py`, `m_k1.json`, `m_k4.json`; ölçümler `olcum_{sinama,gelistirme,ek}.json`, `kucuk_son.json`, `gecis_{kucuk,sinama,gelistirme,ek,aday}.json`, `ozet.json`; günlükler; karşılaştırıcının üç sürümü `surumler/`; `deneme/` kalem 1 yazılırken derlenen küçük örnekler). Boyut 788 KB. A kümesi çıktısı `GKD/gkd4_aday/` (62 MB; küçük sınamanın `debian/cat`'i de aynı köke yazıldı, tam koşu üstüne yazdı). `GKD/` altındaki var olan hiçbir dosya değişmedi.

## Kapanış (12:25)

**İlk satır (gerçek sayı):** N1 / N2 kabulü sınama **0 / 740** ve **0 / 218**, geliştirme **0 / 707** ve **0 / 142**, ek **0 / 1 098** ve **0 / 283**; P(c)'de geri kazanılan hücre sınama **136**, geliştirme **98**, ek **187**; A kümesi mac/tmux **253**, Debian **184** (değişmedi).

- H1 tuttu; H2 tuttu (kalanların nedeni kısmen); H3 tuttu; H4 tuttu; H5a sayımı beklenenden çok (tutmadı), kuralın belirlediği N1 hücresi 0 (gücü küçük; yukarıda dürüst okuma), H5b tuttu (145 ayrı hedefli mutant, kabul 0); H6 tuttu (82 / 82; ilk koşuda `gkd3_i8_br` hayatta kaldı, test düzeltildi); H7 tuttu (179 K1 testi; tam takım 11 935 / 28 / 0); Y ve S tuttu.
- Doğrulanmayan / kalan: kalan bedelin çoğu "işlevin kendi soğuk parçasına `bl`"si (öneri 1; yeni kabul kuralı, yapılmadı). Kalem 4 yalnız yapay saplamayla sınandı; gerçek arm64e ikilisiyle **ölçülmedi** (A kümesinde arm64e yok). Kuralın kabul yolu N1 mutantlarıyla sınanmıyor (kuralın belirlediği hücre 0); doğruluğu "belgeli dönmez işlev dönmez" varsayımına ve hedef kimliği denetimlerine (testler + mutantlar) dayanır.
- Sapmalar: (1) dosyanın izin verilen bölgesinin dışında iki alan ve iki okuyucu satırı (zorunlu veri; yukarıda); (2) ilk arka plan ölçüm koşusu yavaş dosya açmada durduruldu, resmî sayılar ön planda alındı; (3) küçük sınamanın `debian/cat` çıktısı izinli `GKD/gkd4_aday/` köküne yazıldı (ayrı dizin açılmadı).

Commit'ler (bu dal, `2f06699b`'den sonra; sırayla): `369b90b4` ön kayıt · `a108a9b7` kalem 4 · `1d4a7920` kalem 1 · `256f732e` belge · `3158f9fc` test (İ-8 br) · `498baf46` belge (ölçüm sonuçları) · bu kapanış commit'i.

## PAKET BİTTİ
