# GK-C ön kaydı — birim önsözü (bildirim üretimi)

Yazıldı: 2026-11-28 12:5x, ölçümden ÖNCE (bu dosyanın commit'i hiçbir `bildirimli` clang koşusundan önce). Tanım: `GERI_KURMA_TASARIM.md` §8.3; hükümler `docs/arge/2026-11-23_dalga1/gonderim/GKC.md`. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Künye

- Kod (envanterin koştuğu sürüm; dalda henüz commit'li değil, sha256): `karadul/reconstruction/gerikurma/bildirim.py` `a60632c9…0c735`, `scripts/arge/gerikurma/onsoz_olc.py` `9dbc98b6…f1362`. Ölçüm aracı `scripts/arge/gerikurma/derlenebilirlik.py` `f30a2753…d1289` (değiştirilmez; `onsoz_olc.py` onu içe aktarır, her dosyayı onun `dosyayi_olc` işleviyle ölçer). `definition_signatures` `karadul/reconstruction/c_project_builder.py`'den (`3b4c2291…6cc1b6`, okunur).
- Derleyici: `/usr/bin/clang` = Apple clang 21.0.0 (clang-2100.4.1.1), hedef `arm64-apple-darwin27.2.0` (GK-0 ile aynı ana makine üçlüsü). Yalnız `-fsyntax-only`.
- Girdiler (salt okunur): `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/` (8 çıktı: `out/src` + tek çalışma alanının `static/`) ve `…/ANA/ollama_ba_kapali/` (aynı). Taban sayılar: GK-0'ın önsöz koşusu `…/GK0/onsoz/<etiket>/dosyalar.jsonl` (= tasarım §1.3).
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKC/`; envanter `envanter/envanter.json`, tablo `envanter/tablo.md`.
- Kollar: ikisi de GK-0'ın önsöz kipi (`-D_TYPES_H_ -include gk0_onsoz.h`, önsöz metni betikteki `ONSOZ_METNI`). `bildirimsiz` = yalnız bu; `bildirimli` = + birim başına `-include <birim önsözü>`. Eşzamanlı clang 4; dosya zaman aşımı 60 sn; örneklem yok, süre sınırı yok (9 çıktının bütün dosyaları).

## 2. Bildirim kuralları (donduruldu)

Kullanım kümesi birimin metninin belirteç taramasından çıkar (yorum, dizgi, önişlemci satırı atılır; `.` / `->` sonrası üye adları, C anahtar sözcükleri ve kipte bilinen tip adları hariç). Derleyici iletisi kullanılmaz.

1. **İşlev, kaynak `tanimdan`:** projedeki tanım; bildirim satırı tanımın başlığının kopyası (`definition_signatures`, P18). Birim `// Address:` satırlarında parçalanır; her tanım önündeki adresle Ghidra işlev listesine (`static/ghidra_functions.json`) bağlanır.
2. **İşlev, kaynak `ghidra_imzasi`:** tanımın adresindeki Ghidra kaydı taslaksa (`is_thunk`) ve imzası bilgi taşıyorsa (dönüş ≠ `undefined` ya da parametre var). Satır yine tanımın başlığıdır (Ghidra imzasının gösterimi; `...` yalnız orada); dönüş ve sabit parametre tipleri döküme karşı denetlenir.
3. **Çelişki → yazılmaz, `celiski` sayılır:** aynı ad için projede (dönüş tipi, sabit parametre tipleri, `...`) bakımından farklı iki tanım (P18'in kuralı; parametre adları karşılaştırılmaz) **ya da** Ghidra'nın bilgili imzası tanımla (dönüş + sabit parametre tipleri; Ghidra'nın `typedef A B` gösterimi `A` sayılır) uyuşmuyor. `...` dökümde yazılmadığından karşılaştırılmaz.
4. **İmza bilinmiyor → yazılmaz, `imza_bilinmiyor`:** taslak işlev ve Ghidra imzası bilgisiz (dönüş `undefined`, parametre yok). Taslağın `void f(void)` gösterimi öntanımdır, bilgi değildir.
5. **Tip eksik → yazılmaz, `tip_eksik`:** bildirimde önsöz kipinde tanımlı olmayan bir tip adı geçiyor (önsöz kipinde tanımlı tipler: `ONSOZ_METNI`'nin typedef'leri + `stdint.h` / `stddef.h` / `stdbool.h` adları; `struct X` etiketleri tanımlı değil). Tip uydurulmaz; `types.h` onarılınca (GK-B) bu bildirimler gelir.
6. **Yazılmaz:** C++ nitelikli ad (`nitelikli_ad`, P18); Ghidra listesinde olup projede tanımı olmayan ad (döküm `...` taşımıyor; `kaynak_yok`); hiçbir kaynakta olmayan çağrılan ad (`kaynak_yok`); Ghidra p-code işleçleri (`pcode_isleci`; GK-G).
7. **Veri:** adresi adında taşıyan Ghidra veri adı (`DAT_`, `PTR_`, `UNK_`, `<öntip>Ram<adres>`, `s_…_<adres>`; Ghidra'nın `_` örtüşme öneki dahil; kaynak `ghidra_veri_adi`) ya da `static/symbols.json`'da adı geçen ve işlev olmayan simge (Mach-O'nun `_` öneki ve Ghidra'nın `_` örtüşme öneki dahil; kaynak `ust_veri`). Tip dökümü yok (bakıldı: çalışma alanlarının hiçbir dökümünde veri tipi yok; tasarım §8.3 kalem 1), bu yüzden hepsi **yalnız** `extern undefined1 AD[];` biçiminde ve `tipi_bilinmeyen_veri` sınıfında. Birim başına kullanım biçimi sayılır: `adres` (tekli `&AD`), `dizin` (`AD[`), `deger` (öbürleri).
8. `int f()`, `void f()` ya da başka örtük / yer tutucu işlev bildirimi yazılmaz. Önsöz ada göre sıralı; aynı girdiden aynı metin.

**Biçim hakkında ölçümden önce bilinen (kendi yazdığım 1 satırlık sınama dosyasıyla, hedef kodla değil; `GKC/kesif/t1.c`):** bu clang'da `extern unsigned char D[];` için `long x = D;` hata (`-Wint-conversion`), `&D + 8` hata (eksik tipte işaretçi aritmetiği), ama `D == 0` yalnız **uyarı** ve `*(long *)D` gibi tür dönüşümlü kullanım **hatasız derlenir**. Yani tasarımın "değer olarak kullanım derlenmez" cümlesi her bağlamda doğru değil: dönüşümle ya da işaretçi bağlamında değer kullanımı, anlamı yanlış (adresin kendisi) olarak derlenebilir. Bu yüzden aşağıdaki E1 ayrımı önceden tanımlandı.

## 3. Envanter (kalem 1; gerçek çalışma alanlarında, ölçümden önce)

İşlev adı başına evren kararı (bir ad bir kez sayılır):

| Çıktı | birim | tanım | işlev adı | yazılır: tanımdan | yazılır: Ghidra imzası | imza bilinmiyor | tip eksik | çelişki | nitelikli ad | Ghidra listesinde, tanımı yok |
|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 109 | 296 | 186 | 98 | 26 | 23 | 28 | 0 | 0 | 11 |
| debian/sort | 247 | 625 | 387 | 225 | 43 | 34 | 75 | 0 | 0 | 10 |
| debian/tree | 120 | 250 | 189 | 116 | 27 | 16 | 27 | 0 | 0 | 3 |
| debian/htop | 613 | 1 148 | 799 | 601 | 59 | 70 | 64 | 2 | 0 | 3 |
| debian/sqlite3 | 434 | 1 144 | 682 | 420 | 29 | 183 | 40 | 0 | 0 | 10 |
| debian/zstd | 1 089 | 1 444 | 1 266 | 1 069 | 31 | 52 | 57 | 0 | 2 | 55 |
| debian/tmux | 1 925 | 2 588 | 2 310 | 1 913 | 72 | 83 | 78 | 0 | 0 | 164 |
| mac/tmux | 2 590 | 2 821 | 3 059 | 2 582 | 85 | 81 | 72 | 0 | 0 | 239 |
| mac/Ollama | 13 159 | 13 553 | 24 094 | 12 995 | 4 | 283 | 137 | 18 | 10 | 10 647 |

Birim × ad çiftleri (bir birimde kullanılan her ad bir kez):

| Çıktı | işlev bildirimi: tanımdan | Ghidra imzası | veri bildirimi: Ghidra veri adı | üst veri | yazılmayan çağrı: imza bilinmiyor | tip eksik | p-code işleci | kaynak yok | çelişki + nitelikli | veri kullanımı: adres / dizin / değer | değer kullanılan veri simgesi |
|---|---|---|---|---|---|---|---|---|---|---|---|
| debian/cat | 197 | 111 | 146 | 70 | 81 | 66 | 13 | 2 | 0 | 83 / 0 / 255 | 152 |
| debian/sort | 516 | 258 | 300 | 139 | 155 | 196 | 18 | 7 | 0 | 146 / 2 / 740 | 328 |
| debian/tree | 258 | 150 | 538 | 56 | 119 | 85 | 0 | 3 | 0 | 195 / 10 / 1 236 | 470 |
| debian/htop | 1 938 | 417 | 444 | 508 | 394 | 239 | 67 | 26 | 5 | 508 / 30 / 1 726 | 542 |
| debian/sqlite3 | 938 | 229 | 463 | 231 | 1 355 | 182 | 64 | 18 | 0 | 486 / 0 / 796 | 361 |
| debian/zstd | 3 127 | 986 | 770 | 1 015 | 755 | 808 | 541 | 118 | 6 | 885 / 0 / 9 080 | 1 190 |
| debian/tmux | 8 259 | 1 130 | 1 120 | 1 019 | 1 036 | 300 | 81 | 135 | 0 | 1 405 / 88 / 3 203 | 1 136 |
| mac/tmux | 11 436 | 1 345 | 1 519 | 1 | 871 | 301 | 138 | 14 | 0 | 610 / 75 / 2 665 | 1 211 |
| mac/Ollama | 67 360 | 73 | 41 254 | 49 | 1 678 | 145 | 4 202 | 2 676 | 44 | 40 705 / 232 / 35 889 | 17 646 |

- Tip eksik en sık (9 çıktı, ad sayısı): `FILE` 144, `ID` 132, `SEL` 132, `ssize_t` 25, `__pid_t` 22, `time_t` 15, `DIR` 14, `termios` 14, `__off_t` 13, `stat` 12, `tm` 12, `__mode_t` 12.
- mac/tmux'ta içe aktarılan veriye GOT işaretçisiyle erişiliyor (`PTR_…_<adres>`), bu yüzden "üst veri" 1.
- Keşif (açıklama): kural yazılırken yalnız debian/cat'in **bildirimsiz** kolu bir kez elle derlendi ve tanımsız ad iletileri okundu (987 hata = §1.3; ad listesi koşu kökünde `kesif/`, commit'lenmez). Bildirimli kol hiçbir çıktıda koşulmadı.

## 4. Ölçütler

- `ebi` = kesilmemiş `sayim`'da sınıfı `eksik_bildirim_islev` (SDK etiketi dahil) olan hata sayısı; yer ayrımı yok. Taban (= §1.3, GK-0 `dosyalar.jsonl`'den): cat 389, sort 1 070, tree 649, htop 2 994, sqlite3 3 707, zstd 11 517, debian/tmux 11 107, mac/tmux 13 172, Ollama 84 838.
- Dosya geçer K / G: `derlenebilirlik.py`'nin tanımı. Taban K / G oranı §1.3 tablosu.

## 5. Hipotezler (tasarım §8.3; eşikler aynen)

- **M0 (yöntem sağlaması):** `bildirimsiz` kol 9 / 9 çıktıda §1.3'ü birebir yeniden üretir: dosya geçer K, dosya geçer G, hata K ve `ebi`.
- **S0 (A-42 küçük sınama, debian/cat):** cat'te M0 tutar ve `bildirimli` kolda `ebi` < 389. Tutmazsa S8'in kalanı ve Ollama KOŞULMAZ; neden ayrılır ve yazılır.
- **H1:** `bildirimli` kolda `ebi` her çıktıda tabanın ≤ %10'u. **TAHMİN (envanterden; kalan = yazılmayan çağrı çifti / taban):** TUTMAZ — cat ≈ %42, sort ≈ %35, tree ≈ %32, htop ≈ %24, sqlite3 ≈ %44, zstd ≈ %19, debian/tmux ≈ %14, mac/tmux ≈ %10, Ollama ≈ %10 (her biri ± birkaç puan: aynı birimde önce tanımlanan ada yapılan çağrı hata vermez, sayım çifti üst sınırdır). Kalanın sürücüleri kural 4 (imza bilinmiyor), kural 5 (tip eksik) ve p-code işleçleri; hepsi bu paketin bilerek yazmadığı bildirimler.
- **H2:** K ile geçen dosya oranı her çıktıda §1.3'teki G oranına ulaşır ya da geçer. **TAHMİN:** 9 çıktının hiçbirinde tutmaz (G'nin içinde, kural 4 / 5'in yazmadığı bildirimlerle "örtük `int`" olarak geçen dosyalar var; tipi bilinmeyen verinin değer kullanımı da hata üretir). S8'de K: 877 → TAHMİN 1 300–2 600; Ollama 852 → TAHMİN 900–2 000.
- **H3:** üretilen bildirimlerden doğan yeni `tip_celiskisi_bildirim` sayısı (bildirimli − bildirimsiz; tabanda 9 / 9 çıktıda 0) ve toplam hata içindeki payı raporlanır; eşik yok. **TAHMİN:** küçük (S8'de 0–100), çünkü bildirim birimin kendi tanımının kopyası. Ayrıca sınıf başına fark tablosu (yeni `cagri_tip`, `deger_tip_uyusmazligi` vb.) ve önsöz dosyasında doğan hata sayısı (TAHMİN 0) yazılır.
- **H4:** önsöz belirlenimci: her çıktıda iki ayrı üretimin (evren yeniden kurularak) küme özeti (sha256) eşit, 9 / 9. **TAHMİN:** tutar.

## 6. Ek rapor (eşiksiz, önceden tanımlı)

- **E1 (anlamı denetlenmemiş geçiş):** `bildirimli` kolda K ile geçen dosyalar üçe ayrılır: (i) tipi bilinmeyen veri bildirimi kullanmayan; (ii) tipi bilinmeyen veriyi yalnız `&AD` biçiminde kullanan; (iii) en az bir `dizin` ya da `deger` kullanımı olan. (iii) "derleniyor ama dizi bozunumu yüzünden anlamı yanlış olabilir" diye ayrı yazılır; ilk satırdaki sayının yanında durur. Bu ayrım kuralların sonucudur, bilgi uydurma değildir; ama B1 sayısı olarak tek başına okunmaz.
- **E2:** bildirim kaynağı başına üretilen bildirim sayısı (birim × ad), çelişki yüzünden yazılmayan, tipi bilinmeyen veri simgesi sayısı, tipi bilinmeyen veriye atfedilen hata (yaklaşık: iletide `undefined1[]` ya da simge adı geçiyor, ya da hatanın satırında simge var ve sınıf eksik bildirim değil).
- **E3:** kalan hata sınıfları (`bildirimli`, S8 havuzu ve Ollama ayrı; GK-G'ye girdi).
- Süre ve `uptime` künyesi yük altında yazılır; süre hükmü yok.

## 7. Sıra

cat (bildirimsiz → bildirimli; S0) → S8'in kalan 7 çıktısı (iki kol) → Ollama (iki kol) → H4 → kıyas. Sert son 15:30.
