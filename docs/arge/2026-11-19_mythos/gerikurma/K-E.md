# K-E — Ghidra'nın kısmi erişim yazımının (`x._O_S_`) geçerli C'ye çevrilmesi

## Devam (oturum 13; paket KE2)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE_devam.md`. Ajan: Opus. Başlangıç: 2026-12-09 08:34. **Sert son 11:30** (10:45'ten sonra yeni ölçüm kalemi yok).
Taban: main `551be063` (ürün kodu `b1a76c34`); eski dalın 14 commit'i cherry-pick (`fbfd197d..5b709b8d` → `0b6ebf81 … d620d052`; çakışma yok). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE2/` (özet `ozet/`). Worktree'ye yedi veri bağı kuruldu (commit'lenmez, silinmez). Disk başta 691,8 GB.
Eski ajanın aşağıdaki iddiaları hipotezdir; bu bölümde kendi dalımda yeniden ölçülenler yazılır.

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma + ff + cherry-pick | bitti 08:40 |
| 2 | Eski testler + mutasyon (ke, gk_do1) yeniden | bitti 08:38: ke + do1 + g1 + m1 + m2 + v2 + vi + as2 sınamaları **347 geçti / 1 atlandı** (atlanan: yamasız ürün sınaması); mutasyon `ke` **22 / 22**, `gk_do1` **23 / 23**; `git status` temiz |
| 3 | Yamalar koda (birim, geri_kurma; ayrı commit) | `KE__birim.py.patch` uygulandı: `344b8bb1`; `KE__geri_kurma.py.patch` uygulandı: `ac5f793a` (yama dosyaları duruyor). `KE__config.py.patch` yama kalır (A-19); `git apply --check` geçiyor; yalnız ürün ağacı `urun-ac5f793a`'ya uygulandı (commit'siz) |
| 4 | Ön kayıt eki (E12–E20) | `5259f80a` (08:4x; ölçümden önce) |
| 5 | Yeni yollar için sınama + mutasyon | 7 yeni sınama (adım: alan yokken / kapalı bayt eşit, açık sayaç, önsöz kipinde etkisiz, bilinmeyen değer yarım ağaç yazmaz; birim: çevrilemeyen geçiş birimi denetmez; gerçek `Config` ile öntanım); `test_ke_kismi_erisim.py` **28 / 28**. Mutasyon `ke`'ye 12 bağlama mutantı (`bg_*` birim.py, `adim_*` geri_kurma.py). Bayatlayan `find` taraması (birim / geri_kurma / donusum'a bakan 106 mutant): 1 bayat → `gkm2_wint_kapisi_yok` (`mutation_specs_gk_m2.json`; kapı satırı yamayla uzadı) düzeltildi |
| 6 | Küçük sınama (`cat`, zstd; gerçek ürün) | 08:44 başladı (kuyruk `KE2 S8{KAPALI,ACIK}`). `cat` (08:45): ürün kaydı `kismi` geçiş 4 / çevrilen 4 / yazılan 4; derlenen 59 → 59, `uye_erisimi_tip` 6 → 2, hata 306 → 302 (yeniden oynatmayla aynı); KAPALI'nın `geri_kurma/` ağacı ↔ main koduyla (`urun-b1a76c34`) yeniden oynatma: 138 / 138 dosya eşit, tek fark `modul_surumleri` (`birim.py`, `donusum.py`); künye `isci_koku` = `urun-ac5f793a`, `kirli` yalnız `karadul/config.py` (yama). zstd (08:53–08:54): derlenen 538 → 538, **`uye_erisimi_tip` 8 937 → 192** (yeniden oynatmayla birebir), hata 12 012 → 3 322; ürün kaydı geçiş 3 047, çevrilen 2 978, yazılan 2 891, `boy_c_tipi_yok` 69, geri alınan dosya 3 (`yakinsamadi`). **Küçük sınama tuttu** → AÇIK kalan 6 ikili 08:54'te kuyruğa |
| 7 | S8 iki kol (gerçek ürün) | bitti 09:55 (08:40–09:55, yük altında; ikili başına ~7 dk kuyruk): **2 869 → 2 873**, düşen 0; aşağıda "Devam sonuçları" |
| 8 | Ad hattı + bayt eşitlik | bitti 09:58: ad hattı 0 / 0 / 0; KAPALI ↔ AÇIK 8 / 8 eşit; taban ↔ kollar `.c` / ad haritası eşit, BSim alanları farklı (koşu sırası); KAPALI ağacı ↔ main koduyla yeniden oynatma 8 / 8 |
| 9a | E20 nesne kodu (S8 bekleme süresinde; mac/tmux'un 4 işlevi, 14 geçiş) | bitti 09:00, aşağıda "E20"; gerçek AÇIK çıktısının 4 birimi ve önsözü yeniden oynatmayla bayt eşit (09:51) |
| 9 | K2 + nesne kodu | K2 bitti 09:59 (4 işlev, hepsi; çeviriye bağlı yeni `fark_var` 0); ölü çeviri kanıtı 10:02 |
| 10 | Tam takım (yamasız) | **14 126 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi; 770,9 sn; 08:47–09:00, yük 8,1 → 11,7, Ghidra kuyruğu dolu: yük altında). Kod `d078bebe` (ürün kodu `ac5f793a` ile aynı; sonrası yalnız belge). Main `b1a76c34`: 14 097 / 77 / 0. Fark +29 geçen / −1 atlanan: bu paketin 28 sınaması (hepsi geçiyor; eski ajanın yamasız atlanan ürün sınaması artık koşuyor) + main'in bir atlanan sınaması burada koştu: `tests/test_p0_paket_koku.py` (ana depoda "kurulu karadul bu ağaç" diye atlanıyor, worktree'de koşuyor; ortam farkı, bu paketle ilgisiz; dosya başına `s` sayımı `KE2/ozet/betikler/atlanan_kiyas.py`). Kalan yok. Günlük `KE2/ozet/tam_takim.log` |
| 11 | Kapanış ve temizlik | bitti 10:05: ara ürün silindi (tek deneme, başarılı), `diskutil` 705,8 → 702,6 GB; `ozet/` 3,5 MB; aşağıda "Devam kapanışı" |

## Devam sonuçları (gerçek ürün koşusu, S8; 9 Aralık)

Koşu: ürün ağacı `~/karadul_olcum/urun-ac5f793a` (bu dalın `ac5f793a`'sı + `KE__config.py.patch`, commit'siz; künye `kirli: M karadul/config.py`, `isci_koku` = ürün ağacı). İki kol, ikili başına `karadul.yaml`: KAPALI `geri_kurma: donusum`; AÇIK `+ geri_kurma_kismi: acik`. Sıra: cat, zstd (küçük sınama), sort, tree, sqlite3, htop, debian/tmux, mac/tmux. Süre 08:40–09:55, yük 7–15 / 14 çekirdek; Ghidra kuyruğunda ANA, R1K2, PK4d, S2d da vardı (yük altında; süre kabulü yok). Betikler `KE2/ozet/betikler/`.

**İlk satır:** S8'de derlenen dosya, **ürünün kendi çıktısıyla** (`geri_kurma/compile_commands.json` komutları, `-fsyntax-only`; K5P karşılığı) bayrak kapalı **2 869** → açık **2 873** (+4, hepsi mac/tmux; düşen 0). **Ölçüm kolu** (`kismi_erisim_olc.py kol`: kapalı çıktının metnine yalnız `cevir`) 2 869 → 2 873, aynı 4 dosya. zstd `uye_erisimi_tip` **8 937 → 192**.

- **K4P:** bayrak önsöz kipinde etkisiz. Kod yolu: `ayar = None`, dönüşüm katmanı yok. Sınama: `test_adim_onsoz_kipinde_kismi_etkisiz`, ağaç bayt eşit. Önsöz kipinde ayrı ürün koşusu yapılmadı.
- **K5P (`urun_onsoz_olc.py --hedef urun`):** koşulmadı. Bu ölçüm kolu kısmi çeviriyi bilmiyor; `out/src` iki kolda bayt eşit olduğu için kapalı ve açık kolda aynı sayıyı verir. Kısmi erişimin ölçüm kolu yukarıdaki `kol`.

| İkili | derlenen KAPALI → AÇIK | `uye_erisimi_tip` | hata | geçiş / çevrilen / yazılan | geri alınan dosya |
|---|---|---|---|---|---|
| cat | 59 → 59 | 6 → 2 | 306 → 302 | 4 / 4 / 4 | 0 |
| sort | 125 → 125 | 122 → 18 | 1 439 → 1 347 | 107 / 106 / 106 | 0 |
| tree | 68 → 68 | 64 → 31 | 400 → 367 | 33 / 33 / 33 | 0 |
| sqlite3 | 118 → 118 | 222 → 105 | 3 420 → 3 307 | 129 / 123 / 87 | 1 |
| htop | 221 → 221 | 178 → 90 | 2 184 → 2 098 | 92 / 88 / 88 | 0 |
| debian/tmux | 636 → 636 | 315 → 154 | 6 126 → 5 975 | 168 / 155 / 155 | 0 |
| zstd | 538 → 538 | **8 937 → 192** | 12 012 → 3 322 | 3 047 / 2 978 / 2 891 | 3 |
| mac/tmux | 1 104 → **1 108** | 440 → 157 | 4 558 → 4 305 | 236 / 224 / 224 | 0 |
| **Toplam** | **2 869 → 2 873** | **10 284 → 749** | **30 445 → 21 023** | **3 816 / 3 711 / 3 588** | **4** (`yakinsamadi`) |

- **Yeniden oynatmanın +4'ü gerçek koşuda tuttu.** Bütün sayılar eski ajanın Ghidra'sız yeniden oynatmasıyla birebir aynı. Kazanılan 4 dosya da aynı: `FUN_1000a6368`, `FUN_10002a218`, `FUN_10005fce4`, `FUN_10006ad8c`. Çevrilemeyen 105 geçişin hepsi `boy_c_tipi_yok`. mac/tmux'ta gerçek AÇIK çıktısının `geri_kurma/` ağacı, bu dalın koduyla yapılan Ghidra'sız yeniden oynatmayla 4 074 / 4 074 dosya bayt eşit (`ozet/agac_kiyas_ACIK_yeniden_mac.json`). Yani GK-M2'nin M10'u K-E için de geçerli.
- **Düşen 0.** İncelenecek düşen dosya yok.
- **Ölçüm kolu:** `uye_erisimi_tip` 10 284 → 544. Ürün 749 veriyor. Aradaki fark, ürünün yakınsamayan 4 birimi çevirisiz yazması: kol geri alma yapmıyor (`ozet/kol.json`).

### Bayrak kapalı eşitlik (E17) ve ad hattı (E18)

- **`s8_esitlik.py` KAPALI ↔ AÇIK: 8 / 8 tam eşit.** Kapsam: Ghidra JSON, `.c`, ad haritası, durum.
- **`s8_esitlik.py` KAPALI ↔ `ANA/s8_taban_6e0d919d`:** `.c` 0 fark / 8 ikili, ad haritası 0 / 8, durum alanları 0 / 8. JSON farkı 7 ikilide var ve hepsi BSim alanlarında: `ghidra_bsim.json`, `bsim_matches` / `bsim_shadow`, `summary.bsim_matches`; 38 alan yolunun 38'i BSim. Koşu sırasının ilk ikilisi olan `cat` tam eşit.
  - Neden (çıkarsanan): koşu sırası. Ben zstd'yi küçük sınama için ikinci sıraya koydum, tabanda zstd yedinci sıradaydı; BSim önbelleği koşu sırasına bağlı (ORTAK §5).
  - Bu yüzden "8 / 8 bayt eşit" hükmünü ancak BSim dışında verebilirim. Tam bayt eşitliği tabanın sırasıyla yeni bir koşu ister: ölçülmedi.
  - AÇIK ↔ taban sonucu aynı (`ozet/esitlik_*.{json,md}`).
- **KAPALI'nın `geri_kurma/` ağacı ↔ main koduyla yeniden oynatma:** aynı `out/src` ve `static`, kod `urun-b1a76c34`, GK-M2'nin `yeniden_m2.py`'si. Sonuç **8 / 8 ikili dosya dosya eşit** (138 … 4 056 dosya). Tek fark `geri_kurma.json` `modul_surumleri`'nde `birim.py` ve `donusum.py` sha256'ları (`ozet/agac_kiyas_KAPALI_main.json`).
- **Ad hattı (`ad_bagi_olc.py`; taban ↔ AÇIK, KAPALI ↔ AÇIK, taban ↔ KAPALI):**
  - değişen işlev adı **0**;
  - yapısal bağ: korundu 23 132, belirsiz 15 500; kaydı / adı değişti / düştü / eklendi **0 / 0 / 0 / 0**, kayan 0;
  - doğruluk (Debian 7 ikili, DIE başına): gevşek 596 doğru / 7 414 yanlış, tam 230 / 7 780, üç kolda aynı. **Doğru → yanlış 0, yanlış → doğru 0.** Yeni kanal ateşlemesi 0 (kanal başına geçiş tablosunda yalnız `dogru_kaldi` / `yanlis_kaldi` var).
  - Dosyalar: `ozet/{islev_adi,yapisal,dogruluk}_*.json`.

### Kalem 6(b): önsözde dizi dönen işlev bildirimi (yalnız sayım; onarım bu paketin işi değil)

AÇIK kolda `uint8_t [16] FUN_…(` biçimli bildirim içeren önsöz dosyası **33**. Bunlar **8** farklı işlevin bildirimi; dağılım: debian/tmux 3 / 3, zstd 19 / 4, mac/tmux 11 / 1. Hepsi `[16]`.

Bu 33 birimin 33'ü derlenmiyor:
- 21'inde kısmi erişim geçişi var;
- 8'inin ilk hatası `gecersiz_bildirim` (büyük olasılıkla işlevin kendi tanımı);
- 1'inde birimin kendi dosyasında hata yok, yalnız önsöz engelliyor (zstd).

Sayım betiği `ozet/betikler/dizi_donen_say.py`, sonuç `ozet/dizi_donen_ACIK.json`.

### K2 (E19; gerçek ürün çıktısı, ke-2; `ozet/k2_mac__tmux.json`, imza `7bc13474f516038f`, 13,9 sn)

Örneklem: AÇIK kolda derlenen ve çeviri içeren **bütün** işlevler, toplam **4** (hepsi mac/tmux). ≥ 30'a ulaşılamaz: geçişli 258 dosyadan AÇIK'ta yalnız bu 4'ü derleniyor (ön kayıt §5). zstd'nin SIMD işlevleri derlenmiyor; engelleri dizi dönen bildirim, dizi ataması, `cagri_tip`. N1 yeniden koşulmadı (gönderim hüküm 5): `aday` mutantları üretti, K2 girdisinden çıkarıldı.

| İşlev | hüküm | ayrıntı | çeviriyle bağı |
|---|---|---|---|
| FUN_1000a6368 | hükümsüz | adım bütçesi | — |
| FUN_10002a218 | `fark_var_arayuz` | kanal b, `0x100061428` çağrısında yalnız `x4` (4 argümanlı çağrıda artık yazmaç) | yok: çeviri bu işlevde canlı ve eski N1 mutantı (O 4 → 0) dal ayrışması veriyordu; doğru ofsetle o ayrışma yok, kalan fark arayüzde |
| FUN_10005fce4 | `fark_var` | kanal a, girdi 97, olay 3: aday `bl 0x10007d78c` ↔ özgün boş sayfa tuzağı | **yok (kanıtlı)**: 3 çevrilmiş geçişin üçünün de ofseti değiştirilince `__text` baytları aynı (`ozet/betikler/olu_cevir_kanit.py`) |
| FUN_10006ad8c | `fark_var_arayuz` | kanal b, `0x10004d314` çağrısında `x2,d0–d3` | **yok (kanıtlı)**: 6 geçişin altısının da ofseti değiştirilince `__text` aynı |

- **Çeviriye bağlı yeni `fark_var`: 0.** Dağılım eski ajanın ke-2 yeniden oynatmasıyla aynı: `fark_var` 1, `fark_var_arayuz` 2, hükümsüz 1.
- **Ölü çeviri kanıtı:** birimin bütün çevrilmiş geçişlerinde O → O' (`n1_mutant`), aynı ürün komutu ve K2 profiliyle nesne, sonra `otool -t` karşılaştırması. FUN_10005fce4 ve FUN_10006ad8c'de makine kodu bayt eşit: çeviri bu iki işlevin koduna hiç girmiyor. FUN_10002a218 ve FUN_1000a6368'de fark var: çeviri canlı.
- **Bu iki işlevdeki farkların aday nedeni (E20):** Ghidra'nın yığın yapısını ayrı yerellere bölmesi. Ölçülmedi, nesne kodundan çıkarsandı.

### Ön kayıt eki: tutan / tutmayan (E12–E20)

| Kod | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| E12 | KAPALI 2 869 (± 0); AÇIK 2 871–2 877 | **2 869 → 2 873** | tuttu |
| E13 | düşen 0 | **0** | tuttu |
| E14 | aynı 4 dosya; başka ikilide yeni 0–3 | aynı 4 dosya; başka ikilide 0 | tuttu |
| E15 | zstd 8 937 (± 0) → 150–260 | **8 937 → 192** | tuttu |
| E16 | çevrilen ≥ 3 600; yazılan ≥ 3 450; geri alınan dosya ≤ 10; çevrilemeyen yalnız `boy_c_tipi_yok` | 3 711; 3 588; 4; `boy_c_tipi_yok` 105 | tuttu |
| E17 | KAPALI ↔ taban 8 / 8; AÇIK ↔ taban 8 / 8; KAPALI ağacı ↔ main yeniden oynatma eşit | KAPALI ↔ AÇIK 8 / 8 tam eşit. Taban ↔ iki kol: `.c`, ad haritası, durum 8 / 8 eşit, JSON'da 7 ikilide yalnız BSim alanları farklı (koşu sırası, çıkarsanan). Ağaç ↔ main 8 / 8 eşit (tek fark modül sha256'ları) | **kısmen tuttu**: tabanla tam bayt eşitlik BSim yüzünden yok, tabanın sırasıyla yeniden koşu yapılmadı |
| E18 | ad hattı 0 / 0 / 0 | işlev adı 0, yapısal kayma 0, doğru → yanlış 0, yeni kanal 0 | tuttu |
| E19 | K2 örneklemi bütün derlenen çevirili işlevler (4–7); çeviriye bağlı yeni `fark_var` 0 | 4 işlev; **0** | tuttu |
| E20 | nesne kodunda eşleşmeyen 0; 10 işlev ancak gevşek nesneyle | 14 geçişte adayda komutu olan 5 / 5 eşleşti, 9 ölü değer; 4 işlev, gevşek nesne denenmedi | eşleşmeyen 0 tuttu; 10 işlev hedefi tutmadı |

### Öntanım önerisi

**`kapali` kalsın.**
- S8 kazancı +4 dosya (2 869 → 2 873), düşen 0, ad hattı 0, bayrak kapalıyken çıktı aynı. Kod açılmaya hazır.
- Ama davranış kanıtı dar: K2'de 4 işlev, N1 8 mutanttan 1'ini ayırt ediyor (eski ajan).
- Yeni bulgu: çevrilmiş 14 geçişin 9'u ölü değer, çünkü Ghidra yığın yapısını yerellere bölüyor. Çeviri doğru, ama işlevin özgün bellek etkisi yeniden üretilmiyor.
- Açma koşulları:
  - (1) dizi dönen bildirim (33 önsöz / 8 işlev) ve SIMD dizi ataması onarılınca K2 örneklemi ≥ 30 işleve çıksın ve orada çeviriye bağlı `fark_var` 0 kalsın;
  - (2) değişken bölünmesi ayrı bir pakette ölçülsün.

### Kalan

1. **Gönderim 6(a): S ∉ {1, 2, 4, 8, 16} olan 105 geçişin çevirisi** (bayt dizisi + `memcpy` görünümü). Yapılmadı. Kod değişikliği yeni bir gerçek ürün koşusu ister, Ghidra kuyruğunda ikili başına ~7 dk bekleme vardı; sert sona sığmazdı.
2. **Tabanla tam bayt eşitlik.** Tabanın sırasıyla (cat, sort, tree, sqlite3, htop, debian/tmux, zstd, mac/tmux) bir KAPALI koşusu ister. Bu koşuda yalnız BSim alanları farklı.
3. **K2 ≥ 30 ve gevşek nesne.** Tam birim nesnesiyle ulaşılamıyor. Sonraki engeller onarılınca açılır: dizi dönen bildirim, SIMD değişkenine dizi ataması, `cagri_tip` 108, `deger_tip_uyusmazligi` 88.
4. **Yeni paket adayı, değişken (yapı) bölünmesi.** Ghidra'nın tek yığın yapısını (`local_a0` … `uStack_78`, `auStack_160` … `CONCAT44_ret`) ayrı C yerellerine bölmesi. Adresi çağrılana geçen yapının parçaları C'de ölü kalıyor. K2'nin FUN_10005fce4 / FUN_10006ad8c farklarının aday nedeni bu.

### E20: nesne kodu (çevrilmiş geçişin yükleme / saklama komutu ↔ özgün komut)

Yöntem: AÇIK kolda derlenen ve çeviri içeren 4 işlevin (hepsi mac/tmux) birimi, ürünün derleme komutuyla (hedef, `-include types.h`, `-include` önsöz) K2 profili (`-O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline`) + `-g` ile nesneye derlendi; satır tablosuyla her geçişin satırındaki komutlar `/usr/bin/objdump -d -l` ile çıkarıldı; özgün işlev `objdump --start-address/--stop-address` ile (Ghidra'nın işlev boyu). Birim metni Ghidra'sız yeniden oynatmadan (`KE2/yeniden_acik`, bu dalın kodu, `ANA/s8_taban_6e0d919d`'nin `out/src`'u); gerçek AÇIK koşusunun bu 4 birimi ve önsözü onunla bayt eşit (09:51 denetlendi): nesneler gerçek ürünün metninden. Dökümler `KE2/ozet/nesne/` (üçüncü taraf ikili: commit'lenmez).

| İşlev | geçiş (taban, O, S, yer) | adayda komut | özgünde komut | hüküm |
|---|---|---|---|---|
| FUN_1000a6368 | `local_80` (struct msghdr, 48 B) 12 / 4 sol, 28 / 4 sol (= 0) | `stp xzr,xzr,[sp]` ([0,16) sıfır), `stp x8,x9,[sp,#0x18]` (x8 = 1 → [28,32) sıfır) | yapı `sp+0x20`: `str q0` / `stp q0,q0` ([0,48) sıfır) + `str w8,[sp,#0x38]` | eşleşti (iki tarafta da [O, O+S) sıfır; birleşik saklama) |
| FUN_1000a6368 | `local_80` 40 / 8 sağ (`& 0xffffffff`) ×2 | `ldr w8,[sp,#0x28]` (taban + 40, 4 B) | `ldr w8,[sp,#0x48]` (taban `sp+0x20` + 40, 4 B) | eşleşti (ofset 40, boy 4: iki derleyici de maskeyi daralttı) |
| FUN_10002a218 | `param_9` (yığın argümanı) 4 / 4 sağ, işaretli | `ldr x10,[x29,#0x10]` + `lsr x11,x10,#32` + `asr` | `ldp w11,w10,[x29,#0x10]` (w10 = fp + 0x14) + `asr` | eşleşti ([4,8) baytı, 32 bit, işaretli bölme; komut biçimi farklı) |
| FUN_10006ad8c | `uStack_78` 4 / 4: sağ ×4, sol ×1 | **yok** (ölü değer: derleyici sildi) | `ldr w8,[sp,#0x3c]` ×2, `str w8,[sp,#0x3c]` (taban `sp+0x38` + 4, 4 B) | özgün komut çevirinin (O, S)'siyle uyumlu; adayda karşılığı yok |
| FUN_10006ad8c | `CONCAT44_ret` 4 / 4 sağ (`CONCAT44(x._4_4_, status)`) | **yok** (ölü) | okuma komutu yok: üst yarı yerinde kalıyor, yalnız `str w0,[sp,#0x30]` (alt yarı); sonraki satırda `str w0,[sp,#0x34]` | adayda karşılığı yok (özgünde de okuma yok) |
| FUN_10005fce4 | `CONCAT44_ret` 4 / 4 sağ ×3 (`CONCAT44(x._4_4_, uVar4)`) | **yok** (ölü) | okuma komutu yok: üst yarı yerinde kalıyor, yalnız `str w8,[sp,#0xa0]` (alt yarı, 4 B) | adayda karşılığı yok (özgünde de okuma yok) |

- **Sayım:** 14 geçişin 5'inde adayda komut var ve 5'i de özgünle eşleşiyor (**eşleşmeyen 0**). 9 geçişte adayda komut yok.
- **9 geçişin nedeni çeviri değil, değişken bölünmesi:** özgünde `uStack_78`, `CONCAT44_ret` tek bir yığın yapısının parçaları. FUN_10006ad8c'de bu yapı `sp+0x10`, 0x70 B; adresi `FUN_10004d314`'e geçiyor. FUN_10005fce4'te yapı `sp+0x70`'ten başlıyor, `FUN_10007d78c` onu okuyor. Ghidra bunları ayrı yerellere bölüyor (`local_a0`, `uStack_78`, `auStack_160 [32]`, `CONCAT44_ret` …). C'de ayrı yerel olunca yazılan değer hiç okunmuyor ve derleyici saklamayı siliyor. Çağrılan işlev ise özgünde o baytları okuyor.
- Bu, K2'deki FUN_10005fce4 `fark_var`'ının (aday `bl 0x10007d78c`, özgün boş sayfa tuzağı) ve FUN_10006ad8c `fark_var_arayuz`'unun (kanal b: `0x10004d314`) aday nedeni. Ölçülmedi, çıkarsandı.
- Gönderimin 10 işlev hedefine ulaşılamadı: tam birim nesnesine yalnız 4 işlev ulaşıyor (ön kayıt §5).

### Devam kapanışı (10:05)

**Uygulanan yamalar:**
- `KE__birim.py.patch` uygulandı: `344b8bb1`.
- `KE__geri_kurma.py.patch` uygulandı: `ac5f793a`.
- `KE__config.py.patch` yama olarak kaldı (A-19). `git apply --check` geçiyor. Yalnız ürün ağacı `urun-ac5f793a`'ya uygulandı, commit'siz.
- Yama dosyaları silinmedi.

**Test ve mutasyon:**
- `test_ke_kismi_erisim.py` 28 / 28 (7'si yeni).
- Mutasyon `ke` 34 / 34 (12'si yeni bağlama mutantı); `gk_do1` 23 / 23; `gk_m2`'nin bayat `find`'ı düzeltildi, öldü.
- Tam takım (yamasız) 14 126 / 76 / 0.
- Bayatlayan sınama yok. Var olan sınamalarda değişiklik yok; yalnız `mutation_specs_gk_m2.json`'da bir `find` düzeltildi.

**Commit'ler (bu oturum, taban `551be063`):**
- `60cce48d` Belge: devam bölümü açıldı
- `5259f80a` Belge: ön kayıt eki E12–E20 (ölçümden önce)
- `344b8bb1` Ürün: bağlama — `birim.py` (yama `KE__birim.py.patch`)
- `ac5f793a` Ürün: bağlama — geri_kurma adımı bayrağı okur (yama `KE__geri_kurma.py.patch`)
- `cf71bb2f` Test: bağlama sınamaları ve 12 mutant (34 / 34)
- `8880f6a7` Test: `gkm2_wint_kapisi_yok` bayat `find`
- `717581b1`, `d078bebe`, `1565901b`, `4c1c2f2b`, `c5f3a251`, `f9d1ec07`, `58366d48`, `6e1a5221`, `3d50d7d9`, `45ec5899` ve bu commit: Belge (ilerleme ve sonuçlar)

**Ayak izi:**
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/KE2/`: yalnız `ozet/` kaldı, 3,5 MB. İçinde özet JSON / MD, günlükler, `betikler/`, iki kolun künyesi ve `nesne/` (özgün ve aday disassembly'leri; üçüncü taraf ikiliden, commit'lenmez).
- Silinen ara ürün (10:04, tek deneme, başarılı):
  - `s8_KAPALI`, `s8_ACIK` (~1,4 GB + 1,4 GB);
  - `yeniden_acik`, `yeniden_main`;
  - `kol`, `k2nesne`, `nesne_replay`, `olu_kanit`;
  - `ozet/` içindeki ad bağı dökümleri (`bag_*.json`, `dogruluk_ke2_bag.json`; 67 MB).
- `diskutil` "Volume Used": başta 691,8 GB → koşu sonunda 705,8 GB (makinedeki öbür paketler dahil) → silmeden sonra 702,6 GB.
- Ürün ağacı `~/karadul_olcum/urun-ac5f793a` (~72 MB; altı bağ + commit'siz config yaması) duruyor. ORTAK §6 gereği silinmedi.
- Worktree'de yedi veri bağı (`vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) izlenmeyen dosya olarak bırakıldı.
- Arka planda açık süreç yok; kuyrukta KE2 bileti yok.

---

# Önceki ajanın kaydı (oturum 12, 7 Aralık)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/KE.md`. Ajan: Opus. Başlangıç: 2026-12-07 14:06. Sert son: 17:15 → **16:00** (koordinatör, 14:42; 15:50'de dur).
Taban: main `fbfd197d` (ürün kodu `6e0d919d`). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/KE/` (özet `ozet/`).
Ön kayıt: `K-E_on_kayit.md` → `0c2a2fc1` (14:21; bayrak açık kol ölçülmeden önce).
Yük: bütün ölçümler yük altında (`uptime` 8–14 / 14 çekirdek; Ghidra kuyruğunda PK6b, R1K koşuyordu). Süre kabulü yok.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 14:12 |
| 2 | Hüküm 1 (keşif sayımı) + hüküm 2 (anlam, Ghidra kaynağı) | bitti 14:20 (ön kayıt §1, §2) |
| 3 | Tasarım + ön kayıt | `0c2a2fc1` |
| 4 | Kural + testler | `a10b4233`; düzeltmeler `df4b71f4` (satır kırılımı), `63bf5f80` (işaretli tip, ke-2) |
| 4b | Yamalar | `5c95afbb` (+ `6a8aa80d` sayaç adı) |
| 5 | Yeniden oynatma + küçük sınama (`cat`) | bitti (aşağıda) |
| 6 | S8 iki kol (Ghidra'sız yeniden oynatma, ürün komutlarıyla derleme) + ölçüm kolu | bitti 14:38 (ke-1); ke-2 yalnız mac/tmux'ta yinelendi (14:44); ölçüm kolu `kol` (ke-2) 14:47 |
| 7 | K2 örneklemi + N1 | ke-1 14:39, ke-2 14:44 (Ghidra kuyruğu `KE k2:mac/tmux`) |
| 8 | Ad hattı, bayt eşitliği | bayt eşitliği 8 / 8 (14:47); `ad_bagi_olc.py` koşulmadı |
| 9 | Mutasyon | ke-1 tanımı 20 / 20; ke-2 tanımı **22 / 22** (14:47); gk_do1 23 / 23 |
| 10 | Tam takım | **13 871 geçti / 74 atlandı / 0 kaldı** (152 seçilmedi; 657,6 sn; 14:47–14:58, yük 4,2 → 3,1) |
| 11 | Kapanış ve temizlik | ara ürün silindi 14:48 (`diskutil` 690,5 → 690,1 GB); `ozet/` 3,1 MB |

## Bağlama: neden yama, ölçüm nasıl

Gönderim "çağrı yeri ve bayrak okuması `donusum.py`'de" diyor; bunlar orada (`turlu_donustur(…, kismi=)`, `kismi_bayragi`). Ama ürün yolunda `turlu_donustur`'u yalnız `birim.birim_donustur` çağırıyor ve yalnız birimin kendi satırında `-Wint-conversion` varsa; `DonusumAyari` da `birim.py`'de; bayrağı adım (`pipeline/steps/geri_kurma.py`) okuyor. Üç dosya da "Dokunma" listesinde → ORTAK §3 gereği yama (`KE__birim.py.patch`, `KE__geri_kurma.py.patch`; config için `KE__config.py.patch`). Kendi ağacıma uygulanmadı (`git apply --check` üçü de geçiyor).

Bayrak açık "ürünün kendi çıktısı" bu yüzden **yamalı kodla** ölçüldü: koşu kökünde benim dalımın `karadul/`'unun APFS klonu (`KE/kod_yamali/`) + üç yama; ürün adımının çağırdığı `birim.yaz` Ghidra'sız yeniden oynatmayla (GK-M2'nin `yeniden_m2.py` düzeni; GK-M2 M10: yeniden oynatma = gerçek koşu). Yamalı kopyada K-E, gk_m2, gk_do1, gk_m1, gk_v2, vi, gk_as2 sınamaları geçti (190 + 192).

**Kapalı kol hakkında not:** `KE/yeniden_kapali/` 14:15'te başladı, `donusum.py`'yi ben değiştirmeden ÖNCE içe aktardı; yani kapalı kol **bugünkü ürün kodudur** (sayılar ürünün bayrak kapalı çıktısı). Benim kodumla bayrak kapalı bayt eşitliği ayrı ölçülmeli (E9; aşağıda).

## Sonuçlar (ke-1 S8; ke-2 farkı ayrıca)

**İlk satır:** S8'de derlenen dosya (K5P karşılığı, `geri_kurma = donusum`, ürünün `compile_commands.json` komutları, `-fsyntax-only`, hedef üçlüsü ürününki): **ürünün kendi çıktısı** bayrak kapalı **2 869** → açık **2 873** (+4, hepsi mac/tmux; düşen 0); **ölçüm kolu** (`kismi_erisim_olc.py kol`: kapalı çıktının metnine yalnız `cevir`, ürünün birim / kapı / geri alma yolundan bağımsız) **2 869 → 2 873**, aynı 4 dosya. K4P (önsöz kipi): bayrak orada etkisiz (dönüşüm katmanı yok), kod yolu değişmedi; ölçülmedi. zstd `uye_erisimi_tip` **8 937 → 192** (ölçüm kolunda 57: kol geri alma yapmıyor). K2 örnekleminde (4 işlev, hepsi) çeviriye bağlanan yeni `fark_var`: ke-2'de **0** (ke-1'de 1: işaret; düzeltildi).

### Ön kayıt ölçütleri

| Kod | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|
| E1 | 2 869 → 2 871–2 885 | 2 869 → **2 873** | tuttu |
| E2 | düşen 0 | **0** | tuttu |
| E3 | zstd `uye_erisimi_tip` 8 937 → 300–2 500 | 8 937 → **192** (satır kırılımı düzeltmesinden önce 1 344) | **tutmadı** (beklenenden iyi; eşik yanlış konmuştu) |
| E4 | yazılan ≥ 3 000; çeviri yüzünden geri alınan dosya ≤ 20 | çevrilen 3 711, yazılan **3 588**; geri alınan dosya **4** (`yakinsamadi`; 123 geçiş; çevirisiz yeniden denendi, dördü bayrak kapalıda da `yakinsamadi`) | tuttu |
| E5 | çevrilmeyen yalnız `boy_c_tipi_yok` (105) | `boy_c_tipi_yok` **105**, `taban_ifade` 0, `ic_ice` 0 | tuttu |
| E6 | K2: çeviriden kaynaklanan yeni `fark_var` 0 | ke-1: 4 işlevde `fark_var` 2, `fark_var_arayuz` 1, hükümsüz 1; **FUN_10002a218'in farkı çeviriden** (işaret). ke-2: `fark_var` 1 (FUN_10005fce4, tuzak sırası; N1 mutantlarına göre çeviriden bağımsız), `fark_var_arayuz` 2, hükümsüz 1 → çeviriye bağlanan 0 | **tutmadı** (ke-1); ke-2'de 0 (ön kayıttan sonra yapılan düzeltmeyle) |
| E7 | N1: 8 mutantın hepsi `fark_var` | ke-1: `fark_var` 3, `fark_var_arayuz` 3, hükümsüz 2; 8'inin de ilk farkı mutantsız çeviriyle aynı. ke-2: aynı dağılım, ama FUN_10002a218'in mutantı `fark_var` ↔ mutantsız `fark_var_arayuz`: **ayırt edilen 1 / 8**, ilk fark örten 5, hükümsüz 2 | **tutmadı**: K2 yanlış ofseti yalnız ilk farkın geçişten önce olmadığı işlevde görüyor |
| E8 | ad hattı 0 / 0 / 0 | `ad_bagi_olc.py` **koşulmadı** (gerçek ürün koşusu yok; Ghidra'lı S8 koşusu yapılmadı). Yerine: `out/src` (`geri_kurma/` dışı) dört yeniden oynatmada (kapalı, açık, kapalı-2, eski) S8 tabanıyla 8 / 8 bayt eşit; kod yolu yalnız `geri_kurma/birim/`'e yazıyor | **ölçülmedi** |
| E9 | bayrak kapalı bayt eşit | benim kodum (`yeniden_kapali2`, ke-2) ↔ bugünkü ürün kodu (`~/karadul_olcum/urun-6e0d919d`, GK-M2'nin `yeniden_m2.py`'si; `yeniden_eski`): `geri_kurma/` **8 / 8 dosya dosya eşit** (138 … 4 056 dosya); tek fark `geri_kurma.json` `modul_surumleri`'nde `donusum.py`'nin sha256'sı; `compile_commands.json` yalnız `directory` (`ozet/agac_kiyas_yeniden_kapali2_yeniden_eski.json`) | tuttu |
| E10 | ≥ 12 mutant hepsi ölür | ke-1 tanımı **20 / 20**; ke-2 tanımı **22 / 22** (satır kırılımı ve satır sonu mutantları eklendi); eski `gk_do1` (donusum.py) **23 / 23**; her koşudan sonra `git status` temiz | tuttu |
| E11 | anlam sınaması kalan 0 | **0** (UBSan, -O0 / -O2; 123 (taban, O, S) × 4 kullanım) | tuttu |

### Ön kayıt §1'in sayım düzeltmesi (ölçüt değil)

Keşif sayımı **satır kırılımlı geçişleri kaçırdı**: Ghidra satırı `.`'dan sonra kırabiliyor (`NEON_sri_ret.\n      _2_2_`, zstd'nin SIMD işlevleri). Düzeltilmiş sayım (`ozet/say_taban_v2.json`): geçiş **3 816** (3 806 değil), çevrilebilir **3 711**, `boy_c_tipi_yok` 105, dosya 258. Bu 10 geçiş P-code başlığının iç içe `CONCAT1x` makrolarında (`__GKG1_TAM` her argümanı genişletiyor) **her biri 128 hataya** çoğalıyordu: açık kolda zstd'de kalan 1 344 hatanın 1 152'si bunlardı.

### İki kol (S8; `ozet/kiyas_kollar.json`)

| İkili | geçen kapalı → açık | `uye_erisimi_tip` kapalı → açık | hata kapalı → açık |
|---|---|---|---|
| cat | 59 → 59 | 6 → 2 | 306 → 302 |
| sort | 125 → 125 | 122 → 18 | 1 439 → 1 347 |
| tree | 68 → 68 | 64 → 31 | 400 → 367 |
| sqlite3 | 118 → 118 | 222 → 105 | 3 420 → 3 307 |
| htop | 221 → 221 | 178 → 90 | 2 184 → 2 098 |
| debian/tmux | 636 → 636 | 315 → 154 | 6 126 → 5 975 |
| zstd | 538 → 538 | **8 937 → 192** | 12 012 → 3 322 |
| mac/tmux | 1 104 → **1 108** | 440 → 157 | 4 558 → 4 305 |
| **Toplam** | **2 869 → 2 873** | **10 284 → 749** | **30 445 → 21 023** |

- Geçişli 258 dosyada hata 14 393 → 4 971; geçiş satırındaki hata 10 020 → 594.
- **Neden kazanç küçük:** geçişli dosyaların ilk hatası açık kolda `cagri_tip` 108, `deger_tip_uyusmazligi` 88, `eksik_bildirim_islev` 21, `eksik_bildirim_tanimlayici` 13, `gecersiz_bildirim` 9, `uye_erisimi_tip` 4. Kısmi erişim bu dosyaları engelleyen TEK sınıf değildi. Ön kayıt §1'in "bütün hataları geçiş satırında" 16 dosyası da kaba bir üst sınırdı: 12'si önsözdeki geçersiz bildirimle (`uint8_t [16] FUN_…(…)`: dizi dönen işlev; birimin kendi hatası sayılmıyordu) kalıyor. SIMD dosyalarında ayrıca `NEON_sri_ret = NEON_sri(...)` (dizi ataması) var.
- **Kalan `uye_erisimi_tip` (zstd 192):** S'nin C tipi olmayan geçişler (`_0_10_`, `_0_12_`, `_0_14_`; 69), çeviri yüzünden geri alınıp çevirisiz yazılan 3 dosya (`yakinsamadi`), `char *` üstünde üye erişimi (42; kısmi erişim değil).
- Yeni geçen 4 dosya (mac/tmux): `FUN_1000a6368` (struct `msghdr` dolgusu `local_80._12_4_ = 0`, `._28_4_`), `FUN_10002a218` (`param_9._4_4_`), `FUN_10005fce4` (`CONCAT44_ret._4_4_`), `FUN_10006ad8c` (`uStack_78`).

### K2 ve N1 (ke-1; `ozet/ke1_k2_mac__tmux.json`, imza `646470d4a9685874`, 34 sn)

| Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | hükümsüz |
|---|---|---|---|---|---|
| kismi_yeni (4 işlev, hepsi) | 4 | 2 | 1 | 0 | 1 (adım bütçesi) |
| n1_mutant | 8 | 3 | 3 | 0 | 2 (adım bütçesi) |

- **FUN_10002a218 `fark_var` = çevirinin hatası (işaret).** Kaynak `ival = (int)param_9 + (param_9._4_4_ - (int)param_9) / 2;`. Özgün: `ldp w11,w10,[x29,#0x10]` (w10 = bayt 4..8: **ofset doğru**), `sub w10,w10,w11; add w10,w10,w10,LSR #0x1f; add w10,w11,w10,ASR #0x1` = **işaretli** bölme. ke-1'in tipi işaretsizdi → `/ 2` işaretsiz → girdi 67'de aday `bl 0x100061428` (screen_write_cursormove) dalına giriyor, özgün kuyruk dalıyla `FUN_10002a128`'e gidiyor. Ghidra tipi bilinmeyen parçayı `int` sayıyor (`typeop.cc` 2158–2160: "If output is unknown, treat as cast to int"); ön kayıttaki "işaretsiz" seçimi yanlıştı. Düzeltme ke-2 (`63bf5f80`): işaretli tip.
- **FUN_10005fce4 `fark_var`:** girdi 97, olay 3: aday `bl 0x10007d78c` çağırıyor, özgün rastgele işaretçide boş sayfaya düşüyor (C anlamında yükün tuzağı korunmaz; GK-G1'in `FUN_001a2c60` örneğiyle aynı sınıf). Çeviriyle bağı incelenmedi (zaman).
- **FUN_10006ad8c `fark_var_arayuz`:** kanal b, `0x10004d314` çağrısında `x2,d0–d3` farkı (artık yazmaç; GK-G1'in kanal b sınıfı).
- **N1:** 8 mutantın 8'inde de K2'nin ilk farkı mutantsız çevirininkiyle birebir aynı (girdi / olay / ayrıntı). K2 yalnız ilk ayrışmayı bildirdiği için bu örneklemde yanlış ofseti göremiyor: E7 tutmadı. Nesne kodu kanıtı (yükleme / saklama ofseti ↔ özgün) FUN_10002a218'de elle yapıldı: `param_9._4_4_` ↔ `ldp w11,w10,[x29,#0x10]`'in ikinci yarısı (fp + 0x14); sistemli ölçüm yapılmadı.

### K2 ve N1 (ke-2, işaretli tip; `ozet/k2_mac__tmux.json`, imza `da957d51dc8893b1`, 21 sn; 14:44)

mac/tmux açık kolu ke-2 koduyla yeniden oynatıldı ve derlendi (14:43–14:44): geçen **1 108** (ke-1 ile aynı), kısmi sayaçları aynı (gecis 236, çevrilen 224). Öbür yedi ikilide açık kol ke-1 kodunun sonucu (işaret derlenebilirliği değiştirmez varsayımı: **ölçülmedi**; yalnız mac/tmux'ta ölçüldü, değişmedi). N1 mutantları aynı tanımla (aynı geçiş, aynı O → O') ke-2 metninden yeniden üretildi.

| Küme | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | hükümsüz |
|---|---|---|---|---|---|
| kismi_yeni | 4 | 1 | 2 | 0 | 1 (adım bütçesi) |
| n1_mutant | 8 | 3 | 3 | 0 | 2 (adım bütçesi) |

- **FUN_10002a218:** ke-1'deki `fark_var` (girdi 67, dal ayrışması) **kalktı**; şimdi `fark_var_arayuz` (girdi 2, `0x100061428` çağrısında yalnız `x4`: `screen_write_cursormove` 4 argümanlı, x4 artık yazmaç). İşaret düzeltmesi bu işlevin denetim akışını özgünle eşitledi.
- **FUN_10005fce4 `fark_var`** (girdi 97, olay 3: aday `bl 0x10007d78c`, özgün boş sayfa tuzağı): çeviriye bağlanamıyor: işlevin 3 geçişinden ikisinin ofsetini değiştiren iki N1 mutantı **aynı** ilk farkı veriyor (fark geçişlerin değerinden bağımsız); sınıfı GK-G1'deki "C anlamında yükün tuzağı korunmaz". Üçüncü geçiş mutasyona uğramadı: tam kanıt değil.
- **FUN_10006ad8c `fark_var_arayuz`:** kanal b, `x2,d0–d3` (artık yazmaç); ke-1 ile aynı.
- **E6 (ke-2): çeviriye bağlanan yeni `fark_var` 0** (yukarıdaki çekinceyle). ke-1'de 1'di (işaret).
- **N1 (ke-2):** FUN_10002a218'in mutantı (O 4 → 0) **`fark_var`** (girdi 67, dal ayrışması) verdi; mutantsız çeviri `fark_var_arayuz` → K2 bu mutantı **ayırt etti** (1 / 8). FUN_10005fce4'ün 2 ve FUN_10006ad8c'nin 3 mutantı mutantsız çeviriyle birebir aynı ilk farkı veriyor (ilk fark örtüyor: ayırt edilemedi, 5 / 8); FUN_1000a6368'in 2 mutantı hükümsüz (adım bütçesi). **E7 tutmadı:** K2 yanlış ofseti yalnız ilk farkın çeviri geçişinden önce olmadığı işlevde görebiliyor.

### Ölçüm kolu (`ozet/kol.json`, ke-2, 14:47)

| İkili | geçen kapalı → kol | `uye_erisimi_tip` kapalı → kol |
|---|---|---|
| cat | 59 → 59 | 6 → 2 |
| sort | 125 → 125 | 122 → 18 |
| tree | 68 → 68 | 64 → 31 |
| sqlite3 | 118 → 118 | 222 → 35 |
| htop | 221 → 221 | 178 → 90 |
| debian/tmux | 636 → 636 | 315 → 154 |
| zstd | 538 → 538 | 8 937 → 57 |
| mac/tmux | 1 104 → **1 108** | 440 → 157 |

Ürün ile kol aynı 4 dosyayı kazanıyor. `uye` farkı (sqlite3 105 ↔ 35, zstd 192 ↔ 57): ürün, çeviri sonrası GK-DÖ1 turu yakınsamayan 4 birimi geri alıp çevirisiz yazıyor; kol geri almıyor.

## Öntanım önerisi

**`kapali` kalsın.** Gerekçe: kazanç S8'de +4 dosya; davranış kanıtı dar (K2'de 4 işlev; N1 yanlış ofseti 8 mutanttan yalnız 1'inde ayırt etti); parça tipinin işareti tek bir K2 bulgusuyla düzeltildi ve Ghidra'nın tipi BİLİNEN parçalarda (işaretsiz `uint` vb.) işaretli seçim yanlış olabilir. Açmadan önce: (1) önsözdeki "dizi dönen işlev" bildirimi düzelince zstd'nin SIMD dosyalarıyla K2 örneklemini büyütmek; (2) parça tipini Ghidra'nın kendi çıktısından (yüksek değişken tipi) okumak.

## Kalan (bir sonraki ajan / ana oturum)

1. **Yamalar** (ana oturum): `yamalar/KE__config.py.patch` (alan `geri_kurma_kismi`), `KE__birim.py.patch`, `KE__geri_kurma.py.patch`. Üçü `git apply --check` geçiyor; yamalı kopyada ilgili sınamalar geçti, **yamalı tam takım koşulmadı**. Yama uygulanınca `tests/test_ke_kismi_erisim.py::test_urun_bayrak_acik_kopya_derlenir_src_degismez` atlanmaz.
2. **Ad hattı (E8):** gerçek ürün koşusu (Ghidra, bayrak açık) + `ad_bagi_olc.py`. Kod yolu `out/src`'ye yazmıyor (bayt eşitliği ölçüldü) ama sayım yapılmadı.
3. **Ke-2'nin S8 tamamı:** açık kol ke-2 koduyla yalnız mac/tmux'ta yinelendi; öbür yedi ikilide sayılar ke-1 kodundan (işaret derlenebilirliği değiştirmez varsayımı ölçülmedi; mac/tmux'ta değişmedi, ölçüm kolu ke-2 ile aynı sayıları verdi).
4. **Gerçek ürün koşusu** (Ghidra, bayrak açık; en az `cat` ve zstd'nin bir SIMD dosyası): yapılmadı (yeniden oynatma GK-M2 M10'a dayanıyor).
5. **K2 örneklemi küçük** (4 işlev): FUN_10005fce4'ün `fark_var`'ı çeviriye kesin bağlanmadı (3 geçişten 2'si mutasyonla sınandı); nesne kodu kanıtı yalnız FUN_10002a218'de elle.
6. **Sonraki engeller** (yeni paket adayı): önsözde dizi dönen işlev bildirimi (`uint8_t [16] FUN_…(…)`; mac/tmux'ta en az 12 geçişli dosya yalnız bununla kalıyor), SIMD değişkenine dizi ataması (`NEON_sri_ret = NEON_sri(...)`), S ∉ {1, 2, 4, 8, 16} geçişleri (105; bayt bayt kopya ya da `memcpy` biçimi), geçişli dosyaların ilk hatası `cagri_tip` 108 / `deger_tip_uyusmazligi` 88.

## N1 mutant listesi (K2'den ÖNCE yazıldı, 14:40; `KE/ozet/ke1_n1_liste.json`, tohum `ke-n1-20261207`)

Bayrak açıkken yeni derlenen işlev yalnız 4 (hepsi mac/tmux). N1: bu 4 işlevin çevrilmiş geçişlerinden tohumlu seçilen birinin ofseti değişik, başka hiçbir şey değişmez (O' = O + S sığmazsa O − S; `_Static_assert` geçti, 8 / 8 derlendi):

| İşlev | geçiş (sıra) | O → O' | S | taban |
|---|---|---|---|---|
| FUN_10006ad8c | 5 | 4 → 0 | 4 | uStack_78 |
| FUN_10002a218 | 0 | 4 → 0 | 4 | param_9 |
| FUN_10005fce4 | 0 | 4 → 0 | 4 | CONCAT44_ret |
| FUN_1000a6368 | 3 | 40 → 32 | 8 | local_80 |
| FUN_10006ad8c | 1 | 4 → 0 | 4 | uStack_78 |
| FUN_10005fce4 | 2 | 4 → 0 | 4 | CONCAT44_ret |
| FUN_1000a6368 | 2 | 40 → 32 | 8 | local_80 |
| FUN_10006ad8c | 3 | 4 → 0 | 4 | uStack_78 |

## Tam takım

**13 871 geçti / 74 atlandı / 0 kaldı** (152 seçilmedi; 657,6 sn; 14:47–14:58, yük 4,2 → 3,1). Komut `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider` (worktree, yamasız; veri bağları ana ağaca). Günlük `ozet/tam_takim.log`, yük `ozet/tam_takim_yuk_{bas,son}.txt`. Taban: main'in T-2 kapanışındaki 13 851 / 73 / 0 + bu paketin 21 sınaması (20 geçer, 1 yamasız atlanır) = 13 871 / 74 / 0; kalan yok.

## Ayak izi ve kapanış (15:00)

- Koşu kökü `KE/`: yalnız `ozet/` kaldı, **3,1 MB** (özet JSON / JSONL, günlükler, koşu betikleri `*.sh`, `betikler/`). Silinen ara ürün (14:48, tek deneme, başarılı): `yeniden_kapali`, `yeniden_kapali2`, `yeniden_acik`, `yeniden_eski` (S8 APFS klonları + `geri_kurma/`), `kod_yamali` (yamalı kod kopyası), `kol`, `k2nesne` (K2 / N1 nesneleri), `deneme`; `diskutil` "Volume Used" 690,5 → 690,1 GB.
- Worktree veri bağları (7 sembolik bağ: `vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`, `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) ORTAK §2 gereği bırakıldı; commit'lenmedi.
- Ürün ağacı oluşturulmadı (`~/karadul_olcum/urun-6e0d919d` salt okunur kullanıldı).
- Arka planda açık iş yok.
- Paket bitmedi: "Kalan" bölümündeki 1–5 (yamaların uygulanması ve yamalı tam takım, ad hattı sayımı, gerçek ürün koşusu, ke-2'nin S8 tamamı, K2 örnekleminin büyütülmesi) açık. Gerçek ürün koşusu bayrak açıkken yalnız yamalı bir git ağacında yapılabilir (config alanı yoksa bayrak okunamaz); koordinatörün 14:42 kararıyla S8 koşusu başlatılmadı.

## Commit'ler (taban `fbfd197d`)

- `a826099a` Belge: K-E ilerleme dosyası açıldı (kısmi erişim x._O_S_ → geçerli C)
- `0c2a2fc1` Belge: K-E ön kaydı (keşif sayımı, Ghidra kaynağından anlam, aday A seçimi, E1–E11 beklentileri)
- `a10b4233` Ürün: K-E kısmi erişim çevirisi (kismi_erisim.py) ve dönüşüm katmanındaki çağrı yeri (bayrak geri_kurma_kismi, öntanım kapalı)
- `5c95afbb` Yama: K-E bağlama yamaları (config alanı geri_kurma_kismi; birim.py DonusumAyari.kismi + kapı + sayaçlar; adım bayrağı okur)
- `6a8aa80d` Belge: K-E ilerleme (kalem 1–5; bağlama yaması gerekçesi); birim yamasında kismi sayacı gecisli_dosya
- `8e83a8c7` Test: K-E mutasyon tanımları (20 mutant: anlam, bulucu, dönüşüm katmanı; 20 / 20 öldü)
- `df4b71f4` Düzeltme: K-E bulucusu satır kırılımlı geçişi tanır (x.\n _O_S_); mutasyon tanımı 22 mutant
- `163648f9` Belge: K-E N1 mutant listesi (K2'den önce; 8 mutant, 4 işlev)
- `d40cf488` Ölçüm: K-E ölçüm betiği kismi_erisim_olc.py (say, yeniden, derle, aday: K2 örneklemi + N1 mutantı)
- `63bf5f80` Düzeltme: K-E parça tipi işaretli (ke-2; Ghidra'nın tipsiz parça öntanımı TYPE_INT); ölçüm koluna kol alt komutu
- `01002b84` Belge: K-E ara sonuçlar (S8 iki kol 2 869 → 2 873, zstd uye_erisimi_tip 8 937 → 192; K2 ke-1 işaret hatası; N1 tutmadı)
- `ba931912` Belge: K-E K2 ke-2 (FUN_10002a218'in dal ayrışması kalktı; çeviriye bağlanan yeni fark_var 0; N1 1 / 8 ayırt edildi)
- `5ebf6b33` Belge: K-E sonuçları (E9 bayt eşit 8 / 8, ölçüm kolu 2 869 → 2 873, mutasyon 22 / 22, öntanım önerisi kapalı, kalanlar)

## PAKET BİTTİ
