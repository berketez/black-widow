# GK-E2 — ön kayıt (ölçümden ÖNCE; 2026-11-30 12:1x)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/GKE2.md`. Bu belge Ölçüm 1, kuyruk çağrısı kuralının N1 ölçümü ve Ölçüm 2'den önce commit'lenir. Ölçümden sonra değişen her şey `GK-E2.md`'de ayrıca yazılır; tutmayan beklenti silinmez.

## 1. Sabitler

| Ad | Değer | Yer |
|---|---|---|
| Girdi sayısı (çift başına) | `N_GIRDI` = 64 | `oykun.py` (GK-E1'den aynen) |
| Girdi tohumu | `K2_TOHUM` = 20261130 | `oykun.py` |
| Bütçeler | adım 5 000 / çalıştırma, sayfa 64 / çalıştırma, süre 60 sn / çift | `oykun.py` |
| Örneklem tohumu | `ORNEK_TOHUM` = 20261130; ikili başına `random.Random(f"{tohum}:{etiket}")` | `k2_aday_olc.py` |
| Örneklem | grup başına (mac, Debian) 100 işlev; Debian'da 7 ikiliye orantılı (en büyük kalan) | `k2_aday_olc.py` `orneklem` |
| Ölçüm 1 kümesi | K1 `bayt_eş` = `geçti`, derlenebilen (mac/tmux 253, Debian 184) | `GKD/ana_dogrulama_gkd3/*/islevler.jsonl` |
| Ölçüm 1 adayı | K1'in geçtiği **ilk** profilin GK-D nesnesi (bayt eşit kod; salt okunur) | `GKD/ana_dogrulama_gkd3/<çıktı>/obj/<profil>/` |
| Ölçüm 2 kümesi | K1 `bayt_eş` = `geçmedi`, derlenebilen (mac/tmux 293, Debian 900) | aynı dosyalar |
| Ölçüm 2 adayı | **K2 profili:** `-O1 -fno-inline -fno-builtin -fno-stack-protector -mno-outline` + GK-D'nin tanımsız davranış bayrakları (`-fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks`) + ELF'te `-ffreestanding -mbranch-protection=standard`; önsöz GK-D'ninki (`gk0_onsoz.h` + birim önsözü), `-std=c11` | `GKD/gke2_aday/<çıktı>/obj/` |
| Özgün ikili | `ANA/s8_taban_534e252b/<çıktı>/ws/workspaces/*/*/raw/<ikili>` (GK-D'nin A kümesiyle aynı) | — |
| Kuyruk çağrısı kuralı | `KUYRUK_CAGRI_KURALI` = açık (Ölçüm 1 ve 2'de) | `oykun.py` |

**K2 profilinin bayrakları (ölçüldü, ön kayıttan önce; sonuç belgesi değil):** GK-E1'in tree kümesinin 8 birimi Apple clang 21 ile: `-O1` → 57 fazla metin simgesi (`OUTLINED_FUNCTION_*` 6, `<ad>.cold.N` 51); `-O1 -mno-outline` → 51 (yalnız `.cold`); `-O1 -fno-inline` → 0; `-O1 -fno-builtin` → 0; K2 profili → 0. `-mllvm -hot-cold-split=false` `.cold`'u kaldırmadı (51). ELF hedefinde `-O1` zaten 0. Ölçüm 2 örnekleminin 200 biriminde K2 profiliyle fazla metin simgesi 0 (`GKE2/derle_k2.json`; GK-D'nin beş profilinde de bu 200 birimde 0). `-fno-inline` ve `-fno-builtin`'in ayrıca gerekçesi: çıktıdaki çağrılar (birim içi işlev, kitaplık) olduğu gibi kalsın; derleyici satır içine alır ya da `fprintf → fwrite` dönüştürürse olay dizisi decompile hatası olmadan ayrışır (GK-E1 yanlış ret dökümü).

## 2. Yükleme ve çözme (ölçülecek kod; commit `ef430ed6`, `46778198`, `b1da4f2f`)

- **Adres:** öykünücü adresi = Ghidra adresi (ELF PIE: dosya sanal adresi + 0x100000; Mach-O: sanal adres). Aday özgün görüntünün hemen ardına yerleşir (`aday_tabani`).
- **Bölümler:** kod (metin + saplama; okunur, yazma tuzak), salt okunur (Mach-O `__TEXT` verisi ve `__DATA_CONST`; ELF salt okunur + RELRO: `.got`, `.data.rel.ro`, `.dynamic`, `.init_array`, `.fini_array`; yazma tuzak), yazılabilir veri (`__DATA`, `.data`, `.bss`; sıfır dolu sıfır). Sayfalar ilk erişimde yazılır.
- **Yazılabilir görüntü verisi:** devir 0'da (ilk çağrı olayından önce) ilk değer; çağrı olayından sonra GK-E1'in tembel belleği (çağrılan genel veriyi değiştirmiş olabilir); birimin yazdığı bayt yazıldığı gibi.
- **Yeniden yerleştirme:** ELF `.rela.dyn` / `.rela.plt` (RELATIVE; GLOB_DAT / JUMP_SLOT / ABS64 tanımlı simgeye adres, tanımsıza içe aktarılan adın yapay adresi); Mach-O zincirli düzeltmeler (`DYLD_CHAINED_PTR_64`, `_64_OFFSET`; içe aktarma biçimi 1–3). Başka tür / biçim → o yuva ya da sayfa `çözülemeyen`; okuma `hükümsüz: yeniden yerleştirme gerektiren veri`. Ölçüm köklerindeki sekiz ikilide çözülemeyen yuva ve sayfa **0** (tmux 6 225 düzeltme, 232 bağlama; cat 118; zstd 612).
- **İçe aktarılan ad:** her biri ortak yapay adrese (64 KB'lik yuva, ada göre sıralı). Adayın başvurusu HAM simge eşitliğiyle (İ-3): işlev → özgünün saplaması; GOT üstünden → özgünün GOT yuvası; veri → yapay adres. Eşlenemeyen ad → `hükümsüz: yerleştirme: içe aktarılan ad eşlenemedi`.
- **Program adı:** `FUN_…` / `DAT_…` (adres taşıyan ad) ya da ad haritası (`k1_olc.aday_koku`'ndaki kural; çakışan ad düşer); adres görüntüde yoksa `hükümsüz`.
- **Adayın değişmez verisi:** içerik özgünün salt okunur veri bölgelerinde (sabit bölümlerinde öğe hizasıyla) **tek** yerdeyse o adres; yoksa / birden çoksa adayın sabit bölgesinde kopya; kopyanın adresi bir çağrı argümanına (x0–x7), dönüşe (x0, v0) ya da çerçeve dışı 8 baytlık yazmaya ulaşırsa çalıştırma `hükümsüz: değişmez veri kopyası gözlenebilire ulaştı`.
- **Birim sınırı (özgün taraf):** Ghidra'nın adres + boyutu. Gövdenin dışına doğrudan `b`: hedef adayın da başvurduğu bir çağrılanın girişiyse (aday yerleştirilirken çözülen kod adresleri) kuyruk çağrısı olayı; değilse yürütme özgün görüntüde sürer. Dolaylı `br` dışarı: kuyruk olayı (GK-E1). Gövde dışındaki `bl`'de "dönmez" kuralı uygulanmaz.
- **Kuyruk çağrısı kuralı (dar):** `i`. olay bir izde `kuyruk X`, öbüründe `çağrı X`; iki izde de ardından yalnız `dönüş`; çağrı tarafında aradaki çerçeve dışı yazma yok ve dönüş yazmaçları (x0, x1, v0) çağrının yapay dönüşüyle aynı → olay türü eş sayılır. Başka her durumda kanal a.
- **Kapsam kaydı (kapı değil):** iki tarafın gövdesinde yürütülen komut payı ve koşullu dal / seçimlerden (b.koşul, cbz / cbnz, tbz / tbnz, csel ailesi, ccmp / ccmn, fcsel, fccmp) iki yönü görülen payı. Hükmü değiştirmez.

## 3. Ölçümler ve sıra

1. **Ölçüm 1:** önce grup başına ilk 10 (`--ilk 10`), sonra 100'er (mac 100 / 253; Debian 100 / 184: cat 1, htop 9, sort 6, sqlite3 3, tmux 30, tree 2, zstd 49). İki kez (belirlenimcilik).
2. **N1'de kuyruk kuralı:** GK-E1'in tree kümesi (`GKD/kucuk/tree/kume.json`, ilk 100 işlev, −O1 / −O2), kural kapalı ve açık; değişen hücreler listelenir.
3. **Ölçüm 2** (yalnız Ölçüm 1'de `fark_var` 0 ise): önce grup başına ilk 10, sonra 100'er (mac 100 / 293; Debian 100 / 900: cat 4, htop 13, sort 8, sqlite3 8, tmux 40, tree 1, zstd 26). İki kez. En az 10 `fark_var` elle incelenir.

## 4. Beklentiler (sayıyla)

| No | Beklenti | Neden |
|---|---|---|
| E1 | **Ölçüm 1'de `fark_var` = 0** (zorunlu; ana oturumun hükmü) | bayt eşit kod, aynı çözümle aynı adres |
| E2 | Ölçüm 1'de `fark_var_arayuz` = 0 | iki taraf aynı komutları aynı girdiyle yürütür |
| E3 | Ölçüm 1'de `hükümsüz` mac %0–%15, Debian %0–%20; en büyük neden değişmez veri kopyası (birden çok yerde geçen dizgi) | K1 dizgiyi adresteki içerikle eşledi; K2 tek yer ister |
| E4 | Ölçüm 1 iki koşu birebir (hüküm imzası) | belirlenimci motor |
| E5 | N1'de kural 0–2 hücreyi değiştirir (180 hücre); değişen hücre `fark_var` → `fark_yok` ya da `fark_var_arayuz` | N1'de iki taraf aynı profil: kuyruk çağrısı durumu çoğunlukla aynı |
| E6 | Ölçüm 2'nin dağılımı **bilinmiyor; TAHMİN yok** (ana oturumun hükmü) | — |
| E7 | Ölçüm 2 iki koşu birebir | belirlenimci motor |

**Kabul (gönderim metni):** Ölçüm 1'de `fark_var` 0; iki koşu birebir; A-46 testleri; on incelenen `fark_var`'ın sınıflaması yazılı. Ölçüm 1'de bir tane bile `fark_var` çıkarsa: DUR, ayır, düzelt; Ölçüm 2'ye geçilmez.

**Küçük sınama (ön kayıttan önce, kod sınaması; ölçüm değil):** Ölçüm 1'in ilk 5 + 5 işlevi (`GKE2/duman/olc1_5.json`) 10 / 10 `fark_yok`.
