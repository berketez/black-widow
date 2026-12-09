# S-2d ön kayıt (ölçümden ÖNCE; 2026-12-09)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/S2d.md`; ilerleme `S-2d.md`. Bu dosya kural kodundan, küçük sınamadan ve A6'nın S8 ölçümünden önce commit'lenir. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 0. Hüküm 1 — KEŞİF (kod değişmeden, Ghidra'sız)

Kaynak: S-2c'nin A5 kayıtları (main'in `acik_donus`'u ile aynı kural kümesi ve ürün kodu): `S2c/ozet/gkanit_A5.json`, `rapor_tam/A5/*.json`, `h1e_param_tip_K_A5.json`. Betik `S2d/ozet/betikler/h1_say.py`, çıktı `S2d/ozet/kesif/h1_A5_S2c.json`. Ayrıntı `S-2d.md` "Hüküm 1".

- Dar boy sınıfı: **2** işlev (htop `00128e40` hep 64 bit; tmux `00121ba0` 64 bit + bir yolda çağrı), ikisi de DWARF 8. Hep 64 bit yazan daraltılan 129 işlevin (boy 8: 127, boy 4: 1 + tmux'un karışığı) hiçbiri kaynakta 8'den dar değil.
- q0'lı işlev: **5** (sort 2, htop 3); sort'un `[16]` dosyası okuyanı olmayan `0010ec80`'e bağlı.
- P-a2: çağıranlı daraltılanların parametrelerinde sınıf isabeti K 264 / 439 → A5 79 / 439 (%60,1 → %18,0); işaretçi → tamsayı 189 (kaynakta işaretçi 187).

## 1. Kurallar (`acik_donus`'un içinde; değer adı değişmez; `config.py`'ye dokunulmaz)

Yeni belirteçler `acik_donus_olcum:` ile ayrıca açılabilir. A5 = eski `acik_donus` = `acik_donus_olcum:pa2+pb2+g+g_arti+w+z_tutarsiz`; **A6 = `acik_donus` = A5 + `d` + `q_govde`**.

- **(D) `d` — dar boy:** daraltılan işlevde (Q' dışında her neden) bütün dönüş yollarında x0'a son yazan komut 64 bitlik yazımsa (x0 yürüyüşünün sınıf kümesi tam olarak `{x0}`; `cagri`, `giris`, `kuyruk`, `dis_akis`, `sinir`, `w0` varsa kural uygulanmaz) dönüş boyu 8'in altına inmez: `boy < 8` ise 8. W'den sonra uygulanır (W hep `w0` ister, D hep `x0`: ikisi aynı işlevde ateşlemez). x0 yürüyüşü W ya da D açıkken yapılır (rapora `x0`).
  - **D-geniş (yalnız rapordan sayılır, ürüne girmez):** hiçbir yol `w0` değil ve en az bir yol `x0`. tmux `00121ba0`'ı da kapsar; bu paket yalnız A6 raporunun `x0` alanından DWARF etkisini sayar.
- **(Q') `q_govde` — q0, gövde kanıtı ("okuyan yok" uzantısı):** dönüş 16 bayt, deposu tek yazmaç `q0`, **en az bir doğrudan çağıran var** (çağıransız q0'a dokunulmaz, sayılır). v0 yürüyüşü (x0 / x1 ile aynı tutucu yürüyüş; v0 yazımı: sonuç yazmacının ya da taban yazmacının adı `b0` / `h0` / `s0` / `d0` / `q0` / `v0` / `z0`): her dönüş yolunda v0'a son yazan komutun ilk işleneni `d0` ise sınıf `d0`, `s0` ise `s0`, başka ise `v0_diger` (`q0`, `v0.2D`, …); yolda çağrı / giriş / kuyruk / dış akış / sınır x1'deki gibi. Kanıt: sınıf kümesi tam olarak `{d0}` → **8 bayt, `double`**; tam olarak `{s0}` → **4 bayt, `float`**; başka her durumda kanıt yok. Kanıt tutuyor ve hiçbir çağıranın okuması kanıtın boyunu aşmıyorsa (`okunan_ust_sinir` ≤ 8 / ≤ 4) dönüş o tip, deposu çağrı düzeninin o tip için verdiği (`d0` / `s0`); aşıyorsa neden `q0_ust_okunuyor`, dokunulmaz. Kanıt yoksa neden `q0_kanit_yok`. Okuyan çağıran olup olmaması koşul değil (Q'dan farkı). Parametreler daraltılanlar gibi (P-a2, P-b2). W ve D Q''ya uygulanmaz.
  - **Tip ailesi gerekçesi:** AArch64'te skaler kayan nokta yazımı (`d0` / `s0` hedefli her komut) vektör yazmacının üst bitlerini sıfırlar; dönüş değeri AAPCS64'e göre kayan nokta / SIMD yazmacında, yani kaynak tip kayan nokta ailesindendir (`double` / `float`; 8 baytlık kısa vektör ve HFA ayrık durum, S8'de beklenmiyor). Tamsayı dönüş x0'dadır; bu yüzden d0 / s0 kanıtı tamsayı ailesini dışlar. `long double` (AArch64 Linux'ta 16 bayt) `q0`'a tam yazılır: kanıt `v0_diger` → dokunulmaz.
  - Eski Q (`q`; okuyanlara dayanan) A6'ya girmez; kanıtsız ama Q'nun daraltacağı işlevler rapordan sayılır.

## 2. Küçük sınama (A-42): cat + sort, A5 (`S2d/s8_A5`) ↔ A6 adayı; tutmazsa S8 A6 koşulmaz

| Koşul (cat ve sort) | Tutmazsa |
|---|---|
| `onsoz` / `donusum` A5 → A6 düşen 0 | A6 S8'e girmez; neden yazılır |
| sort: q0'lı iki işlevin v0 sınıfı okunur; Q' en az birini (`0010ec80`'i) `double` yapar | Q' A6'dan çıkar (bulgu yazılır), A6 = A5 + D ile S8 |
| işleme hatası 0 | aynı |

## 3. Beklentiler (TAHMİN, aralıklı; A6'nın S8'i, tek ağaç + tek kök)

| | Satır | TAHMİN |
|---|---|---|
| C1 | A5'in yeniden üretimi: `onsoz` / `donusum` | 2 037 / 3 107 (± 3; S-2c'nin birleşik sayısı) |
| C2 | A6 `donusum` | 3 108 … 3 112 (sort'un q0 dosyası iki kipte kazanılır: `donusum` +1, `onsoz` +1; D'nin derlenebilirlik etkisi 0 … 1) |
| C3 | A6 `onsoz` | 2 038 … 2 041 |
| C4 | A5 → A6 düşen dosya (her sınıf) | **0** |
| C5 | K → A6 düşen `[16]` | 3 … 4 (zstd'nin P-b2 sınıfı 3; sort'unki 0) |
| C6 | kalan `[16]` bildirimli işlev | 44 → 39 … 42 |
| C7 | dar boy hatası (daraltılan, boy < 8, DWARF 8) | 2 → **1** (0 … 1; katı D yalnız htop'u düzeltir, tmux `00121ba0` D-geniş ister) |
| C8 | sort q0 hatası (sort'un q0'lı `[16]` dosyası) | 2 kip → **0** (0 … 2) |
| C9 | Q''nun daralttığı q0 işlevi | 3 … 5; DWARF: hepsi kayan nokta ailesi ve boyu doğru (yanlış 0) |
| C10 | DWARF doğru boy (A'da yanlış 16 bayt olan 149'dan) | 130 → 131 … 132 |
| C11 | D'nin dokunduğu işlev | 1 (htop); DWARF'a göre bozulan **0** |
| C12 | `void` → değer korunur, meşru 16 bayt korunur, kanıtlı daraltma ↔ kaynakta 16+ bayt | 321 / 321; zstd 4 / 4, K'nın 10'u; 0 |
| C13 | P-a2 tip isabeti A6'da | %18 (A5 ile aynı ± 1 puan; P-a2 değişmedi) |
| C14 | ad hattı K → A6 (gevşek doğru → yanlış / tam / değişen işlev adı) | 15 … 20 / 2 … 4 / 0 |
| C15 | ölçüm kolu = ürün (K4P / K5P `--hedef urun`) | dosya dosya fark 0 |

## 4. Hüküm 5 (P-a2'nin tip bedeli)

10:30'da başlanmadıysa yalnız sayım + tasarım notu (kural yok). Başlanırsa: kural yazılmadan önce bu dosyaya ek bölüm (ayrı commit) — ölçüt iki ayrı satır: derlenebilirlik (A6'ya göre düşen 0) ve tip isabeti (%18 → TAHMİN aralığı o bölümde).

## 5. Mutantlar (≥ 8; yeni `mutation_specs_s2d.json`)

1. D'nin kanıt koşulu `{X0_X}` → `X0_X in` (karışık sınıf da kabul).
2. D'nin eşiği `boy < 8` → `boy <= 8` / boyu büyütmeme.
3. D belirteci kapalıyken uygulanması (kural denetimi kaldırılır).
4. x0 yürüyüşünün yalnız W açıkken yapılması (D tek başına çalışmaz).
5. Q' sınıflaması: `d0` → 4 bayt / `s0` → 8 bayt (boylar yer değiştirir).
6. Q' kanıtı: karışık `{d0, s0}` ya da `{d0, cagri}` kabul.
7. Q' okuma sınırı (`okunan > boy` denetimi kaldırılır).
8. Q' çağıransız işlevde de uygulanır.
9. Q''nun tipi: `float` yerine `double`.
10. v0 yazımı tanıması: ad kümesinden `d0` çıkar.
11. `acik_donus` kümesinden `d` ya da `q_govde` çıkar.
12. Q''ya W / D uygulanması.

## 6. Ek (08:55; kural kodundan ve ölçümünden ÖNCE): hüküm 5 — P-a2'nin tip bedeli

**Keşif (Ghidra'sız, `S2d/ozet/betikler/c3_say.py`, `kesif/c3_K.json`):** önsöz evreni kurulurken GK-C3'ün imza karşılaştırması (`imza_uyumu`) K'nın (bayrak kapalı, `ANA/s8_taban_6e0d919d`) sekiz ikilisinde **hiç çağrılmıyor**: K'da her tanımın başlığı Ghidra kaydıyla birebir aynı. A5'in cat / sort / tree'sinde 10 kez çağrılıyor, 10'u uyumlu (P-a2'nin `ulonglong`'u tanımda da `ulonglong`). Yani GK-C3'e eklenen bir sınıf bayrak kapalıyken S8'de önsözü değiştiremez (bayt eşitliği kapalıda korunur; ölçümle denetlenecek: K'nın sekiz ikilisinde yeniden oynatma).

**Kural (H5 = P-a + E):**
- İmza işlemede yeni kod yok: çağıranlı daraltılanın parametreleri P-a ile (yansız `undefined<n>`; belirteç `pa`, S-2b'den beri var) işlenir. Kol: **A6p = `acik_donus_olcum:pa+pb2+g+g_arti+w+z_tutarsiz+d+q_govde`** (A6'da `pa2` yerine `pa`).
- **E (GK-C3, `bildirim.py`):** tanım ↔ Ghidra imzası farkında Ghidra konumu tam olarak `undefined8` ve (E1) tanım tipi tek düzeyli işaretçi (Ghidra derinliği 0, tanımın 1; şimdiki `derinlik_t_fazla`) ya da (E2) tanım tipi 8 baytlık veri modeli tipi (`long`, `unsigned long`, `size_t`, `ssize_t`, `intptr_t`, `uintptr_t`, `ptrdiff_t`, `off_t`, `ulong` …; şimdiki `boy_bilinmiyor`) ise konum bilgisizdir: yeni sınıflar `bilgisiz_isaretci` ve `bilgisiz_lp64`; bildirim tanımın başlığının kopyası (işaretçi korunur). Gerekçe: iki taraf aynı decompile'ın iki görünümü; kilitli `undefined8` yuvasını decompiler yalnız 8 baytlık bir tiple gösterir, yani tanımdaki işaretçi / `long` o programda 8 bayttır (veri modeli ayrıca varsayılmaz). Ghidra konumu işaretçi ↔ tanım tamsayı (`derinlik_g_fazla`) ve öbür sınıflar çelişki kalır.
- **Karar ölçütü (küçük sınama: cat, sort, tree; A6 ↔ A6p, iki kip; ayrı ayrı):**
  - (D5a) derlenebilirlik: A6 → A6p düşen dosya **0** (her düşen incelenir); eksik bildirim 0.
  - (D5b) tip isabeti (S-2c'nin `h1e_param_tip`'i, çağıranlı daraltılanların `param_N`'leri, sınıf düzeyi): A6p'de A6'dan yüksek.
  - İkisi de tutarsa öneri: `acik_donus`'ta `pa2` → `pa` + E (bu pakette `acik_donus` DEĞİŞMEZ; S8'in tamamı ayrı ölçüm). Biri tutmazsa bulgu + tasarım notu.
- **TAHMİN (aralıklı):** D5a düşen 0 … 3 (`onsoz`'da çağıranın tamsayı argümanı işaretçi parametreye: tamsayı → işaretçi örtük dönüşümü clang'de hata), `donusum`'da 0 … 1; D5b sınıf isabeti A6 %15 … %25 → A6p %45 … %60 (K'nın %60'ına yakın); kapalı yeniden oynatma bayt eşit (K'da GK-C3 çağrılmıyor).
- Mutantlar (E): (13) E1'in derinlik koşulu (`gd == 0 and td == 1`) gevşer; (14) E'nin `undefined8` koşulu `undefined` ailesine genişler; (15) E2 tablosundan bir ad çıkar; (16) yeni sınıflar `BILGISIZ_KONUMLAR`'dan çıkar.
- Saat sınırı: A6p'nin üç koşusu 10:45'e kadar bitmezse yalnız kod + sınama + tasarım notu, ölçüm "kalan".

## 7. Ek (10:10; A6'nın S8 sonucunu gördükten SONRA — ön kayıt dışı teşhis koşusu)

A6'nın S8 ölçümünde A5 → A6 `donusum`'da 7, `onsoz`'da 2 dosya düştü (htop; hepsi `[16]`: `RichString_appendWide` / `_appendnWide` / `_writeWide` A6'da 16 baytlık dönüşlü; üçü de D'nin 4 → 8 yaptığı `FUN_00128e40`'ı çağırıyor). C2 / C4 TUTMADI (değiştirilmez). **Teşhis kolu A6q = A5 + Q'** (`acik_donus_olcum:pa2+pb2+g+g_arti+w+z_tutarsiz+q_govde`), yalnız htop (D yalnız htop'ta ateşledi: öbür yedi ikilinin raporunda `d_once` yok, o ikililerde A6 = A5 + Q'). Amaç: düşüşün D'den geldiğini ölçümle ayırmak; kabul hükmü değildir, `acik_donus` bu pakette değişmez.
