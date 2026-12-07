# S-2b ön kayıt (ölçümden ÖNCE; 2026-12-07)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/S2b.md`; ilerleme `S-2b.md`. Bu dosya küçük sınamalardan ve S8 A3 ölçümünden önce commit'lenir. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 0. Hüküm 1 — KEŞİF (kod değişmeden; ön kayıttan önce; keşif olarak etiketli)

Kaynak: S-2'nin özetleri (`S2/ozet/`) ve ana oturumun A2 kolu (`ANA/dogrulama/s2_s8/s8_A2`, ürün ağacı `urun-9420718a`; bu ön kayıt yazılırken cat, sort, tree bitmişti, tmux / zstd kuyrukta). Betikler koşu kökünde `S2b/ozet/betikler/` (`dusen_cift.py`, `dy_tip.py`, `dy_sinif.py`).

- **A2 yeniden üretimi (cat, sort):** ana oturumun A2'sinin geri kurma adımının yeniden oynatması (`stack_chk_olc.py urun`) `onsoz` cat 44 / sort 103, `donusum` 61 / 134 — S-2'nin A2'siyle (`S2/ozet/urun_A2_*.json`) birebir.
- **Tip uyuşmazlığı sınıfı (cat 6, sort 6 dosya; `onsoz`):** 12'sinin hepsi aynı gnulib kalıbı. Daraltılan işlev `quotearg_buffer_restyled` (cat `FUN_001041c8`, sort `FUN_0010f308`; V1 parametreleri tipli işlendi). Onu çağıran `quotearg_n_options` (cat `FUN_00105b70`, sort `FUN_00110cb0`) A → A2 tanımı: `uint64_t * (uint len, uint64_t param_2, uint64_t len_2, int32_t *ctx)` → `uint8_t * (uint len, char *buf, ulong len_2, uint *ctx)` (çağrılanın kilitli tipi çağıranın parametresine yayıldı). Onu çağıran altı birim (`quotearg_n`, `quote_n` …) `uint64_t` geçiriyor → önsözdeki yeni bildirimle `-Wint-conversion` hatası. **Not:** yayılan tip kaynağa göre doğru (`char const *arg`); kırılma çağıranın çağıranının hâlâ tipsiz olmasından ("doğru ama kırıyor", T-1'in dersi). `donusum` kipinde dönüşüm çağrı yerine açık dönüşüm yazdığı için bu sınıf 0.
- **`[16]` sınıfı (sort 1):** `FUN_0010ed8c` → `uint8_t [16] FUN_0010ec80(double len)`; depo `q0` (kayan nokta, büyük olasılıkla `long double`: AArch64 Linux'ta 16 bayt) — Q sınıfı; S-2'nin kuralı da S-2b'nin kuralları da dokunmaz.
- **Ad hattı doğru → yanlış (gevşek; S-2'nin dökümü `dogruluk_K_A2_bag.json`, bu paketin anahtarıyla 18; S-2'nin sayımı 19):** `type_based` 10 + `dataflow` 5 = 15'inin hepsi **daraltılan işlevin kendi parametresi** (GK-AD1'in düzeneği: parametre tipi veritabanına işlenince c_namer'ın `type_based` / `dataflow` parametre dalları ad veriyor); kalan 3 başka işlevde (`body_param` 1, `passthrough` 1, `call_graph_propagation` 1). Hangi tipten geldiği: zstd'nin 8'i için A2'nin zstd'si gerekiyor (kuyrukta; ön kayıttan sonra keşif olarak `S-2b.md`'ye).
- Argüman sayısı sınıfı (tmux 6), kalan zstd `[16]` / tip dosyaları ve daraltılan 141 işlevin parametre sayısı / tipi değişimi: ana oturumun tmux / zstd kolu bitince keşif olarak `S-2b.md`'ye (bu ön kaydın beklentileri onlara bağlı değil).

## 1. Kurallar ve bayrak (`analysis.stack_chk_imzasi`; `config.py`'ye dokunulmaz)

| Değer | Davranış |
|---|---|
| `kapali` (öntanım; alan yokken de) | hiçbiri (değişmez) |
| `acik` | yalnız S-1'in kapısı (değişmez) |
| `acik_donus` | S-1'in kapısı + daraltma, **S-2b'nin bütün kuralları (P-a + P-b + G) = kol A3** |
| `acik_donus_s2` | S-2'nin ölçülen davranışı (kuralsız daraltma; kararlar S-2 ile aynı) |
| `acik_donus_pa`, `acik_donus_pb`, `acik_donus_p` (P-a + P-b), `acik_donus_g` | yalnız ölçüm: kuralların ayrı ölçümü |
| başka her değer | `ValueError` (analiz `fatal` adım hatasıyla durur; hüküm 7, V-İ'nin `isaret_bayragi` düzeni) |

- **(P-a) yansız parametre:** çağıranı olan daraltılan işlevin parametreleri iki işlemede de aynı ad, depolama ve boyla `undefined<n>` işlenir (boyu 1 … 8 değilse tip korunur, sayılır). Dayanak (Ghidra 12.1.2): parametre kilidi imza kaynağı `DEFAULT` değilken hepsine konur (`LocalSymbolMap.grabFromFunction`); `undefined` tipli kilit yalnız boy kilididir, çağıranın decompile'ı çağrının argümanından tip almaz. Dönüş S-2'deki gibi (işleme 1 `undefined<boy>`, işleme 2 V1 tip kilidi).
- **(P-b) argüman sayısı:** daraltma ancak bütün doğrudan çağıranların argüman sayısı (geçiş 1'in çağrı yerleri) işlenecek parametre sayısına eşitse (`parametre_sayisi_ortak`); değilse daraltılmaz (`param_sayisi_farkli`). Çağıranların ortak sayısına indirme bu pakette yok.
- **(G) çağıransız işlev, gövde kanıtı:** dönüş 16 bayt, depo x0:x1, doğrudan çağıran yok **ve** her dönüş yolunda x1'e son yazan komut `mov x1,#0x0` (`x1_son_yazanlar`, komut düzeyi: gövdedeki her `ret`'ten geriye kendi temel bloğu, blok başında gövde içindeki bütün önceki bloklar (`BasicBlockModel`); x1'den önce çağrı → `cagri`, girişe varılırsa `giris`, kuyruk çağrısı / gövde dışına atlama → `kuyruk`, 256 blok sınırı → `sinir`; hepsi `sifir` değilse kanıt yok) → dönüş 8 bayt (`undefined8`), parametreler `kanit` kararıyla **V1'in tipleriyle** (çağıran olmadığı için yayılacak yer yok; P-a uygulanmaz). Kanıt S8'in bütün x0:x1 adaylarında rapora yazılır (`islevler[].x1`) ki DWARF'a karşı denetlensin.
- **(Q) `q0` deposu:** kural yok; yalnız sayılır ve öneri yazılır.

### Karar tablosu (A3'ün bileşimi; küçük sınamalara göre, sonradan değişmez)

| Kural | Küçük sınama | A3'e girer, eğer | Girmezse |
|---|---|---|---|
| P-a | `acik_donus_pa`: cat, tree, Debian tmux | cat'in 6 tip uyuşmazlığı dosyası 0'a iner **ve** üç ikilide `donusum` ≥ A2'ninki − 2 **ve** `onsoz` ≥ A2'ninki | A3 kalan kuralların değeriyle kurulur (gerekirse yalnız ölçüm için yeni değer eklenir; `acik_donus`un kural kümesi ona çekilir), o sınıfın kabulü "tutmadı" yazılır |
| P-b | `acik_donus_pb`: Debian tmux | argüman sayısı dosyası 6 → 0 **ve** tmux'ta `[16]` sınıfı A2'ye göre en çok +2 | aynı yol |
| G | `acik_donus_g`: tree, Debian tmux | daraltılan çağıransızlarda DWARF'a göre 16 bayt olan 0 **ve** tree / tmux `donusum` ≥ A2'ninki | aynı yol |

## 2. Beklentiler (S8; K = `ANA/s8_taban_21583a47` (= `46847c4f` ile bayt eşit), A = `ANA/dogrulama/s1_s8/s8_A`, A2 = `ANA/dogrulama/s2_s8/s8_A2`, A3 = bu dal, `acik_donus`)

| | Beklenti (TAHMİN aralıklı; kabul satırları gönderimin hüküm 3'ü) |
|---|---|
| B1 | Küçük sınama P-a: cat tip uyuşmazlığı 6 → 0; cat / tree / tmux'ta daraltılan sayısı A2 ile aynı (2 / 5 / 43) |
| B2 | Küçük sınama P-b: tmux argüman sayısı 6 → 0; `param_sayisi_farkli` S8'de 3 … 20 (TAHMİN) |
| B3 | Küçük sınama G: tree'de çağıransız 1 daraltılır (TAHMİN 0 … 1), tmux'ta 29'dan 15 … 29 (TAHMİN); DWARF'a göre 16 baytlık daraltılan 0 |
| B4 | **Kabul (hüküm 3):** taban → A3 düşen dosya `[16]` 0, tip uyuşmazlığı 0, argüman sayısı 0 (her düşen incelenir). TAHMİN: `[16]` 0 … 3 (Q sınıfı ve tutarsızlar kalıyor: sort `FUN_0010ed8c` `q0` dosyası A2'de de düşüyor — **bu yüzden `[16]` = 0 satırı büyük olasılıkla TUTMAZ**: Q'ya kural yok), tip 0 … 2, argüman 0 |
| B5 | **Kabul:** `donusum` ≥ 3 092 ve `onsoz` ≥ 2 011 (ürünün kendi çıktısı; ölçüm kolu = ürün, dosya dosya fark 0). TAHMİN `donusum` 3 060 … 3 140, `onsoz` 1 990 … 2 040 — P-a'nın riski (S-2 ajanının TAHMİNİ): yansız parametre tanımda işaretçi / `long` çıkarsa önsöz kuralı (GK-C3 `derinlik_t_fazla` / `boy_bilinmiyor`) "çelişki" der, bildirim yazılmaz, çağıranların dosyası düşer |
| B6 | **Kabul (DWARF, Debian 7 ikili):** A'da yanlış 16 bayt olan 149'dan doğru boya inen ≥ 89 (TAHMİN 89 … 125); `void` → değer doğru 321 / 321; meşru 16 bayt 4 / 4 korunur; yeni yanlış sınıf 0 |
| B7 | **Kabul (ad hattı, K ↔ A3):** doğru → yanlış gevşek ≤ 5, tam 0; değişen işlev adı 0. TAHMİN gevşek 2 … 8 (P-a `type_based` / `dataflow` dallarını daraltılan 141'de kapatır; G'nin daraltılanları V1 tipli: yeni `type_based` olabilir) |
| B8 | G ↔ DWARF: S8'in bütün x0:x1 16 baytlık adaylarında `x1` kanıtı tutan ve DWARF'a göre 16 bayt dönen işlev **0** (meşru 4'ün hiçbiri `sifir` değil) |
| B9 | Kalan `[16]` bildirimli işlev (önsöz tanımı): A2 84 → A3 15 … 50 (TAHMİN) |
| B10 | Decompile metni A2 ↔ A3: işlev kümesi / boy farkı 0; metni değişen işlev 100 … 400 (TAHMİN; P-a çağıranların metnini A'ya geri götürür, G çağıransızları değiştirir) |
| B11 | Bayrak kapalı ve `acik`: `cat`, `tree`'de ürün çıktısı bayt eşit (S-2'nin B9'u gibi; bilinen BSim sırası ve kapının `sure_sn` farkı dışında) |
| B12 | Daraltma geçişinin süresi ikili başına 1 … 60 sn (TAHMİN; G'nin komut yürüyüşü < 1 sn) |

## 3. Mutasyon listesi (≥ 10; `scripts/measurement/mutation_specs_s2b.json`)

P-b'nin eşitlik koşulu (küme ↔ sayı; çağıransızda hayır; parametre kararı yokken hayır); P-b'nin karara bağlanması (`param_sayisi_farkli`); P-a'nın iki işlemede uygulanması (işleme 1, işleme 2); P-a'nın boy sınırı (1 … 8); G'nin kanıt koşulu (bütün yollar `sifir`; boş küme); G'nin yalnız çağıransızda karar vermesi; G'nin boyu (8); G'de P-a'nın uygulanmaması; `mov x1,#0x0` yazımı; yol yürüyüşünde çağrı, giriş, kuyruk çağrısı, dönmez çağrı ve blok sınırı; bayrak: bilinmeyen değer hatası, `acik_donus` = üç kural, `acik_donus_s2` = boş küme, kapı değerleri.

## 4. EK ÖN KAYIT (10:30; P2 küçük sınamasından ÖNCE; karar tablosunun sonucundan sonra yazıldı)

Karar tablosu (§1) uygulandı: P-a tmux'ta tutmadı → `acik_donus` = P-b + G (kol A3 bu değerle, `f4dc3c44` / `c7c19d6d`; iki commit arasında `acik_donus`'un kodu aynı, ek yalnız yeni anahtarlar). Bu bölüm A3'ü DEĞİŞTİRMEZ; P-a'nın düşüş nedenine (önsözde `undefined8` ↔ işaretçi çelişkisi) ve P-b'nin kaybına (zararsız eksik argümanlı çağıranda da daraltmama) dar bir onarım adayını **yalnız küçük sınamayla** ölçer, sonraki pakete kanıt olsun diye.

- **Değer `acik_donus_p2`** = P-a2 + P-b2 + G. **P-a2:** çağıranlı daraltılanın işaretçi tipli (8 bayt) parametresi iki işlemede `ulonglong` (tam kilit: tanım da veritabanı da `ulonglong` yazar; işaretçi çağırana yayılmaz); öbür parametreler V1'in tipiyle. **P-b2:** daraltma, argüman sayısı işlenecek sayıdan farklı her doğrudan çağrıda çağıranın kendi (geçiş 1) parametre sayısı işlenecek sayıyı karşılıyorsa (`cagiran_buyumez`; çağıran büyümez).
- **Küçük sınama:** cat, sort, Debian tmux (aynı ölçüm: yeniden oynatma iki kip, taban / A2 / A3'e göre düşen).
- **Beklenti (TAHMİN):** (E1) cat `onsoz` ≥ 49 ve `donusum` ≥ 61 (tip 0, eksik bildirim 0); (E2) tmux argüman sayısı 0, eksik bildirim 0 … 1, `donusum` ≥ 703; (E3) sort `donusum` ≥ 134 (P-b'nin bıraktığı 2 dosya geri); (E4) taban → P2 düşen: `[16]` yalnız sort'un `q0` dosyası, tip 0, argüman 0. Tutmazsa öneri olarak yazılmaz, bulgu olarak yazılır.
- **Ek (10:40; zstd'nin P2 koşusundan ÖNCE):** A3'ün zstd'sinde P-b 63 adaydan 36'sını bıraktı (`param_sayisi_farkli`), `[16]` düşüşü A2'nin 3'ünden 6'ya çıktı. P2'nin küçük sınamasına zstd eklenir. (E5) zstd'de `param_sayisi_farkli` ≤ 10 (TAHMİN), `donusum` ≥ 640 (A2), taban → P2 düşen `[16]` ≤ 3, tip 0 … 2.
- **Ek (10:47; cat ve tmux'ta E1 / E2 tuttuktan sonra, kalan dört ikiliyi koşmadan ÖNCE):** P2'nin S8'i tamamlanır (kol **A4** = `S2b/k_p2`, sekiz ikili; ölçüm A3'ünkiyle aynı betik). A4 kabul kolu DEĞİLDİR (karar tablosu A3'ü P-b + G yaptı); hüküm 3'ün satırları A4 için de yazılır ve "sonraki paketin öntanım adayı" olarak okunur. Beklenti (TAHMİN): taban → A4 düşen `[16]` 1 … 4 (sort'un `q0` dosyası + kalan tutarsızlar), tip 0 … 3 (zstd'nin 2'si P-a2'nin kapsamında mı bilinmiyor), argüman 0; `donusum` 3 092 … 3 120, `onsoz` 2 011 … 2 040.
