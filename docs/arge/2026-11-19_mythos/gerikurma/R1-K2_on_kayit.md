# R1-K2 — ön kayıt (ölçümden ÖNCE; 2026-12-09 08:5x)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/R1K2.md`. **Taban:** main `551be063` (ürün kodu `b1a76c34`: T-2, R1-K dahil). **Bayrak:** var olan `analysis.yerel_ad_esigi` (`kapali` öntanım | `a14`) ve `binary_reconstruction.tip_kapisi` (`eski` öntanım | `tutarli`); yeni bayrak ve yeni ayar alanı yok (config yaması yok). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/R1K2/`.

**Kollar (S8; Debian 7 + mac/tmux):**

- **T** = `ANA/s8_taban_6e0d919d` (bayrak kapalı; salt okunur): Y4'ün dayanağı (596 doğru ad; R1-K ile aynı).
- **K** = bugünkü main, `a14` + `tutarli`, ürün ağacı `~/karadul_olcum/urun-b1a76c34` (kök `R1K2/s8_K`; 08:35'te kuyruğa girdi; hüküm 1'in sayımı da bu kökten).
- **B** = `a14` + `tutarli` + K2a + K2b (bu dalın commit'li ürünü; kök `R1K2/s8_B`).
- **C** = bayrak kapalı + K2a + K2b (bayt eşitliği; kök `R1K2/s8_C`; karşılığı `ANA/s8_taban_b1a76c34`). Sert son yetmezse C yerine R1'in Ghidra'sız yeniden oynatması (bayrak kapalı, T'nin girdisi, 8 / 8) verilir ve C "kalan" yazılır.

**Sıra notu:** hüküm 1 (keşif) K kolunun çıktısını ister; K kolu bu commit'ten önce kuyruğa girdi ama sayım bu commit'ten SONRA yapılır ve "ön kayıttan sonra keşif" diye etiketlenir. Aşağıdaki beklentiler R1-K'nın ölçümüne (`R1-K.md` §8: `a14` + R1-K, `tutarli`'sız, `urun-ee42b02f`) dayanır; bugünkü K'nın sayılarına bakılmadan yazıldı.

## Kurallar (tasarım)

1. **K2a (R2 önceliği):** yalnız `a14` kipinde. Bir parametrenin (callee) dosya adı + Ghidra adıyla R2'nin öneri kaydında (`yerel_ad_olcumu.r2_oneri_haritasi`: `src`, sonra artan `src_iterN`; dosyayı işleyen son yineleme; belge bloğunun gösterdiği öneri) bir kaydı varsa, R1 o parametreye **hiçbir kanaldan** aday üretmez: aday çakışma çözümüne (`_resolve_conflicts`) girmeden düşer. Sonuç: o parametreye R1 öneri kaydı yok, köken kaydında `accepted` girdisi yok, iki adımlı yayılımın `known_names`'inde yok (K'da da R2'nin koda yazdığı parametreye R1 bakmıyordu: aynı durum). Kaydın sınıfı (`tek` / `ayni_ad` / `celiski`) ve adı fark etmez. Düşen aday sayısı köken kaydının `semantic_params` bölümüne kanal başına yeni `r2_onceligi` alanıyla yazılır (yalnız `a14`'te; bayrak kapalıyken alan yok).
2. **K2b (çelişkili kaynak):** yalnız `a14` kipinde. R1-K'nın kaynak öneri kolunda (`_kaynak_onerisi`) R2 kaydının sınıfı `celiski` ise kayıt kaynak sayılmaz (`None`); döngü aynı çağırandaki sonraki çağrıya ve sonraki çağıranlara devam eder (çelişkisiz bir kaynak ya da koddaki ad bulunursa o alınır; "ilk görülen" kuralı değişmez). Koddaki adlı argüman, dizgi, ipucu ve iki adımlı kollar değişmez.
3. **Bayrak kapalı:** R2 haritası boş (R1-K'dan beri yalnız `a14`'te kurulur): K2a hiç süzmez, K2b hiç ateşlemez; çıktı bayt eşit (sınama + C kolu).
4. **`a14`'te KOD metni değişmez:** R1'in `a14` kapısında eşiği geçen satır yok; değişen yalnız öneri kayıtları, köken kaydı ve belge bloğundaki `@oneri` satırları.

## K2b'nin karar kuralı (ana oturumun; sabit)

K2b kabul edilir, eğer **B'nin Y4'ü ≥ 590 / 596** (T'nin 596 doğru adının B'nin öneri kolunda kalan payı, gevşek; doğru ad kaybı ≤ 6) **ve** yanlış öneri sayısı düşüyorsa (B'de, DIE'ye eşlenen R1 öneri bağlarından gevşek ölçütte yanlış olanların sayısı < K'dakinden). Tutmazsa K2b kaldırılır (kodu geri alınır) ve iki kolun sayıları raporda kalır. B iki kuralı birlikte taşıdığı için kaybın hangi kurala ait olduğu ayrıca ayrılır: B'de kaybolan her doğru adın K'daki kaynağı (K'da R2 önerisi olan değişkende R1 bağı → K2a; K'da `kaynak_oneri.sinif = celiski` yayılım bağı → K2b). K2b'nin karar kuralındaki "kayıp" yalnız K2b'ye ait kayıptır; K2a'ya ait kayıp ayrıca raporlanır (K2a için gönderimde ayrı kabul ölçütü yok).

## Beklentiler (TAHMİN; tutmayan silinmez, eşik sonradan değişmez)

Debian 7, gevşek ölçüt, DIE'ye eşlenen bağlar (aksi yazılmadıkça). R1-K'nın sayıları (`a14` + R1-K, `tutarli`'sız) dayanak: yayılım 2 751 (1 853'ü callee'de R2 önerisi olan değişkende), `type_heuristic` 1 599, `call_context` 414; çelişkili kaynaklı yayılım 886.

| | Ölçüt | Beklenti |
|---|---|---|
| Ö1 | (Hüküm 1, K) R1 öneri kaydının callee'de R2 önerisi olan değişkendeki payı, kanal kanal | yayılım %60 – %80; `type_heuristic` %55 – %95; `call_context` %50 – %95; o değişkenlerdeki isabet (gevşek) R2 önerisi olmayanlarınkinden düşük (yayılımda R1-K: %3,7 ↔ %10,8) |
| Ö2 | (Hüküm 1, K) çelişkili kaynaktan yayılan öneri | 700 – 1 000 kayıt; isabeti %1 – %5 |
| Ö3 | Yayılım bağı (öneri kolu) K → B | ~2 750 → **450 – 1 000** |
| Ö4 | `type_heuristic` / `call_context` bağı K → B | ~1 600 → **50 – 600**; ~410 → **4 – 200** |
| Ö5 | Yayılımın isabeti B (gevşek) | %8 – %15 (K'da ≈ %7,7) |
| Ö6 | Yanlış R1 öneri bağı (eşlenen, gevşek yanlış) K → B | en az %50 düşer |
| Ö7 | **Y4** (T'nin 596 doğru adı öneride) K / B | K ≥ 590 (TAHMİN 596); **B ≥ 590** (karar kuralı) |
| Ö8 | K → B DIE geçişi (öneri kolu, gevşek) | `doğru → yanlış` ≤ 10; `doğru → yok` ≤ 6; `yok → yanlış` ≤ 10 |
| Ö9 | Belge bloğu: aynı değişkende aynı (Ghidra adı, ad) çifti iki kanaldan (`yinelenen_cift`) ve çelişkili (`rakip_ad`'lı) kayıt | yinelenen çift K'nın ≤ %40'ı; `rakip_ad`'lı (R2 kayıtları) değişmez |
| Ö10 | KOD metni K ↔ B (S8, 8 ikili; `@oneri` satırları dışında; bilinen gürültü ayrılır) | fark 0, 8 / 8 |
| Ö11 | K4P (`urun_onsoz_olc.py … --hedef urun`) K / B | K 1 962 ± 10 (T-2'nin `tutarli` sayısı); **B = K** |
| Ö12 | Bayrak kapalı: C ↔ `ANA/s8_taban_b1a76c34` (S8) ve R1 oynatması (T'nin girdisi) | 8 / 8 bayt eşit (bilinen gürültü dışında); oynatma 8 / 8 eşit |
| Ö13 | Ad hattı kapısı (`ad_bagi_olc.py`) K ↔ B | değişen işlev adı 0; kodda yeni kanal ateşlemesi 0; kodda `doğru → yanlış` 0 |
| Ö14 | Küçük sınama (Ghidra'sız oynatma, K'nın `cat` + `tree` girdisi; eski ↔ yeni kod) | yeni kodda R2 önerisi olan değişkende R1 öneri kaydı 0; çelişkili kaynaklı yayılım 0; kod eşit |
| Ö15 | Mutasyon | yeni ≥ 8 mutant hepsi ölür; `mutation_specs_r1k.json` (15) ve GK-AD4 takımı yine ölür (bayatlayan `find` düzeltilir, listelenir) |

## Mutant listesi (yazılacak; ≥ 8)

1. K2a süzgeci hiç uygulanmaz.
2. K2a süzgeci yalnız yayılım adaylarına uygulanır (Faz 1 adayları süzülmez).
3. K2a süzgeci yalnız Faz 1 adaylarına uygulanır (yayılım süzülmez).
4. K2a anahtarı dosya adı yerine işlev adıyla aranır.
5. K2a, işlevde herhangi bir R2 kaydı varsa bütün parametreleri düşürür (Ghidra adı bakılmaz).
6. K2a süzgeci parametresiz dal (Faz 1 adayları, `params` boş) için uygulanmaz.
7. `r2_onceligi` sayacı yazılmaz.
8. `r2_onceligi` alanı bayrak kapalıyken de yazılır (boş da olsa).
9. K2b hiç ateşlemez (çelişkili kayıt kaynak sayılır).
10. K2b `ayni_ad` sınıfında ateşler.
11. K2b'de çelişkili kayıttan sonra döngü durur (sonraki çağrı / çağıran denenmez).
