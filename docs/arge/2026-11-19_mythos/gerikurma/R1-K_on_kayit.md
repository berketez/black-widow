# R1-K — ön kayıt (ölçümden ÖNCE; 2026-12-07 13:1x)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/R1K.md`. **Taban:** main `5cb98f17` (ürün kodu `6e0d919d` + T-2; T-2'nin `tip_kapisi` öntanımı `eski`). **Bayrak:** var olan `analysis.yerel_ad_esigi` (`kapali` öntanım | `a14`); yeni bayrak yok, yeni ayar alanı yok (config yaması yok). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/R1K/`.

**Kollar (S8; Debian 7 + mac/tmux):**

- **K** = `ANA/s8_taban_6e0d919d` (bayrak kapalı; salt okunur).
- **A** = `a14`, main'in ürün ağacı `~/karadul_olcum/urun-6e0d919d` (kök `R1K/s8_A`; 12:57'de kuyruğa girdi; hüküm 1'in keşfi de bu kökten).
- **B** = `a14` + R1-K (bu dalın commit'li ürünü; kök `R1K/s8_B`).
- **C** = bayrak kapalı + R1-K (bayt eşitliği; kök `R1K/s8_C`).

**Sıra notu (dürüstlük):** gönderimdeki sıra "hüküm 1 → ön kayıt". GK-AD4'ün `a14` ağaçları silinmiş; hüküm 1 ancak A kolu koşunca sayılabiliyor ve kuyruk kalabalık. Bu yüzden ön kayıt hüküm 1'den ÖNCE yazıldı; hüküm 1 (keşif) A kolunun çıktısında, bu commit'ten sonra sayılır ve "ön kayıttan sonra yapılan keşif" diye etiketlenir. Aşağıdaki beklentiler keşfe bakılmadan yazıldı; keşif sonucu bunları değiştirmez.

## Kural (tasarım soruları ve cevapları)

1. **Kapsam:** yalnız `a14` kipinde, R1'in `call_graph_propagation`'ının "çağıranın değişkeni" kolu (katman 3). Argüman düz tanımlayıcı, çağıranda bildirilmiş (parametre ya da yerel) ve **Ghidra / jenerik adlıysa** (`_is_auto_or_generic_name` ya da `_GHIDRA_GENERATED_NAME`: `param_1`, `uVar3`, `local_28` …) çağıranın R2 öneri kaydında o Ghidra adına öneri aranır (anahtar: çağıranın dosya adı, yani Ghidra işlev adı; R1'in `func_stem` eşlemesi). Bulunan ad, koddaki adın geçtiği süzgeçten geçer (düz tanımlayıcı, Ghidra / jenerik biçimde değil, temizlenmiş hâli ≥ 2 karakter). Güven, katman sırası ve "ilk görülen" kuralı değişmez (0,675; çağıran sırası, sonra kod sırası). Kaynak koddaki ad ile öneri aynı kolda yarışır: hangisi önce görülürse.
2. **Çelişkili öneride hangisi:** R2'nin kaydı bir değişkene tek kazanan taşır (çelişkide `rakip_ad` ayrı alanda). **Kazanan alınır** (ilk sıradaki). Gerekçe: K'da koda yazılan ve K'nın yayılımının okuduğu ad budur; R1-K K'nın yayılımını yeniden üretmeyi hedefliyor. "Hiçbiri" seçeneği K'daki doğru yayılım adlarının çelişkili kaynaklı olanlarını kaybettirir. Rakip ad callee'nin kaydında `rakip_ad` olarak YAZILMAZ (o alan aynı değişkene başka kanalın önerisi demek; belge bloğunda "çelişkili" işareti basar); köken alanında taşınır. Çelişkili kaynaklı yeni önerilerin sayısı ve isabeti ayrıca raporlanır. Çağıranlar arası çelişki (iki çağıran farklı ad önerir): ilk görülen (K'nın kuralı).
3. **Köken:** yayılan önerinin kanalı `call_graph_propagation`, kararı `yazim_karari("param", "call_graph_propagation")` (satır `kanal:call_graph_propagation`, GK-AD2: 74 / 1 135, 7 program; o satır K'da ölçüldü ve K'da da yayılımın kaynağı R2'nin adıydı → aynı nicelik). R1 öneri kaydına yeni alan `kaynak_oneri` = {`cagiran`, `ghidra_adi`, `ad`, `kanal`, `sinif`, varsa `rakip_ad`}. Gerekçe metnine ` (R2 suggestion '<ad>', channel <kanal>)` eki (köken kaydının `semantic_params.accepted` girdisinde görünür). Belge bloğu satırının biçimi değişmez (`oneri_satirlari` aynı).
4. **Öbür kollar:** dizgideki çağrı metni (katman 1) ve `CALLER_NAME_HINTS` (katman 2) koddan / tablodan okur, `a14`'ten etkilenmez; değişmez. İki adımlı kol (katman 4, `known_names`) değişmez: `a14`'te R1'in bu koşuda verdiği (öneriye inen) adları okur (GK-AD4'ten beri `all_names` öneri adlarını sonuna kadar taşır); keşifte sayılır. Aynı argümanda öneri varsa katman 3 (0,675) iki adımlıdan (0,6075) önce gelir (K'da da öyleydi: K'da o argümanın R2 adı koddaydı).
5. **Öneri dosyası, hangi yineleme:** R1 geri besleme döngüsünden sonra koşar; c_namer'ın bütün yinelemelerinin öneri dosyası o anda diskte. Kural `onerileri_topla`'nınki (`src`, sonra artan `src_iterN`; dosyayı işleyen son yineleme kazanır) = belge bloğunun gösterdiği öneri. Okuyan yardımcı `yerel_ad_olcumu.r2_oneri_haritasi` (yalnız okur; R1'in kendi dosyası okunmaz). Not: ölçüm betiği (`yerel_ad_esigi_olc.py`) R2 öneri bağlarını `src` yinelemesinden kurar (K'nın R2 bağlarıyla aynı tanım); değiştirilmez.
6. **Bayrak kapalı:** öneri kaydı okunmaz (harita boş), kol eskisi gibi; çıktı bayt eşit. **`a14`:** R1'in `a14` kapısında eşiği geçen satır yok → yayılan ad koda girmez; KOD metni değişmez (yalnız öneri kayıtları, köken kaydı ve belge bloğundaki `@oneri` satırları).

## Beklentiler (TAHMİN; tutmayan silinmez, eşik sonradan değişmez)

| | Ölçüt (Debian 7, aksi yazılmadıkça; gevşek ölçüt, DIE başına) | Beklenti |
|---|---|---|
| R1 | Y4: K'daki 596 doğru adın öneride kalan payı, A → B | A ≈ 538 (GK-AD4); **B ≥ 585 / 596**; blokta ≥ 575 / 596 |
| R2 | Yayılım bağı (öneri kolu, `R1:call_graph_propagation`), A → B | A ≈ 283; B 600 – 900 (K'da 798) |
| R3 | Yeni / değişen yayılım önerilerinin isabeti (B'de olup A'da olmayan ya da adı değişen bağ; gevşek / tam) | gevşek isabet K'daki yayılımın gevşek isabetinin ±4 puanı içinde (GK-AD2 7 program: %6,5); tam ölçüt aynı yönde |
| R4 | A → B DIE geçişi (öneri kolu, gevşek) | `yok → doğru` + `yanlış → doğru` ≥ 40; `doğru → yanlış` + `doğru → yok` ≤ 15 |
| R5 | Çelişkili kaynaklı (`kaynak_oneri.sinif = celiski`) yeni öneri payı | TAHMİN %15 – %45; isabeti ayrıca verilir |
| R6 | `a14` KOD metni A ↔ B (S8, 8 ikili; `@oneri` satırları dışında) | fark 0, 8 / 8 |
| R7 | K4P / K5P A ↔ B (S8) | eşit (kod aynı; ölçülür) |
| R8 | Bayrak kapalı: C ↔ K bayt eşit (S8; bilinen gürültü ayrılır: BSim sırası, `sure_sn`, zstd `@algorithm` açıklaması / geçici değişken numarası) | 8 / 8 |
| R9 | Ad hattı kapısı (`ad_bagi_olc.py`): değişen işlev adı A ↔ B; K ↔ B'de K ↔ A'nınkine ek | 0; 0 (K ↔ A'da GK-AD4'ün mac/tmux 1'i kalabilir); kodda yeni kanal ateşlemesi 0 |
| R10 | Mutasyon: yeni ≥ 8 mutant hepsi ölür; GK-AD4 (28) ve `semantic_namer.py` / `yerel_ad_olcumu.py`'ye bakan eski tanımlar yine ölür | hepsi ölür |
| R11 | Küçük sınama (`cat`, `tree`, htop; B kolu) | çıkış 0; `tree` ya da htop'ta `kaynak_oneri`'li kayıt > 0; KOD metni A ile eşit |

## Keşif (hüküm 1) için sayılacaklar (ön kayıttan SONRA, A kolunda)

GK-AD4'ün kaybolan 50 yayılım adının her biri için: K'daki gerekçe türü (çağıranın değişkeni / iki adımlı / dizgi / ipucu); A'da çağıranın argümanı (Ghidra adı mı); o argümana R2 öneri kaydında öneri var mı, kaç tane; önerinin adı K'nın (doğru) adıyla aynı mı. İki adımlı kolun A'da okuduğu adların kaynağı (R1'in kendi önerisi mi).
