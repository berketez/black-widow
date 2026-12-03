# GK-AD4 — ön kayıt (ölçümden ÖNCE; 2026-12-03 09:3x)

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD4.md`. **Taban:** main `4ba6f282`. **Bayrak:** `analysis.yerel_ad_esigi` = `kapali` (öntanım) | `a14`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD4/`. **"Önce" kolu:** `ANA/s8_taban_716ae688` (bayrak kapalı; P0'a göre bayrak kapalı ürün çıktısı `4432fcae` ile aynı). **Ölçülmüş tablo:** GK-AD2 (`GK-AD2.md` §3 kanal tablosu, §4 uzlaşma tablosu; birleşik 7 program; `GKAD2/ozet/tam1/uzlasma_tam1.json`; commit `0d4634c5`).

## Tanımlar

- **Yerel / parametre adı:** c_namer'da yerel anahtar (`işlev::ad`, işlev ≠ ad) ve R1'in (`semantic_namer`) parametre adı. İşlev adı, genel ad, tip / alan adı, üst veri, ön ad (DWARF / simge / KS-1) kapsam dışı.
- **Karar kuralı (tablodan hesaplanır):** bir ad koda yazılır ⇔ adın ölçülmüş satırı (önce bileşim satırı: tür + uzlaşma sınıfı + kanallar; yoksa kanal satırı: tür + kanal) Wilson %95 alt sınırı ≥ `AD_ESIGI` **ve** ≥ 3 bağımsız programda ölçülmüş. Tabloda satırı olmayan (ölçülmemiş) ad koda yazılmaz. Bugünkü tabloyla hiçbir satır geçmiyor (GK-AD2 §7) → `a14`'te bütün yerel / parametre adları öneriye iner; bu kodda varsayılmaz, tablodan türetilir.
- **Uzlaşma sınıfı (ürün tarafı):** adayların strateji başına en güvenlisi (GK-AD2 `aday_listesi` ile aynı): tek strateji → `tek`; iki stratejinin ham adı eşit → `ayni_ad`; değilse `celiski` (ürün "aynı rol"ü hesaplayamaz: gevşek ölçüt GT'siz kurulamaz; bu yüzden ürün `ayni_rol`'ü `celiski` sayar — öneri satırında "çelişkili" işareti bu sınıftan).
- **Öneri satırı:** işlevin belge bloğunda değişken başına bir satır: `@oneri <Ghidra adı> -> <önerilen ad> (kanal <k>, ölçülen isabet %x (d / n)[, çelişkili: <rakip ad> (<rakip kanal>)])`. Sıra: ölçülen isabet azalan, eşitlikte Ghidra adı (doğal sıra). Üst sınır işlev başına **24** satır, aşanında `… N öneri daha` satırı.
- **Üst sınırın gerekçesi (ölçüldü, `GKAD4/ozet/dagilim_taban.py`, `ANA/s8_taban_716ae688`, Debian 7):** bayrak kapalı ürünün işlev başına koda yazdığı yerel / parametre adı: 4 080 işlev, ortanca 4, p90 13, p95 23, p99 40, en çok 80. Sınır 24: aşan işlev 191 (%4,7), kesilen satır 2 148 / 25 777 (%8,3). Kesilenler sıralama gereği isabeti en düşük olanlardır; tam liste köken kaydında ve öneri dosyasında durur.
- **Köken kaydı:** `naming_provenance.json`'da yerel kayıt KALIR; bayrak `a14`'te her yerel kayda `yazim` = `kod` | `oneri` alanı. Bayrak kapalıyken alan yazılmaz (bayt eşitlik).

## Beklentiler (TAHMİN; tutmayan silinmez)

| | Ölçüt | Beklenti |
|---|---|---|
| Y1 | Bayrak kapalı: ürün çıktısı tabanla bayt eşit (S8, rapor dışı) | 8 / 8 (kod yolu bayrakla korunuyor) |
| Y2 | `a14`, Debian 7: koda yazılan yerel / parametre adı (bağ) | 25 789 → **0** (ölçüt boş kümede sağlanır) |
| Y3 | Öneri satırı sayısı (bütün öneri, sınırsız; belge bloğunda sınırlı); işlev başına ortanca / en çok; sınıra takılan işlev | TAHMİN 26 000 – 32 000 (R1 Ghidra adlarında daha çok ateşler); ortanca 4–6, en çok 80–120; sınıra takılan 180 – 300 işlev |
| Y4 | K'daki 596 doğru adın (DIE, gevşek) önerideki payı | öneri dosyasında 596 / 596; belge bloğunda (sınır 24) ≥ 585 / 596 |
| Y5 | Değişen işlev adı; yeni kanal ateşlemesi (kodda) | 0; kodda 0. Öneride R1 yayılımının yeni ateşlemesi TAHMİN +200 – +1 500 (girdisi Ghidra adına döndüğü için) |
| Y6 | S8 derlenen dosya K4P / K5P önce → sonra | değişmez ya da artar: K4P 1 946 → 1 946 – 2 000, K5P 2 870 → 2 870 – 2 950 |
| Y7 | Köken kaydı okuyucuları (LM araçları, arayüz) yeni alanla çalışır | çalışır (testle) |
| Y8 | Belirlenimcilik: iki koşu bayt eşit | bayt eşit |
| Y9 | Mutant ≥ 15 hepsi ölür; `c_namer.py`'ye bakan eski tanımlar yine ölür | hepsi ölür |
| Y10 | 119'luk sette bayrak kapalı geriye gitme yok | kod yolu bayrak kapalıyken değişmiyor (testle ve S8 bayt eşitliğiyle gösterilir; tam 119 ana oturumun) |
