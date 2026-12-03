# PK-3 ön kaydı — ortak ölçüm aracı `kimlik_olc` (ölçümden ÖNCE)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK3.md`. Plan: `kimlik/PLAN.md` §3 "PK-3". Taban main `d44078ce`.
Yazıldığı an: 2026-12-03 09:3x; yeni araçla hiçbir sayı henüz koşulmadı (ortak girdinin üretimi sürüyor; üretim
ölçüm değildir: derleme, GT, `--stage static` Ghidra koşuları).

## Plandaki metin (aynen)

> PK-3 ön kaydı. Yeniden üretim paketidir. Beklenen: yukarıdaki sayılar tam eşit. Fark taşıma hatasıdır.

"Yukarıdaki sayılar" (PLAN §3 PK-3 kabul ölçütü): tmux kural 2 276 / 158; hata sınıfları 99 / 25 / 17 / 10 / 7;
`derleyici` kural 3 908 / 38 (4 / 13 / 16 / 3 / 2); `iyilestirme_o0` kural 3 547 / 110; tanık `-O3` çiftinde
197 / 36 düşüyor; birleşim 1 217 / 11; çok başvuru gnulib 660 / 9; `BinaryDiffer` tmux 328 / 174.

## Ana oturumun hükümleriyle ek (gönderim metni)

- **Asıl kabul (Y1):** girdisi yerinde olan her tabloda yeni araç ↔ `BULGULAR.md` farkı 0. Fark çıkarsa nedeni
  gösterilir (girdi mi, taşıma mı); araştırma betiği değiştirilmez, eşik ve beklenti sonradan değişmez.
- **Y2 (A-42):** ilk koşu tek grup (`kesif_htop`), tek alt komut (`yayilim`); beklenen 515 / 16 (kural), 583 / 19
  (kural_v2).
- **Y3 (ürün modülü):** olgu çıkarımı ve eşleme yalnız `karadul.reconstruction.kimlik`'ten; `kimlik_olc.py` ve
  `kimlik_veri.py`'de eşleyici kopyası yok (sınama: kaynakta `def esle` / `def statik_kanit` yok, `scripts/arge`
  içe aktarılmıyor).
- **Y4 (A-3):** P-Ö1 main'de (`scripts/measurement/ad_bicimi.py`, `harf_tam`; ölçümden önce `grep` ile bakıldı).
  "Tam + biçim" satırı bu işlevle raporlanır; tam eşitlik sayıları onunla değişmez. Biçim satırı için beklenti
  yazılmaz (BULGULAR'da karşılığı yok; yeni kayıttır).
- **Y5 (girdi):** PK-2'nin yeniden üretim betikleriyle ortak kökte (`~/karadul_olcum/kimlik_girdi_v2/`) üretilen
  girdinin GT sayıları PK-2 künyesiyle aynı (tmux 2 422, htop 597, `-O0` 3 265, `-O3` 2 335, gcat 137 / program 125,
  gsort 357 / 304, gmktemp 142 / 128). Sabit ürün ağacı `urun-4432fcae`; `--stage static` çıktısı bir ikilide
  (`macgcc/htop`) `urun-716ae688` ile aynı (zaman damgası ve yol alanları dışında).
- **Y6 (belirlenimcilik):** `PYTHONHASHSEED` 0 ve 1 ile `yayilim kesif_htop sinama_tmux` çıktısının özet sha256'sı aynı.

## Girdi envanteri ve yeniden üretilecek tablolar

| Alt komut | Kaynak betik (`scripts/arge/kimlik/`) | BULGULAR tablosu | Girdi durumu | Bu pakette |
|---|---|---|---|---|
| `envanter` | `envanter.py` | §1 (iki tablo) | `urun-onarim-a62f15e`, korpus (`aday-f893d72`) yerinde; `macgnu/*`, `macgcc/*` ortak kökte yeniden üretiliyor | yeniden üretilir |
| `yayilim` | `yayilim_olc.py` | §3.1, §3.2 (eğri), §3.5, §3.6, §3.7, §3.8 (kural / kural_v2 satırları), §4 (aile satırları) | aynı + `macsym/tmux` (ortak kökte) | yeniden üretilir |
| `hata` | `hata_dok.py` | §3.3, §3.6 (sınıf tablosu), §3.8 (sınıf sütunu) | aynı | yeniden üretilir |
| `tanik` | `tanik.py` (ölçüm kısmı) | §3.9 | aynı | yeniden üretilir |
| `ayni-derleyici` | `ayni_derleyici.py` | §4 son madde (CFG ikizleri), §5 | coreutils yerinde; **OLGU tablosu (`runs/arge-2026-11-19/olgu/olgu.jsonl.gz`) silindi** | tek başvuru satırları, birleşim, CFG ikizleri ve çok başvurunun toplamı yeniden üretilir; **kaynak sınıfı başına satırlar (gnulib 660 / 9, program 23 / 2) "girdi yok"** |
| `ciplak` | `ciplak.py` | §2.1; §3.6 ve §3.8'in çıplak satırları | taban koşusunun BSim deposu (`ghidra_bsim.json`, a62f15e) yerinde; GCC çiftlerinin BSim sütunu yeni koşuların deposundan gelir | §2.1 yeniden üretilir; GCC çiftlerinin BSim sütunu depo içeriğine bağlı (fark çıkarsa girdi) |
| `denge` | `satir_ici.py` | §8 madde 3 | yerinde | yeniden üretilir |
| `ayar` | `ayar.py` | §3 (dondurulan iki nokta) | `kesif_htop` yerinde | ızgara (750 nokta) yeniden koşulur; beklenen seçim kural (T 0,3; marj 0,1; kütle 0,5) |
| `urun-yolu` | `urun_bindiff.py` | §2.2 | a62f15e yerinde; `sinama_cu_mac` girdisi bugünkü ağaçla yeniden üretildi | tmux, coreutils içi, `surum`, `kesif_htop` yeniden üretilir. **Beklenen fark (girdi):** `sinama_cu_mac`'ta özgün P-S3 koşularında dizgi → fonksiyon bağı yoktu; bugünkü ağaçla koşu BULGULAR'ın a62f15e yeniden koşusu sayılarını (`string_refs` 10 / 0, `BinaryDiffer` 18 / 157, `ReferenceDiffer` 69 / 162) vermeli, dolayısıyla "TÜM GRUPLAR" havuzu da o kadar kayar |
| `bsim` | `bsim_temiz.py` | §2.3 | **`K/bsim/` silindi** | **girdi yok** (depo yeniden kurulmaz; ayrı karar) |

Kapsam dışı (alt komut listesinde yok; tek seferlik sayımlar `A/`'da kalır): §3.4 (`olgu_capraz.py`, OLGU da yok),
§6, §7 (`a1_pay.py`).

## Hüküm 6 (PK-4 ön işi; yalnız ölçüm)

S8 tabanının (`ANA/s8_taban_716ae688`) soyulmuş Debian ikilileri sorgu, aynı programın Mac / başka derleyici
derlemesi başvuru. Beklenti yazılmaz (yeni sayı); yön gösterici karşılaştırma tabanı PK-2'nin aynı çiftleri
(`sembollu`, `surum_gcc`, `sinama_tmux`, `kesif_htop`, `sinama_cu_mac`; sorgu orada a62f15e koşusu). Başvurusu
olmayan S8 ikilileri (tree, sqlite3, zstd) "başvuru yok" diye yazılır.

## Sınama ve mutasyon (plan + ek)

Sentetik iki "ikili" (elle olgu + GT): `hukum`'ün dört sonucu; nüfus dışı eşleme kesinliğe girmez; tavan sayımı;
hata sınıfı sırası; `ayar`'ın `kesif_*` dışı grupta reddi; kök ezme (ortam değişkeni / argüman). Mutantlar: m1
`hukum` klon tabanını soymaz; m2 nüfus süzgeci kalkar; m3 `ayar` koruması kalkar; m4 tek taraflı ↔ satır içi ayrımı
ters; ekler (≥ 8 toplam). Beklenen: hepsi ölür.
