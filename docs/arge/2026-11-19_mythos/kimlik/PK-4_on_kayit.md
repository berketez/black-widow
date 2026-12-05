# PK-4 ön kaydı — çapalı başvuru eşleme kanalı, ürün bağlantısı (ölçümden ÖNCE)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK4.md`. Plan: `kimlik/PLAN.md` §3 "PK-4". Taban main `bf54afaf`
(ürün kodu `46847c4f`). Yazıldığı an: 2026-12-05 13:1x. Ürün koşusu henüz yapılmadı; kanal kodu henüz yazılmadı.
Ölçümden önce yalnız şunlar koşuldu (araştırma aracı, ürün değil): `kimlik_olc yayilim pk4_on_s8` (PK-3 hüküm 6'nın
yeniden üretimi: PK-3'ün `ozet/olc/pk4_on_s8.txt`'iyle satır satır aynı, fark 0) ve
`kimlik_olc yayilim sinama_tmux derleyici sembollu --nokta tutucu_v2` (güven satırlarının kaynağı; aşağıda).
Çıktılar `~/karadul_olcum/runs/dalga1-2026-11-23/PK4/ozet/olc/`.

## Plandaki metin (aynen)

> PK-4 ön kaydı. Kollar: bayrak kapalı ↔ `enable_anchored_reference_matching` açık (nokta `TUTUCU_V2`).
> Başvuru: Mac tmux 3.8, sembollü analiz. Araştırma ölçümü (`K/yayilim_sembollu.txt`, tutucu_v2, nüfus içi):
> (i) hedef GCC tmux 3.8 (aynı sürüm): 2 055 doğru / 11 yanlış (0,995, Wilson alt 0,991), kapsam 2 055 / 2 335;
> (ii) hedef Debian tmux 3.5a (sürüm farklı): 1 192 / 74 (0,942, alt 0,927), kapsam 1 192 / 1 851.
> H1: ürün kanalının kesinliği (i) Wilson alt ≥ 0,95; (ii) ≥ 0,909. H2: doğru ad sayısı (i) 1 952–2 158,
> (ii) 1 132–1 252 (±%5). H3: bayrak kapalı kolda fark 0. H4: (ii)'de yanlışların en büyük sınıfı "tek taraflı"
> (araştırmada 41 / 74); (i)'de "satır içi + komşu" (8 / 11; `K/hata_sembollu_tutucu_v2.txt`). H5: taban ürünün aynı
> hedefteki nüfus içi doğru adı (Debian tmux 136) bayrak açıkken azalmaz (korunan ön adlar ezilmiyor). Tutmayan
> hipotez kural değiştirilmeden kayda geçer; H1 tutmazsa kanal o koşulda kanıt satırına iner (bayrak kapalı kalır).

Bugünkü araçla yeniden üretim: (i) ve (ii)'nin araştırma sayıları `sembollu` grubunda aynı çıktı
(`macgcc/tmux → macsym/tmux` 2 055 / 11, kapsam 2 055 / 2 335; `debian/tmux → macsym/tmux` 1 192 / 74, kapsam
1 192 / 1 851).

## Ana oturumun hükümleriyle ek (gönderim metni)

### Hedefler, başvurular ve beklentiler (PK-3 hüküm 6 tablosu; tutucu_v2; nüfus içi tam eşitlik)

| # | Hedef (soyulmuş) | Başvuru (sembollü analiz; adlar Ghidra'dan) | Sürüm | Araştırma: doğru / yanlış [Wilson alt]; kapsam | H1 eşiği | H2 aralığı (±%5) |
|---|---|---|---|---|---|---|
| (i) | GCC 16 tmux 3.8 (`kimlik_girdi_v2/gcc/corpus/tmux/bin/tmux`) | Mac tmux 3.8 (`ek/macsym/tmux`) | aynı | 2 055 / 11 [0,991]; 2 055 / 2 335 | ≥ 0,95 | 1 952–2 158 |
| (ii) | Debian tmux 3.5a (S8) | Mac tmux 3.8 (`ek/macsym/tmux`) | farklı | 1 192 / 74 [0,927]; 1 192 / 1 851 | ≥ 0,909 | 1 132–1 252 |
| (iii) | Debian htop 3.4.1 (S8) | GCC 16 htop 3.5.3, özgün (sembollü) ikilinin `--stage static` analizi (bu pakette üretilir) | farklı | 141 / 2 [0,950]; 141 / 222 (`macgcc/htop`, GT adlı başvuru) | ≥ 0,909 | 134–148 |
| (iv) karşı örnek | Debian coreutils 9.7 `sort` (S8) | Homebrew coreutils 9.12 `gsort`, özgün ikilinin `--stage static` analizi (bu pakette üretilir) | farklı | 88 / 11 [0,812]; 88 / 226 | **< 0,909 beklenir** | 84–92 |

- S8 hedefleri: bugünkü taban `ANA/s8_taban_46847c4f/debian/*` (ikililer ve bayrak kapalı kıyas). Araştırma sayıları
  `s8_taban_716ae688` sorgusuyla; PK-3 iki tabanın eşleyici girdisi olarak aynı olduğunu gösterdi (a62f15e ile).
- (iii) ve (iv)'te araştırma başvuruyu GT adıyla kullandı (soyulmuş analiz + GT); ürün yolunda başvuru adı Ghidra'dan
  gelir, bu yüzden sembollü analiz üretilir. Fark ürün kesinliğine yansırsa sayısıyla yazılır (hüküm 4).
- **H1 (iv) yönü ters:** kanalın Wilson alt sınırı 0,909'un ALTINDA beklenir (PK-3: 0,812). Bu koşulda ürün ne yapar
  (hüküm 9): bugünkü ürün sürüm uzaklığını bilmez (PK-9 yok; `VersionDetector` coreutils / tmux / htop'ta tespit
  vermiyor, O9); sürüm durumu `bilinmiyor` → kanal **ad yazar** (tutucu güven satırı `basvuru:*`, ad kaydında
  `basvuru_surumu_farkli_olabilir: true`). Yani eşiğin altındaki koşulu ürün ayırt edemez; karar sonucu: bu koşulda
  kanal ad yazmamalı (kanıt satırına inmeli) → **bayrak kapalı kalır**; ayırt edici (sürüm uzaklığı) PK-9'un işi.
- **H2:** kanalın nüfus içi doğru ad sayısı araştırmanın ±%5'i. Fark nedenleri ayrı sayılır: korunan ön ad, ad
  geçerliliği / çakışma (aynı ad iki anahtara), birleştiricide başka kanalın kazanması, nüfus tanımı farkı
  (`urun_olc` / `ks1_olc` nüfusu ↔ `kimlik_olc` nüfusu).
- **H3 (bayrak kapalı bayt eşitliği, kabul (a)):** bayrak kapalıyken ad haritası ve köken kaydı tabanla bayt eşit
  (gürültü maskesi dışında). Başvurulu koşuda (bayrak kapalı + `reference_binary`) eski yol (PK-1 kapılı
  `BinaryDiffer`) aynen çalışır. Hangi ikililerde ölçüldüğü sonuçta yazılır (en az S8'in sekizi + başvurulu bir koşu
  isteniyor; yapılamayan "ölçülmedi").
- **H4:** ürün çıktısında yanlış adların sınıfı: (ii)'de en büyük sınıf "tek taraflı" (PK-3 havuzunda tutucu_v2
  138 / 8 / 39 / 45 / 4), (i)'de "satır içi + komşu". Sınıflama ürün çıktısında yapılamazsa araştırma aracının aynı
  girdideki sınıfları yazılır ve "ürün çıktısında ölçülmedi" denir.
- **H5:** her hedefte bayrak kapalı kolun nüfus içi doğru adlarından bayrak açıkken kaybedilen = 0 (korunan ön adlar ve
  öbür kanalların doğru adları ezilmiyor). Plan sayısı (Debian tmux 136) a62f15e ürününden; bugünkü taban sayısı
  ölçülür ve onunla kıyaslanır.

### Toplam işlev adı kapsamı önce → sonra (hüküm 7; ürünün kendi çıktısı)

Ölçü: `urun_olc` tanımı (nüfusta doğru / nüfus = tam ad kapsamı; nüfusta ad verilen / nüfus = kapsam), birim başına.
Bütün sayılar **TAHMİN** (ölçülmedi):

| Hedef | Önce (bayrak kapalı) | Sonra (bayrak açık) |
|---|---|---|
| (i) GCC tmux | tam ad kapsamı %2–10 (TAHMİN; bu hedefte ürün hiç ölçülmedi) | %80–90 (TAHMİN) |
| (ii) Debian tmux | ≈ %7 (a62f15e: 136 / 1 851; TAHMİN aralığı %5–10) | %62–72 (TAHMİN) |
| (iii) Debian htop | %5–25 (TAHMİN) | önce + 55–65 puan (TAHMİN) |
| (iv) Debian sort | %5–25 (TAHMİN) | önce + 30–40 puan; yanlış ad 10–15 artar (TAHMİN) |

### Öbür kabul kalemleri

- (c) Öbür kanalların adlarında değişen anahtar sayısı raporlanır; beklenen: değişen anahtarların hepsi bu kanalın yeni
  ad verdiği anahtarlar (başka kanalın adı ezilmez; yeni yanlış ad yalnız bu kanaldan).
- (d) Aile ve tek aday ad haritasında 0; kanıt satırı olarak köken kaydının `reference_evidence` bölümüne girer.
- Hüküm 3 ("bilinen ad"): sorgunun bilinen kümesi `olgu.jenerik_ad`; ürünün `_is_unnamed`'iyle farkı (`entry`,
  `_INIT_*`, `_FINI_*`, `_DT_*`) kanalın ad verdiği anahtarlarda sayılır. Beklenti: hedef başına 0–5 (PK-2: dört
  alanda 8 işlev).
- Hüküm 4: `macsym/tmux`'ta Ghidra adları ↔ GT aynı kümeyi vermiyor (PK-2: 2 579 işlevin 2 562'si adlı). Beklenti:
  ürün kesinliğine etkisi en çok 17 ad (TAHMİN).
- Hüküm 5: ölçümde `PYTHONHASHSEED=0`. Bayrak açıkken yapılandırma kaynaklı `BinaryDiffer` çalışmaz (yerine kanal);
  `ref_db` taraması ve `ReferenceDiffer` aynen çalışır. Eski yolların ad haritasına etkisi iki kolda ayrı sayılır.
  Beklenti: bayrak kapalı + başvurulu kolda `bindiff_string_refs` (PK-1 kapısından geçen tek BinaryDiffer yöntemi)
  adları var, açık kolda yok.
- Hüküm 8: Debian tmux'ta `geri_kurma` ölçüm kolu K4P / K5P bayrak kapalı ↔ açık: derlenen dosya sayısı düşmez
  (beklenti: fark ≥ 0); düşen dosya incelenir. `ad_bagi_olc.py`: değişen işlev adı ≈ kanalın yeni ad verdiği anahtar
  sayısı; öbür kanallarda doğru → yanlış 0.

### Güven satırları (hüküm 6; `naming_labels.MEASURED_PRE_NAME_PRECISION`)

Bugünkü araçla yeniden üretildi (`ozet/olc/guven_satirlari.txt`, tutucu_v2, aşama kırılımı, iki yön havuzu):

| Satır | Grup | Doğru / ad verilen | Wilson alt |
|---|---|---|---|
| `basvuru:dizgi` | `sinama_tmux` (tmux 3.5a ↔ 3.8; sürüm farklı) | 737 / 791 | 0,912 |
| `basvuru:yayilim` | `sinama_tmux` | 1 683 / 1 781 | 0,933 |
| `basvuru_esli:dizgi` | `derleyici` (tmux 3.8 GCC ↔ clang; sürüm eşli) | 1 085 / 1 085 | 0,997 |
| `basvuru_esli:yayilim` | `derleyici` | 3 085 / 3 111 | 0,988 |

Plandaki sayılarla aynı. Sürüm durumu doğrulanamıyorsa (bugün her hedefte) tutucu satırlar (`basvuru:*`).
Satırlar tek programdan (tmux); PK-6 başka programlarda ölçünce havuzlanmış değerle değiştirilir.

### Ölçüm düzeni (ön kayıtla sabit)

- Ürün kolları kendi dalımın ürünüyle, `python -m karadul analyze <hedef> --skip-dynamic` (tam koşu), ayar dosyasıyla
  `binary_reconstruction.reference_binary` = başvuru çalışma alanının `raw/<ad>` yolu ve bayrak kapalı / açık;
  `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, Ghidra kuyruğu (`ghidra_kuyruk.sh PK4`).
- Kanal adları birleştiriciye var olan `bindiff_confidence_map` yolundan girer; `_add_bindiff`
  (`_feedback_naming_candidates.py`, bu paketin dosyası değil) PK-1'den beri yöntemi `yontem_kapisi` tablosunda arar.
  Başvuru yöntemleri o tabloda yoksa aday düşer. Gerekirse `yontem_kapisi.py` için yama bırakılır; ürün kolu o yama
  uygulanmış ölçüm ağacıyla koşulur (sonuçta ayrıca yazılır).
- Ölçüm: `scripts/measurement/urun_olc.py olc` (kanal başına kesinlik ve kapsam) + `karsilastir` (kapalı ↔ açık);
  GCC tmux için `--mac-veri ~/karadul_olcum/kimlik_girdi_v2/gcc`.
- Tutmayan beklenti silinmez, eşik sonradan değişmez.
