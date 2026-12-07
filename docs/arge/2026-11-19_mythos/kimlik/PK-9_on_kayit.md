# PK-9 ön kaydı — başvuru seçici: program ve sürüm tanıma (ölçümden ÖNCE)

Ajan: Opus 5.5, 2026-12-07 08:3x. Taban main `4a0f72dc` (ürün kodu `21583a47`). Gönderim: `gonderim/PK9.md`.
Kod (`karadul/reconstruction/kimlik/surum.py`, `scripts/arge/kimlik/surum_olc.py`) bu commit'te değil; kurallar ve
sabitler aşağıda yazıldığı gibi kodlanır, ölçümden sonra DEĞİŞMEZ.

## 0. PLAN'ın ön kayıt metni (aynen)

> PK-9 ön kaydı. Açık ölçüm. A: sürüm dizgisi çıkarımı — yanlış sürüm oranı ≤ %5 (yok saymak yanlış değildir);
> kapsam raporlanır. B: seçici — seçim yaptığı durumlarda doğru sürüm ≥ %90 (n ≥ 10 ise), `belirsiz` oranı
> raporlanır. İkisi de tutarsa PK-4'ün sürüm etiketi bu modülü kullanır; tutmazsa etiket `bilinmiyor` kalır.

## 1. Veri envanteri (keşif sayımı; ağa çıkılmadı, indirme yok)

`surum_olc.py envanter` (`PK9/ozet/envanter.json`): **493 ikili** (düzenli ELF / Mach-O; bağlar ve betikler atlandı).
Kaynaklar: Debian 13 arm64 (`downloads/debian13`, geliştirme setinin paketleri), Debian 13 amd64 (tabaka A),
Debian 12 arm64 ve Ubuntu 24.04 arm64 (tabaka B), coreutils 9.4 korpusları (Debian, Ubuntu), Mac geliştirme seti
(htop, tmux), GCC 16 Mac derlemeleri (`kimlik_girdi_v2/gcc`: tmux ×3 düzey, htop), Homebrew coreutils 9.12 (gcat,
gsort, gmktemp), V1 Mac GCC / clang derlemeleri (Debian 13 kaynağından: tree, sqlite3, zstd, redis-cli,
redis-benchmark).

| Program | Farklı kaynak sürümü | Sürümler (kaynak) |
|---|---|---|
| coreutils | 4 | 9.1 (D12), 9.4 (U24, iki korpus), 9.7 (D13 arm64 + amd64), 9.12 (Homebrew) |
| htop | 4 | 3.2.2, 3.3.0, 3.4.1 (D13 ×2), 3.5.3 (Mac, GCC) |
| tmux | 4 | 3.3a, 3.4, 3.5a (D13 ×2), 3.8 (Mac, GCC ×3) |
| openssl | 3 | 3.0.22 (D12), 3.0.13 (U24), 3.5.7 (D13 ×2) |
| sqlite3 | 3 | 3.40.1, 3.45.1, 3.46.1 (D13 ×2, V1 ×2) |
| tree | 3 | 2.1.0, 2.1.1, 2.2.1 (D13 ×2, V1 ×2) |
| zstd | 3 | 1.5.4, 1.5.5, 1.5.7 (D13 ×2, V1 ×2) |
| redis-tools | 2 | 7.0.15 (D12, U24), 8.0.2 (D13 ×2, V1 ×2) |

- **Ölçüm B'nin "aynı programın ≥ 3 sürümü" şartı eldeki veriyle sağlanıyor** (7 / 8 programda; redis-tools 2).
  "Veri yok" durumu YOK; ek indirme gerekmiyor. Gönderim metninin hüküm 2'sindeki alt sınama (iki sürüm + farklı
  programlar) bu yüzden koşulmaz.
- GT sürümü: Debian / Ubuntu paket sürümünden kaynak sürümü (çağ, revizyon, `+dfsg`, `~` eki atılır; ör.
  `1.5.4+dfsg2-5` → `1.5.4`). Mac kaynaklarında künyede sürüm alanı yok: sürüm belgeden (`surum_olc.py`
  `BELGE_SURUMU`, satır başına kaynak belge yazılı).
- `--stage static` çıktısı olan ikililer: D13 arm64'ün 116'sı (geliştirme seti `urun-onarim-a62f15e`), Mac 2,
  GCC 4, Homebrew 3. Tabaka B ve V1'de yok (yeni Ghidra koşusu yapılmaz: dizgiler ikilinin baytlarından).
- Keşif notu (ön kayıttan önce, kural yazımı için): yalnız **geliştirme setinin** (D13 arm64 + Mac htop / tmux)
  dizgilerine bakıldı (`static/ghidra_strings.json` ve `/usr/bin/strings`; sürüm biçimli dizgiler ve komşuları).
  Tabaka, korpus, GCC, Homebrew ve V1 ikililerinin dizgileri kural yazılırken AÇILMADI. Bu yüzden Ölçüm A iki alt
  kümede ayrı raporlanır: `yazim_seti` (açılan) ve `yazim_disi` (açılmayan).

Görülen (keşif): Ghidra dökümü ELF'te kısa dizgileri kaçırıyor (Debian tmux'ta `3.5a`, tree'de `tree v2.2.1 …` Ghidra
dizgi listesinde yok, ikilinin baytlarında var); sqlite3'te tek yalın sürüm dizgisi gömülü zlib'in (`1.3.1`), tmux'ta
tek yalın sürüm dizgisi programın; coreutils'te sürüm yalın (`9.7`) ve programın adını taşıyan biçim dizgisi yok.

## 2. Kurallar (sabit; `surum.py`)

Sürüm biçimi: `\d+\.\d+(\.\d+)?[a-z]?`. Dizgiler: Ghidra dökümü (`ghidra_strings.json`) ve / veya ikilinin baytlarındaki
NUL sınırlı yazdırılabilir ASCII dizgiler (`c_dizgileri`, en kısa 3; `/usr/bin/strings -a -n 3`'ün NUL sınırlı alt
kümesi). Program adı GİRDİDİR (ikilinin dosya adı; GCC düzey kopyalarında `O0` / `O3` eki atılır).

- **B (birleşik):** `<ad> <sürüm>`, `<ad> v<sürüm>`, `<ad>-<sürüm>`, `<ad>-v<sürüm>`, `<ad> version <sürüm>`; `<ad>`
  harfle başlayan sözcük; öncesi sözcük / `. / -` değil; sürümden sonra sözcük karakteri ya da nokta yok. Program
  sürümü için `<ad>` = program adı (büyük / küçük harf duyarsız).
- **V:** tek başına `v<sürüm>`.
- **Y (yalın):** tek başına `<sürüm>`; **bağlamsız sürüm sayılmaz.** Bağlam (Y-B): ikilide `<program> %s` biçim
  dizgisi (sözcük sınırlı) VAR ve yalnız bir farklı yalın sürüm dizgisi var.
- Sıra B → V → Y-B; bir kural birden çok farklı sürüm bulursa `belirsiz` (daha zayıf kurala inilmez); hiçbiri
  bulmazsa `yok`.
- Karşılaştırma: iki taraf da okunduysa `ayni` / `farkli`; değilse `bilinmiyor`.
- **Seçici:** çapa = hedefle adayın ortak dizgisi (≥ `DIZGI_EN_KISA` = 4 karakter; fonksiyon bağı verilirse yalnız
  tekil dizgiler); puan = çapa / hedefin dizgi sayısı. Hedefin sürümü okunduysa ve tek bir adayın sürümüne eşitse o
  aday (`surum`). Değilse en çok çapalı aday; en iyi − ikinci çapa farkı < `SECIM_MARJI` = 1 (eşitlik) ise
  `belirsiz`. Öğrenme ve ayar yok (marj ve en kısa uzunluk ölçümden önce sabit).

## 3. Ölçüm A — sürüm dizgisi (kabul)

- Birim: 493 ikilinin her biri. Hüküm: doğru (okunan = GT), yanlış, `belirsiz`, `yok`. **Yanlış oranı =
  yanlış / (doğru + yanlış).** Kapsam = doğru / birim.
- **Kabul (A):** bayt girdisiyle (`c_dizgileri`) bütün birimlerde yanlış oranı ≤ %5 **ve** `yazim_disi` alt kümesinde
  ≤ %5. İkincil (kabul değil): Ghidra dökümü girdisi (ürünün bugün eriştiği; static'i olan 125 birim) ve
  Ghidra + bayt birleşimi.
- Beklenti (TAHMİN): coreutils'in hepsi `yok` (kapsam ikili düzeyinde düşük, %5–20); htop, tree (B), zstd (V), tmux
  Debian / Ubuntu derlemeleri (Y-B) doğru; Mac tmux `belirsiz` (iki yalın sürüm dizgisi); yanlış 0–3.

## 4. Ölçüm B — seçici (kabul)

Hedef başına aday kümesi = aynı adlı ikilinin öbür kaynaklardaki kopyaları; doğru aday = hedefle aynı kaynak
sürümündeki TEK aday (tek değilse birim ölçüme girmez, sayılır). Dizgiler bayt girdisinden (`c_dizgileri`).

- **B1:** hedef D13 arm64; adaylar D12 arm64, U24 arm64, D13 amd64 (aynı sürüm, başka mimari).
- **B2:** hedef D13 amd64; adaylar D12 arm64, U24 arm64, D13 arm64.
- **B3g / B3c (karışık platform; PK-4'ün kullanım biçimi):** hedef D13 arm64; adaylar D12, U24 ve aynı kaynağın Mac
  derlemesi (V1 GCC / V1 clang). n = 5'er (tree, sqlite3, zstd, redis-cli, redis-benchmark): **yön gösterici**.
- **Kabul (B):** B1 ∪ B2 (ikili düzeyi) seçim yapılanlarda doğru ≥ %90 (n ≥ 10). `belirsiz` oranı ve program
  kırılımı raporlanır (coreutils ikilileri n'nin çoğu ve birbirine bağımlı: program düzeyi tablo ayrıca).
- Beklenti (TAHMİN): B1 / B2 doğru %85–100 (risk: küçük coreutils ikililerinde mimariye özgü dizgiler — glibc sürüm
  adları, yükleyici yolu — aynı mimarideki yanlış sürümü öne çıkarabilir); B3'te Mac adayı aynı-mimari ELF adaylarına
  karşı zayıf (TAHMİN: 5'te ≤ 3 doğru).

## 5. Hüküm 3 — PK-4'ün dört çifti (beklenti)

**Gönderim metniyle çelişki (kayda geçer):** gönderim "GCC tmux, Debian tmux, htop (başvuru aynı sürüm) ↔ sort
(sürüm farklı)" diyor; künyeye göre yalnız (i) aynı sürüm. `PK-4.md` hedef tablosu: (ii) Debian tmux **3.5a** ↔ Mac
tmux **3.8**, (iii) Debian htop **3.4.1** ↔ GCC htop **3.5.3**, (iv) Debian sort 9.7 ↔ Homebrew gsort 9.12. GT bu
yüzden: (i) `ayni`, (ii) `farkli`, (iii) `farkli`, (iv) `farkli`. Yani kanalın eşiği geçip geçmemesi (0,929 / 0,954 ↔
0,826) sürümün aynı / farklı olmasıyla açıklanamıyor; ayırt edici sürüm **uzaklığı** olmalı (hüküm 4).

Beklenen modül hükmü (girdi: ürünün erişebildiği Ghidra dökümü + ikili baytları; TAHMİN):

| Çift | GT | Beklenen hüküm | Neden |
|---|---|---|---|
| (i) GCC tmux 3.8 ↔ Mac tmux 3.8 | ayni | bilinmiyor | Mac tmux'ta iki yalın sürüm dizgisi (Y-B `belirsiz`) |
| (ii) Debian tmux 3.5a ↔ Mac tmux 3.8 | farkli | bilinmiyor | hedef Y-B ile okunur, başvuru `belirsiz` |
| (iii) Debian htop 3.4.1 ↔ GCC htop 3.5.3 | farkli | farkli (doğru) | iki tarafta B (`htop <sürüm>`) |
| (iv) Debian sort 9.7 ↔ gsort 9.12 | farkli | bilinmiyor | coreutils'te kural yok |

Beklenen: 1 doğru, 3 `bilinmiyor`, **0 yanlış**. Yanlış hüküm (özellikle `ayni` ↔ `farkli` karışması) çıkarsa modül
PK-4 etiketi için kullanılmaz.

## 6. Hüküm 4 — sürüm uzaklığı ↔ kanal kesinliği (yön gösterici; eşik önerilmez)

Dört çiftte ölçülür ve PK-4'ün ölçtüğü kanal kesinliğiyle (doğru / ad, Wilson alt: 0,985 / 0,929 / 0,954 / 0,826)
yan yana tabloya dökülür: (a) eşleyicinin tekil dizgi çapası sayısı / hedefin tekil dizgi taşıyan fonksiyon sayısı
(`esleyici.tekil_dizgi_capalari`, `TUTUCU_V2`), (b) tekil dizgi kesişimi / hedefin tekil dizgileri, (c) seçicinin
dizgi düzeyi puanı. Beklenen yön (TAHMİN): oran küçüldükçe kanal kesinliği düşer; (iv) en küçük oran. n = 4: ilişki
yalnız "yön gösterici"; eşik önerilmez.

## 7. Mutasyon (plan + ek; beklenen hepsi ölür)

m1 marj denetimi kalkar; m2 bağlamsız yalın sayı sürüm sayılır; ek: m3 B kuralında sürüm sonu sınırı kalkar
(`libfoo-2.1.so`), m4 B kuralında ad program adıyla karşılaştırılmaz, m5 belirsizlikte zayıf kurala inilir,
m6 boş girdide (`aday yok`) seçim yapılır, m7 Y-B'de "tek yalın sürüm" şartı kalkar, m8 sürüm eşitliği seçicide
yok sayılır.
