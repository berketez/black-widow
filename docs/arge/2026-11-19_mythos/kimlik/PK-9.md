# PK-9 — başvuru seçici: program ve sürüm tanıma (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK9.md`. Plan: `kimlik/PLAN.md` §3 "PK-9". Ajan: Opus 5.5.
Başlangıç 2026-12-07 08:15 (taban main `4a0f72dc`, `git merge --ff-only main`; ürün kodu `21583a47` ile aynı).
Sert son 11:00. Ön kayıt: `kimlik/PK-9_on_kayit.md` (`37113b3f`, ölçümden önce).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK9/` (özetler ve betikler `ozet/`; yalnız sayı ve sha256, dizgi /
ad listesi yok). Ağa çıkılmadı; hiçbir ikili çalıştırılmadı; Ghidra koşusu yok (var olan `--stage static` dökümleri
ve ikililerin baytları).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 veri envanteri | bitti: 493 ikili; 7 / 8 programda ≥ 3 kaynak sürümü → Ölçüm B için veri VAR | ön kayıtta |
| 3 ön kayıt | bitti | `37113b3f` |
| 4 `surum.py` + testler | bitti (52 sınama) | `1c16e1ce`, `d8647792` |
| 5 Ölçüm A | bitti: **48 doğru / 0 yanlış / 0 belirsiz / 445 yok** (bayt girdisi, 493 ikili) — kabul tuttu | `9100d3b5` (betik) |
| 6 Ölçüm B | bitti: B1 ∪ B2 **229 / 232 = 0,987** [0,963–0,996], belirsiz 0 — kabul tuttu | `9100d3b5` |
| 7 hüküm 3 ve 4 | bitti: dört çiftte 1 doğru (`farkli`), 3 `bilinmiyor`, 0 yanlış; uzaklık ↔ kesinlik tablosu | `9100d3b5` |
| 8 yama `PK9__kanal.py.patch` | bitti (`git apply --check` geçti; yamalı kopyada 331 sınama geçti) | `873bc83c` |
| 9 mutasyon | bitti: 14 / 14 öldü | `873bc83c` |
| 10 tam takım | bitti: **13 648 geçti / 73 atlandı / 0 kaldı** (152 seçilmedi) | — |

## Ne yapıldı (kod)

- **`karadul/reconstruction/kimlik/surum.py` (yeni):** `surum_dizgileri` (sürüm biçimli dizgiler, kural etiketiyle),
  `program_surumu(dizgiler, program)` (kural sırası B → V → Y-B; bağlamsız yalın sayı sürüm sayılmaz; bir kural
  birden çok sürüm bulursa `belirsiz`, zayıf kurala inilmez), `surum_karsilastir` (`ayni` / `farkli` /
  `bilinmiyor`), `c_dizgileri` (ikili baytlarındaki NUL sınırlı yazdırılabilir ASCII dizgiler), `DizgiOlgusu` /
  `dizgi_olgusu`, `basvuru_sec(hedef, adaylar) -> Secim(aday, puan, ikinci, durum, …)` (çapa = ortak dizgi; eşitlikte
  `belirsiz`; sürüm eşitse doğrudan), `calisma_alani_dizgileri` + `surum_etiketi` (PK-4 köken kaydı etiketi; okuyan
  tek yer). Kurallar program adına özel değil; program adı GİRDİ (ikilinin dosya adı). Ürüne bağlı değil.
- `karadul/reconstruction/kimlik/__init__.py`: yalnız `__all__`'a `surum`.
- `scripts/arge/kimlik/surum_olc.py` (yeni): `envanter`, `a`, `b`, `ciftler`, `capraz` alt komutları.
- `tests/test_pk9_surum.py` (yeni, 52 sınama): olumlu / olumsuz kalıplar (IP adresi, tarih biçimli yalın sayı,
  `libfoo-2.1.so.7`, `ISO-…-Windows-3.1`, `GLIBC_2.38`, yol parçası), bağlamsız yalın sayı, Y-B'nin tek sürüm şartı ve
  sözcük sınırı, B çelişkisinde `belirsiz`, seçicide eşit puan / sıfır çapa / boş aday / sürüm eşitliği, C dizgisi
  sınırları, etiket (geçici dizinde yapay çalışma alanı), `ust_surum`. Üçüncü taraf dizgisi yok.

## Veri envanteri (`ozet/envanter.json`)

493 düzenli ELF / Mach-O (bağlar ve betikler atlandı). Program başına farklı kaynak sürümü: coreutils 4 (9.1, 9.4,
9.7, 9.12), htop 4, tmux 4, openssl 3, sqlite3 3, tree 3, zstd 3, redis-tools 2. Gönderimin hüküm 2'sindeki "veri
yok → alt sınama" yolu gerekmedi; ek veri isteği yok. Kaynaklar ve GT'nin nereden okunduğu ön kayıt §1'de.

## Ölçüm A — program sürümü okuma (`ozet/olcum_a.json`; satır künyesi `olcum_a_satirlar.json`, sha256 + hüküm)

Yanlış oranı = yanlış / (doğru + yanlış); kapsam = doğru / ikili.

| Alt küme / girdi | n | doğru | yanlış | belirsiz | yok | yanlış oranı [Wilson %95] | kapsam |
|---|---|---|---|---|---|---|---|
| **hepsi, bayt (kabul)** | 493 | 48 | **0** | 0 | 445 | **0 / 48 = 0** [0–0,074] | %9,7 |
| yazım dışı, bayt (kabul) | 375 | 37 | **0** | 0 | 338 | 0 / 37 [0–0,094] | %9,9 |
| yazım seti, bayt | 118 | 11 | 0 | 0 | 107 | 0 / 11 | %9,3 |
| static'i olanlar, Ghidra dökümü (ürünün bugünkü girdisi) | 125 | 6 | 0 | 8 | 111 | 0 / 6 | %4,8 |
| static'i olanlar, Ghidra + bayt (yamanın girdisi) | 125 | 12 | 0 | 8 | 105 | 0 / 12 | %9,6 |

- **Kabul (ön kayıt §3): tuttu** — iki alt kümede de yanlış 0 (nokta kestirimi ≤ %5). Not: n küçük olduğu için Wilson
  üst sınırı (0,074 / 0,094) %5'in üstünde; "yanlış ≤ %5" istatistiksel olarak kanıtlanmış değil, gözlenen yanlış 0.
- Kural kırılımı (bayt): B 16 doğru, V 6, Y-B 26, yok 445. Program kırılımı (doğru / n): htop 6 / 6 (B), openssl 4 / 4
  (B), tree 6 / 6 (B), zstd 6 / 10 (V; `pzstd` 4'ü `yok`), coreutils 26 / 433 (Y-B), redis-tools 0 / 20, sqlite3 0 / 6,
  tmux 0 / 8.
- **Y-B'nin coreutils'teki 26 doğrusu yanlış gerekçeyle:** bağlam sayılan biçim dizgileri sürüm iletisi değil hata
  iletisi (`unlink`, `stat`, `touch`, `link`, `truncate`, `date`, `id` ikililerinde "cannot <ad> %s" / "invalid <ad> %s"
  türü iletiler; `id` D13'te bağlam bulamadı). Hüküm doğru çünkü bu ikililerde tek yalın sürüm dizgisi coreutils'in
  sürümü. Kural genelde güvenilir sayılmamalı (sqlite3'te tek yalın sürüm dizgisi gömülü zlib'in; orada bağlam yok,
  hüküm `yok`).
- **Ön kayıttaki beklentiden sapan:** tmux'un Debian / Ubuntu derlemelerinde Y-B doğru bekleniyordu → **8 / 8 `yok`**.
  Neden (denetlendi): `tmux %s` biçim dizgisi ESC baytıyla başlıyor (`\x1bP>|tmux %s\x1b\\`), `c_dizgileri` yazdırılamayan
  baytı olan dizgiyi almıyor; ayrıca Debian tmux'ta iki yalın sürüm dizgisi var (`3.5a` ve ncurses'e ait bir sürüm), yani
  bağlam bulunsa da `belirsiz` olurdu. Ghidra dökümü ELF'te `3.5a`'yı hiç içermiyor. Mac / GCC tmux: Ghidra girdisinde
  `belirsiz` (2–3 yalın sürüm). Kapsam beklentisi (%5–20) ve yanlış beklentisi (0–3) tuttu.
- Dizgi çıkarımı çapraz denetimi (`ozet/capraz.json`, her kaynaktan ilk ikili): `c_dizgileri` ⊇ `/usr/bin/strings -a -n 3`
  çıktısının NUL sınırlı alt kümesi (yalnız strings'te olan 0 / 11 ikilide); fazlası ELF'te 0–40, Mach-O'da 93–299
  (nedeni incelenmedi; TAHMİN: macOS `strings`'in taramadığı bağlantı düzenleyici bölgeleri).

## Ölçüm B — seçici (`ozet/olcum_b.json`)

Hedef başına adaylar: aynı adlı ikilinin öbür kaynaklardaki kopyaları; doğru aday = hedefle aynı kaynak sürümündeki tek
aday. Dizgiler bayt girdisinden.

| Grup | Hedef → adaylar | n | doğru | yanlış | belirsiz | seçilende doğru [Wilson] | yalnız çapa (sürüm kuralı kapalı) |
|---|---|---|---|---|---|---|---|
| B1 | D13 arm64 → D12, U24, **D13 amd64** | 116 | 113 | 3 | 0 | 0,974 [0,927–0,991] | 111 / 5 |
| B2 | D13 amd64 → D12, U24, **D13 arm64** | 116 | 116 | 0 | 0 | 1,000 [0,968–1] | 116 / 0 |
| **B1 ∪ B2 (kabul)** | | 232 | **229** | 3 | **0** | **0,987 [0,963–0,996]** | |
| B3g | D13 arm64 → D12, U24, **V1 GCC (Mac)** | 5 | 3 | 2 | 0 | yön gösterici | 1 / 4 |
| B3c | D13 arm64 → D12, U24, **V1 clang (Mac)** | 5 | 3 | 2 | 0 | yön gösterici | 1 / 4 |

- **Kabul (ön kayıt §4): tuttu** (≥ %90, n ≥ 10); `belirsiz` oranı 0.
- **n'nin çoğu coreutils** (105 + 105, hepsi doğru; ikililer gnulib'i paylaşır, bağımsız değil). Coreutils dışı:
  **B1 8 / 11**, B2 11 / 11. B1'in üç yanlışı (`pzstd`, `sqlite3`, `tmux`) aynı mimarideki ESKİ sürümü seçti (U24 ya da
  D12; puan farkı 0,02–0,03): mimariye özgü dizgiler (glibc sembol sürümleri, yükleyici yolu …) aynı-mimari adaya
  çapa kazandırıyor. Hedef amd64 olduğunda (B2) bütün yanlış adaylar arm64 olduğu için bu etki adaylar arasında eşit
  dağılıyor ve doğru aday kazanıyor.
- **B3 (PK-4'ün kullanım biçimi: Debian hedef, Mac başvuru):** doğru sürümün Mac derlemesi yalnız çapayla 5'te 1 kez
  seçildi; 3 / 5 doğrunun 2'si sürüm kuralından (tree, zstd). Platform farkı dizgi örtüşmesini sürüm farkından daha çok
  etkiliyor. Ön kayıttaki TAHMİN (B1 / B2 %85–100; B3 ≤ 3 / 5) tuttu.

## Hüküm 3 — PK-4'ün dört çifti (`ozet/ciftler.json`)

**Gönderim metnindeki öncül düzeltildi (ön kayıt §5):** künyeye göre yalnız (i) aynı sürüm; (ii) 3.5a ↔ 3.8, (iii) 3.4.1
↔ 3.5.3, (iv) 9.7 ↔ 9.12 farklı. Girdi: hedef ve başvurunun var olan `--stage static` dökümü + ikili baytları.

| Çift | GT | Hedef okuması | Başvuru okuması | Modülün hükmü | Doğru mu |
|---|---|---|---|---|---|
| (i) GCC tmux 3.8 ↔ Mac tmux 3.8 (sembollü) | ayni | belirsiz (Y-B, 2 sürüm) | belirsiz (Y-B, 3) | bilinmiyor | — |
| (ii) Debian tmux 3.5a ↔ Mac tmux 3.8 | farkli | yok | belirsiz (Y-B, 3) | bilinmiyor | — |
| (iii) Debian htop 3.4.1 ↔ GCC htop 3.5.3 | farkli | 3.4.1 (B) | 3.5.3 (B) | **farkli** | **evet** |
| (iv) Debian sort 9.7 ↔ Homebrew gsort 9.12 | farkli | yok | yok | bilinmiyor | — |

Üç girdide de (Ghidra, bayt, ikisi birden) aynı hükümler; **1 doğru, 3 `bilinmiyor`, 0 yanlış** — ön kayıttaki
beklentiyle birebir. Not: (iii) ve (iv)'te başvuru tarafı soyulmuş kopyanın analizi (`kimlik_girdi_v2`; PK-4'ün sembollü
başvuru analizleri PK-4'te silinmişti). Sürüm dizgileri sembollerden bağımsız; bayt girdisinin dizgi sayısı sembol
tablosu kadar farklıdır.

## Hüküm 4 — sürüm uzaklığı ↔ kanal kesinliği (n = 4; yön gösterici; eşik önerilmez)

| Çift | PK-4 kanal: doğru / ad [Wilson alt] | tekil dizgi çapası / hedefin tekil dizgili fonksiyonu | tekil dizgi kesişimi / hedefin tekil dizgisi | seçici puanı (Ghidra) | seçici puanı (bayt) |
|---|---|---|---|---|---|
| (i) aynı sürüm | 2 084 / 2 104 [0,985] | 554 / 586 = **0,945** | 1 935 / 1 989 = 0,973 | 0,959 | 0,997 |
| (ii) 3.5a ↔ 3.8 | 1 217 / 1 290 [0,929] | 403 / 468 = **0,861** | 1 244 / 1 515 = 0,821 | 0,853 | 0,858 |
| (iii) 3.4.1 ↔ 3.5.3 | 151 / 153 [0,954] | 69 / 127 = **0,543** | 387 / 669 = 0,5785 | 0,362 | 0,371 |
| (iv) 9.7 ↔ 9.12 | 90 / 100 [0,826] | 19 / 33 = **0,576** | 104 / 159 = 0,654 | 0,454 | 0,437 |

- Eşleyicinin tanımı (`esleyici.tekil_dizgi_capalari`, `TUTUCU_V2`); dört oran da aynı sırayı veriyor: i > ii > iv > iii.
  Kanal kesinliğinin sırası i > iii > ii > iv. Sıra korelasyonu (Spearman) **0,4**. **(iii) htop en düşük oranla eşiğin
  üstünde, (iv) coreutils benzer oranla eşiğin altında:** dizgi örtüşmesi platform / derleyici farkını (ELF ↔ Mach-O,
  Debian ↔ Homebrew yapılandırması) sürüm farkından ayırmıyor; bu dört çiftte karşı örneği (iv) ayırt etmiyor.
- **Ölçüm sonrası gözlem (ön kayıtta yok; GT sürümlerinden, modülün okumasından DEĞİL):** küçük sürüm numarası farkı
  (i) 0, (iii) 1 (3.4 → 3.5), (ii) 3 (3.5 → 3.8), (iv) 5 (9.7 → 9.12); sırası kanal kesinliğinin sırasıyla aynı
  (Spearman 1,0, n = 4). Modül bu dört çiftte yalnız (iii)'ün iki sürümünü okuyabildiği için bu ölçü bugün üründen
  hesaplanamıyor.

## Yama: `docs/arge/2026-11-23_dalga1/yamalar/PK9__kanal.py.patch` (uygulanmadı; ana oturum uygular)

- `basvuru_esle`, iki tarafın program sürümünü `surum.surum_etiketi(hedef_static, Q.ikili_yolu, basvuru_static,
  R.ikili_yolu)` ile okur (Ghidra dizgileri + ikili baytları; program adı ikilinin dosya adı). Künyeye `surum_pk9`
  (iki tarafın program / durum / sürüm / kural ve hüküm). Hüküm `bilinmiyor` değilse `surum.hedef` / `surum.basvuru`
  VersionDetector'ın kitaplık dizgisi yerine program sürümü (böylece `surum.durum` = `farkli` doğru kaynaktan).
  `basvuru_surumu_farkli_olabilir` = `not esli and hüküm != ayni`. **`esli` (ölçülmüş satır seçimi ve güven)
  değişmez:** ad kararına girmez (gönderim hüküm 5).
- Doğrulama: `git apply --check` geçti. Yamalı kopyada (`git archive` + `patch -p1`, koşu kökünde `yama_dogrula/`)
  PK-1 + PK-2 + PK-4 + PK-9 + P12a **331 geçti**. Dört çiftte `kanal.basvuru_esle` yamasız ↔ yamalı
  (`ozet/yama_kanal_{yamasiz,yamali}.json`, betik `ozet/betik/yama_kanal_olc.py`): ad listesi sha256'sı dördünde
  **eşit** ((i) 2 145, (ii) 1 309 ad; (iii) / (iv) 0 — başvurular soyulmuş kopya, sembollü analiz silinmiş), kanıt
  satırı sayısı eşit; etiket yalnız (iii)'te değişti (`surum.durum` bilinmiyor → **farkli**, 3.4.1 / 3.5.3);
  `basvuru_surumu_farkli_olabilir` dördünde `true` (doğru: hiçbirinde PK-9 `ayni` demedi; (i)'de gerçek aynı sürüm ama
  okunamadı).
- `tests/test_pk4_basvuru_kanali.py` yamalı ağaçta değişmeden geçiyor (yukarıdaki 331'in içinde): yapay çalışma alanlarında sürüm dizgisi
  yok → `bilinmiyor` → eski davranış.

## Mutasyon (`scripts/measurement/mutation_specs_pk9.json`)

**14 / 14 öldü**, `git diff` temiz: plan m1 (marj denetimi kalkar), m2 (bağlamsız yalın sayı sürüm sayılır) + 12 ek:
sürüm sonu sınırı, ad önü sınırı, B'de ad ↔ program karşılaştırması, belirsizlikte zayıf kurala inme, Y-B'nin tek sürüm
şartı, biçim bağlamının sözcük sınırı, boş aday listesi (`aday_yok`), sıfır çapada seçim, seçicide sürüm eşitliği,
C dizgisinin NUL başı, karşılaştırmanın hep `ayni` demesi, en kısa dizgi eşiği. Eski mutasyon tanımlarında
`kimlik/__init__.py`'ye bakan `find` yok.

## Tam takım

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, worktree `e8491f9b` (yamasız; ORTAK §2'nin yedi
veri bağıyla), 08:35–08:52, 1 030 sn, yük altında (yük ortalaması başta 15,1, sonda 11,5 / 14 çekirdek): **13 648 geçti /
73 atlandı / 0 kaldı**. Taban (`21583a47`) 13 595 / 74 / 0; fark +53 geçen = 52 (PK-9) + 1, atlanan −1: bir sınamanın
atlanmaktan geçmeye dönmesinin nedeni ayrılmadı (ölçülmedi; bu paketin dosyalarına bakmıyor olması beklenir). Günlük
`ozet/tam_takim.log`.

## Ürün çıktısı ve kapılar

- Ürün koduna dokunulmadı (yeni modül + `__all__`; `kanal.py` yalnız yama). Bayrak yok (gönderim: kitaplık + yama).
  S8 bayt eşitliği ve ad hattı kapısı bu pakette uygulanmaz (decompile metni ve ad kanalı girdisi değişmedi; S8 koşusu
  yapılmadı). Ürün yolu ölçüsü: yamalı `kanal.basvuru_esle` dört çiftte (yukarıda) — ad haritası değişmiyor, etiket
  (iii)'te `farkli`.

## PK-4 bayrağının açılması için kalan önkoşullar (öneri)

1. PK-9 ön kaydının iki kabulü tuttu → PLAN'a göre etiket bu modülü kullanabilir (yama hazır). Ama **etiket açılma
   kararını vermez**: (ii) ve (iii) sürüm farklıyken eşiğin üstünde, (iv) altında; üçü de GT'de `farkli`. Gönderimin
   "aynı sürümde üstte, farklıda altta" öncülü veride yok.
2. Ayırt edici olarak dizgi örtüşmesi oranı (hüküm 4) bu dört çiftte işe yaramadı; sürüm numarası farkı yön olarak
   uyuyor ama (a) n = 4, (b) modül tmux ve coreutils sürümünü okuyamıyor. Sonraki iş (öneri; ölçülmedi): coreutils /
   tmux gibi programlarda sürüm dizgisinin okunması (ESC'li biçim dizgileri, paket adı bağlamı `GNU <paket>`) ve PK-6'nın
   başka programlarda sürüm farkı merdiveniyle kanal kesinliğini ölçmesi (bu paketin veri envanteri: D12 / U24 / D13
   tabakalarında 7 programın 3 sürümü diskte).
3. Seçici (Ölçüm B) aynı platformdaki adaylar arasında güvenilir (coreutils dışı B2 11 / 11), farklı platformdaki doğru
   sürümü aynı platformdaki yanlış sürüme karşı kaybediyor (B1 coreutils dışı 8 / 11, B3 yalnız çapa 1 / 5). PK-10
   başvuru seçiminde aday kümesi ya aynı platformdan kurulmalı ya da platforma özgü dizgiler (sembol sürümleri, yükleyici
   yolu, Mach-O sembol adları) çapadan çıkarılmalı (ölçülmedi).
4. PK-4'ün kendi kalanları (`PK-4.md` "Açılma kararı için öneri"): PK-6'da iki başka programda sürümü eşli ölçüm,
   `yontem_kapisi` yaması, A-14'ün üç bağımsız program şartı.

Öntanım önerisi: PK-4 bayrağı **kapalı kalsın**; yama uygulanabilir (ad kararına girmez, yalnız köken kaydı etiketi).

## Sapmalar

- Gönderim hüküm 3'ün öncülü (htop ve Debian tmux "aynı sürüm") künyeyle çelişiyor; ön kayıtta düzeltildi, beklenti GT'ye
  göre yazıldı.
- Hüküm 2'nin "veri yoksa alt sınama" kolu koşulmadı (veri var).
- Ölçüm A'da Mac / GCC / Homebrew / V1 GT sürümleri künyede değil belgelerde (`surum_olc.py` `BELGE_SURUMU`, satır başına
  kaynak belge; V1 için `kimlik_v1/v1_veri.json`).
- (iii) / (iv)'te başvuru, soyulmuş kopyanın static dökümü (sembollü analiz PK-4'te silindi).

## Disk ve ayak izi

- Disk (Volume Used) 08:33'te 685,3 GB; bu paket 5 GB'ın çok altında kaldı.
- Koşu kökünde `ozet/` dışı silindi (tek deneme, hemen döndü): `agac.tar` (67 MB, `git archive`) ve `yama_dogrula/`
  (71 MB, yamalı ağaç kopyası). Kalan `ozet/` 244 KB (özet JSON'lar, tam takım günlüğü, `betik/kos.sh`,
  `betik/yama_kanal_olc.py`).
- Worktree'deki yedi veri bağı (`vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) ORTAK §2 gereği SİLİNMEDİ; izlenmeyen
  dosya olarak duruyor, commit'lenmedi.
- Scratchpad'de keşif betikleri ve yamanın taslak kopyası (`…/scratchpad/pk9/`, < 100 KB).

## PAKET BİTTİ
