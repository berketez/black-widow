# PK-9b — PK-9'un devamı: tmux, coreutils, sqlite3, redis-tools'da program sürümü okuma (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK9b.md`. Ajan: Opus 5.5.
Başlangıç 2026-12-09 10:11 (taban main `d89419f6`, `git merge --ff-only main`). Sert son 11:45.
Ön kayıt: `kimlik/PK-9b_on_kayit.md` (`b76ab854`, kural kodundan ve ölçümden önce).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK9b/` (yalnız sayı ve sha256; dizgi / ad listesi yok).
Ağa çıkılmadı; hiçbir ikili çalıştırılmadı; Ghidra koşusu yok (bayt girdisi + var olan `--stage static` dökümleri).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 (önce say) | bitti (ön kayıt §1, `ozet/once_say.json`) | `b76ab854` |
| 3 ön kayıt | bitti | `b76ab854` |
| 4 kurallar K0–K5 + sınama | bitti (39 yeni sınama) | `c9f0f4c9` |
| 5 ölçüm A ve B | bitti: bayt **48 → 444 doğru, yanlış 0**; B **229 → 230 / 232** | — |
| 5b ölçüm sonrası düzeltme (yalnız Ghidra girdisinde 1 yanlış) | bitti (+2 sınama) | `62568bfe` |
| 6 mutasyon | bitti: PK-9b **15 / 15**, PK-9 **14 / 14** öldü | — |
| 7 tam takım | bitti: **14 235 geçti / 76 atlandı / 0 kaldı** | — |
| 8 kapanış | bitti | bu commit |

## Hüküm 1 — önce say (kod değişmeden; ayrıntı ön kayıt §1)

Taban kod PK-9'un sayısını birebir verdi (`ozet/once/olcum_a.json`; `satirlar_sha` PK-9'unkiyle eşit). Nedenler:
- **tmux (0 / 8):** program bağlamı iki dizgide: DCS dizisi `ESC P >|tmux %s ESC \` ve `tmux %s\n`. Okuyucu ESC'li ve
  satır sonlu dizgiyi almıyordu (8 / 8'de bağlam yalnız bu dizgilerde). İkinci yalın sürüm ncurses'in (6 / 8 ikilide 2,
  1'inde 3 yalın sürüm); dosya sırasında `using libevent %s %s` ile `using ncurses %s %06u` arasında.
- **coreutils (26 / 433):** sürüm iletisi `%s (%s) %s` (program adı biçimde değil); paket adı ayrı dizgi `GNU coreutils`
  (432 / 433). Tek yalın sürümlü 409 ikilinin 409'unda o sürüm GT. İki yalın sürümlü 8 ikili: `df` (çekirdek sürümü
  biçimli sayı), `stty` (baud hızı biçimli sayı). 16 ikilide yalın sürüm dizgisi yok.
- **sqlite3 (0 / 6):** program sürümü ikilinin baytlarında **hiç yok** (ham bayt araması 0 / 6; kabuk sürümü çalışma
  anında kitaplıktan geliyor). Yalın dizgiler gömülü zlib'in ve sabit sayılar. Doğru hüküm `yok`.
- **redis-tools (0 / 20):** bağlam `redis-<araç> %s\n` (satır sonu yüzünden okunmuyordu); ikinci "yalın sürüm" derleme
  kimliği birleşimi (sürüm + 10–20 basamak). `redis-check-*` sunucu ikilisinin kopyası: 29–45 farklı yalın sürüm.

## Kurallar (programa özel kural yok; program adı girdi) — `karadul/reconstruction/kimlik/surum.py`

| Kural | Ne | Gerekçe (≥ 2 program ya da genel biçim) |
|---|---|---|
| K0 | `c_dizgileri` `\n`, `\r`, ESC'yi de alır (en az bir görünür karakter); `kontrol=False` PK-9'un okuyucusu | tmux (ESC), redis-tools (`\n`) |
| K1 (a) | `kontrol_soy`: ESC dizileri (CSI, OSC, DCS girişi, ST) ve kontrol karakterleri boşluğa; biçim bağlamı ve B kuralı soyulmuş metinde | genel biçim (terminal kontrol dizileri) |
| K2 | sürüm parçası en çok 4 basamak (`SURUM_PARCA_EN_UZUN`) | redis derleme kimliği; tarih / kimlik birleşimleri |
| K3 (c) | bağlam `<ad> %s`, `<ad> version %s`, `<ad> v%s`, `<ad> v=%s`, `<ad>/%s` (harf duyarsız, sözcük sınırlı) | genel biçim (bu veride yalnız `<ad> %s` ateşlendi) |
| K4 (b) | `Y-G`: dizginin TAMAMI `GNU <ad>` + tek yalın sürüm; iki paket adı → `belirsiz`; Y-B bağlamı varsa denenmez | genel biçim (GNU `version_etc` / `PACKAGE_NAME`); bu veride yalnız coreutils |
| K5 | gömülü kitaplık ayrımı: yalın sürümün ±1 komşusu başka adın `… <ad> %s` biçimi VE ad bir bağımlılık dizgisinde (`.so`, `.dylib`, sembol sürümü `<AD>…_<sayı>`) → kitaplığın sürümü, kümeden çıkar | tmux'ta iki kitaplık (ncurses, libevent); genel biçim `using <kitaplık> %s` |
| (ölçüm sonrası) | `program_surumu(yalin_kurallari=False)`: Y-B / Y-G uygulanmaz; `surum_etiketi` ikilinin baytları okunamıyorsa kapatır | aşağıda "Ölçüm sonrası düzeltme" |

Gömülü kitaplık ayrımı (gönderim hüküm 2): K5 bayt girdisinde **7 ikilide ateşlendi (hepsi tmux)**, hiçbirinde GT'yi
ayırmadı (`k5_kitaplik_ayrimi`: `gt_dislandi` 0). zlib (sqlite3): program bağlamı olmadığı için yalın sürüm hiçbir
kuralda programa verilmiyor (6 / 6 `yok`); K5'e gerek kalmıyor.

## Ölçüm A — 493 ikili, bayt girdisi (`ozet/once/` → `ozet/sonra2/olcum_a.json`)

| Program | n | önce d / y / b / yok | sonra d / y / b / yok | ön kayıt (doğru) | tuttu mu |
|---|---|---|---|---|---|
| tmux | 8 | 0 / 0 / 0 / 8 | **7** / 0 / 1 / 0 | 6–8 | evet |
| coreutils | 433 | 26 / 0 / 0 / 407 | **409** / 0 / 8 / 16 | 380–415 | evet |
| sqlite3 | 6 | 0 / 0 / 0 / 6 | 0 / 0 / 0 / 6 | 0 | evet |
| redis-tools | 20 | 0 / 0 / 0 / 20 | **6** / 0 / 12 / 2 | 4–12 | evet |
| htop, openssl, tree, zstd | 26 | 22 / 0 / 0 / 4 | 22 / 0 / 0 / 4 | 22 | evet |
| **hepsi** | **493** | **48 / 0 / 0 / 445** | **444 / 0 / 21 / 28** | 410–457 | **evet** |

- **Kabul (yanlış 0): tuttu.** Yanlış oranı 0 / 444, Wilson %95 üst sınırı **0,0086** (PK-9'da 0 / 48, üst 0,074).
  Yazım dışı (375): 335 / 0 / 15 / 25, üst 0,011; yazım seti (118): 109 / 0 / 6 / 3, üst 0,034.
- Kural kırılımı (bayt): B 16, V 6, Y-B 39 doğru + 13 belirsiz, **Y-G 383 doğru** + 8 belirsiz, yok 28.
- `belirsiz` 21: Homebrew tmux 1 (üçüncü yalın dizgi bir kod / veri baytı parçası: komşuları yazdırılamaz baytlar;
  bölüm farkında okuma gerekir, yapılmadı), coreutils `df` ×4 + `stty` ×4, `redis-cli` ×6, `redis-check-*` ×6.
- `yok` 28: coreutils 16 (yalın sürüm dizgisi yok; d12'nin 12'sinde GT başka bir dizginin parçası), sqlite3 6
  (sürüm ikilide yok), `pzstd` 4, `redis-check-aof` 2.
- **Program başına tablo, yalnız bu paketin dört programı:** tmux 0 → 7 / 8, coreutils 26 → 409 / 433, sqlite3 0 → 0 /
  6 (okunacak dizgi yok), redis-tools 0 → 6 / 20 (yalnız `redis-benchmark` 6 / 6).

### Ürünün girdisi (125 ikili, `--stage static` olanlar)

| Girdi | önce d / y / b / yok | sonra d / y / b / yok | yanlış Wilson üst |
|---|---|---|---|
| Ghidra dökümü, ön kayıtlı kurallar (`c9f0f4c9`) | 6 / 0 / 8 / 111 | 12 / **1** / 5 / 107 | 0,333 |
| Ghidra dökümü, ölçüm sonrası kapıyla (`62568bfe`; `surum_etiketi`'nin bayt yokken yolu) | 6 / 0 / 8 / 111 | 6 / 0 / 0 / 119 | 0,390 |
| **Ghidra + bayt (`kanal.py` → `surum_etiketi`'nin bugünkü yolu)** | 12 / 0 / 8 / 105 | **116 / 0 / 6 / 3** | 0,032 |

- **Ön kayıttaki Ghidra beklentisi (yanlış 0) TUTMADI:** ön kayıtlı kurallarla Ghidra-yalnız girdide 1 yanlış (Debian 13
  `df`, kural Y-G). Neden (denetlendi): Ghidra dökümü kısa dizgileri taşımıyor (bu dökümde 3–4 karakterli dizgi 0; en
  kısa 2 karakterli bir dizgi ve 5 karakterliler), `9.7` dökümde yok; kalan tek yalın sayı (çekirdek sürümü biçimli)
  "tek sürüm" sayıldı. Y kuralları yalın kümenin tamamını görmeyi varsayıyor; yalnız dökümle bu varsayım tutmuyor.
- **Ölçüm sonrası düzeltme (ön kayıtta yok, ayrı commit `62568bfe`):** `program_surumu(…, yalin_kurallari=False)`;
  `surum_etiketi` ikilinin baytları okunamıyorsa (yol yok / dosya yok) Y-B ve Y-G'yi kapatır. Bayt satırları
  değişmedi (493 / 493 satır eşit), B değişmedi. Ghidra-yalnız girdide kazanç da gidiyor (12 → 6): bu girdide yalnız B
  ve V güvenilir.
- Ürün yolu: `kanal.basvuru_esle` (PK-9 yaması main'de) `surum_etiketi(hs, Q.ikili_yolu, bs, R.ikili_yolu)` çağırıyor →
  Ghidra + bayt. Bu yol **PK-4 bayrağı** (`enable_anchored_reference_matching`, öntanım kapalı) arkasında; bayrak
  kapalıyken ürün çıktısı değişmez (S8 koşusu yapılmadı; decompile metni ve ad kanalı girdisi değişmiyor, etiket ad
  kararına girmiyor). Ölçümdeki "Ghidra + bayt" sütunu programa `_program_adi` ile ad veriyor (GCC `tmuxO0` / `tmuxO3`
  → `tmux`); üründe ad dosya adıdır (bu iki ikilide ürün `tmuxO0` adını görür, bağlam bulamaz: `yok`).

## Ölçüm B — seçici (`ozet/sonra2/olcum_b.json`; önce = PK-9'un ölçümü, `surum.py` / `surum_olc.py` bu pakete dek aynı)

| Grup | önce d / y / b | sonra d / y / b | sürümle seçim önce → sonra | yalnız çapa (doğru / yanlış) önce → sonra |
|---|---|---|---|---|
| B1 | 113 / 3 / 0 | **114 / 2 / 0** | 10 → 108 | 111 / 5 → 113 / 3 |
| B2 | 116 / 0 / 0 | 116 / 0 / 0 | 10 → 108 | 116 / 0 → 116 / 0 |
| **B1 ∪ B2** | **229 / 3 / 0** | **230 / 2 / 0** (Wilson 0,969–0,998) | | |
| B3g | 3 / 2 / 0 | 4 / 1 / 0 | 2 → 3 | 1 / 4 → 1 / 4 |
| B3c | 3 / 2 / 0 | 4 / 1 / 0 | 2 → 3 | 1 / 4 → 1 / 4 |

- **Ön kayıt (B ≥ 229 / 232): tuttu.** B1'in tmux yanlışı düzeldi (hedefin sürümü artık okunuyor → sürümle seçim);
  B3'ün `redis-benchmark` yanlışı düzeldi. Kalan yanlışlar `pzstd` (sürüm okunmuyor) ve `sqlite3` (sürüm ikilide yok).
- K0 çapa kümesine de dokunuyor (kontrol karakterli dizgiler): "yalnız çapa" B1'de 111 → 113, B2 değişmedi.

## PK-4'ün dört çifti (ek; `ozet/sonra2/ciftler.json`, önce PK-9'unki)

| Çift | GT | önce (bayt / Ghidra + bayt) | sonra (bayt / Ghidra + bayt) |
|---|---|---|---|
| (i) GCC tmux ↔ Mac tmux (sembollü) | ayni | bilinmiyor / bilinmiyor | bilinmiyor / bilinmiyor (hedef 3.8 okunuyor; başvuru `belirsiz`: Homebrew'daki yalın gürültü) |
| (ii) Debian tmux ↔ Mac tmux | farkli | bilinmiyor / bilinmiyor | bilinmiyor / bilinmiyor (hedef 3.5a okunuyor; başvuru `belirsiz`) |
| (iii) Debian htop ↔ GCC htop | farkli | farkli / farkli | farkli / farkli |
| (iv) Debian sort ↔ Homebrew gsort | farkli | bilinmiyor / bilinmiyor | **farkli / farkli** (Y-G, iki taraf) |

Dört çiftte 1 → **2 doğru**, 3 → 2 `bilinmiyor`, 0 yanlış.

## Sınama ve mutasyon

- `tests/test_pk9b_surum.py` (yeni, 41 sınama): K0 (satır sonu / ESC, `kontrol=False`, yalnız kontrol dizgisi, BEL),
  K1 (DCS, CSI bitişik, OSC, soyma çıktısı, B kuralında soyma), K2 (uzun parça, derleme kimliği, 4 basamak), K3 (beş
  biçim olumlu, beş olumsuz), K4 (Y-G, tam eşleşme, iki paket, tek yalın şartı, Y-B önceliği), K5 (sembol sürümü /
  dylib bağımlılığı, bağımlılık yoksa dışlanmaz, sonraki komşu, sıradan biçim komşusu, kısa ad, programın kendi adı,
  uzak biçim, bağlamsız gömülü sürüm), yalın kapısı (iki sınama), etiketin K0'lı okuyucusu. Yapay girdi; üçüncü taraf
  dizgisi yok. `tests/test_pk9_surum.py` (52) **değişmedi**, geçiyor.
- **Mutasyon:** `mutation_specs_pk9b.json` **15 / 15 öldü** (ön kayıttaki 10 + 3 ek + ölçüm sonrası 2);
  `mutation_specs_pk9.json` **14 / 14 öldü**. PK-9 tanımında bayatlayan dört `find` düzeltildi: m2 (bağlamsız yalın
  sayı), m7 (Y-B tek sürüm), m8 (biçim bağlamı sözcük sınırı), m11 (C dizgisi NUL başı); başka paketin dosyasına
  bakan mutant yok. Not: PK-9'un m9'u (`SECIM_ADAY_YOK` → `SECIM_BELIRSIZ`) aynı uzunlukta (PK-9'dan kalma; bayatlamadığı
  için dokunulmadı; `PYTHONDONTWRITEBYTECODE=1` ile öldü). İki koşudan sonra `git diff` temiz.

## Tam takım

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`, worktree `62568bfe` (yama yok; ORTAK §2'nin yedi
veri bağıyla), 10:26:44 – 10:40:24, 804 sn, **yük altında** (yük ortalaması başta 22,9, sonda 12,4 / 14 çekirdek):
**14 235 geçti / 76 atlandı / 0 kaldı** (152 seçilmedi). Tabanın (`d89419f6`) tam takımı bu pakette koşulmadı; son
kayıtlı sayı 14 144 / 76 / 0 (PK-4d, `20cd0f95`). Farkın 41'i bu paketin yeni sınamaları; kalanı ayrılmadı (ölçülmedi).
Günlük `ozet/tam_takim.log`.

## Öntanım önerisi

Ayrı bayrak yok: `surum.py` üründe yalnız `kanal.py` → `surum_etiketi` yoluyla çağrılıyor, o yol PK-4 bayrağının
arkasında (öntanım kapalı). Öneri: **PK-4 bayrağı kapalı kalsın** (PK-9'un "kalan önkoşullar" listesindeki 3. ve 4.
madde açık: farklı platform seçici, PK-6 merdiveni); bu paketin değişikliği main'e alınabilir, sürüm etiketinin
kapsamını Ghidra + bayt girdisinde 12 → 116 / 125'e çıkarıyor, yanlış 0.

## Riskler

- **Kurallar bu dört programın dizgilerine bakılarak yazıldı** (gönderim hüküm 1). Örneklem dışı kanıt sınırlı:
  htop / openssl / tree / zstd değişmedi (26 ikili, 22 doğru korundu); coreutils'te bağlamlarına tek tek bakılan ikili
  ~10 / 433 (sayımlar hepsinden).
- **Y-G yalnız coreutils'te sınandı:** 493'te `GNU <ad>` dizgisi taşıyan başka program ailesi yok. Gömülü bir GNU
  kitaplığının tek sözcüklü paket adı (ör. `GNU MP` biçiminde) başka bir programda Y-G'yi yanlış programa bağlayabilir
  (ölçülmedi).
- **K5 dizgi yerleşimine dayanıyor** (biçim dizgisi ile sabit argümanının komşuluğu; GCC ve clang'da gözlendi). Bağımlılık
  şartı sıradan biçim komşusunu eliyor; gözlenen GT dışlaması 0.
- **Y kuralları yalın kümenin tamlığına dayanıyor:** Ghidra-yalnız girdide tutmuyor (ölçüm sonrası kapı).
- **K0 `c_dizgileri`'nin öntanımını değiştirdi:** onu kullanan başka betik `scripts/arge/kimlik/merdiven_olc.py`
  (PK-6b) yeniden koşulursa daha çok sürüm okur (sayılar değişir; bu paketin dosyası değil, dokunulmadı).
- Homebrew tmux'taki yalın gürültü (`belirsiz`) ve `redis-cli` / `redis-check-*` çoklu yalın sürüm kalıyor.

## Sapmalar

- Ön kayıttaki "Ghidra girdisinde yanlış 0" tahmini tutmadı (1 yanlış); düzeltme ölçüm sonrası, ayrı commit ve ayrı
  sütunla (`ghidra_kapili`) raporlandı; ön kayıtlı kuralların sonucu silinmedi (`ozet/sonra/`).
- Ölçüm B'nin "önce"si bu paketin koşusu değil, PK-9'un kendi çıktısı (`PK9/ozet/olcum_b.json`; kod aynı). İlk koşuda
  `ozet/once/olcum_b.json` yanlışlıkla yeni kodla üretilmişti; PK-9'unkiyle değiştirildi.
- Ad hattı kapısı / S8 bayt eşitliği koşulmadı: decompile metni ve ad kanalı girdisi değişmiyor, yol bayrak arkasında.

## Disk ve ayak izi

- Disk (Volume Used): 10:11'de 696,4 GB, 10:41'de 701,7 GB (öbür ajanlar da yazıyor; bu paketin payı < 1 MB).
- Koşu kökünde `ozet/` dışında ara ürün oluşmadı (yeniden oynatma ağacı, Ghidra projesi, kopya girdi yok); silinecek bir
  şey yok. Kalan `ozet/` 600 KB: `once/`, `sonra/` (ön kayıtlı kurallar), `sonra2/` (ölçüm sonrası kapı), `once_say.json`,
  mutasyon ve tam takım günlükleri, `betik/once_say.py`, `betik/kos.sh`.
- Worktree'deki yedi veri bağı (`vendor`, `scripts/node_modules`, `sigs`, `signatures_homebrew.json`,
  `signatures_homebrew_bytes.json`, `sigs_macos_system.json`, `signatures.lmdb`) ORTAK §2 gereği SİLİNMEDİ; izlenmeyen
  dosya, commit'lenmedi.
- Ortak scratchpad'de keşif betikleri (`…/scratchpad/pk9b/`, 16 KB; dizgi çıktısı dosyaya yazılmadı).

## PAKET BİTTİ
