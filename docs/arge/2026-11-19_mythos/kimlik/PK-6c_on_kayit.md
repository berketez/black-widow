# PK-6c ön kayıt — platform farklı merdiven (Debian ELF ↔ Mac Mach-O), LTO deneyi, "aynı sürüm" tanıması

Yazıldığı an: 2026-12-11 08:16; yeni Ghidra koşularından ve aşağıdaki grupların ölçümünden ÖNCE (ayrı commit).
Gönderim `docs/arge/2026-11-23_dalga1/gonderim/PK6c.md`. Eşik A-14 = `AD_ESIGI` 0,909 (değişmez); A-2 sınıfları
d0_olc'unki gibi (≥ 0,95 hat hedefi, ≥ 0,909 ad yazabilir, altı kanıt satırı).

## 0. Keşif (ön kayıttan önce; bağlayıcı değil, öyle etiketli)

- Envanter (ayrıntı ilerleme dosyasında): Mac Mach-O derlemesi diskte olan ve Debian ELF karşılığı olan programlar
  **7**: tree, zstd, sqlite3, redis (V1: Debian 13 kaynak sürümü, macOS'ta GCC 16 ve clang, Dalga 0), tmux (Homebrew
  3.8; GCC 16 derlemesi 3.8), htop (Homebrew 3.5.3; GCC 16 derlemesi 3.5.3), coreutils (Homebrew 9.12_1: gcat, gsort,
  gmktemp). İndirme ve yeni kaynak gerekmedi.
- Küçük sınama (hüküm 2; keşif): `v1clang/tree` ve `v1gcc/tree` bugünkü ağaçla (`urun-0b27481e`) yeniden koşuldu;
  `surum_esli_platform` ve `surum_esli` Dalga 0'ın sayısıyla 40 / 40 yön × nokta satırında **eşit** (tree ELF ← Mach-O
  `kural` 66 / 0, nüfus 110; Mach-O ← ELF 66 / 0, nüfus 111; `_` öneki sorun değil).
- Bilinen önceki sonuçlar (bu ön kaydın tahminlerine girdi; bağlayıcı değil): Dalga 0 `surum_esli_platform` (sürüm
  eşli, platform farklı) `kural` 1 446 / 70 = 0,954, zayıf yön alt 0,931, 4 programın 2'si eşik üstü (tree, sqlite3);
  PK-6b aynı platform (`derleyici_surumu`, 38 çift) 0,965 / 0,957, 8 programın 5'i eşik üstü; PK-4 ürün ölçümü
  Debian tmux ← Mac tmux 3.8 0,929, Debian sort ← gsort 9.12 0,826.

## 1. Gruplar ve tanımlar (`scripts/measurement/kimlik_ciftler.py`, bu commit'ten önce yazıldı)

Sorgu Debian (ELF, AArch64), başvuru Mac (Mach-O, arm64); iki yönlü (ileri = **ELF ← Mach-O** başvuru, ürünün asıl
kullanımı; geri = **Mach-O ← ELF**).

| Basamak | Grup | Çift | Programlar | Sürüm |
|---|---|---|---|---|
| B0 (eşli) | `surum_esli_platform` | Debian 13 (GCC 14) ↔ V1 macOS clang | tree, zstd, sqlite3, redis (cli, benchmark) | aynı |
| B1 (farklı) | `platform_d12` | Debian 12 (GCC 12) ↔ V1 macOS clang | aynı 4 program, 5 ikili | farklı |
| B1 (farklı) | `platform_u24` | Ubuntu 24.04 (GCC 13; çoğu LTO) ↔ V1 macOS clang | aynı | farklı |
| BU (ürün) | `platform_urun` | Debian 13 ↔ Homebrew (clang) | tmux, htop, coreutils (cat, sort, mktemp) | farklı |
| ek | `platform_esli_gcc` | Debian 13 ↔ V1 macOS GCC 16 | B0'ın programları | aynı |
| ek | `platform_urun_gcc` | Debian 13 ↔ macOS GCC 16 | tmux 3.8, htop 3.5.3 | farklı |

- **Birincil havuz** = B0 ∪ B1 ∪ BU (20 çift, 7 program; başvuru macOS clang / Homebrew). Ek gruplar ayrı satır.
- Nokta: `kural` (birincil; PK-6b ile aynı) ve `tutucu_v2` (PK-4 ürün öntanımı). Ölçüt `d0_olc.py` (`esle.py`
  noktaları; ürün sayısı değil, araştırma ölçümü), aşama kırılımı `capa_dizgi` / `yayilim`.
- Program düzeyi: `kimlik_ciftler.program_adi`; program başına yön başına toplanır, zayıf yön Wilson alt =
  min(ileri alt, geri alt). A-14: **sıkı** = ≥ 3 programda zayıf yön alt ≥ 0,909; **gevşek** = havuzun iki yönü de
  ≥ 0,909 ve ≥ 3 program ölçülmüş (PK-6b'nin `a14_hukmu`).
- Tek taraflı yanlış payı: `hata_dok` sınıfı `tavan_disi_tek_tarafli` / toplam yanlış (`kural`).
- Aynı platform kıyası: B1'in 10 sorgu ikilisi PK-6b'de Debian 13 başvuruyla ölçüldü (`PK6b/ozet/olcum/
  yayilim_son_{d12,u24}.json`); aynı 10 sorgu, başvuru macOS clang (aynı kaynak sürümü) → fark = platform + derleyici
  (GCC 14 ELF → clang Mach-O).

## 2. Beklentiler (TAHMİN; aralıklı; tutmayan silinmez)

| # | Ölçü | Beklenti |
|---|---|---|
| T1 | Birincil havuz `kural` iki yön kesinliği | 0,920–0,955 (yön: aynı platformdan, 0,965, DÜŞÜK) |
| T2 | Birincil havuz zayıf yön Wilson alt | 0,900–0,945; sınıf "ad yazabilir" ya da "kanıt satırı" (hat hedefi değil) |
| T3 | Eşik üstü program (zayıf yön alt ≥ 0,909) | 2–5 / 7; A-14 sıkı: tutar (≥ 3) olasılığı yarı yarıya; gevşek: tutar |
| T4 | `tutucu_v2` havuz kesinliği | `kural`'dan en çok 1 puan farklı (0,915–0,960) |
| T5 | Yön | ELF ← Mach-O ile Mach-O ← ELF arasındaki kesinlik farkı ≤ 3 puan; hangisinin düşük olduğu öngörülmüyor |
| T6 | Basamak | B1 havuz kesinliği B0'dan (0,954) düşük, fark 0–5 puan; BU 0,90–0,95 |
| T7 | Aynı platform kıyası (B1'in 10 sorgusu) | macOS clang başvurulu kesinlik PK-6b'nin Debian 13 başvurulu kesinliğinden düşük, fark 1–6 puan |
| T8 | Ek: `platform_esli_gcc` ↔ B0 | aynı derleyici ailesi (GCC) B0'dan (clang) yüksek, fark 0–3 puan |
| T9 | Tek taraflı yanlış payı (birincil, `kural`) | %25–55 |

## 3. LTO deneyi (yapılandırması eşlenmiş; aynı platform: macOS)

- Derleme `scripts/arge/kimlik/derle_lto.sh` (V1'in düzeni birebir; tek fark `-flto`). LTO'suz kol V1'in ikilisiyle
  sha256 eşit olduğu için (tree, zstd; iki derleyici; keşif) LTO'suz kolun Ghidra koşusu V1'inki (tree bugünkü ağaçla
  yeniden koşuldu, zstd Dalga 0 klonu).
- Kollar (2 program: tree, zstd; iki yön):
  - `lto_gcc` (GCC 16 -flto ↔ V1 clang) − `lto_taban` (V1 GCC 16 ↔ V1 clang): GCC LTO etkisi (Ubuntu'nun LTO'su GCC);
  - `lto_clang` (clang -flto ↔ V1 GCC 16) − `lto_taban`: clang LTO etkisi;
  - ek (platform farklı): `lto_gcc_elf` (Debian 13 ↔ GCC 16 -flto) − `lto_esli_gcc_elf` (Debian 13 ↔ V1 GCC 16).
- Ölçü: `kural` iki yön havuzu kesinlik farkı Δ = p(kol) − p(taban), %95 aralığı Newcombe (Wilson skorlu, yöntem 10).
  Program başına ayrıca. Kapsam farkı ayrıca (nüfus kolda değişir: LTO işlevleri birleştirir).
- Hüküm kuralı: aralık 0'ı dışlar ve Δ < 0 → "LTO kesinliği düşürüyor"; 0'ı içerir → "bu n'de ayrılamadı";
  Δ > 0 ve 0'ı dışlar → "LTO düşürmüyor (tersi)".

| # | Beklenti (TAHMİN) |
|---|---|
| L1 | GCC LTO Δ (havuz, `kural`): −0,06 ile +0,01 arası; işaret negatif |
| L2 | clang LTO Δ: −0,10 ile +0,01 arası; işaret negatif; GCC'den büyük düşüş |
| L3 | Hüküm: en az bir kolda "bu n'de ayrılamadı" (tree n küçük) |
| L4 | Kapsam: iki kolda da düşer (clang'da 10+ puan) |
| L5 | PK-6b sorusu ("eşik altı programların ortak özelliği LTO mu?"): LTO tek başına (aynı sürüm) tree / zstd'yi eşik altına indirmez (2 programın en çok 1'i iner) |

## 4. "Aynı sürüm" tanıması (ürünün `kimlik/surum.py`'si)

- Her ikili: `surum.program_surumu` (bayt `c_dizgileri`, Ghidra dökümü ve ikisi birlikte; PK-6b'nin `okuma`
  biçimi) ↔ GT sürümü (Debian paket üst sürümü; V1 / LTO = Debian 13 kaynak sürümü; Homebrew Cellar sürümü).
- Çift: `surum_karsilastir(hedef, basvuru)` (`ayni` / `farkli` / `bilinmiyor`) ↔ GT eşitliği; karışıklık tablosu,
  okunamayan ayrı. Çiftler: §1'in bütün grupları + LTO kolları.

| # | Beklenti (TAHMİN) |
|---|---|
| S1 | Yanlış hüküm (GT eşitken `farkli` ya da GT farklıyken `ayni`): 0–1 |
| S2 | Sürüm eşli çiftlerde `ayni` payı (birleşik girdi): %20–50 (tree, zstd okunur; sqlite3, redis okunmaz: PK-6b) |
| S3 | Sürüm farklı çiftlerde `farkli` payı: %20–50 |

## 5. Güven satırları (hüküm 6)

- Aynı platform satırları: PK-6b'nin önerisi (`basvuru:dizgi` 4 316 / 4 419, 0,972; `basvuru:yayilim` 7 570 / 7 820,
  0,964) yama olarak (`yamalar/PK6c__naming_labels.py.patch`; uygulanmaz) + sınaması.
- Platform farklı satırlar: birincil havuzun `tutucu_v2` aşama kırılımından (dizgi, yayılım) öneri; A-14 iki okumada.
  Beklenti (TAHMİN): dizgi satırı sıkı okumada 3–6 / 7 programda eşik üstü; yayılım 2–5 / 7.

## 6. Mutantlar (≥ 6; `scripts/measurement/mutation_specs_pk6c.json`)

m1 Newcombe aralığında alt / üst yer değiştirir; m2 zayıf yön `min` yerine `max`; m3 program anahtarı başvuru tarafından
(Mac adı: gcat / gsort) alınır; m4 A-14 eşiği `>=` yerine `>`; m5 `KIMLIK_D0_EK_MAC` çakışma denetimi kalkar; m6 kalıcı
Mac önekleri eski köke düşer; m7 `platform_d12` başvurusu `v1gcc` olur; m8 sürüm karışıklık tablosunda `bilinmiyor`
`farkli` sayılır; m9 tek taraflı pay paydası toplam yerine doğru. Hepsi ölmeli.

## 7. Koşu planı (genişlik önce; her ikili ayrı kuyruk çağrısı; `urun-0b27481e`, capa kapalı)

`lto_gcc/tree`, `lto_clang/tree`, `tabB12/zstd/zstd`, `tabB24/sqlite3/sqlite3`, `tabB12/redis-tools/redis-cli`,
`lto_gcc/zstd`, `lto_clang/zstd`, `tabB24/zstd/zstd`, `tabB24/redis-tools/redis-cli`,
`tabB12/redis-tools/redis-benchmark`, `tabB24/redis-tools/redis-benchmark`. `tabB12/tree`, `tabB24/tree`,
`tabB12/sqlite3` ve V1'in tree dışı ikilileri Dalga 0 klonu (dayanak: küçük sınama ve PK-6b hüküm 1). Sert sonda
bitmeyen çift "kalan"dır; hüküm `--kismi` ile verilir.

## 8. Ek ön kayıt (2026-12-11 08:34; aşağıdaki iki grubun ölçümünden ÖNCE)

Hüküm 3'ün ölçüm sonrası gözlemi (aynı sürümde Debian 13 ↔ Mac başvuru GCC 16 iken 0,993, clang iken 0,954: kesinliği
düşüren platform değil derleyici ailesi) ön kayıtta yoktu. Sınaması, yeni Ghidra koşusu gerektirmeyen bağımsız
çiftlerde: basamak 1'in aynı 10 sorgusu (Debian 12 / Ubuntu 24.04), başvuru macOS **GCC 16** (V1):
`platform_d12_gcc`, `platform_u24_gcc` (`kimlik_ciftler.py`, bu commit'ten önce).

| # | Beklenti (TAHMİN) |
|---|---|
| G1 | 10 çiftin `kural` iki yön havuzu 0,945–0,985; clang başvurulu karşılığından (0,930) yüksek |
| G2 | Fark (GCC − clang), Newcombe %95 aralığı 0'ı dışlar ve pozitif (+0,015 … +0,055) |
| G3 | Aynı sorgularda Debian 13 başvurulu (PK-6b, 0,971) ile fark ±0,02 içinde (platformun kendi payı küçük) |
| G4 | Program düzeyinde zstd en çok kazanan (clang başvuruda D12 0,887 / U24 0,800) |

Hüküm kuralı: G1 ve G2 tutarsa "derleyici ailesi gözlemi bağımsız çiftlerde tekrarlandı"; G2'nin aralığı 0'ı içerirse
"tekrarlanmadı (bu n'de)"; ters işaretle dışlarsa "çürüdü".
