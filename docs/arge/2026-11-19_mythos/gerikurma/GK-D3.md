# GK-D3 — K1 karşılaştırıcısının sertleştirilmesi (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD3.md`. Taban main `0616c7da` (dal `worktree-agent-a895b685f8aa9eb01`). Ön kayıt: `GK-D3_on_kayit.md`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD3/` (+ A kümesi çıktısı `GKD/gkd3_aday/`).

## Durum

| Adım | Durum |
|---|---|
| 0. Sekiz durum kırmızı test + ön kayıt | bitti (10:40; 8 / 8 bugünkü kodla `geçti`) |
| 1–9. Kalemler | sürüyor |
| Küçük sınama | — |
| Dondurulmuş kümeler (H2) | — |
| A kümesi (H3) | — |
| Mutasyon (H4) | — |
| Tam takım (H5) | — |

## Kalemler

- **Kalem 1 — İ-1 (10:45).** İçerik nesnenin başından (simgenin adresi; simgesiz kayıtta ve ELF bölüm simgesinde önceki sınır: dizgide önceki sonlandırıcının ardı, sabitte öğe sınırı, öbür bölümlerde önceki simge) sıradaki sınıra kadar; ek `Hedef.ek`'te (OZEL dahil) ve `hedef_karsilastir`'da ayrıca karşılaştırılır. Ek negatif / nesnenin dışında → `eksik`. Kısmen örtüşen iç başvuru → `eksik`. Bağlı kip: özgün `adres − ek`'ten tam boyla okunur. `Simge.bolum_simgesi` alanı eklendi (ELF STT_SECTION). Sekiz durumdan dördü (İ-1) artık `geçmedi`. Test +6 (H1'in 8'i dahil değil), mutant +5 (5 / 5 öldü).
- **Kalem 2 — İ-2 (10:52).** ELF `SHF_MERGE | SHF_STRINGS` bölümünün `sh_entsize`'ı `Bolum.oge`'de; sonlandırıcı öğe genişliğinde ve hizalı sıfır öğe; önceki sınır da öğe adımıyla. Genişlik 1, 2, 4 dışında ya da başlangıç hizasızsa `eksik`. Sekiz durumdan ikisi (İ-2) artık `geçmedi`. Test +3, mutant +3 (3 / 3 öldü).
- **Kalem 3 — İ-3 (10:58).** `_yuva_es(yuva, ham_ad)`: `yuva == hedef.ad` (ham simge); iki yönlü kabul kalktı; `_ciplak` yalnız `ad_adresi` / `addan_adres` aramasında. Önsöze dokunulmadı (GK-H). Sekiz durumun sekizi de artık `geçmedi` (H1 testleri yeşil). Test +2, mutant +2 (2 / 2 öldü).
- **Kalem 4 — İ-4 (10:41).** ELF'te `SHT_REL` (9), `SHT_RELR` (19), `SHT_CREL` (0x40000014) bölümü `sh_info`'daki ayrılmış (`SHF_ALLOC`) bölüme uygulanıyorsa bölüm `okunmayan_basvuru`; o bölümün işlev görüntüsü (nesne ve bağlı ikili) `hükümsüz` ("okunmayan başvuru biçimi", hükmün sonunda), o bölümdeki veri içeriği `eksik`. Test +4 (derlenmiş ELF'te `.rela.text`'in türü değiştirilerek üç biçim), mutant +3 (3 / 3 öldü).
- **Kalem 5 — İ-5 (10:50).** `sonlandirici_mi` (ret / retaa / retab, br / braaz / brabz / braa / brab, koşulsuz `b`, `brk`, `udf`; maskeler Arm bit düzeniyle) ve `sonlandiriciyla_biter`; `bayt_es` (parçalar `bayt_es` ile karşılaştırıldığı için parçalar da) ve `bayt_es_bagli` (aday ve özgün) hükmün sonunda `hükümsüz` ("işlev sonlandırıcıyla bitmiyor"). Sıfır sözcük `udf #0`'dır (sonlandırıcı). Bilinen maliyet: `test_soguk_parcasi_degisen_islev_gecmez`'in "iki derleme `geçti`" satırı artık `hükümsüz` (soğuk parça `bl _hata` ile bitiyor; ön kayıtta yazılıydı); testin asıl iddiası değişmedi. Test +24 (parametreli), mutant +4 (4 / 4 öldü).
- **Kalem 6 — İ-6 (10:57).** `disari_dal`: başvurusuz `adr` (`0 immlo 10000 immhi Rd`, 21 bit bayt ofseti) hedefi `[0, n)` dışındaysa; başvurusuz değişmez yüklemesi (`opc 011 V 00 imm19 Rt`: ldr w / x, ldrsw, prfm, ldr s / d / q; okunan boy 4 / 8 / 4 / 0 / 4 / 8 / 16) hedef + boy işlevin dışına taşıyorsa; ayrılmamış V=1 opc=11; başvurusuz `adrp` → `True` (`hükümsüz`). Test +10, mutant +4 (4 / 4 öldü).
- **Kalem 7 — İ-7.** `_bagli_hedefler`: her `adrp`'nin hedef yazmacı (Rd) saklanır; sayfa içi başvurunun tabanı (Rn, bit 9:5) eşlendiği `adrp`'lerin Rd'si değilse `belirsiz` ("sayfa çifti kurulamadı"). Ad tabanlı yedek eşleme yalnız adın tek sayfası VARSA ve Rn o adın `adrp`'lerinden birinin Rd'siyse (eski koşul + yeni koşul; gevşetme yok). Hesaplanan adresin sayfası `adrp`'nin sayfası değilse `belirsiz` ("sayfa çifti tutarsız"). Test +3, mutant +3 (3 / 3 öldü).
- **Kalem 8 — İ-8.** `_elf_yuvalar`: `GLOB_DAT` / `JUMP_SLOT` kaydının eki sıfır değilse yuva adlandırılmaz. `yuva_adi` saplama taraması: ilk koşulsuz yazmaç dalında (`br` / `blr` / `ret` ailesi, `0xD6…`/`0xD7…` sınıfı) durur; `ldr`'nin tabanı (Rn) o saplamadaki `adrp`'nin Rd'si değilse `None`. Test +2, mutant +3 (3 / 3 öldü).
- **Kalem 9 — İ-9.** `Hedef.yazilabilir` (YEREL ve OZEL veri hedefinde bölümden). OZEL hedef yazılabilir bölümde ya da `sifir` türündeyse `eksik` (simgesiz kayıt dahil). YEREL veri hedefinde iki tarafın yazılabilirliği farklıysa `farklı`. Bağlı Mach-O'da yazılabilirlik kesimin `initprot` yazma bitinden (nesne dosyasında kesim adı kuralı aynen; nesnenin tek kesimi rwx). Test +3 (bağlı dylib'de `__DATA_CONST` artık yazılabilir), mutant +3 (3 / 3 öldü).
